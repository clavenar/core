use crate::arch::monotonic_nanos;
use crate::arch::riscv64::{
    boot_payload, contains_ram, has_double_float, has_vector, idle, initialize_timer, is_qemu_virt,
    select_console, select_plic, select_virtio, stop_before_console, trap, unix_time_offset,
    unleashed_ethernet_controller, unleashed_network_boot_data, unleashed_sd_controller, vector,
};
use crate::boot_files::{self, MAX_BOOT_PAYLOAD_BYTES, MAX_EXTERNAL_ELF_BYTES, NO_EXTERNAL_FILES};
use crate::boot_storage::{SdBootTree, SdTree, Storage, probe_sd_scratch};
use crate::console::{write_hex, write_hex_bytes};
use crate::drivers::ethernet::Nic;
use crate::drivers::virtio::console::{Console, probe_bridge};
use crate::drivers::virtio::{net, rng};
use crate::drivers::{gem, plic, spi_sd, uart};
use crate::fs::ramfs::{FileProtection, InitrdAssets, RamFs};
use crate::memory::frame::{FrameAllocator, boot_pool, boot_pool_range};
use crate::memory::sv39;
use crate::memory::user_image;
use crate::programs::{self, EXTERNAL_IMAGE_COUNT, EXTERNAL_IMAGE_INDEX};
use crate::scheduler::Scheduler;
use clavenar_kernel_portable::{fat16, gpt};
use clv_abi::agent::SHA256_BYTES;
use clv_abi::net::NO_UNIX_TIME_OFFSET;
use core::panic::PanicInfo;
use sha2::{Digest, Sha256};

// Make Cargo rebuild the kernel when the linker script changes.
const _: &str = include_str!("../../linker/riscv64.ld");
// SAFETY: The boot stub calls this symbol with a RISC-V ABI-aligned stack.
#[unsafe(no_mangle)]
extern "C" fn kernel_main(hart: usize, dtb: *mut u8) -> ! {
    // SAFETY: The boot stub preserves the OpenSBI DTB.
    let qemu_virt = unsafe { is_qemu_virt(dtb) };
    // SAFETY: The boot stub preserves the OpenSBI DTB and interrupts are disabled.
    let plic_context = unsafe { select_plic(dtb, hart) };
    if plic_context.is_none() && !qemu_virt {
        stop_before_console(b"No supported RV64 firmware interrupt controller\n");
    }
    // SAFETY: The boot stub preserves the OpenSBI DTB and interrupts are disabled.
    let firmware_console = unsafe { select_console(dtb) }.is_some();
    if !firmware_console && !qemu_virt {
        stop_before_console(b"No supported RV64 firmware console\n");
    }
    uart::write(crate::BOOT_BANNER.as_bytes());
    if firmware_console {
        uart::write(b"Console UART selected from firmware\r\n");
    }
    if let Some(context) = plic_context {
        uart::write(b"firmware PLIC supervisor context=");
        write_hex(context);
        uart::write(b"\r\n");
    }
    // SAFETY: The boot stub preserves the OpenSBI arguments and paging is disabled.
    let Some(hz) = (unsafe { initialize_timer(dtb, qemu_virt) }) else {
        uart::write(b"No valid RV64 firmware timer frequency\r\n");
        idle();
    };
    uart::write(b"timer timebase=");
    write_hex(hz as usize);
    uart::write(b" Hz\r\n");
    // SAFETY: Only the boot hart reads the firmware's complete DTB here.
    let floating_point = unsafe { has_double_float(dtb, hart) };
    if floating_point {
        uart::write(b"RV64 floating-point context enabled\r\n");
    }
    // SAFETY: The boot hart can read the firmware's complete DTB.
    let vector_enabled = unsafe { has_vector(dtb, hart) } && vector::supported_width();
    if vector_enabled {
        uart::write(b"RV64 vector context enabled\r\n");
    }
    let mut gem_nic = None;
    // SAFETY: Firmware provides the board's GEM registers and the timer is running.
    if let Some(ethernet) = unsafe { unleashed_ethernet_controller(dtb) } {
        let base = ethernet.base;
        // SAFETY: The DTB identifies the supported MAC and PHY before paging.
        match unsafe { gem::probe(base) } {
            Ok(phy) => {
                uart::write(b"gem phy module=");
                write_hex(phy.module_id as usize);
                uart::write(b" id=");
                write_hex(phy.identifier as usize);
                uart::write(if phy.link_up {
                    b" link=up\r\n"
                } else {
                    b" link=down\r\n"
                });
                if ethernet.check == Some(gem::FrameCheck::Peer) && !phy.link_up {
                    uart::write(b"gem peer check requires an active link\r\n");
                } else if let Some(check) = ethernet.check {
                    // SAFETY: The firmware opts in with coherent boot DMA, and the MAC is stopped.
                    unsafe { measure_ethernet_frames(base, check) };
                } else if ethernet.network && phy.link_up {
                    // SAFETY: Firmware admits coherent DMA and the probe stopped the controller.
                    match unsafe { gem::Nic::attach(base, ethernet.interrupt) } {
                        Ok(nic) => {
                            uart::write(b"gem network attached\r\n");
                            gem_nic = Some(Nic::Gem(nic));
                        }
                        Err(error) => {
                            uart::write(b"gem network ");
                            uart::write(error.diagnostic());
                        }
                    }
                } else if ethernet.network {
                    uart::write(b"gem network requires an active link\r\n");
                }
            }
            Err(error) => uart::write(error.diagnostic()),
        }
    }

    // SAFETY: OpenSBI passes a readable DTB on the boot hart.
    if !unsafe { contains_ram(dtb, boot_pool_range()) } {
        uart::write(b"Boot frame pool is outside usable firmware RAM\r\n");
        idle();
    }

    // SAFETY: The boot hart selects the firmware's MMIO windows before probing them.
    if unsafe { select_virtio(dtb) }.is_none() {
        uart::write(b"VirtIO MMIO firmware description invalid\r\n");
    }
    // SAFETY: The boot hart probes the block transports before paging.
    let journals = unsafe { Storage::discover() };
    let nic = gem_nic.or_else(|| {
        // SAFETY: The firmware windows are accessible before paging.
        unsafe { net::Nic::attach() }.map(Nic::Virtio)
    });
    let (entropy, net_seeds, time_offset) = if matches!(nic, Some(Nic::Gem(_))) {
        // SAFETY: The boot hart owns the DTB in physical RAM before paging.
        let (seeds, firmware_time) = unsafe { unleashed_network_boot_data(dtb) };
        // SAFETY: Firmware describes accessible MMIO while paging is disabled.
        let offset = unsafe { unix_time_offset(dtb) }.or(firmware_time);
        (None, seeds, offset.unwrap_or(NO_UNIX_TIME_OFFSET))
    } else if nic.is_some() {
        // SAFETY: The boot hart discovers the device before paging.
        let mut entropy = unsafe { rng::Rng::discover() };
        let seeds = entropy
            .as_mut()
            .and_then(rng::Rng::net_seeds)
            .unwrap_or_default();
        // SAFETY: Firmware describes accessible MMIO while paging is disabled.
        let offset = unsafe { unix_time_offset(dtb) }.unwrap_or(NO_UNIX_TIME_OFFSET);
        (entropy, seeds, offset)
    } else {
        (None, rng::NetSeeds::default(), NO_UNIX_TIME_OFFSET)
    };
    // SAFETY: The transport windows are still accessible before paging.
    let bridge = unsafe { Console::discover() };
    // SAFETY: The single boot hart claims the frame pool here once.
    let mut frames = unsafe { boot_pool() };
    // SAFETY: The boot hart stages assets before the scheduler owns RamFS.
    let assets = unsafe { trap::boot_assets() };
    // SAFETY: OpenSBI passes a readable DTB and QEMU loads the admitted payload in RAM.
    let external = unsafe { boot_payload(dtb, MAX_BOOT_PAYLOAD_BYTES) }.map_or_else(
        || NO_EXTERNAL_FILES,
        |bytes| {
            boot_files::parse(bytes, assets).unwrap_or_else(|| {
                uart::write(b"User initramfs archive invalid\r\n");
                NO_EXTERNAL_FILES
            })
        },
    );
    // SAFETY: Firmware describes the Unleashed SPI controller and the boot hart owns it.
    let sd_tree = unsafe { unleashed_sd_controller(dtb) }.and_then(|base| {
        // SAFETY: The boot hart accesses the validated physical registers before paging.
        match unsafe { spi_sd::Card::initialize(base) } {
            Ok(card) => read_sd_boot_data(card, assets, !journals.has_tree_journal()),
            Err(error) => {
                uart::write(error.diagnostic());
                None
            }
        }
    });
    let mut measurements = [None; EXTERNAL_IMAGE_COUNT];
    let images: [_; programs::BOOT_IMAGE_COUNT] = core::array::from_fn(|index| {
        let slot = index.checked_sub(EXTERNAL_IMAGE_INDEX);
        let payload = slot.and_then(|slot| external[slot]);
        let (image, measure) =
            load_user_program(&mut frames, programs::BOOT_IMAGES[index], payload)?;
        if let Some(slot) = slot {
            measurements[slot] = measure;
        }
        Some(image)
    });
    let pages = images
        .each_ref()
        .map(|image| image.as_ref().map_or([None; _], |image| image.pages));
    let transports = [
        bridge.as_ref().map(Console::base),
        nic.as_ref().map(Nic::base),
        entropy.as_ref().map(rng::Rng::base),
    ];
    let windows = [uart::mmio_page()]
        .into_iter()
        .chain(plic::mmio_pages())
        .chain(transports.into_iter().flatten())
        .chain(journals.bases())
        .chain(sd_tree.as_ref().and_then(SdBootTree::mmio_window));
    let mappings = sv39::BootMappings::new(&mut frames, pages, windows)
        .expect("could not build supervisor mappings");
    let tasks = core::array::from_fn(|task| {
        let image = programs::task_image_index(task);
        let loaded = images[image].as_ref();
        (
            mappings
                .task_address_space(
                    &mut frames,
                    image,
                    task,
                    programs::task_stack_pages(task),
                    loaded.and_then(|image| image.data.as_ref()),
                )
                .expect("boot frame pool cannot hold user mappings"),
            loaded.map_or(0, |image| image.entry),
        )
    });
    let after_paging = |scheduler: &mut Scheduler, fs: &mut RamFs| {
        scheduler.set_external_elf_digests(measurements);
        if let Some(tree) = sd_tree {
            tree.install(scheduler, fs);
        }
        journals.install(scheduler, fs);
        scheduler.attach_host_bridge(bridge.and_then(probe_bridge));
    };
    // SAFETY: The boot hart installed the trap vector and built every task's address space.
    unsafe {
        trap::start(
            tasks,
            nic,
            entropy,
            net_seeds,
            time_offset,
            floating_point,
            vector_enabled,
            after_paging,
        )
    }
}

/// The boot hart owns the coherent DMA buffers and the probed GEM is stopped.
unsafe fn measure_ethernet_frames(base: usize, check: gem::FrameCheck) {
    // SAFETY: The caller guarantees coherent DMA and exclusive access to the MAC.
    let result = unsafe { gem::check_frames(base, check) };
    uart::write(check.prefix());
    match result {
        Ok(result) => {
            uart::write(b"frames=");
            write_hex(result.frames);
            uart::write(b" bytes=");
            write_hex(result.bytes);
            uart::write(b" elapsed_ns=");
            write_hex(result.elapsed_ns as usize);
            uart::write(b"\r\n");
        }
        Err(error) => uart::write(error.diagnostic()),
    }
}

fn read_sd_boot_data(
    mut card: spi_sd::Card,
    assets: &mut InitrdAssets,
    recover_tree: bool,
) -> Option<SdBootTree> {
    uart::write(b"spi sd sectors=");
    write_hex(card.sectors() as usize);
    uart::write(b"\r\n");
    for sector in 0..=1 {
        let data = match card.read_sector(sector) {
            Ok(data) => data,
            Err(error) => {
                uart::write(error.diagnostic());
                return None;
            }
        };
        uart::write(b"spi sd sector=");
        write_hex(sector as usize);
        uart::write(b" sha256=");
        write_hex_bytes(&Sha256::digest(data));
        uart::write(b"\r\n");
    }
    let started = monotonic_nanos();
    let read = |sector| card.read_sector(u32::try_from(sector).ok()?).ok();
    let partitions = match gpt::clavenar_partitions(card.sectors(), read) {
        Ok(partitions) => partitions,
        Err(_) => {
            uart::write(b"spi sd boot partition table rejected\r\n");
            return None;
        }
    };
    let partition = partitions.boot?;
    uart::write(b"spi sd boot partition=");
    write_hex(partition.index);
    uart::write(b" start=");
    write_hex(partition.start as usize);
    uart::write(b" sectors=");
    write_hex(partition.sectors as usize);
    uart::write(b" check_ns=");
    write_hex(monotonic_nanos().saturating_sub(started) as usize);
    uart::write(b"\r\n");
    let mut buffer = [0; fat16::BOOT_INPUT_BYTES];
    match fat16::read_boot_input(partition, &mut buffer, read) {
        Ok(Some(length)) => {
            let contents = &buffer[..length];
            if assets
                .insert(b"board-input.txt", contents, FileProtection::Ordinary)
                .is_none()
            {
                uart::write(b"spi sd input could not be added to initrd assets\r\n");
            } else {
                uart::write(b"spi sd input sha256=");
                write_hex_bytes(&Sha256::digest(contents));
                uart::write(b"\r\n");
            }
        }
        Ok(None) => {}
        Err(_) => uart::write(b"spi sd input rejected\r\n"),
    }
    let tree = if recover_tree {
        partitions
            .tree_journal
            .and_then(|part| SdTree::read(part, read))
    } else {
        None
    };
    if let Some(scratch) = partitions.scratch {
        probe_sd_scratch(&mut card, scratch);
    }
    if recover_tree && let Some(partition) = partitions.writable_tree {
        return SdBootTree::open_writable(card, partition);
    }
    tree.map(SdBootTree::ReadOnly)
}

fn load_user_program<'a>(
    frames: &mut FrameAllocator<'a>,
    image: programs::BootImage,
    external: Option<&[u8]>,
) -> Option<(user_image::LoadedImage<'a>, Option<[u8; SHA256_BYTES]>)> {
    let name = image.name.as_bytes();
    let bytes = image.elf.or(external)?;
    let is_external = image.elf.is_none();
    if is_external && bytes.len() > MAX_EXTERNAL_ELF_BYTES {
        uart::write(b"User ELF exceeds boot payload limit for ");
        uart::write(name);
        uart::write(b"\r\n");
        return None;
    }
    let Some(loaded) = user_image::load(bytes, image.max_bytes, is_external, frames) else {
        uart::write(b"User ELF load failed for ");
        uart::write(name);
        uart::write(b"\r\n");
        if !is_external {
            idle();
        }
        return None;
    };
    let digest = is_external.then(|| <[u8; SHA256_BYTES]>::from(Sha256::digest(bytes)));
    boot_files::report_image(name, loaded.entry, digest.as_ref());
    Some((loaded, digest))
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    idle();
}
