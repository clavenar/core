use crate::arch::riscv64::{boot_payload, idle, initialize_timer, trap};
use crate::boot_files::{self, MAX_BOOT_PAYLOAD_BYTES, MAX_EXTERNAL_ELF_BYTES};
use crate::console::{write_hex, write_hex_bytes};
use crate::drivers::virtio::console::{Console, Port, ProbeError};
use crate::drivers::virtio::{net, rng};
use crate::drivers::{plic, rtc, uart};
use crate::fs::ramfs::RamFs;
use crate::memory::frame::{FrameAllocator, boot_pool};
use crate::memory::sv39;
use crate::memory::user_image;
use crate::programs::{self, EXTERNAL_IMAGE_COUNT, EXTERNAL_IMAGE_INDEX};
use crate::scheduler::Scheduler;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::net::NO_UNIX_TIME_OFFSET;
use core::panic::PanicInfo;
use sha2::{Digest, Sha256};

// Make Cargo rebuild the kernel when the linker script changes.
const _: &str = include_str!("../../linker/riscv64.ld");
// SAFETY: The boot stub calls this symbol with a RISC-V ABI-aligned stack.
#[unsafe(no_mangle)]
extern "C" fn kernel_main(_hart: usize, dtb: *const u8) -> ! {
    uart::write(crate::BOOT_BANNER.as_bytes());
    // SAFETY: The boot stub preserves the OpenSBI arguments and paging is disabled.
    let hz = unsafe { initialize_timer(dtb) };
    uart::write(b"timer timebase=");
    write_hex(hz as usize);
    uart::write(b" Hz\r\n");

    // SAFETY: The boot hart probes the block transports before paging.
    let journals = unsafe { crate::boot_storage::Storage::discover() };
    // SAFETY: QEMU virt supplies the MMIO windows, and paging is still disabled.
    let nic = unsafe { net::Nic::attach() };
    let (entropy, net_seeds, unix_time_offset) = if nic.is_some() {
        // SAFETY: The boot hart discovers the device before paging.
        let mut entropy = unsafe { rng::Rng::discover() };
        let seeds = entropy
            .as_mut()
            .and_then(rng::Rng::net_seeds)
            .unwrap_or_default();
        // SAFETY: QEMU virt provides the RTC, and paging is still disabled.
        (entropy, seeds, unsafe { rtc::monotonic_offset() })
    } else {
        (None, rng::NetSeeds::default(), NO_UNIX_TIME_OFFSET)
    };
    // SAFETY: The transport windows are still accessible before paging.
    let bridge = unsafe { Console::discover() };
    // SAFETY: The single boot hart claims the frame pool here once.
    let mut frames = unsafe { boot_pool() };
    // SAFETY: QEMU places the supplied payload and DTB in contiguous RAM.
    let (external, assets) = unsafe { boot_payload(dtb, MAX_BOOT_PAYLOAD_BYTES) }.map_or_else(
        boot_files::empty,
        |bytes| {
            boot_files::parse(bytes).unwrap_or_else(|| {
                uart::write(b"User initramfs archive invalid\r\n");
                boot_files::empty()
            })
        },
    );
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
        nic.as_ref().map(net::Nic::base),
        entropy.as_ref().map(rng::Rng::base),
    ];
    let windows = [uart::BASE]
        .into_iter()
        .chain(plic::MMIO_PAGES)
        .chain(transports.into_iter().flatten())
        .chain(journals.bases());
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
                    programs::task_stack_pages(task),
                    loaded.and_then(|image| image.data.as_ref()),
                )
                .expect("boot frame pool cannot hold user mappings"),
            loaded.map_or(0, |image| image.entry),
        )
    });
    let after_paging = |scheduler: &mut Scheduler, fs: &mut RamFs| {
        scheduler.set_external_elf_digests(measurements);
        journals.install(scheduler, fs, assets);
        scheduler.attach_host_bridge(bridge.and_then(probe_bridge));
    };
    // SAFETY: The boot hart installed the trap vector and built every task's address space.
    unsafe {
        trap::start(
            tasks,
            nic,
            entropy,
            net_seeds,
            unix_time_offset,
            after_paging,
        )
    }
}

fn probe_bridge(bridge: Console) -> Option<Port> {
    // SAFETY: This runs on the boot hart with the selected MMIO page mapped.
    match unsafe { bridge.probe() } {
        Ok(port) => {
            uart::write(b"host bridge ready\r\n");
            Some(port)
        }
        Err(error) => {
            uart::write(match error {
                ProbeError::Device => b"host bridge unavailable\r\n",
                ProbeError::InvalidReply => b"host bridge invalid reply\r\n",
                ProbeError::Timeout => b"host bridge timed out\r\n",
            });
            None
        }
    }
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
    uart::write(b"User ELF loaded entry=");
    write_hex(loaded.entry);
    uart::write(b" program=");
    uart::write(name);
    uart::write(b"\r\n");
    let digest = is_external.then(|| <[u8; SHA256_BYTES]>::from(Sha256::digest(bytes)));
    if let Some(digest) = &digest {
        uart::write(b"User ELF measured program=");
        uart::write(name);
        uart::write(b" sha256=");
        write_hex_bytes(digest);
        uart::write(b"\r\n");
    }
    Some((loaded, digest))
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    idle();
}
