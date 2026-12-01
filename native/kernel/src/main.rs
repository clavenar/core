#![no_std]
#![no_main]

mod arch;
mod console;
mod drivers;
mod fs;
mod host_bridge;
mod image_limits;
mod ipc;
mod memory;
mod programs;
mod scheduler;
mod syscall;

use arch::riscv64::{boot_payload, idle, initialize_timer, trap};
use clavenar_kernel_portable::cpio;
use clv_abi::USER_IMAGE_MAX_BYTES;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::net::NO_UNIX_TIME_OFFSET;
use console::{write_hex, write_hex_bytes};
use core::panic::PanicInfo;
use drivers::virtio::console::{Console, Port, ProbeError};
use drivers::virtio::{block, net, rng};
use drivers::{plic, rtc, uart};
use fs::ramfs::{InitrdAssets, RamFs, RenameJournalFormat, SavedFiles};
use memory::frame::{FrameAllocator, boot_pool};
use memory::sv39;
use memory::user_image;
use programs::{EXTERNAL_FILE_NAMES, EXTERNAL_IMAGE_COUNT, EXTERNAL_IMAGE_INDEX};
use scheduler::Scheduler;
use sha2::{Digest, Sha256};

// Make Cargo rebuild the kernel when the linker script changes.
const _: &str = include_str!("../../linker/riscv64.ld");
const MAX_EXTERNAL_ELF_BYTES: usize = USER_IMAGE_MAX_BYTES * 2;
const MAX_BOOT_PAYLOAD_BYTES: usize = MAX_EXTERNAL_ELF_BYTES * EXTERNAL_IMAGE_COUNT + 4096;

// SAFETY: The boot stub calls this symbol with a RISC-V ABI-aligned stack.
#[unsafe(no_mangle)]
extern "C" fn kernel_main(_hart: usize, dtb: *const u8) -> ! {
    let banner = concat!(
        "Clavenar kernel booted (v",
        env!("CARGO_PKG_VERSION"),
        ")\r\n"
    );
    uart::write(banner.as_bytes());
    // SAFETY: The boot stub preserves the OpenSBI arguments and paging is disabled.
    let hz = unsafe { initialize_timer(dtb) };
    uart::write(b"timer timebase=");
    write_hex(hz as usize);
    uart::write(b" Hz\r\n");

    // SAFETY: The boot hart probes the block transports before paging.
    let journals = unsafe { block::probe() }.map(|result| result.and_then(report_block_probe));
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
    let (external, assets) = unsafe { boot_payload(dtb, MAX_BOOT_PAYLOAD_BYTES) }
        .map_or_else(empty_boot_files, boot_files);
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
        .chain(journals.iter().flatten().map(block::JournalDevice::base));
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
        for disk in journals.into_iter().flatten() {
            if disk.is_checkpoint() {
                scheduler.attach_checkpoint_disk(disk);
            } else {
                scheduler.attach_durable_disk(recover_durable_disk(disk, fs));
            }
        }
        if !fs.mount_initrd(assets) {
            uart::write(b"User initramfs assets conflict with the recovered /initrd path\r\n");
        }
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

type BootFiles<'a> = ([Option<&'a [u8]>; EXTERNAL_IMAGE_COUNT], InitrdAssets);

fn empty_boot_files<'a>() -> BootFiles<'a> {
    ([None; EXTERNAL_IMAGE_COUNT], InitrdAssets::empty())
}

fn boot_files(payload: &[u8]) -> BootFiles<'_> {
    if !cpio::is_newc(payload) {
        return ([Some(payload), None], InitrdAssets::empty());
    }
    initramfs_files(payload).unwrap_or_else(|| {
        uart::write(b"User initramfs archive invalid\r\n");
        empty_boot_files()
    })
}

fn initramfs_files(payload: &[u8]) -> Option<BootFiles<'_>> {
    let mut external = [None; EXTERNAL_IMAGE_COUNT];
    let mut assets = InitrdAssets::empty();
    let mut wasm_directory = false;
    cpio::scan(payload, |entry| {
        if let Some(slot) = EXTERNAL_FILE_NAMES
            .iter()
            .position(|&name| entry.name == name)
        {
            if !entry.is_regular() || external[slot].is_some() {
                return None;
            }
            external[slot] = Some(entry.contents);
        } else if matches!(entry.name, b"wasm" | b"wasm/") {
            if wasm_directory || !entry.is_directory() || !entry.contents.is_empty() {
                return None;
            }
            wasm_directory = true;
        } else if let Some(basename) = entry.name.strip_prefix(b"wasm/") {
            if !entry.is_regular() || entry.links != 1 {
                return None;
            }
            assets.insert(basename, entry.contents)?;
        }
        Some(())
    })?;
    Some((external, assets))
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

fn recover_durable_disk(disk: block::JournalDevice, fs: &mut RamFs) -> Option<block::JournalDisk> {
    use block::JournalLoadError;
    let format = disk.rename_format()?;
    let (journal, saved, _) = match disk.open_journal(|payload| SavedFiles::decode(payload, format))
    {
        Ok(recovered) => recovered,
        Err(error) => {
            uart::write(match error {
                JournalLoadError::TooSmall => match format {
                    RenameJournalFormat::Single => {
                        b"durable rename journal needs three sectors\r\n"
                    }
                    RenameJournalFormat::Pair => b"durable rename journal needs five sectors\r\n",
                    RenameJournalFormat::Snapshot => {
                        b"durable rename journal needs seven sectors\r\n"
                    }
                    RenameJournalFormat::Tree
                    | RenameJournalFormat::TreeWithDigest
                    | RenameJournalFormat::TreeWithRevision
                    | RenameJournalFormat::FullTree => {
                        b"durable rename journal needs nine sectors\r\n"
                    }
                },
                JournalLoadError::InvalidSlots => b"durable rename journal invalid slots\r\n",
                JournalLoadError::Io(error) => error.diagnostic(),
            });
            return None;
        }
    };
    if let Some(files) = saved {
        fs.restore_durable_files(files, format);
        let record = journal
            .latest_record()
            .expect("recovered files have a journal record");
        uart::write(b"durable rename recovered generation=");
        write_hex(record.generation as usize);
        uart::write(b" checksum=");
        write_hex(record.checksum as usize);
        uart::write(b"\r\n");
    }
    if journal.had_read_error() {
        uart::write(b"durable rename journal degraded after read error\r\n");
    }
    if let Some(sector) = journal.invalid_slot_sector() {
        uart::write(b"durable rename journal ignored invalid slot sector=");
        write_hex(sector as usize);
        uart::write(b"\r\n");
    }
    uart::write(if journal.is_writable() {
        b"durable rename journal ready\r\n"
    } else {
        b"durable rename journal writes unavailable\r\n"
    });
    Some(journal)
}

fn report_block_probe(
    result: Result<block::Probe, block::ProbeError>,
) -> Option<block::JournalDevice> {
    match result {
        Ok(probe) => {
            uart::write(b"virtio block sectors=");
            write_hex(probe.sectors as usize);
            uart::write(b" sector0=");
            write_hex(u64::from_be_bytes(probe.prefix) as usize);
            uart::write(b"\r\n");
            use block::{DemoOutcome, JournalLoadError, ScratchProbe, WriteRestriction};
            match probe.scratch {
                Some(ScratchProbe::Marker(demo)) => uart::write(match demo {
                    Ok(DemoOutcome::Flushed) => b"virtio block demo flushed\r\n",
                    Ok(DemoOutcome::Recovered) => b"virtio block demo recovered\r\n",
                    Ok(DemoOutcome::Blocked(WriteRestriction::ReadOnly)) => {
                        b"virtio block demo read-only\r\n"
                    }
                    Ok(DemoOutcome::Blocked(WriteRestriction::FlushUnavailable)) => {
                        b"virtio block demo flush unavailable\r\n"
                    }
                    Ok(DemoOutcome::Occupied) => b"virtio block demo sector 1 occupied\r\n",
                    Ok(DemoOutcome::TooSmall) => b"virtio block demo needs two sectors\r\n",
                    Err(error) => error.diagnostic(),
                }),
                Some(ScratchProbe::Journal(Ok(probe))) => report_journal(probe),
                Some(ScratchProbe::Journal(Err(error))) => uart::write(match error {
                    JournalLoadError::TooSmall => b"virtio block journal needs three sectors\r\n",
                    JournalLoadError::InvalidSlots => b"virtio block journal invalid slots\r\n",
                    JournalLoadError::Io(error) => error.diagnostic(),
                }),
                None => {}
            }
            probe.journal
        }
        Err(error) => {
            uart::write(error.diagnostic());
            None
        }
    }
}

fn report_journal(probe: block::JournalProbe) {
    use block::{JournalUpdate, WriteRestriction};

    if let Some(record) = &probe.recovered {
        write_journal_record(b"recovered", record);
    }
    match probe.update {
        JournalUpdate::Flushed(record) => write_journal_record(b"flushed", &record),
        JournalUpdate::Blocked(WriteRestriction::ReadOnly) if probe.recovered.is_none() => {
            uart::write(b"virtio block journal empty\r\n");
        }
        JournalUpdate::Blocked(WriteRestriction::ReadOnly) => {}
        JournalUpdate::Blocked(WriteRestriction::FlushUnavailable) => {
            uart::write(b"virtio block journal flush unavailable\r\n");
        }
        JournalUpdate::GenerationExhausted => {
            uart::write(b"virtio block journal generation exhausted\r\n");
        }
        JournalUpdate::Failed(error) | JournalUpdate::Unconfirmed(error, _) => {
            uart::write(error.diagnostic());
        }
    }
}

fn write_journal_record(action: &[u8], record: &block::JournalRecord) {
    uart::write(b"virtio block journal ");
    uart::write(action);
    uart::write(b" generation=");
    write_hex(record.generation as usize);
    uart::write(b" sector=");
    write_hex(record.sector as usize);
    uart::write(b" payload_prefix=");
    write_hex(u64::from_be_bytes(record.prefix) as usize);
    uart::write(b"\r\n");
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
