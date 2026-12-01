use super::{
    paging::{PageTable, UserEntry},
    serial,
};
use crate::{boot_files, programs};
use clavenar_kernel_portable::{
    elf::{self, Machine},
    frame::FrameAllocator,
};
use core::fmt::Write;
use sha2::{Digest, Sha256};

pub(super) fn prepare(
    frames: &mut FrameAllocator<'_>,
    external: [Option<&[u8]>; 2],
    devices: &super::pci::Devices,
) -> (
    [UserEntry; programs::TASK_COUNT],
    [Option<[u8; 32]>; boot_files::EXTERNAL_IMAGE_COUNT],
) {
    let mut digests = [None; boot_files::EXTERNAL_IMAGE_COUNT];
    let tasks = core::array::from_fn(|task| {
        let index = programs::task_image_index(task);
        let definition = programs::BOOT_IMAGES[index];
        let slot = index.checked_sub(programs::EXTERNAL_IMAGE_INDEX);
        let bytes = definition.elf.or_else(|| external[slot?]);
        let parsed = bytes.and_then(|bytes| {
            if slot.is_some() && bytes.len() > boot_files::MAX_EXTERNAL_ELF_BYTES {
                return None;
            }
            elf::parse_for(Machine::Amd64, bytes, definition.max_bytes, true)
        });
        if definition.elf.is_some() {
            assert!(parsed.is_some(), "invalid built-in {}", definition.name);
        }
        if let (Some(slot), Some(bytes)) = (slot, bytes) {
            if let Some(image) = &parsed {
                let _ = write!(
                    serial::Writer,
                    "AMD64 user ELF entry={:#x}\r\nAMD64 user ELF sha256=",
                    image.entry
                );
                let digest: [u8; 32] = Sha256::digest(bytes).into();
                digests[slot] = Some(digest);
                for byte in digest {
                    let _ = write!(serial::Writer, "{byte:02x}");
                }
                serial::write(b"\r\n");
            } else {
                serial::write(b"AMD64 user ELF rejected\r\n");
            }
        }
        let root = PageTable::kernel(frames, devices).expect("could not map task kernel");
        root.task_space(
            frames,
            task,
            parsed,
            programs::task_stack_pages(task).max(4),
        )
        .expect("insufficient AMD64 task frames")
    });
    (tasks, digests)
}
