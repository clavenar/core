use super::{
    paging::{PageTable, UserEntry},
    serial,
};
use crate::drivers::virtio::BootMmio;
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
    mmio: &BootMmio,
) -> (
    [UserEntry; programs::TASK_COUNT],
    [Option<[u8; 32]>; boot_files::EXTERNAL_IMAGE_COUNT],
) {
    let mut digests = [None; boot_files::EXTERNAL_IMAGE_COUNT];
    let kernel = PageTable::kernel(frames, devices, mmio).expect("could not map the kernel");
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
                let digest = Sha256::digest(bytes).into();
                boot_files::report_image(definition.name.as_bytes(), image.entry, Some(&digest));
                digests[slot] = Some(digest);
            } else {
                let _ = write!(
                    serial::Writer,
                    "User ELF load failed for {}\r\n",
                    definition.name
                );
            }
        }
        let root = kernel
            .task_root(frames)
            .expect("could not allocate a task page table");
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
