pub(crate) use clavenar_kernel_portable::frame::{FRAME_SIZE, Frame, FrameAllocator};

use clv_abi::USER_IMAGE_MAX_BYTES;
use core::ops::Range;

use super::sv39::{SHARED_TABLE_COUNT, TASK_TABLE_COUNT};
use crate::programs::{BOOT_IMAGES, EXTERNAL_IMAGE_COUNT, STACK_PAGE_COUNT, TASK_COUNT};

const IMAGE_PAGES: usize = {
    let mut pages = 0;
    let mut index = 0;
    while index < BOOT_IMAGES.len() {
        pages += BOOT_IMAGES[index].max_bytes.div_ceil(FRAME_SIZE);
        index += 1;
    }
    pages
};
// Each external task needs its own writable pages in addition to the boot template.
const FRAME_COUNT: usize = SHARED_TABLE_COUNT
    + TASK_TABLE_COUNT * TASK_COUNT
    + STACK_PAGE_COUNT
    + IMAGE_PAGES
    + EXTERNAL_IMAGE_COUNT * USER_IMAGE_MAX_BYTES.div_ceil(FRAME_SIZE);
// SAFETY: The linker places this zero-initialized array in the writable LOAD
// segment. The ELF loader supplies the zero-filled memory for the section.
#[unsafe(link_section = ".frame_pool")]
static mut BOOT_FRAMES: [Frame; FRAME_COUNT] = [const { Frame::zeroed() }; FRAME_COUNT];

pub(crate) fn boot_pool_range() -> Range<usize> {
    let start = (&raw const BOOT_FRAMES).addr();
    start..start + size_of::<[Frame; FRAME_COUNT]>()
}

/// The boot hart must call this exactly once, with no other pool access.
pub(crate) unsafe fn boot_pool() -> FrameAllocator<'static> {
    let frames = &raw mut BOOT_FRAMES;
    // SAFETY: The caller gives this allocator exclusive access to the pool.
    FrameAllocator::new(unsafe { &mut *frames })
}
