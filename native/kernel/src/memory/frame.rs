use core::ptr;

use super::sv39::{SHARED_TABLE_COUNT, TASK_TABLE_COUNT};
use crate::programs::{BOOT_IMAGES, STACK_PAGE_COUNT, TASK_COUNT};

pub(crate) const FRAME_SIZE: usize = 4096;
const IMAGE_PAGES: usize = {
    let mut pages = 0;
    let mut index = 0;
    while index < BOOT_IMAGES.len() {
        pages += BOOT_IMAGES[index].max_bytes.div_ceil(FRAME_SIZE);
        index += 1;
    }
    pages
};
// Shared supervisor tables, three private tables per task, all stacks and one copy of each image.
const FRAME_COUNT: usize =
    SHARED_TABLE_COUNT + TASK_TABLE_COUNT * TASK_COUNT + STACK_PAGE_COUNT + IMAGE_PAGES;
const WORDS_PER_FRAME: usize = FRAME_SIZE / size_of::<u64>();

#[repr(C, align(4096))]
pub(crate) struct Frame([u64; WORDS_PER_FRAME]);

impl Frame {
    // The boot map keeps frame addresses equal to their physical addresses.
    pub(crate) fn physical_address(&self) -> usize {
        ptr::from_ref(self).addr()
    }

    pub(crate) fn words_mut(&mut self) -> &mut [u64; WORDS_PER_FRAME] {
        &mut self.0
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; FRAME_SIZE] {
        // SAFETY: Both arrays occupy one frame, and every byte pattern is valid.
        unsafe { &mut *ptr::from_mut(&mut self.0).cast() }
    }
}

// SAFETY: The linker places this zero-initialized array in the writable LOAD
// segment. The ELF loader supplies the zero-filled memory for the section.
#[unsafe(link_section = ".frame_pool")]
static mut BOOT_FRAMES: [Frame; FRAME_COUNT] = [const { Frame([0; WORDS_PER_FRAME]) }; FRAME_COUNT];

pub(crate) struct FrameAllocator<'a> {
    remaining: &'a mut [Frame],
}

impl FrameAllocator<'static> {
    /// The boot hart must call this exactly once, with no other pool access.
    pub(crate) unsafe fn from_boot_pool() -> Self {
        let frames = &raw mut BOOT_FRAMES;
        // SAFETY: The caller gives this allocator exclusive access to the pool.
        Self {
            remaining: unsafe { &mut *frames },
        }
    }
}

impl<'a> FrameAllocator<'a> {
    pub(crate) fn allocate_zeroed(&mut self) -> Option<&'a mut Frame> {
        self.allocate_zeroed_frames(1)?.first_mut()
    }

    pub(super) fn allocate_zeroed_frames(&mut self, count: usize) -> Option<&'a mut [Frame]> {
        if count > self.remaining.len() {
            return None;
        }
        let (frames, remaining) = core::mem::take(&mut self.remaining).split_at_mut(count);
        self.remaining = remaining;
        for frame in frames.iter_mut() {
            frame.0.fill(0);
        }
        Some(frames)
    }
}
