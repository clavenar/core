pub(crate) use clavenar_kernel_portable::elf::USER_TEXT_BASE;
use clavenar_kernel_portable::elf::{self, Image};

use crate::image_limits::{NETD_IMAGE_MAX_BYTES, SHELL_IMAGE_MAX_BYTES};

use super::frame::{FRAME_SIZE, Frame, FrameAllocator};

const MAX_BOOT_IMAGE_BYTES: usize = if SHELL_IMAGE_MAX_BYTES > NETD_IMAGE_MAX_BYTES {
    SHELL_IMAGE_MAX_BYTES
} else {
    NETD_IMAGE_MAX_BYTES
};
pub(super) const MAX_USER_IMAGE_PAGES: usize = MAX_BOOT_IMAGE_BYTES.div_ceil(FRAME_SIZE);

pub(crate) struct LoadedImage<'a> {
    pub(crate) entry: usize,
    pub(crate) pages: [Option<&'a Frame>; MAX_USER_IMAGE_PAGES],
}

/// Loads a static RV64 executable, allocating only the frames its segment uses.
pub(crate) fn load<'a>(
    image: &[u8],
    max_bytes: usize,
    frames: &mut FrameAllocator<'a>,
) -> Option<LoadedImage<'a>> {
    let Image {
        entry,
        bytes,
        memory_size,
    } = elf::parse(image, max_bytes.min(MAX_BOOT_IMAGE_BYTES))?;
    let image_frames = frames.allocate_zeroed_frames(memory_size.div_ceil(FRAME_SIZE))?;
    let mut pages = [None; MAX_USER_IMAGE_PAGES];
    let mut chunks = bytes.chunks(FRAME_SIZE);
    for (page, frame) in pages.iter_mut().zip(image_frames) {
        if let Some(chunk) = chunks.next() {
            frame.bytes_mut()[..chunk.len()].copy_from_slice(chunk);
        }
        *page = Some(&*frame);
    }
    Some(LoadedImage { entry, pages })
}
