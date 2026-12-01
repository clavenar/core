pub(crate) use clavenar_kernel_portable::elf::USER_TEXT_BASE;
use clavenar_kernel_portable::elf::{self, Image, Segment};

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
    pub(crate) data: Option<DataImage<'a>>,
}

pub(crate) struct DataImage<'a> {
    pub(super) base: usize,
    pub(super) frames: &'a [Frame],
}

/// Loads text and the initial data template before paging is enabled.
pub(crate) fn load<'a>(
    image: &[u8],
    max_bytes: usize,
    allow_data: bool,
    frames: &mut FrameAllocator<'a>,
) -> Option<LoadedImage<'a>> {
    let Image { entry, text, data } =
        elf::parse(image, max_bytes.min(MAX_BOOT_IMAGE_BYTES), allow_data)?;
    let text_pages = text.memory_size.div_ceil(FRAME_SIZE);
    let data_pages = data
        .as_ref()
        .map_or(0, |segment| segment.memory_size.div_ceil(FRAME_SIZE));
    let image_frames = frames.allocate_zeroed_frames(text_pages + data_pages)?;
    let (text_frames, data_frames) = image_frames.split_at_mut(text_pages);
    copy_segment(&text, text_frames);
    let data = data.map(|segment| {
        copy_segment(&segment, data_frames);
        DataImage {
            base: segment.base,
            frames: data_frames,
        }
    });
    let mut pages = [None; MAX_USER_IMAGE_PAGES];
    for (page, frame) in pages.iter_mut().zip(text_frames) {
        *page = Some(&*frame);
    }
    Some(LoadedImage { entry, pages, data })
}

fn copy_segment(segment: &Segment<'_>, frames: &mut [Frame]) {
    for (frame, chunk) in frames.iter_mut().zip(segment.bytes.chunks(FRAME_SIZE)) {
        frame.bytes_mut()[..chunk.len()].copy_from_slice(chunk);
    }
}
