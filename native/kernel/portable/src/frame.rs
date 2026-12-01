use core::ptr;

pub const FRAME_SIZE: usize = 4096;
const WORDS_PER_FRAME: usize = FRAME_SIZE / size_of::<u64>();

#[repr(C, align(4096))]
pub struct Frame([u64; WORDS_PER_FRAME]);

impl Frame {
    pub const fn zeroed() -> Self {
        Self([0; WORDS_PER_FRAME])
    }

    pub fn address(&self) -> usize {
        ptr::from_ref(self).addr()
    }

    pub fn words_mut(&mut self) -> &mut [u64; WORDS_PER_FRAME] {
        &mut self.0
    }

    pub fn bytes_mut(&mut self) -> &mut [u8; FRAME_SIZE] {
        // SAFETY: Both arrays occupy one frame, and every byte pattern is valid.
        unsafe { &mut *ptr::from_mut(&mut self.0).cast() }
    }
}

pub struct FrameAllocator<'a> {
    remaining: &'a mut [Frame],
}

impl<'a> FrameAllocator<'a> {
    pub fn new(frames: &'a mut [Frame]) -> Self {
        Self { remaining: frames }
    }

    pub fn allocate_zeroed(&mut self) -> Option<&'a mut Frame> {
        self.allocate_zeroed_frames(1)?.first_mut()
    }

    pub fn allocate_zeroed_frames(&mut self, count: usize) -> Option<&'a mut [Frame]> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocations_are_aligned_contiguous_and_zeroed() {
        let mut pool = [const { Frame::zeroed() }; 3];
        for frame in &mut pool {
            frame.words_mut().fill(u64::MAX);
        }
        let first = pool[0].address();
        let mut allocator = FrameAllocator::new(&mut pool);
        let frames = allocator.allocate_zeroed_frames(2).unwrap();
        for (index, frame) in frames.iter_mut().enumerate() {
            assert_eq!(frame.address(), first + index * FRAME_SIZE);
            assert!(frame.bytes_mut().iter().all(|&byte| byte == 0));
        }
        let last = allocator.allocate_zeroed().unwrap();
        assert_eq!(last.address(), first + 2 * FRAME_SIZE);
        assert!(first.is_multiple_of(FRAME_SIZE));
        assert!(last.bytes_mut().iter().all(|&byte| byte == 0));
        assert!(allocator.allocate_zeroed().is_none());
    }

    #[test]
    fn oversized_reservation_preserves_the_pool() {
        let mut pool = [const { Frame::zeroed() }; 2];
        let mut allocator = FrameAllocator::new(&mut pool);
        assert!(allocator.allocate_zeroed_frames(usize::MAX).is_none());
        assert!(allocator.allocate_zeroed_frames(0).unwrap().is_empty());
        assert_eq!(allocator.allocate_zeroed_frames(2).unwrap().len(), 2);
        assert!(allocator.allocate_zeroed().is_none());
    }
}
