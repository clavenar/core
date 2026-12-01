use super::usercopy::UserMemory;
use clavenar_kernel_portable::frame::Frame;
use core::ptr::NonNull;

#[derive(Clone, Copy)]
pub(crate) struct AddressSpace {
    root: usize,
    #[cfg(target_arch = "x86_64")]
    task: usize,
    pub(crate) memory: UserMemory,
    stack_frames: NonNull<[Frame]>,
    data: Option<UserData>,
}

#[derive(Clone, Copy)]
struct UserData {
    initial: NonNull<[Frame]>,
    current: NonNull<[Frame]>,
}

impl AddressSpace {
    /// Boot reserves the root and all referenced frames for this task's lifetime.
    pub(crate) fn new(
        root: usize,
        memory: UserMemory,
        stack: &mut [Frame],
        data: Option<(&[Frame], &mut [Frame])>,
        #[cfg(target_arch = "x86_64")] task: usize,
    ) -> Self {
        let data = data.map(|(initial, current)| {
            assert_eq!(initial.len(), current.len());
            UserData {
                initial: NonNull::from(initial),
                current: NonNull::from(current),
            }
        });
        Self {
            root,
            #[cfg(target_arch = "x86_64")]
            task,
            memory,
            stack_frames: NonNull::from(stack),
            data,
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn install_stack_arguments(self, words: [usize; 2]) {
        // Boot reserves two stack words above the synthetic return address.
        let end = self.stack_frames.len() * clavenar_kernel_portable::frame::FRAME_SIZE;
        assert!(end >= size_of_val(&words));
        unsafe {
            self.stack_frames
                .cast::<u8>()
                .as_ptr()
                .add(end - size_of_val(&words))
                .cast::<[usize; 2]>()
                .write(words)
        };
    }

    /// # Safety
    /// The task must be stopped. Its data and stack frames and the data
    /// template must be mapped in the supervisor identity map.
    pub(crate) unsafe fn reset_user_memory(self) {
        // SAFETY: The caller guarantees exclusive access to the stopped task's frames.
        unsafe { self.clear_user_stack() };
        if let Some(data) = self.data {
            // SAFETY: Boot reserves an equally sized, non-overlapping data template.
            unsafe {
                data.current
                    .cast::<Frame>()
                    .as_ptr()
                    .copy_from_nonoverlapping(
                        data.initial.cast::<Frame>().as_ptr(),
                        data.initial.len(),
                    );
            }
        }
    }

    pub(crate) fn root_address(self) -> usize {
        self.root
    }

    /// # Safety
    /// The task must be stopped and its stack frames must be writable through
    /// the supervisor identity map.
    pub(crate) unsafe fn clear_user_stack(self) {
        #[cfg(target_arch = "x86_64")]
        crate::arch::amd64::fpu::reset(self.task);
        // SAFETY: The frames are reserved for this task and the caller ensures
        // exclusive access while clearing it.
        unsafe {
            self.stack_frames
                .cast::<Frame>()
                .as_ptr()
                .write_bytes(0, self.stack_frames.len());
        }
    }

    /// # Safety
    /// The task must be stopped and its stack frames readable in the supervisor identity map.
    #[cfg(feature = "qemu-netd-restart-test")]
    pub(crate) unsafe fn user_stack_is_clear(self) -> bool {
        let bytes = self.stack_frames.cast::<u8>().as_ptr();
        (0..self.memory.stack.size).all(|offset| {
            // SAFETY: The offset is inside the reserved, contiguous stack frames.
            unsafe { bytes.add(offset).read_volatile() == 0 }
        })
    }

    pub(crate) fn activate(self) -> bool {
        #[cfg(target_arch = "x86_64")]
        crate::arch::amd64::fpu::activate(self.task);
        crate::arch::activate_root(self.root)
    }
}
