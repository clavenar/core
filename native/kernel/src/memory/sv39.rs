use core::arch::asm;
use core::ptr::NonNull;

use super::frame::{FRAME_SIZE, Frame, FrameAllocator};
use super::user_image::{DataImage, MAX_USER_IMAGE_PAGES, USER_TEXT_BASE};
use super::usercopy::{UserMemory, UserRange};

// Leave room for a one-page image and its guard below the first possible stack.
const MIN_USER_STACK_BASE: usize = USER_TEXT_BASE + 2 * FRAME_SIZE;

const PAGE_SHIFT: usize = 12;
const VPN_BITS: usize = 9;
const LEAF_VIRTUAL_BYTES: usize = FRAME_SIZE << VPN_BITS;
const USER_LEAF_END: usize = (USER_TEXT_BASE / LEAF_VIRTUAL_BYTES + 1) * LEAF_VIRTUAL_BYTES;
const PTE_PPN_SHIFT: usize = 10;
const SATP_SV39: usize = 8 << 60;
// QEMU virt places the UART and VirtIO transports in one region and the PLIC registers in two.
const MMIO_TABLE_COUNT: usize = 3;
pub(super) const SHARED_TABLE_COUNT: usize = 2 + MMIO_TABLE_COUNT;
pub(super) const TASK_TABLE_COUNT: usize = 3;

const VALID: u64 = 1 << 0;
const READ: u64 = 1 << 1;
const WRITE: u64 = 1 << 2;
const EXECUTE: u64 = 1 << 3;
const USER: u64 = 1 << 4;
const ACCESSED: u64 = 1 << 6;
const DIRTY: u64 = 1 << 7;

unsafe extern "C" {
    static __text_start: u8;
    static __rodata_start: u8;
    static __writable_start: u8;
    static __stack_guard: u8;
    static __kernel_end: u8;
}

pub(crate) fn supervisor_stack_guard_address() -> usize {
    (&raw const __stack_guard).addr()
}

pub(crate) struct BootMappings<const PROGRAMS: usize> {
    text: usize,
    user_code: [[Option<usize>; MAX_USER_IMAGE_PAGES]; PROGRAMS],
    kernel_middle: usize,
    mmio_tables: [Option<(usize, usize)>; MMIO_TABLE_COUNT],
}

impl<const PROGRAMS: usize> BootMappings<PROGRAMS> {
    pub(crate) fn new(
        frames: &mut FrameAllocator<'_>,
        user_code: [[Option<&Frame>; MAX_USER_IMAGE_PAGES]; PROGRAMS],
        windows: impl IntoIterator<Item = usize>,
    ) -> Option<Self> {
        let kernel_middle = frames.allocate_zeroed()?;
        let kernel_leaves = frames.allocate_zeroed()?;

        // The linker symbols mark page boundaries. Only their addresses are used.
        let text = (&raw const __text_start).addr();
        let rodata = (&raw const __rodata_start).addr();
        let writable = (&raw const __writable_start).addr();
        let guard = supervisor_stack_guard_address();
        let end = (&raw const __kernel_end).addr();
        // Boot frames are identity-mapped, so these pointers are physical addresses.
        let user_code = user_code.map(|pages| pages.map(|frame| frame.map(Frame::address)));

        map_range(kernel_leaves, text, rodata, READ | EXECUTE);
        map_range(kernel_leaves, rodata, writable, READ);
        map_range(kernel_leaves, writable, guard, READ | WRITE | DIRTY);
        map_range(kernel_leaves, guard + FRAME_SIZE, end, READ | WRITE | DIRTY);
        // Remove user image frames from the writable identity map before activation.
        for &code in user_code.iter().flatten().flatten() {
            kernel_leaves.words_mut()[vpn_index(code, 0)] = 0;
        }

        let mut mmio_tables: [Option<(usize, &mut Frame)>; MMIO_TABLE_COUNT] =
            core::array::from_fn(|_| None);
        for window in windows {
            let region = vpn_index(window, 1);
            // MMIO shares the low root entry with user memory and uses separate leaf tables.
            if !window.is_multiple_of(FRAME_SIZE)
                || vpn_index(window, 2) != vpn_index(USER_TEXT_BASE, 2)
                || region == vpn_index(USER_TEXT_BASE, 1)
            {
                return None;
            }
            let entry = mmio_tables
                .iter_mut()
                .find(|entry| entry.as_ref().is_none_or(|(index, _)| *index == region))?;
            let (_, leaves) = match entry {
                Some(existing) => existing,
                None => entry.insert((region, frames.allocate_zeroed()?)),
            };
            map_range(leaves, window, window + FRAME_SIZE, READ | WRITE | DIRTY);
        }
        kernel_middle.words_mut()[vpn_index(text, 1)] = pte(kernel_leaves.address(), VALID);

        Some(Self {
            text,
            user_code,
            kernel_middle: kernel_middle.address(),
            mmio_tables: mmio_tables
                .map(|entry| entry.map(|(index, frame)| (index, frame.address()))),
        })
    }

    pub(crate) fn task_address_space(
        &self,
        frames: &mut FrameAllocator<'_>,
        program: usize,
        stack_pages: usize,
        data_image: Option<&DataImage<'_>>,
    ) -> Option<AddressSpace> {
        let user_code = self.user_code.get(program)?;
        let text_pages = user_code.iter().take_while(|page| page.is_some()).count();
        let text_bytes = text_pages * FRAME_SIZE;
        let data = data_image.map(|image| UserRange {
            base: image.base,
            size: image.frames.len() * FRAME_SIZE,
        });
        // Leave an unmapped guard page immediately after the final image page.
        let stack_base = if let Some(data) = data {
            data.base + data.size + FRAME_SIZE
        } else {
            (USER_TEXT_BASE + text_bytes + FRAME_SIZE).max(MIN_USER_STACK_BASE)
        };
        let stack_bytes = stack_pages.checked_mul(FRAME_SIZE)?;
        if stack_bytes == 0 || stack_base.checked_add(stack_bytes)? > USER_LEAF_END {
            return None;
        }

        let data_pages = data_image.map_or(0, |data| data.frames.len());
        let task_frames =
            frames.allocate_zeroed_frames(TASK_TABLE_COUNT + stack_pages + data_pages)?;
        let (tables, writable) = task_frames
            .split_first_chunk_mut::<TASK_TABLE_COUNT>()
            .expect("reserved task page tables");
        let (stack_frames, data_frames) = writable.split_at_mut(stack_pages);
        let [root, low_middle, user_leaves] = tables;

        // The user image and stack have a private leaf table under the low root entry.
        let entries = user_leaves.words_mut();
        for (index, page) in user_code.iter().enumerate() {
            if let Some(address) = *page {
                let virtual_address = USER_TEXT_BASE + index * FRAME_SIZE;
                entries[vpn_index(virtual_address, 0)] =
                    pte(address, VALID | ACCESSED | READ | EXECUTE | USER);
            }
        }
        for (index, frame) in stack_frames.iter().enumerate() {
            entries[vpn_index(stack_base + index * FRAME_SIZE, 0)] = pte(
                frame.address(),
                VALID | ACCESSED | READ | WRITE | DIRTY | USER,
            );
        }
        let private_data = data_image.map(|image| {
            for (index, frame) in data_frames.iter().enumerate() {
                entries[vpn_index(image.base + index * FRAME_SIZE, 0)] = pte(
                    frame.address(),
                    VALID | ACCESSED | READ | WRITE | DIRTY | USER,
                );
            }
            UserData {
                initial: NonNull::from(image.frames),
                current: NonNull::from(data_frames),
            }
        });

        for &(index, leaves) in self.mmio_tables.iter().flatten() {
            low_middle.words_mut()[index] = pte(leaves, VALID);
        }
        low_middle.words_mut()[vpn_index(USER_TEXT_BASE, 1)] = pte(user_leaves.address(), VALID);
        root.words_mut()[vpn_index(self.text, 2)] = pte(self.kernel_middle, VALID);
        root.words_mut()[vpn_index(USER_TEXT_BASE, 2)] = pte(low_middle.address(), VALID);
        Some(AddressSpace {
            root: root.address(),
            memory: UserMemory {
                stack: UserRange {
                    base: stack_base,
                    size: stack_bytes,
                },
                text: UserRange {
                    base: USER_TEXT_BASE,
                    size: text_bytes,
                },
                data,
            },
            stack_frames: NonNull::from(stack_frames),
            data: private_data,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AddressSpace {
    root: usize,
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
        let satp = SATP_SV39 | (self.root >> PAGE_SHIFT);
        let active: usize;
        // SAFETY: All address spaces keep the same supervisor mappings and
        // their tables stay reserved. ASID zero is reused after a full fence.
        unsafe {
            asm!(
                "sfence.vma zero, zero",
                "csrw satp, {satp}",
                "sfence.vma zero, zero",
                "csrr {active}, satp",
                satp = in(reg) satp,
                active = lateout(reg) active,
                options(nostack),
            );
        }
        active == satp
    }
}

fn map_range(table: &mut Frame, start: usize, end: usize, access: u64) {
    let entries = table.words_mut();
    for address in (start..end).step_by(FRAME_SIZE) {
        entries[vpn_index(address, 0)] = pte(address, VALID | ACCESSED | access);
    }
}

fn vpn_index(address: usize, level: usize) -> usize {
    (address >> (PAGE_SHIFT + level * VPN_BITS)) & ((1 << VPN_BITS) - 1)
}

fn pte(address: usize, flags: u64) -> u64 {
    ((address as u64 >> PAGE_SHIFT) << PTE_PPN_SHIFT) | flags
}
