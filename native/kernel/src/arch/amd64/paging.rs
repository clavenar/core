use super::boot::BootInfo;
use crate::drivers::virtio::BootMmio;
use crate::memory::address_space::AddressSpace;
use crate::memory::usercopy::{UserMemory, UserRange};
use clavenar_kernel_portable::elf;
use clavenar_kernel_portable::frame::{FRAME_SIZE, Frame, FrameAllocator};
use core::arch::{asm, x86_64::__cpuid};
use core::ptr;

// The loader reserves these frames as part of the kernel's writable segment.
const BOOT_FRAME_COUNT: usize = 512;
static mut BOOT_FRAMES: [Frame; BOOT_FRAME_COUNT] = [const { Frame::zeroed() }; BOOT_FRAME_COUNT];

/// Called once with exclusive ownership of the boot CPU and frame pool.
pub(super) unsafe fn boot_allocator(map: &BootInfo) -> Option<FrameAllocator<'static>> {
    let pool = &raw mut BOOT_FRAMES;
    let start = pool.addr();
    let end = start.checked_add(size_of::<[Frame; BOOT_FRAME_COUNT]>())?;
    if !map.contains_ram(start, end) {
        return None;
    }
    Some(FrameAllocator::new(unsafe { &mut *pool }))
}

const PRESENT: u64 = 1;
const WRITE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const NX: u64 = 1 << 63;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const USER_STACK_TOP: usize = 0x0080_0000;

#[derive(Clone, Copy)]
pub(super) struct PageTable(usize);

#[derive(Clone, Copy)]
pub(super) struct UserEntry {
    pub(super) ip: usize,
    pub(super) space: AddressSpace,
}

impl PageTable {
    pub(super) fn kernel(
        frames: &mut FrameAllocator<'_>,
        devices: &super::pci::Devices,
        mmio: &BootMmio,
    ) -> Option<Self> {
        unsafe extern "C" {
            static __kernel_start: u8;
            static __rodata_start: u8;
            static __writable_start: u8;
            static __kernel_end: u8;
            static __boot_guard: u8;
            static __privilege_guard: u8;
            static __double_fault_guard: u8;
        }
        let root = Self(frames.allocate_zeroed()?.address());
        let start = (&raw const __kernel_start).addr();
        let rodata = (&raw const __rodata_start).addr();
        let writable = (&raw const __writable_start).addr();
        let end = (&raw const __kernel_end).addr();
        let guards = [
            (&raw const __boot_guard).addr(),
            (&raw const __privilege_guard).addr(),
            (&raw const __double_fault_guard).addr(),
        ];
        for (range, flags) in [
            (start..rodata, 0),
            (rodata..writable, NX),
            (writable..end, WRITE | NX),
        ] {
            for addr in range.step_by(FRAME_SIZE) {
                if !guards.contains(&addr) {
                    root.map(frames, addr, addr, flags)?;
                }
            }
        }
        // PCD and PWT select uncacheable device memory.
        const DEVICE_FLAGS: u64 = WRITE | NX | (1 << 4) | (1 << 3);
        if let Some(page) = super::apic::page() {
            root.map(frames, page, page, DEVICE_FLAGS)?;
        }
        for device in devices.iter() {
            for addr in device.transport.windows().flat_map(|window| window.pages()) {
                root.map(frames, addr, addr, DEVICE_FLAGS)?;
            }
        }
        for page in mmio.pages() {
            root.map(frames, page, page, DEVICE_FLAGS)?;
        }
        Some(root)
    }

    pub(super) fn task_root(&self, frames: &mut FrameAllocator<'_>) -> Option<Self> {
        let root = self.copy_table(frames)?;
        // All user mappings fit below USER_STACK_TOP in the first page directory.
        // Copy the path and any existing leaf tables there before setting USER bits.
        let directory_pointer = Self::copy_child(frames, &mut root.words_mut()[0])?;
        let directory = Self::copy_child(frames, &mut directory_pointer.words_mut()[0])?;
        let user_entries = USER_STACK_TOP.div_ceil(1 << 21);
        for entry in &mut directory.words_mut()[..user_entries] {
            if *entry & PRESENT != 0 {
                Self::copy_child(frames, entry)?;
            }
        }
        Some(Self(root.address()))
    }

    fn copy_table<'pool>(&self, frames: &mut FrameAllocator<'pool>) -> Option<&'pool mut Frame> {
        let copy = frames.allocate_zeroed()?;
        // SAFETY: Both addresses are disjoint page-table frames in the boot pool.
        unsafe {
            ptr::copy_nonoverlapping(
                self.0 as *const u8,
                copy.bytes_mut().as_mut_ptr(),
                FRAME_SIZE,
            );
        }
        Some(copy)
    }

    fn copy_child<'pool>(
        frames: &mut FrameAllocator<'pool>,
        entry: &mut u64,
    ) -> Option<&'pool mut Frame> {
        if *entry & PRESENT == 0 {
            return None;
        }
        let table = Self((*entry & ADDRESS) as usize).copy_table(frames)?;
        *entry = (*entry & !ADDRESS) | table.address() as u64;
        Some(table)
    }

    fn map(
        &self,
        frames: &mut FrameAllocator<'_>,
        virt: usize,
        phys: usize,
        flags: u64,
    ) -> Option<()> {
        let mut table = self.0;
        for shift in [39, 30, 21, 12] {
            let index = (virt >> shift) & 511;
            // SAFETY: Each table is an aligned frame reserved by this builder.
            let slot = unsafe { (table as *mut u64).add(index) };
            let entry = unsafe { ptr::read_volatile(slot) };
            if shift == 12 {
                if entry != 0 {
                    return (entry == phys as u64 | flags | PRESENT).then_some(());
                }
                unsafe { ptr::write_volatile(slot, phys as u64 | flags | PRESENT) };
                return Some(());
            }
            table = if entry == 0 {
                let next = frames.allocate_zeroed()?.address();
                unsafe {
                    ptr::write_volatile(slot, next as u64 | PRESENT | WRITE | (flags & USER))
                };
                next
            } else {
                if flags & USER != 0 && entry & USER == 0 {
                    unsafe { ptr::write_volatile(slot, entry | USER) };
                }
                (entry & ADDRESS) as usize
            };
        }
        None
    }

    pub(super) fn task_space(
        &self,
        frames: &mut FrameAllocator<'_>,
        task: usize,
        image: Option<elf::Image<'_>>,
        stack_pages: usize,
    ) -> Option<UserEntry> {
        let ip = image.as_ref().map_or(0, |image| image.entry);
        let stack_size = stack_pages.checked_mul(FRAME_SIZE)?;
        let range = |segment: &elf::Segment<'_>| UserRange {
            base: segment.base,
            size: segment.memory_size,
        };
        let memory = UserMemory {
            text: image
                .as_ref()
                .map(|image| range(&image.text))
                .unwrap_or(UserRange {
                    base: elf::USER_TEXT_BASE,
                    size: 0,
                }),
            data: image
                .as_ref()
                .and_then(|image| image.data.as_ref())
                .map(range),
            stack: UserRange {
                base: USER_STACK_TOP.checked_sub(stack_size)?,
                size: stack_size,
            },
        };
        if let Some(image) = &image {
            self.load_segment(frames, &image.text, USER)?;
        }
        let data = if let Some(segment) = image.and_then(|image| image.data) {
            let current = self.load_segment(frames, &segment, USER | WRITE | NX)?;
            let initial = frames.allocate_zeroed_frames(current.len())?;
            for (dest, source) in initial.iter_mut().zip(current.iter_mut()) {
                dest.words_mut().copy_from_slice(source.words_mut());
            }
            Some((&*initial, current))
        } else {
            None
        };
        let stack = frames.allocate_zeroed_frames(stack_pages)?;
        for (index, frame) in stack.iter().enumerate() {
            self.map(
                frames,
                memory.stack.base + index * FRAME_SIZE,
                frame.address(),
                USER | WRITE | NX,
            )?;
        }
        let space = AddressSpace::new(self.0, memory, stack, data, task);
        Some(UserEntry { ip, space })
    }

    fn load_segment<'a>(
        &self,
        frames: &mut FrameAllocator<'a>,
        segment: &elf::Segment<'_>,
        flags: u64,
    ) -> Option<&'a mut [Frame]> {
        if segment.base.checked_add(segment.memory_size)? > USER_STACK_TOP {
            return None;
        }
        let backing = frames.allocate_zeroed_frames(segment.memory_size.div_ceil(FRAME_SIZE))?;
        for (frame, bytes) in backing.iter_mut().zip(segment.bytes.chunks(FRAME_SIZE)) {
            frame.bytes_mut()[..bytes.len()].copy_from_slice(bytes);
        }
        for (index, frame) in backing.iter().enumerate() {
            self.map(
                frames,
                segment.base + index * FRAME_SIZE,
                frame.address(),
                flags,
            )?;
        }
        Some(backing)
    }

    pub(super) fn address(&self) -> usize {
        self.0
    }
}

static SMAP_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn smap_enabled() -> bool {
    SMAP_ENABLED.load(core::sync::atomic::Ordering::Relaxed)
}

pub(super) fn enable_protection() -> bool {
    assert!(
        __cpuid(0x80000000).eax >= 0x80000001 && __cpuid(0x80000001).edx & (1 << 20) != 0,
        "NX required"
    );
    // SAFETY: Ring zero, an NX-capable CPU and mappings for this code and stack.
    unsafe {
        asm!("rdmsr", "or eax, 1 << 11", "wrmsr", in("ecx") 0xc0000080u32,
                 out("eax") _, out("edx") _, options(nostack));
        asm!("mov {tmp}, cr0", "bts {tmp}, 16", "mov cr0, {tmp}",
                 tmp = out(reg) _, options(nostack));
    }
    let extended = if __cpuid(0).eax >= 7 {
        core::arch::x86_64::__cpuid_count(7, 0).ebx
    } else {
        0
    };
    let smep = extended & (1 << 7) != 0;
    if smep {
        // Ring-zero instruction fetches must stay in supervisor pages.
        unsafe {
            asm!("mov {tmp}, cr4", "bts {tmp}, 20", "mov cr4, {tmp}", tmp = out(reg) _, options(nostack))
        };
    }
    let smap = extended & (1 << 20) != 0;
    if smap {
        // Trap and syscall entry clear AC. Only a validated byte copy sets it.
        unsafe {
            asm!("mov {tmp}, cr4", "bts {tmp}, 21", "mov cr4, {tmp}", tmp = out(reg) _, options(nostack))
        };
    }
    let active: usize;
    unsafe { asm!("mov {}, cr4", out(reg) active, options(nomem, nostack, preserves_flags)) };
    let active_smep = active & (1 << 20) != 0;
    let active_smap = active & (1 << 21) != 0;
    assert_eq!(
        (active_smep, active_smap),
        (smep, smap),
        "inconsistent supervisor paging policy"
    );
    SMAP_ENABLED.store(active_smap, core::sync::atomic::Ordering::Relaxed);
    active_smep
}

pub(crate) fn activate_root(root: usize) -> bool {
    let active: usize;
    // Every task retains identical supervisor mappings for kernel code and data.
    unsafe {
        asm!("mov cr3, {root}", "mov {active}, cr3", root = in(reg) root, active = lateout(reg) active, options(nostack, preserves_flags))
    };
    active == root
}
