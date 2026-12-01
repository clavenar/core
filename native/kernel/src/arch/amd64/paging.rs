use super::pvh::BootInfo;
use crate::memory::usercopy::{UserMemory, UserRange};
use clavenar_kernel_portable::elf::{self, Machine};
use clavenar_kernel_portable::frame::{FRAME_SIZE, Frame, FrameAllocator};
use core::arch::{asm, x86_64::__cpuid};
use core::ptr;

// The loader reserves these frames as part of the kernel's writable segment.
static mut BOOT_FRAMES: [Frame; 96] = [const { Frame::zeroed() }; 96];

/// Called once with exclusive ownership of the boot CPU and frame pool.
pub(super) unsafe fn boot_allocator(map: &BootInfo) -> Option<FrameAllocator<'static>> {
    let pool = &raw mut BOOT_FRAMES;
    let start = pool.addr();
    let end = start.checked_add(size_of::<[Frame; 96]>())?;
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

#[derive(Clone, Copy)]
pub(super) struct PageTable(usize);

pub(super) struct UserEntry {
    pub(super) ip: usize,
    pub(super) memory: UserMemory,
}

impl PageTable {
    pub(super) fn kernel(frames: &mut FrameAllocator<'_>) -> Option<Self> {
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
        Some(root)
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
                    return None;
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

    pub(super) fn load_image(
        &self,
        frames: &mut FrameAllocator<'_>,
        bytes: &[u8],
        maximum: usize,
    ) -> Option<UserEntry> {
        let image = elf::parse_for(Machine::Amd64, bytes, maximum, true)?;
        const STACK_TOP: usize = 0x0080_0000;
        const STACK_SIZE: usize = 4 * FRAME_SIZE;
        let range = |segment: &elf::Segment<'_>| UserRange {
            base: segment.base,
            size: segment.memory_size,
        };
        let memory = UserMemory {
            text: range(&image.text),
            data: image.data.as_ref().map(range),
            stack: UserRange {
                base: STACK_TOP - STACK_SIZE,
                size: STACK_SIZE,
            },
        };
        for (segment, flags) in core::iter::once((image.text, USER))
            .chain(image.data.map(|data| (data, USER | WRITE | NX)))
        {
            for offset in (0..segment.memory_size).step_by(FRAME_SIZE) {
                let frame = frames.allocate_zeroed()?;
                if let Some(data) = segment.bytes.get(offset..) {
                    let count = data.len().min(FRAME_SIZE);
                    frame.bytes_mut()[..count].copy_from_slice(&data[..count]);
                }
                self.map(frames, segment.base + offset, frame.address(), flags)?;
            }
        }
        // The guard below the stack and the page above it remain unmapped.
        for address in (memory.stack.base..memory.stack_top()).step_by(FRAME_SIZE) {
            let frame = frames.allocate_zeroed()?;
            self.map(frames, address, frame.address(), USER | WRITE | NX)?;
        }
        // Clavenar invokes _start with the alignment of a SysV C function.
        Some(UserEntry {
            ip: image.entry,
            memory,
        })
    }

    pub(super) fn address(&self) -> usize {
        self.0
    }

    pub(super) fn activate(&self) {
        assert!(
            __cpuid(0x80000000).eax >= 0x80000001 && __cpuid(0x80000001).edx & (1 << 20) != 0,
            "NX required"
        );
        // SAFETY: Ring zero, an NX-capable CPU and mappings for this code and stack.
        unsafe {
            asm!("rdmsr", "or eax, 1 << 11", "wrmsr", in("ecx") 0xc0000080u32,
                 out("eax") _, out("edx") _, options(nostack));
            asm!("mov cr3, {}", in(reg) self.0, options(nostack, preserves_flags));
            asm!("mov {tmp}, cr0", "bts {tmp}, 16", "mov cr0, {tmp}",
                 tmp = out(reg) _, options(nostack));
        }
    }
}
