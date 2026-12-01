use super::{idle, segments::Descriptor, serial};
use core::arch::{asm, global_asm};
use core::fmt::Write;

global_asm!(include_str!("trap.S"));

#[derive(Clone, Copy)]
#[repr(C)]
struct Gate {
    low: u16,
    selector: u16,
    ist: u8,
    flags: u8,
    middle: u16,
    high: u32,
    reserved: u32,
}

impl Gate {
    const EMPTY: Self = Self {
        low: 0,
        selector: 0,
        ist: 0,
        flags: 0,
        middle: 0,
        high: 0,
        reserved: 0,
    };

    fn interrupt(address: usize) -> Self {
        Self {
            low: address as u16,
            selector: 8,
            flags: 0x8e,
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            ..Self::EMPTY
        }
    }
}

static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];

/// Installs CPU exception gates before interrupts or user workloads can run.
pub(super) unsafe fn install() {
    unsafe extern "C" {
        static exception_entries: [usize; 32];
        fn timer_entry();
        fn serial_entry();
    }
    let table = &raw mut IDT;
    for (vector, address) in unsafe { exception_entries }.into_iter().enumerate() {
        unsafe { (*table)[vector] = Gate::interrupt(address) };
    }
    unsafe { (*table)[32] = Gate::interrupt(timer_entry as *const () as usize) };
    unsafe { (*table)[36] = Gate::interrupt(serial_entry as *const () as usize) };
    // A double fault must be able to run even with a damaged kernel stack.
    unsafe { (*table)[8].ist = 1 };
    let descriptor = Descriptor::table(table);
    unsafe { asm!("lidt [{}]", in(reg) &descriptor, options(readonly, nostack, preserves_flags)) };
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub(crate) struct TrapFrame {
    // The syscall return words use RAX, RSI, RDX and R10 in this order.
    result: [usize; 4],
    r15: usize,
    r14: usize,
    r13: usize,
    r12: usize,
    r11: usize,
    r9: usize,
    r8: usize,
    rbp: usize,
    rdi: usize,
    rcx: usize,
    rbx: usize,
    vector: usize,
    error: usize,
    ip: usize,
    cs: usize,
    flags: usize,
    sp: usize,
    ss: usize,
}

impl TrapFrame {
    pub(crate) fn new_user(entry: usize, stack_top: usize, task: usize, _status: usize) -> Self {
        Self {
            ip: entry,
            sp: stack_top - size_of::<usize>(),
            rdi: task,
            cs: 0x23,
            ss: 0x1b,
            flags: 0x202,
            ..Self::default()
        }
    }

    pub(super) fn enter(&self) -> ! {
        unsafe extern "C" {
            fn amd64_enter_frame(frame: *const TrapFrame) -> !;
        }
        // SAFETY: Boot supplied a ring-three frame for the active address space.
        unsafe { amd64_enter_frame(self) }
    }

    pub(crate) fn syscall_number(&self) -> usize {
        self.result[0]
    }
    pub(crate) fn arguments(&self) -> [usize; 6] {
        [
            self.rdi,
            self.result[1],
            self.result[2],
            self.result[3],
            self.r8,
            self.r9,
        ]
    }
    pub(crate) fn results(&mut self) -> &mut [usize; 4] {
        &mut self.result
    }
}

// SAFETY: The assembly stubs normalize the CPU error word and save all GPRs.
#[unsafe(no_mangle)]
extern "C" fn amd64_trap(frame: &mut TrapFrame) {
    if frame.vector == 36 {
        return serial::interrupt();
    }
    if frame.vector == 32 {
        return super::timer::interrupt();
    }
    if frame.vector == 256 && frame.cs & 3 == 3 {
        return super::syscall::dispatch(frame);
    }
    if frame.cs & 3 == 3 {
        let _ = write!(
            serial::Writer,
            "AMD64 user fault vector={} ip={:#x} error={:#x}\r\n",
            frame.vector,
            frame.ip,
            frame.error
        );
        super::task::finish()
    }
    if frame.vector == 3 {
        serial::write(b"AMD64 breakpoint resumed\r\n");
        return;
    }
    let _ = write!(
        serial::Writer,
        "AMD64 exception={} ip={:#x} error={:#x}\r\n",
        frame.vector,
        frame.ip,
        frame.error
    );
    if frame.vector == 14 {
        let address: usize;
        unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
        let _ = write!(serial::Writer, "fault address={address:#x}\r\n");
    }
    idle()
}
