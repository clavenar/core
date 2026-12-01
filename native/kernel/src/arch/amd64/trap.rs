use super::{idle, serial};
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

#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    base: usize,
}

static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];

/// Installs CPU exception gates before interrupts or user workloads can run.
pub(super) unsafe fn install() {
    unsafe extern "C" {
        static exception_entries: [usize; 32];
    }
    let table = &raw mut IDT;
    for (vector, address) in unsafe { exception_entries }.into_iter().enumerate() {
        unsafe { (*table)[vector] = Gate::interrupt(address) };
    }
    let descriptor = Descriptor {
        limit: (size_of::<[Gate; 256]>() - 1) as u16,
        base: table.addr(),
    };
    unsafe { asm!("lidt [{}]", in(reg) &descriptor, options(readonly, nostack, preserves_flags)) };
}

#[repr(C)]
struct TrapFrame {
    registers: [usize; 15],
    vector: usize,
    error: usize,
    ip: usize,
    cs: usize,
    flags: usize,
}

// SAFETY: The assembly stubs normalize the CPU error word and save all GPRs.
#[unsafe(no_mangle)]
extern "C" fn amd64_trap(frame: &mut TrapFrame) {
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
