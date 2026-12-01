use super::{serial, task, trap::TrapFrame};
use crate::memory::usercopy::UserMemory;
use clv_abi::{
    ABI_VERSION, CONSOLE_WRITE_MAX_BYTES, PROBE_ABI_VERSION, PROBE_VALUE, SYS_EXIT, SYS_PROBE,
    SYS_WRITE_CONSOLE, SYSCALL_ERROR,
};
use core::arch::{asm, x86_64::__cpuid};
use core::fmt::Write;

fn write_msr(number: u32, value: u64) {
    // SAFETY: Initialization uses the architectural SYSCALL MSRs after CPUID.
    unsafe {
        asm!("wrmsr", in("ecx") number, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack))
    };
}

pub(super) fn initialize() {
    unsafe extern "C" {
        fn amd64_syscall_entry();
    }
    assert!(
        __cpuid(0x8000_0001).edx & (1 << 11) != 0,
        "SYSCALL required"
    );
    // Kernel CS=8, SS=16. The user selectors are SS=0x1b and CS=0x23.
    write_msr(0xc000_0081, (8u64 << 32) | (16u64 << 48));
    write_msr(0xc000_0082, amd64_syscall_entry as *const () as u64);
    // Clear TF, IF, DF, IOPL, NT and AC until the kernel stack is active.
    write_msr(0xc000_0084, 0x47700);
    unsafe {
        asm!("rdmsr", "or eax, 1", "wrmsr", in("ecx") 0xc0000080u32,
             out("eax") _, out("edx") _, options(nostack));
    }
}

// Installed before ring three starts; only the single CPU's trap path reads it.
#[derive(Clone, Copy)]
struct Current {
    memory: UserMemory,
    shell: bool,
}
static mut CURRENT: Option<Current> = None;

pub(super) fn activate(memory: UserMemory, shell: bool) {
    super::files::initialize(shell);
    unsafe { (&raw mut CURRENT).write(Some(Current { memory, shell })) };
}

pub(super) fn dispatch(frame: &mut TrapFrame) {
    let [a0, a1, ..] = frame.arguments();
    let number = frame.syscall_number();
    if number == SYS_EXIT {
        let _ = write!(serial::Writer, "AMD64 user exited status={}\r\n", a0);
        task::finish()
    }
    let task = unsafe { (&raw const CURRENT).read() }.expect("missing current task");
    frame.results()[0] = match number {
        clv_abi::SYS_READ_CONSOLE if task.shell && matches!(a0, 0 | clv_abi::READ_CONSOLE_WAIT) => {
            loop {
                if let Some(byte) = serial::read_byte() {
                    break usize::from(byte);
                }
                if a0 == 0 {
                    break SYSCALL_ERROR;
                }
                // Arm RX while IF is clear; STI and HLT close the lost-wakeup window.
                serial::receive_interrupt(true);
                unsafe {
                    asm!("sti", "hlt", "cli", options(nomem, nostack));
                }
                serial::receive_interrupt(false);
            }
        }
        clv_abi::SYS_TIMER_FIRED => usize::from(super::timer::fired()),
        SYS_PROBE if a0 == PROBE_ABI_VERSION => {
            frame.results()[1] = ABI_VERSION.major;
            frame.results()[2] = ABI_VERSION.minor;
            frame.results()[3] = ABI_VERSION.patch;
            PROBE_ABI_VERSION
        }
        SYS_PROBE => PROBE_VALUE,
        SYS_WRITE_CONSOLE => {
            let memory = task.memory;
            let mut buffer = [0; CONSOLE_WRITE_MAX_BYTES];
            if let Some(bytes) = memory.read_buffer(a0, a1, &mut buffer) {
                serial::write(bytes);
                bytes.len()
            } else {
                SYSCALL_ERROR
            }
        }
        _ => super::files::dispatch(frame, task.memory, task.shell),
    };
}
