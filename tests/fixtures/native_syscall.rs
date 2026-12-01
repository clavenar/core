//! Raw four-result native call used by independently linked ABI probes.
use core::arch::asm;

pub(crate) fn syscall(
    number: usize,
    first: usize,
    second: usize,
    third: usize,
    fourth: usize,
    fifth: usize,
) -> usize {
    let result;
    #[cfg(target_arch = "riscv64")]
    unsafe {
        asm!("ecall", in("a7") number, inlateout("a0") first => result,
             inlateout("a1") second => _, inlateout("a2") third => _, inlateout("a3") fourth => _,
             in("a4") fifth, options(nostack));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") first,
             inlateout("rsi") second => _, inlateout("rdx") third => _, inlateout("r10") fourth => _,
             in("r8") fifth, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}
