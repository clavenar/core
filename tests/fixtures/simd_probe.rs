#![no_std]
#![no_main]

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "C" fn _start(task: usize) -> ! {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::{asm, x86_64::_rdtsc};
        let initial: usize;
        unsafe { asm!("movq {value}, xmm15", value = out(reg) initial, options(nomem, nostack)) };
        if initial != 0 {
            clv::exit(1);
        }
        unsafe { asm!("movq xmm15, {value}", value = in(reg) task, options(nomem, nostack)) };
        let start = unsafe { _rdtsc() };
        while unsafe { _rdtsc() }.wrapping_sub(start) < 200_000_000 {
            clv::running_abi_version();
            let saved: usize;
            unsafe { asm!("movq {value}, xmm15", value = out(reg) saved, options(nomem, nostack)) };
            if saved != task {
                clv::exit(2);
            }
        }
        clv::print(if task % 2 == 0 {
            b"simd even preserved\r\n"
        } else {
            b"simd odd preserved\r\n"
        });
    }
    let _ = task;
    clv::exit(0)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    clv::exit(3)
}
