mod serial;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

global_asm!(include_str!("entry.S"));

// SAFETY: The PVH stub calls this symbol with paging and a SysV stack.
#[unsafe(no_mangle)]
extern "C" fn amd64_main(_start_info: usize) -> ! {
    serial::initialize();
    serial::write(crate::BOOT_BANNER.as_bytes());
    idle()
}

fn idle() -> ! {
    loop {
        // SAFETY: The boot CPU runs at ring zero with its own stack.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    serial::write(b"AMD64 kernel panic\r\n");
    idle()
}
