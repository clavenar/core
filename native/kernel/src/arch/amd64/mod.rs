mod paging;
mod pvh;
mod serial;

use core::arch::{asm, global_asm};
use core::fmt::Write;
use core::panic::PanicInfo;

global_asm!(include_str!("entry.S"));

// SAFETY: The PVH stub calls this symbol with paging and a SysV stack.
#[unsafe(no_mangle)]
extern "C" fn amd64_main(start_info: usize) -> ! {
    serial::initialize();
    serial::write(crate::BOOT_BANNER.as_bytes());
    // SAFETY: The assembly entry preserves EBX until Rust takes ownership.
    let map = unsafe { pvh::MemoryMap::from_loader(start_info) }.expect("invalid PVH memory map");
    let bytes = map.usable_bytes().expect("invalid PVH RAM size");
    let _ = write!(serial::Writer, "PVH usable RAM={bytes:#x} bytes\r\n");
    // SAFETY: Only this CPU enters here, before any tasks start.
    let mut frames = unsafe { paging::boot_allocator(&map) }.expect("unusable kernel frame pool");
    let root = paging::install_root(&mut frames).expect("no frame for PML4");
    let _ = write!(serial::Writer, "AMD64 kernel page table={root:#x}\r\n");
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
