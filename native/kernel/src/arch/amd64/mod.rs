mod paging;
mod pvh;
mod segments;
mod serial;
mod trap;

use core::arch::{asm, global_asm};
use core::fmt::Write;
use core::panic::PanicInfo;

global_asm!(include_str!("entry.S"));

// SAFETY: The PVH stub calls this symbol with paging and a SysV stack.
#[unsafe(no_mangle)]
extern "C" fn amd64_main(start_info: usize) -> ! {
    serial::initialize();
    serial::write(crate::BOOT_BANNER.as_bytes());
    // SAFETY: The boot CPU is the sole owner of its GDT, TSS and IDT.
    let selector = unsafe { segments::install() };
    let _ = write!(serial::Writer, "AMD64 task register={selector:#x}\r\n");
    unsafe { trap::install() };
    // SAFETY: The assembly entry preserves EBX until Rust takes ownership.
    let map = unsafe { pvh::BootInfo::from_loader(start_info) }.expect("invalid PVH memory map");
    let bytes = map.usable_bytes().expect("invalid PVH RAM size");
    let _ = write!(serial::Writer, "PVH usable RAM={bytes:#x} bytes\r\n");
    // SAFETY: Only this CPU enters here, before any tasks start.
    let mut frames = unsafe { paging::boot_allocator(&map) }.expect("unusable kernel frame pool");
    let root = paging::PageTable::kernel(&mut frames).expect("could not map kernel");
    match map.payload() {
        Ok(Some(bytes)) => match root.load_image(&mut frames, bytes) {
            Some(entry) => {
                let _ = write!(serial::Writer, "AMD64 user ELF entry={entry:#x}\r\n");
            }
            None => serial::write(b"AMD64 user ELF rejected\r\n"),
        },
        Err(()) => serial::write(b"AMD64 boot module rejected\r\n"),
        Ok(None) => {}
    }
    root.activate();
    let root = root.address();
    let _ = write!(
        serial::Writer,
        "AMD64 kernel page table={root:#x} W^X enabled\r\n"
    );
    #[cfg(feature = "qemu-fault-test")]
    // SAFETY: The breakpoint gate returns to the instruction after INT3.
    unsafe {
        asm!("int3")
    };
    #[cfg(feature = "qemu-stack-guard-test")]
    {
        unsafe extern "C" {
            static __boot_guard: u8;
        }
        let top = (&raw const __boot_guard).addr() + clavenar_kernel_portable::frame::FRAME_SIZE;
        // Move to the first stack byte. Pushing crosses the boot stack guard;
        // the double fault handler must still run on its independent IST stack.
        unsafe { asm!("mov rsp, {}", "push 0", "ud2", in(reg) top, options(noreturn)) };
    }
    #[cfg(not(feature = "qemu-stack-guard-test"))]
    idle()
}

fn idle() -> ! {
    loop {
        // SAFETY: The boot CPU runs at ring zero with its own stack.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    let _ = write!(serial::Writer, "AMD64 kernel panic: {info}\r\n");
    idle()
}
