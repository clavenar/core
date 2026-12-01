mod files;
mod io;
mod paging;
mod pvh;
mod segments;
mod serial;
mod syscall;
mod timer;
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
    let payload = map.payload().ok().and_then(|bytes| match bytes {
        Some(bytes) => crate::boot_files::parse(bytes),
        None => Some(crate::boot_files::empty()),
    });
    let shell = payload
        .as_ref()
        .is_some_and(|(images, _)| images.iter().all(Option::is_none));
    let user = match payload {
        Some(([external, None], assets)) => {
            files::mount(assets);
            if let Some(bytes) = external {
                let user = (bytes.len() <= crate::boot_files::MAX_EXTERNAL_ELF_BYTES)
                    .then(|| root.load_image(&mut frames, bytes, clv_abi::USER_IMAGE_MAX_BYTES))
                    .flatten();
                if let Some(user) = &user {
                    let _ = write!(serial::Writer, "AMD64 user ELF entry={:#x}\r\n", user.ip);
                    use sha2::{Digest, Sha256};
                    serial::write(b"AMD64 user ELF sha256=");
                    for byte in Sha256::digest(bytes) {
                        let _ = write!(serial::Writer, "{byte:02x}");
                    }
                    serial::write(b"\r\n");
                } else {
                    serial::write(b"AMD64 user ELF rejected\r\n");
                }
                user
            } else {
                Some(
                    root.load_image(
                        &mut frames,
                        include_bytes!(concat!(env!("OUT_DIR"), "/shell.elf")),
                        crate::image_limits::AMD64_SHELL_IMAGE_MAX_BYTES,
                    )
                    .expect("invalid boot shell"),
                )
            }
        }
        _ => {
            serial::write(b"AMD64 boot module rejected\r\n");
            None
        }
    };
    root.activate();
    syscall::initialize();
    timer::initialize();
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
    {
        if let Some(user) = user {
            unsafe extern "C" {
                fn amd64_enter_user(ip: usize, sp: usize) -> !;
            }
            // SAFETY: The user-only entry and private stack belong to the active root.
            syscall::activate(user.memory, shell);
            unsafe { amd64_enter_user(user.ip, user.memory.stack_top() - size_of::<usize>()) };
        }
        idle()
    }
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
