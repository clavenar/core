mod files;
mod io;
pub(super) mod paging;
mod pvh;
mod segments;
mod serial;
mod syscall;
mod task;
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
    let (external, assets) = match payload {
        Some(([external, None], assets)) => (external, Some(assets)),
        _ => {
            serial::write(b"AMD64 boot module rejected\r\n");
            (None, None)
        }
    };
    if let Some(assets) = assets {
        files::mount(assets);
    }
    let shell_image = crate::programs::BOOT_IMAGES[crate::programs::SHELL_TASK_INDEX];
    let builtin = root
        .load_image(
            &mut frames,
            shell_image.elf.expect("missing boot shell"),
            shell_image.max_bytes,
        )
        .expect("invalid boot shell");
    let shell = task::Task::new(builtin, true);
    let launch = if let Some(bytes) = external {
        let external_root =
            paging::PageTable::kernel(&mut frames).expect("could not map external task kernel");
        let image = (bytes.len() <= crate::boot_files::MAX_EXTERNAL_ELF_BYTES)
            .then(|| external_root.load_image(&mut frames, bytes, clv_abi::USER_IMAGE_MAX_BYTES))
            .flatten();
        if let Some(image) = image {
            use sha2::{Digest, Sha256};
            let _ = write!(
                serial::Writer,
                "AMD64 user ELF entry={:#x}\r\nAMD64 user ELF sha256=",
                image.ip
            );
            for byte in Sha256::digest(bytes) {
                let _ = write!(serial::Writer, "{byte:02x}");
            }
            serial::write(b"\r\n");
            task::queue_shell(shell);
            task::Task::new(image, false)
        } else {
            serial::write(b"AMD64 user ELF rejected\r\n");
            shell
        }
    } else {
        let hello_root =
            paging::PageTable::kernel(&mut frames).expect("could not map hello kernel");
        let image = crate::programs::BOOT_IMAGES[crate::programs::INITIAL_TASK_INDEX];
        let hello = hello_root
            .load_image(
                &mut frames,
                image.elf.expect("missing hello image"),
                image.max_bytes,
            )
            .expect("invalid hello image");
        task::queue_shell(shell);
        task::Task::new(hello, false)
    };
    paging::enable_protection();
    assert!(paging::activate_root(root.address()));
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
        launch.enter()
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
