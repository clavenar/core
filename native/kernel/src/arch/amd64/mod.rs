mod files;
mod images;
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
    let payload = map.payload().ok().and_then(|bytes| match bytes {
        Some(bytes) => crate::boot_files::parse(bytes),
        None => Some(crate::boot_files::empty()),
    });
    let (external, assets) = payload.unwrap_or_else(|| {
        serial::write(b"AMD64 boot module rejected\r\n");
        crate::boot_files::empty()
    });
    files::mount(assets);
    let tasks = images::prepare(&mut frames, external);
    let shell = task::Task::new(tasks[crate::programs::SHELL_TASK_INDEX], true);
    let launch = if external.iter().any(Option::is_some) {
        let mut ready = [clv_abi::Program::External, clv_abi::Program::External2]
            .into_iter()
            .map(|program| tasks[crate::programs::task_index(program)])
            .filter(|image| image.ip != 0)
            .map(|image| task::Task::new(image, false));
        if let Some(first) = ready.next() {
            task::queue([ready.next(), Some(shell)]);
            first
        } else {
            shell
        }
    } else {
        task::queue([None, Some(shell)]);
        task::Task::new(tasks[crate::programs::INITIAL_TASK_INDEX], false)
    };
    paging::enable_protection();
    let space = tasks[crate::programs::SHELL_TASK_INDEX].space;
    assert!(space.activate());
    syscall::initialize();
    timer::initialize();
    let hz = timer::calibrate().expect("could not calibrate TSC against PIT channel two");
    let _ = write!(
        serial::Writer,
        "AMD64 TSC frequency={hz} Hz, uptime={} ns\r\n",
        timer::monotonic_nanos()
    );
    let root = space.root_address();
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
