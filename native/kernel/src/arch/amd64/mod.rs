mod apic;
mod boot;
pub(crate) mod fpu;
mod images;
mod io;
mod multiboot;
pub(super) mod paging;
pub(crate) mod pci;
pub(crate) mod pic;
mod pvh;
mod rtc;
mod segments;
pub(crate) mod serial;
mod syscall;
mod task;
pub(super) mod timer;
pub(super) mod trap;

use crate::boot_files::{self, NO_EXTERNAL_FILES};
use core::arch::{asm, global_asm};
use core::fmt::Write;
use core::panic::PanicInfo;

global_asm!(include_str!("entry.S"));

// SAFETY: The firmware entry stubs call here with paging and a SysV stack.
#[unsafe(no_mangle)]
extern "C" fn amd64_main(start_info: usize, protocol: u32) -> ! {
    serial::initialize();
    serial::write(crate::BOOT_BANNER.as_bytes());
    // SAFETY: The boot CPU is the sole owner of its GDT, TSS and IDT.
    let selector = unsafe { segments::install() };
    let _ = write!(serial::Writer, "AMD64 task register={selector:#x}\r\n");
    unsafe { trap::install() };
    // SAFETY: Both entry stubs preserve the loader's mapped information pointer.
    let (source, map) = match protocol {
        0 => ("PVH", unsafe { pvh::from_loader(start_info) }),
        multiboot::MAGIC => ("Multiboot2", unsafe { multiboot::from_loader(start_info) }),
        _ => panic!("unsupported AMD64 boot protocol"),
    };
    let map = map.expect("invalid AMD64 boot memory map");
    let bytes = map.usable_bytes().expect("invalid AMD64 RAM size");
    let _ = write!(serial::Writer, "{source} usable RAM={bytes:#x} bytes\r\n");
    let devices = pci::Devices::discover(&map);
    apic::discover(&map, &devices);
    // SAFETY: Only this CPU enters here, before any tasks start.
    let mut frames = unsafe { paging::boot_allocator(&map) }.expect("unusable kernel frame pool");
    let module = map.payload();
    // A standalone ELF is the direct-boot workload. An archive registers programs
    // for explicit launch under the shell or a goal, just as on RV64.
    let direct = matches!(module, Ok(Some(bytes)) if bytes.starts_with(b"\x7fELF"));
    // SAFETY: The boot CPU stages assets before the scheduler owns RamFS.
    let assets = unsafe { task::boot_assets() };
    let external = module.ok().and_then(|bytes| match bytes {
        Some(bytes) => boot_files::parse(bytes, assets),
        None => Some(NO_EXTERNAL_FILES),
    });
    let external = external.unwrap_or_else(|| {
        serial::write(b"AMD64 boot module rejected\r\n");
        NO_EXTERNAL_FILES
    });
    let (tasks, digests) = images::prepare(&mut frames, external, &devices, &map.mmio);
    if paging::enable_protection() {
        serial::write(b"AMD64 supervisor execute protection enabled\r\n");
    }
    if paging::smap_enabled() {
        serial::write(b"AMD64 supervisor user-copy protection enabled\r\n");
    }
    let space = tasks[crate::programs::SHELL_TASK_INDEX].space;
    assert!(space.activate());
    // SAFETY: The boot CPU owns the transport slots and every task maps the selected page.
    unsafe { crate::drivers::virtio::configure_boot_mmio(&map.mmio) };
    if let Some(apic) = apic::LocalApic::get() {
        let version = apic.version();
        let _ = write!(serial::Writer, "AMD64 local APIC version={version:#x}\r\n");
    }
    devices.enable_memory();
    fpu::initialize();
    syscall::initialize();
    timer::initialize();
    let (hz, local_hz) = timer::calibrate().expect("could not calibrate TSC against the PIT");
    let _ = write!(
        serial::Writer,
        "AMD64 TSC frequency={hz} Hz, uptime={} ns\r\n",
        timer::monotonic_nanos()
    );
    if local_hz != 0 {
        serial::write(b"AMD64 scheduler timer=local APIC one-shot\r\n");
        let _ = write!(
            serial::Writer,
            "AMD64 APIC timer frequency={local_hz} Hz\r\n"
        );
    } else {
        serial::write(b"AMD64 scheduler timer=PIT one-shot\r\n");
    }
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
        task::start(tasks, digests, direct, map.rtc_present)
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
