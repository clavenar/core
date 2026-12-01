use super::{paging::UserEntry, serial, timer, trap::TrapFrame};
use crate::drivers::virtio::net::Nic;
use crate::fs::ramfs::{InitrdAssets, RamFs};
use crate::programs::{EXTERNAL_IMAGE_COUNT, TASK_COUNT};
use crate::scheduler::Scheduler;
use crate::syscall::{self, Outcome};
use clv_abi::TaskCompletion;
use clv_abi::agent::SHA256_BYTES;
use core::{arch::asm, fmt::Write};

struct State {
    scheduler: Option<Scheduler>,
    ramfs: RamFs,
    nic: Option<Nic>,
}

static mut STATE: State = State {
    scheduler: None,
    ramfs: RamFs::new(),
    nic: None,
};

pub(super) fn start(
    tasks: [UserEntry; TASK_COUNT],
    digests: [Option<[u8; SHA256_BYTES]>; EXTERNAL_IMAGE_COUNT],
    direct: bool,
    assets: InitrdAssets,
) -> ! {
    // Boot owns all task frames and the kernel state until the first IRET.
    let state = unsafe { &mut *(&raw mut STATE) };
    // The active supervisor root maps PCI windows and identity-mapped DMA buffers.
    let disks = unsafe { crate::boot_storage::Storage::discover() };
    state.scheduler = Some(unsafe {
        Scheduler::new(
            tasks.map(|task| (task.space, task.ip)),
            0,
            clv_abi::net::NO_UNIX_TIME_OFFSET,
        )
    });
    let scheduler = state.scheduler.as_mut().unwrap();
    disks.install(scheduler, &mut state.ramfs, assets);
    for disk in scheduler.journal_disks() {
        disk.enable_interrupt();
    }
    use crate::drivers::virtio::console::{Console, probe_bridge};
    let console = unsafe { Console::discover() }.and_then(probe_bridge);
    scheduler.attach_host_bridge(console);
    if let Some(port) = scheduler.host_bridge_port() {
        port.enable_interrupt();
    }
    if direct {
        scheduler.start_external_boot(digests.map(|digest| digest.is_some()));
    }
    scheduler.set_external_elf_digests(digests);
    let frame = *scheduler.current_frame();
    assert!(scheduler.address_space().activate());
    frame.enter()
}

fn expire(scheduler: &mut Scheduler, fs: &mut RamFs) -> bool {
    let goal = scheduler.expire_goal_if_due(fs);
    let watch = scheduler.expire_denial_watch_if_due(fs);
    let review = scheduler.expire_external_review_if_due(fs);
    goal || watch || review
}

fn service_events(scheduler: &mut Scheduler, fs: &mut RamFs) {
    for source in super::pic::take_pending() {
        scheduler.wake_journal_saves(Some(source), fs);
        if scheduler
            .host_bridge_port()
            .is_some_and(|port| port.interrupt_source() == source)
        {
            scheduler.wake_host_reply(true);
        }
    }
    scheduler.wake_journal_saves(None, fs);
    scheduler.wake_host_reply(false);
    if serial::take_receive_event() {
        scheduler.wake_console();
    }
}

fn resume(scheduler: &mut Scheduler, fs: &mut RamFs, frame: &mut TrapFrame) {
    while !scheduler.resume_runnable(frame) {
        // Kernel-mode IRQ stubs only acknowledge hardware and set wake flags.
        unsafe {
            asm!("sti", "hlt", "cli", options(nomem, nostack));
        }
        service_events(scheduler, fs);
        expire(scheduler, fs);
    }
}

pub(super) fn handle(frame: &mut TrapFrame, user_ticks: u64) {
    // Single CPU, masked interrupts; kernel-mode IRQs do not borrow STATE.
    let state = unsafe { &mut *(&raw mut STATE) };
    let scheduler = state.scheduler.as_mut().expect("user trap before startup");
    let fs = &mut state.ramfs;
    let previous = scheduler.current_id();
    service_events(scheduler, fs);
    let spent = scheduler.charge_goal_cpu_time(timer::ticks_to_nanos(user_ticks), fs);
    if expire(scheduler, fs) || spent {
        resume(scheduler, fs, frame);
    } else {
        match frame.vector {
            32 => {
                scheduler.preempt(frame);
            }
            33..=47 => {}
            256 => match syscall::dispatch(scheduler, fs, &mut state.nic, frame) {
                Outcome::Resume { .. } => {}
                Outcome::Exit(status) => {
                    if !scheduler.has_active_pipe_reader()
                        && scheduler.current_guest_only_launch().is_none()
                    {
                        let _ = write!(serial::Writer, "AMD64 user exited status={status}\r\n");
                    }
                    scheduler.stop_current(fs, TaskCompletion::Exited(status));
                    resume(scheduler, fs, frame);
                }
                Outcome::Wait => {
                    if !scheduler.current_is_runnable() {
                        resume(scheduler, fs, frame);
                    }
                }
                Outcome::RestartNetd(error) => {
                    error.report();
                    scheduler.stop_netd(fs);
                    resume(scheduler, fs, frame);
                }
            },
            vector => {
                if scheduler.current_guest_only_launch().is_none() {
                    let _ = write!(
                        serial::Writer,
                        "AMD64 user fault vector={vector} ip={:#x} error={:#x}\r\n",
                        frame.ip,
                        frame.error
                    );
                }
                scheduler.stop_current(fs, TaskCompletion::Faulted(vector));
                resume(scheduler, fs, frame);
            }
        }
    }
    if scheduler.current_id() != previous {
        assert!(scheduler.address_space().activate());
    }
}
