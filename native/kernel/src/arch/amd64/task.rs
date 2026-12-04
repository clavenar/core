use super::{paging::UserEntry, serial, timer, trap::TrapFrame};
use crate::console::start_diagnostic_line;
use crate::drivers::virtio::{net::Nic, rng::Rng};
use crate::fs::ramfs::{InitrdAssets, RamFs};
use crate::network::Network;
use crate::programs::{EXTERNAL_IMAGE_COUNT, TASK_COUNT};
use crate::scheduler::{Scheduler, deadline::next_deadline};
use crate::syscall::{self, Outcome};
use clv_abi::TaskCompletion;
use clv_abi::agent::SHA256_BYTES;
use core::{arch::asm, fmt::Write};

struct State {
    scheduler: Option<Scheduler>,
    ramfs: RamFs,
    network: Network,
}

static mut STATE: State = State {
    scheduler: None,
    ramfs: RamFs::new(),
    network: Network::new(None, None),
};

/// Only the boot CPU may stage assets, before the scheduler accesses RamFS.
pub(super) unsafe fn boot_assets() -> &'static mut InitrdAssets {
    // SAFETY: The caller has exclusive access to RamFS for the duration of the borrow.
    unsafe { (&mut *(&raw mut STATE)).ramfs.boot_assets() }
}

pub(super) fn start(
    tasks: [UserEntry; TASK_COUNT],
    digests: [Option<[u8; SHA256_BYTES]>; EXTERNAL_IMAGE_COUNT],
    direct: bool,
    rtc_present: bool,
) -> ! {
    // Boot owns all task frames and the kernel state until the first IRET.
    let state = unsafe { &mut *(&raw mut STATE) };
    // The active supervisor root maps transport windows and identity-mapped DMA buffers.
    let disks = unsafe { crate::boot_storage::Storage::discover() };
    let unix_time_offset = if rtc_present {
        super::rtc::monotonic_offset()
    } else {
        clv_abi::net::NO_UNIX_TIME_OFFSET
    };
    state.scheduler = Some(unsafe {
        Scheduler::new(tasks.map(|task| (task.space, task.ip)), 0, unix_time_offset)
    });
    let scheduler = state.scheduler.as_mut().unwrap();
    disks.install(scheduler, &mut state.ramfs);
    for disk in scheduler.journal_disks() {
        disk.enable_interrupt();
    }
    use crate::drivers::virtio::console::{Console, probe_bridge};
    let console = unsafe { Console::discover() }.and_then(probe_bridge);
    scheduler.attach_host_bridge(console);
    if let Some(port) = scheduler.host_bridge_port() {
        port.enable_interrupt();
    }
    let nic = unsafe { Nic::attach() };
    let mut entropy = unsafe { Rng::discover() };
    let seeds = entropy
        .as_mut()
        .and_then(Rng::net_seeds)
        .unwrap_or_default();
    state.network = Network::new(nic.map(crate::drivers::ethernet::Nic::Virtio), entropy);
    state.network.start(scheduler, seeds);
    if direct {
        scheduler.start_external_boot(digests.map(|digest| digest.is_some()));
    }
    scheduler.set_external_elf_digests(digests);
    let frame = *scheduler.current_frame();
    assert!(scheduler.address_space().activate());
    arm_timer(scheduler, &state.network);
    frame.enter()
}

fn arm_timer(scheduler: &Scheduler, network: &Network) {
    timer::arm_running(
        next_deadline(scheduler, network),
        scheduler.current_cpu_remaining_ns(),
    );
}

fn expire(scheduler: &mut Scheduler, fs: &mut RamFs) -> bool {
    let goal = scheduler.expire_goal_if_due(fs);
    let watch = scheduler.expire_denial_watch_if_due(fs);
    let review = scheduler.expire_external_review_if_due(fs);
    goal || watch || review
}

fn service_events(scheduler: &mut Scheduler, fs: &mut RamFs, network: &mut Network) {
    for source in super::pic::take_pending() {
        if network
            .nic
            .as_ref()
            .is_some_and(|nic| nic.interrupt_source() == Some(source))
        {
            network.poll_nic(scheduler, fs);
        }
        if network
            .restart_rng()
            .is_some_and(|rng| rng.interrupt_source() == source)
        {
            network.poll_restart(scheduler);
        }
        scheduler.wake_journal_saves(Some(source), fs);
        if scheduler
            .host_bridge_port()
            .is_some_and(|port| port.interrupt_source() == source)
        {
            scheduler.wake_host_reply(true);
        }
    }
    if timer::take_interrupt() {
        network.poll_timer(scheduler, fs);
        scheduler.wake_journal_saves(None, fs);
        scheduler.wake_host_reply(false);
    }
    if serial::take_receive_event() {
        scheduler.wake_console();
    }
}

fn resume(scheduler: &mut Scheduler, fs: &mut RamFs, network: &mut Network, frame: &mut TrapFrame) {
    while !scheduler.resume_runnable(frame) {
        if scheduler.all_stopped()
            && network.nic.is_none()
            && network.restart_deadline().is_none()
            && !network.needs_timer_poll()
        {
            serial::write(b"all tasks exited\r\n");
            super::idle();
        }
        timer::arm_idle(
            next_deadline(scheduler, network),
            network.needs_timer_poll(),
        );
        #[cfg(feature = "qemu-scheduler-trace")]
        if network
            .restart_rng()
            .is_some_and(|rng| rng.waiting_for_seed())
        {
            super::io::write_u8(0xe9, b'R');
        }
        // Kernel-mode IRQ stubs only acknowledge hardware and set wake flags.
        unsafe {
            asm!("sti", "hlt", "cli", options(nomem, nostack));
        }
        expire(scheduler, fs);
        service_events(scheduler, fs, network);
    }
    arm_timer(scheduler, network);
}

pub(super) fn handle(frame: &mut TrapFrame, user_ticks: u64) {
    // Single CPU, masked interrupts; kernel-mode IRQs do not borrow STATE.
    let state = unsafe { &mut *(&raw mut STATE) };
    let scheduler = state.scheduler.as_mut().expect("user trap before startup");
    let fs = &mut state.ramfs;
    let network = &mut state.network;
    let previous = scheduler.current_id();
    let spent = scheduler.charge_goal_cpu_time(timer::ticks_to_nanos(user_ticks), fs);
    // A service cutoff can coincide with its owner's deadline. Cancel the goal first.
    let expired = expire(scheduler, fs);
    service_events(scheduler, fs, network);
    if expired || spent || !scheduler.current_is_runnable() {
        resume(scheduler, fs, network, frame);
    } else {
        match frame.vector {
            32 | super::apic::TIMER_VECTOR => {
                scheduler.preempt(frame);
                arm_timer(scheduler, network);
            }
            33..=47 => {}
            256 => match syscall::dispatch(scheduler, fs, &mut network.nic, frame) {
                Outcome::Resume { deadline_ns } => {
                    if let Some(deadline) = deadline_ns {
                        timer::arm_earlier(deadline);
                    }
                }
                Outcome::Exit(status) => {
                    if !scheduler.has_active_pipe_reader()
                        && scheduler.current_guest_only_launch().is_none()
                    {
                        start_diagnostic_line();
                        let _ = write!(
                            serial::Writer,
                            "AMD64 user exited status={status} task={previous}\r\n"
                        );
                    }
                    network.stop_current(scheduler, fs, TaskCompletion::Exited(status));
                    resume(scheduler, fs, network, frame);
                }
                Outcome::Wait => {
                    if !scheduler.current_is_runnable() {
                        resume(scheduler, fs, network, frame);
                    }
                }
                Outcome::RestartNetd(error) => {
                    error.report();
                    network.recover_netd(scheduler, fs);
                    resume(scheduler, fs, network, frame);
                }
            },
            vector => {
                if scheduler.current_guest_only_launch().is_none() {
                    start_diagnostic_line();
                    let _ = write!(
                        serial::Writer,
                        "AMD64 user fault vector={vector} ip={:#x} error={:#x} task={previous}\r\n",
                        frame.ip,
                        frame.error
                    );
                }
                network.stop_current(scheduler, fs, TaskCompletion::Faulted(vector));
                resume(scheduler, fs, network, frame);
            }
        }
    }
    if scheduler.current_id() != previous {
        assert!(scheduler.address_space().activate());
    }
}
