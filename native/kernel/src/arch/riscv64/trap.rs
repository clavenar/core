use crate::network::Network;
use clv_abi::{NativeCpuFeatures, TaskCompletion};
use core::arch::{asm, global_asm};

use super::{fpu, idle, interrupt, timer, vector};
use crate::console::{start_diagnostic_line, write_hex, write_task};
use crate::drivers::ethernet::Nic;
use crate::drivers::virtio::rng::{NetSeeds, Rng};
use crate::drivers::{plic, uart};
use crate::fs::ramfs::RamFs;
use crate::memory::address_space::AddressSpace;
use crate::memory::usercopy::SSTATUS_SUM;
use crate::programs::{INITIAL_TASK_INDEX, NETD_TASK_INDEX, TASK_COUNT};
use crate::scheduler::{Scheduler, deadline::next_deadline};
use crate::syscall;

#[cfg(feature = "qemu-supervisor-memory-test")]
pub(crate) mod supervisor_memory_test;

global_asm!(
    include_str!("trap.S"),
    frame_size = const size_of::<TrapFrame>(),
    sepc_offset = const core::mem::offset_of!(TrapFrame, sepc),
    sstatus_offset = const core::mem::offset_of!(TrapFrame, sstatus),
    fp_status_mask = const fpu::STATUS_MASK,
    fp_fcsr_offset = const fpu::FCSR_OFFSET,
    vector_status_mask = const vector::STATUS_MASK,
    vstart_offset = const vector::VSTART_OFFSET,
    vcsr_offset = const vector::VCSR_OFFSET,
    vl_offset = const vector::VL_OFFSET,
    vtype_offset = const vector::VTYPE_OFFSET,
    sum_mask = const SSTATUS_SUM,
);

const USER_ECALL: usize = 8;
// Clear SUM, SPP, SPIE and SIE for a new user context. Boot sets FS and VS.
const USER_STATUS_CLEAR: usize = SSTATUS_SUM | (1 << 8) | (1 << 5) | (1 << 1);

#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub(crate) struct TrapFrame {
    pub(crate) registers: [usize; 32],
    pub(crate) sepc: usize,
    sstatus: usize,
}

impl TrapFrame {
    pub(crate) fn cpu_features(&self) -> NativeCpuFeatures {
        let mut mask = 0;
        if self.sstatus & fpu::STATUS_MASK != 0 {
            mask |= NativeCpuFeatures::RV64_FD.mask();
        }
        if self.sstatus & vector::STATUS_MASK != 0 {
            mask |= NativeCpuFeatures::RV64_V.mask();
        }
        NativeCpuFeatures::from_mask(mask)
    }

    pub(crate) fn advance_syscall(&mut self) {
        self.sepc += 4;
    }
    pub(crate) fn set_startup_entropy(&mut self, seed: [u8; 32], _space: AddressSpace) {
        for (register, word) in self.registers[14..18]
            .iter_mut()
            .zip(seed.as_chunks::<8>().0)
        {
            *register = u64::from_le_bytes(*word) as usize;
        }
    }
    pub(crate) fn syscall_number(&self) -> usize {
        self.registers[17]
    }
    pub(crate) fn arguments(&self) -> [usize; 6] {
        self.registers[10..16].try_into().unwrap()
    }
    pub(crate) fn results(&mut self) -> &mut [usize; 4] {
        (&mut self.registers[10..14]).try_into().unwrap()
    }

    pub(crate) fn new_user(entry: usize, stack_top: usize, task_id: usize, sstatus: usize) -> Self {
        let mut registers = [0; 32];
        registers[2] = stack_top;
        registers[10] = task_id;
        Self {
            registers,
            sepc: entry,
            sstatus: sstatus & !USER_STATUS_CLEAR,
        }
    }

    pub(crate) fn set_startup_args(&mut self, a1: usize, a2: usize, a3: usize) {
        self.registers[11] = a1;
        self.registers[12] = a2;
        self.registers[13] = a3;
    }
}

struct KernelState {
    scheduler: Option<Scheduler>,
    ramfs: RamFs,
    network: Network,
}

static mut KERNEL_STATE: KernelState = KernelState {
    scheduler: None,
    ramfs: RamFs::new(),
    network: Network::new(None, None),
};

/// Only the boot hart may stage assets, before the scheduler accesses RamFS.
pub(crate) unsafe fn boot_assets() -> &'static mut crate::fs::ramfs::InitrdAssets {
    // SAFETY: The caller has exclusive access to RamFS for the duration of the borrow.
    unsafe { (&mut *(&raw mut KERNEL_STATE)).ramfs.boot_assets() }
}

unsafe extern "C" {
    fn enter_user(frame: &TrapFrame) -> !;
}

fn initial_user_status(floating_point: bool, vector_enabled: bool) -> usize {
    let extensions = fpu::STATUS_MASK | vector::STATUS_MASK;
    let status: usize;
    // SAFETY: Only the boot hart initializes the user status in supervisor mode.
    unsafe {
        asm!("csrrc {status}, sstatus, {extensions}", status = out(reg) status,
             extensions = in(reg) extensions, options(nomem, nostack));
    }
    let mut user = status & !extensions;
    if floating_point {
        user |= fpu::STATUS_CLEAN;
    }
    if vector_enabled {
        user |= vector::STATUS_CLEAN;
    }
    user
}

/// # Safety
///
/// Only the boot hart may start the scheduler, after installing the trap
/// vector and preparing all user address spaces. The PLIC and other device
/// MMIO and DMA storage must remain mapped in supervisor mode.
pub(crate) unsafe fn start(
    tasks: [(AddressSpace, usize); TASK_COUNT],
    nic: Option<Nic>,
    entropy: Option<Rng>,
    net_seeds: NetSeeds,
    unix_time_offset: i64,
    floating_point: bool,
    vector_enabled: bool,
    after_paging: impl FnOnce(&mut Scheduler, &mut RamFs),
) -> ! {
    // Activate the stack guard before constructing the scheduler.
    let (space, _) = tasks[INITIAL_TASK_INDEX];
    uart::write(b"boot frame=");
    write_hex(space.root_address());
    uart::write(b"\r\n");
    if !space.activate() {
        uart::write(b"Sv39 paging setup failed\r\n");
        idle();
    }
    uart::write(b"Sv39 paging enabled\r\n");

    let state = &raw mut KERNEL_STATE;
    // SAFETY: No user task has run, and only this hart accesses the state.
    let state = unsafe { &mut *state };
    #[cfg(feature = "qemu-stack-guard-test")]
    {
        assert!(
            state.scheduler.is_none(),
            "guard probe must run before scheduler initialization",
        );
        probe_supervisor_stack_guard();
    }
    #[cfg(feature = "qemu-supervisor-memory-test")]
    supervisor_memory_test::initialize();
    state.network = Network::new(nic, entropy);
    // SAFETY: Only the boot hart starts the scheduler, once per boot.
    let scheduler = unsafe {
        Scheduler::new(
            tasks,
            initial_user_status(floating_point, vector_enabled),
            unix_time_offset,
        )
    };
    let scheduler = state.scheduler.insert(scheduler);
    after_paging(scheduler, &mut state.ramfs);
    uart::set_receive_interrupt(false);
    plic::configure_uart();
    if let Some(port) = scheduler.host_bridge_port() {
        port.enable_interrupt();
    }
    for disk in scheduler.journal_disks() {
        disk.enable_interrupt();
    }
    state.network.start(scheduler, net_seeds);
    interrupt::enable(interrupt::EXTERNAL);
    let first_frame = *scheduler.current_frame();
    arm_timer(scheduler, &state.network);
    // SAFETY: The first task's code and stack are mapped in the active space.
    unsafe { enter_user(&first_frame) }
}

#[cfg(feature = "qemu-stack-guard-test")]
fn probe_supervisor_stack_guard() {
    let guard = crate::memory::sv39::supervisor_stack_guard_address();
    uart::write(b"supervisor stack guard=");
    write_hex(guard);
    uart::write(b"\r\n");
    // SAFETY: This QEMU fixture attempts one read of the reserved guard with paging active.
    // An unmapped page takes the fatal supervisor trap using the mapped stack top.
    unsafe {
        asm!(
            "lbu {byte}, 0({guard})",
            guard = in(reg) guard,
            byte = lateout(reg) _,
            options(nostack, readonly),
        );
    }
    panic!("supervisor stack guard permitted a read");
}

// SAFETY: The trap stub uses this unique symbol with the RISC-V C ABI.
#[unsafe(no_mangle)]
extern "C" fn supervisor_user_trap(
    frame: &mut TrapFrame,
    scause: usize,
    stval: usize,
    user_ticks: u64,
) {
    let state = &raw mut KERNEL_STATE;
    // SAFETY: On the single boot hart this handler runs with supervisor
    // interrupts disabled. Supervisor traps take the fatal path instead.
    let state = unsafe { &mut *state };
    let scheduler = state
        .scheduler
        .as_mut()
        .expect("scheduler is initialized before user entry");
    let fs = &mut state.ramfs;
    let network = &mut state.network;
    let current = scheduler.current_id();
    let pending = match scause {
        interrupt::TIMER_CAUSE => interrupt::TIMER,
        interrupt::EXTERNAL_CAUSE => interrupt::EXTERNAL,
        cause if cause & interrupt::INTERRUPT_FLAG != 0 => {
            supervisor_trap_fatal(scause, frame.sepc, stval)
        }
        _ => 0,
    };
    let cpu_stopped = scheduler.charge_goal_cpu_time(timer::ticks_to_nanos(user_ticks), fs);
    // A helper can stop on its CPU allowance while the goal's wall deadline is also due.
    let goal_stopped = scheduler.expire_goal_if_due(fs);
    let watch_stopped = scheduler.expire_denial_watch_if_due(fs);
    let review_stopped = scheduler.expire_external_review_if_due(fs);
    if goal_stopped || watch_stopped || review_stopped || cpu_stopped {
        // The frame belongs to a stopped task. Skip its pending syscall or interrupted PC.
        resume_after_stop(scheduler, fs, network, frame, SwitchReason::Expiry);
        return;
    }
    if pending != 0 {
        service_interrupts(pending, scheduler, fs, network);
        if !scheduler.current_is_runnable() {
            // Recovery can stop netd while its user frame is on the trap stack.
            resume_after_stop(scheduler, fs, network, frame, SwitchReason::Exit);
        } else if pending == interrupt::TIMER {
            // Device wakeups leave the running task's time slice intact.
            if scheduler.preempt(frame) {
                switch_task(scheduler, current, SwitchReason::Timer);
            }
            arm_timer(scheduler, network);
        }
        return;
    }
    if scause != USER_ECALL {
        start_diagnostic_line();
        write_task(current);
        uart::write(b" fault");
        if scheduler.current_guest_only_launch().is_some() {
            uart::write(b"\r\n");
        } else {
            write_trap_registers(scause, frame.sepc, stval);
            #[cfg(feature = "qemu-supervisor-memory-test")]
            supervisor_memory_test::report_if_marker_fault(stval);
        }
        network.stop_current(scheduler, fs, TaskCompletion::Faulted(scause));
        resume_after_stop(scheduler, fs, network, frame, SwitchReason::Fault);
        return;
    }

    match syscall::dispatch(scheduler, fs, &mut network.nic, frame) {
        syscall::Outcome::Resume { deadline_ns } => {
            if let Some(deadline) = deadline_ns {
                timer::arm_earlier(deadline);
            }
        }
        syscall::Outcome::RestartNetd(error) => {
            error.report();
            network.recover_netd(scheduler, fs);
            resume_after_stop(scheduler, fs, network, frame, SwitchReason::Exit);
        }
        syscall::Outcome::Exit(status) => {
            if !scheduler.has_active_pipe_reader() {
                start_diagnostic_line();
                write_task(current);
                uart::write(b" user exit");
                if scheduler.current_guest_only_launch().is_none() {
                    uart::write(b" status=");
                    write_hex(status);
                }
                uart::write(b"\r\n");
            }
            network.stop_current(scheduler, fs, TaskCompletion::Exited(status));
            resume_after_stop(scheduler, fs, network, frame, SwitchReason::Exit);
        }
        syscall::Outcome::Wait => {
            if !scheduler.current_is_runnable() {
                wait_for_runnable(scheduler, fs, network, frame);
            }
            if scheduler.current_id() != current {
                switch_task(scheduler, current, SwitchReason::Wait);
            }
            arm_timer(scheduler, network);
        }
    }
}

fn resume_after_stop(
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    network: &mut Network,
    frame: &mut TrapFrame,
    reason: SwitchReason,
) {
    let previous = scheduler.current_id();
    wait_for_runnable(scheduler, fs, network, frame);
    switch_task(scheduler, previous, reason);
    arm_timer(scheduler, network);
}

fn wait_for_runnable(
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    network: &mut Network,
    frame: &mut TrapFrame,
) {
    while !scheduler.resume_runnable(frame) {
        let poll_restart = network.needs_timer_poll();
        let timer_armed = timer::arm_idle(next_deadline(scheduler, network), poll_restart);
        if !timer_armed && scheduler.all_stopped() && network.nic.is_none() {
            uart::write(b"all tasks exited\r\n");
            idle();
        }
        let pending = interrupt::wait();
        scheduler.expire_goal_if_due(fs);
        scheduler.expire_denial_watch_if_due(fs);
        scheduler.expire_external_review_if_due(fs);
        service_interrupts(pending, scheduler, fs, network);
    }
}

fn service_interrupts(
    pending: usize,
    scheduler: &mut Scheduler,
    fs: &mut RamFs,
    network: &mut Network,
) {
    if pending & interrupt::EXTERNAL != 0 {
        let source = plic::claim();
        let journal = scheduler
            .journal_disks()
            .find(|disk| disk.interrupt_source() == Some(source));
        match (
            source,
            &network.nic,
            scheduler.host_bridge_port(),
            network.restart_rng(),
            journal,
        ) {
            (0, ..) => {}
            (source, ..) if source == uart::interrupt_source() => {
                // Keep the bytes queued until the shell retries its read.
                uart::set_receive_interrupt(false);
                plic::complete(source);
                scheduler.wake_console();
            }
            (source, Some(nic), ..) if Some(source) == nic.interrupt_source() => {
                nic.acknowledge_interrupt();
                plic::complete(source);
                // Check both queues after the acknowledgement to catch racing completions.
                network.poll_nic(scheduler, fs);
            }
            (source, _, Some(port), ..) if source == port.interrupt_source() => {
                port.acknowledge_interrupt();
                plic::complete(source);
                scheduler.wake_host_reply(true);
            }
            (source, _, _, Some(entropy), _) if source == entropy.interrupt_source() => {
                entropy.acknowledge_interrupt();
                plic::complete(source);
                network.poll_restart(scheduler);
            }
            (source, .., Some(disk)) => {
                disk.acknowledge_interrupt();
                plic::complete(source);
                scheduler.wake_journal_saves(Some(source), fs);
            }
            (source, ..) => plic::complete(source),
        }
    }
    if pending & interrupt::TIMER != 0 {
        scheduler.wake_host_reply(false);
        scheduler.wake_journal_saves(None, fs);
        network.poll_timer(scheduler, fs);
    }
}

enum SwitchReason {
    Timer,
    Wait,
    Exit,
    Fault,
    Expiry,
}

fn switch_task(scheduler: &Scheduler, previous: usize, reason: SwitchReason) {
    if !scheduler.address_space().activate() {
        uart::write(b"Sv39 task switch failed\r\n");
        idle();
    }
    let current = scheduler.current_id();
    if scheduler.task_has_protected_output(previous) || scheduler.task_has_protected_output(current)
    {
        return;
    }
    // Keep routine switch traces off the UART for I/O and network service wakeups.
    let trace: &[u8] = match reason {
        SwitchReason::Fault => b"fault switch ",
        SwitchReason::Expiry => return,
        _ if previous == NETD_TASK_INDEX + 1
            || scheduler.is_netd()
            || scheduler.has_active_pipe_reader()
            || scheduler.host_request_pending()
            || scheduler.https_pending() =>
        {
            return;
        }
        SwitchReason::Timer => b"timer switch ",
        SwitchReason::Wait => b"wait switch ",
        SwitchReason::Exit => b"exit switch ",
    };
    start_diagnostic_line();
    uart::write(trace);
    write_task(previous);
    uart::write(b" -> ");
    write_task(current);
    uart::write(b"\r\n");
}

fn arm_timer(scheduler: &Scheduler, network: &Network) {
    timer::arm(
        next_deadline(scheduler, network),
        scheduler.current_cpu_remaining_ns(),
    );
}

// SAFETY: The trap stub uses this unique symbol with the RISC-V C ABI.
#[unsafe(no_mangle)]
extern "C" fn supervisor_trap_fatal(scause: usize, sepc: usize, stval: usize) -> ! {
    uart::write(b"fatal trap");
    write_trap_registers(scause, sepc, stval);
    idle();
}

fn write_trap_registers(scause: usize, sepc: usize, stval: usize) {
    uart::write(b" scause=");
    write_hex(scause);
    uart::write(b" sepc=");
    write_hex(sepc);
    uart::write(b" stval=");
    write_hex(stval);
    uart::write(b"\r\n");
}
