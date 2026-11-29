#![no_std]
#![no_main]

use clv::{ChildCancelReason, ChildStatus, agent};
use clv_abi::{GrantKind, Program, ReplyKind};
use core::panic::PanicInfo;

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, _file: usize, grant_kind: usize, _extra: usize) -> ! {
    if grant_kind == GrantKind::File as usize {
        clv::exit(usize::from(check_helper_wait().is_none()));
    }
    clv::exit(0);
}

fn check_helper_wait() -> Option<()> {
    let child = agent::delegate_with_file(agent::CURRENT_AGENT, Program::Grep as usize, 0)?;
    if !matches!(
        clv::wait(child),
        Some(ChildStatus::Cancelled(ChildCancelReason::HelperCpuBudget))
    ) || clv::wait(child).is_some()
    {
        return None;
    }
    clv::send_reply(ReplyKind::Echo, b"helper-cpu-budget").then_some(())
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(2);
}
