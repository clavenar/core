#![no_std]
#![no_main]

use clv::{ChildCancelReason, ChildStatus, fs, goal};
use clv_abi::{OPEN_READ, Program};
use core::panic::PanicInfo;

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let fd = fs::open(b"/hello.txt", OPEN_READ).expect("open the busy child's file");

    // Keep UART delivery time outside the one-millisecond goal deadline.
    let timed_goal = goal::create_with_timeout(
        goal::CreateOptions {
            child_limit: 1,
            reply_limit: None,
            allowed_helper: None,
        },
        goal::ReadLimits::default(),
        None,
        goal::FileOptions::default(),
        Some(1),
    )
    .expect("create a timed goal");
    assert!(
        goal::grant_file(timed_goal, fd),
        "grant the busy child's file"
    );
    let child = goal::run(timed_goal, Program::Grep as usize).expect("launch the busy child");
    assert!(
        matches!(
            clv::wait(child),
            Some(ChildStatus::Cancelled(ChildCancelReason::Deadline))
        ),
        "collect a deadline cancellation"
    );
    assert!(
        goal::status_with_deadline(timed_goal)
            == Some((
                goal::GoalStatus::Cancelled {
                    child: Some(child),
                    reason: goal::GoalCancelReason::Deadline,
                },
                goal::GoalDeadline::Expired,
            )),
        "record the wall deadline as the goal cancellation reason"
    );
    let (cpu, _) =
        goal::cpu_budget(timed_goal, goal::GoalBudgetScope::Open).expect("read CPU balance");
    assert!(
        cpu.used_ms == 0,
        "stop the child before a millisecond of CPU time"
    );
    assert!(
        matches!(goal::close(timed_goal), Some(goal::CloseResult::Closed)),
        "close the timed goal"
    );

    let fresh = goal::create().expect("create a fresh goal");
    let child = goal::run(fresh, Program::Hello as usize).expect("launch a fresh child");
    assert!(
        matches!(clv::wait(child), Some(ChildStatus::Exited(0))),
        "finish the fresh child"
    );
    assert!(
        matches!(goal::close(fresh), Some(goal::CloseResult::Closed)),
        "close the fresh goal"
    );
    clv::print(b"goal deadline test passed\r\n");
    clv::exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    clv::print(b"goal deadline test failed\r\n");
    if let Some(message) = info.message().as_str() {
        clv::print(message.as_bytes());
        clv::print(b"\r\n");
    }
    clv::exit(1);
}
