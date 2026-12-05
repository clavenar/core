#![no_std]
#![no_main]

use clv::{ChildStatus, goal};
use clv_abi::{CompletionKind, Program, WaitCompletion};
use core::panic::PanicInfo;

fn create_guest_only_goal() -> usize {
    goal::create_with_policy(
        goal::CreatePolicy {
            options: goal::CreateOptions {
                child_limit: 1,
                reply_limit: None,
                allowed_helper: None,
            },
            read_limits: goal::ReadLimits::default(),
            allowed_tools: [None, None],
            required_reviewer: None,
            agent_digest: None,
            rename_limit: 1,
            durable: false,
            allow_https_probe: false,
            allow_mcp_init: false,
            allow_mcp_list: false,
            allow_mcp_call: false,
            allow_mcp_read: false,
            allow_native_model_plan: false,
            model_token_limit: None,
            https_peer: Default::default(),
            https_tx_limit: None,
            https_rx_limit: None,
            cpu_limit_ms: None,
            helper_cpu_limit_ms: None,
            writable_page_limit: None,
            helper_writable_page_limit: None,
            egress: goal::EgressPolicy::GuestOnly,
        },
        goal::FileOptions::default(),
        None,
    )
    .expect("create guest-only UART test goal")
}

fn expect_input(expected: &[u8]) {
    for &expected_byte in expected {
        assert!(
            clv::read_console_blocking() == Some(expected_byte),
            "preserve the queued UART input"
        );
    }
}

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    assert!(
        clv::read_console().is_none(),
        "poll an empty UART without blocking"
    );
    clv::print(b"UART test ready for standalone input\r\n");
    let child =
        clv::spawn(Program::Echo as usize, None, None).expect("launch standalone UART probe");
    assert!(
        matches!(clv::wait(child), Some(ChildStatus::Exited(0))),
        "deny the standalone console read"
    );
    expect_input(b"S1\n");

    let goal_handle = create_guest_only_goal();
    clv::print(b"UART test ready for guest-only input\r\n");
    let child =
        goal::run(goal_handle, Program::Echo as usize).expect("launch guest-only UART probe");
    assert!(
        matches!(
            clv::wait_with_options(child, false),
            Some(WaitCompletion::Protected(CompletionKind::Exited))
        ),
        "complete the probe as a protected child"
    );
    assert!(
        matches!(
            clv::wait_with_options(child, true),
            Some(WaitCompletion::Collected(ChildStatus::Exited(0)))
        ),
        "deny the guest-only console read"
    );
    expect_input(b"G2\n");
    assert!(
        matches!(goal::close(goal_handle), Some(goal::CloseResult::Closed)),
        "close the guest-only UART test goal"
    );

    clv::print(b"UART input test passed\r\n");
    clv::exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    clv::print(b"UART input test failed\r\n");
    if let Some(message) = info.message().as_str() {
        clv::print(message.as_bytes());
        clv::print(b"\r\n");
    }
    clv::exit(1);
}
