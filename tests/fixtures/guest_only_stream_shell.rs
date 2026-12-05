#![no_std]
#![no_main]

use clv::{ChildReply, ChildStatus, agent, fs, goal};
use clv_abi::audit::DelegationDenial;
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{LaunchParent, MESSAGE_MAX_BYTES, OPEN_READ, Program, ReplyKind, WaitCompletion};
use core::panic::PanicInfo;

const REPLY: &[u8] = b"Hello from guest-only RamFS\r\n";
const HELPER_REPLY_BYTES: usize = 1024;
const REPLY_LIMIT: usize = HELPER_REPLY_BYTES + REPLY.len();
const LITERAL: &[u8] = b"Hello";

fn create_search_goal() -> usize {
    goal::create_with_policy(
        goal::CreatePolicy {
            options: goal::CreateOptions {
                child_limit: 2,
                reply_limit: Some(REPLY_LIMIT),
                allowed_helper: None,
            },
            read_limits: goal::ReadLimits {
                goal: Some(REPLY.len()),
                helpers: None,
            },
            allowed_tools: [Some(TEXT_SEARCH_V1.id), None],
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
    .expect("create guest-only search goal")
}

fn check_shell_denials(goal_handle: usize, agent_handle: usize) {
    let request = agent::FileToolInvocation {
        tool: TEXT_SEARCH_V1.id,
        reply_bytes: HELPER_REPLY_BYTES,
        argument: LITERAL,
    };
    let budget = goal::budget(goal_handle).expect("read initial reply budget");
    assert!(
        budget.available == Some(0) && budget.reserved == Some(REPLY_LIMIT) && budget.spent == 0,
        "reserve the reply budget for the suspended agent"
    );
    assert!(
        agent::invoke_file_tool_stdio(agent_handle, &request).is_none(),
        "deny shell-owned raw stdio"
    );
    assert!(
        goal::budget(goal_handle) == Some(budget),
        "preserve budget after raw stdio denial"
    );
    assert!(
        agent::invoke_file_tool_mcp(agent_handle, &request).is_none(),
        "deny shell-owned MCP stdio"
    );
    assert!(
        goal::budget(goal_handle) == Some(budget),
        "preserve budget after MCP stdio denial"
    );

    let audit = goal::audit_with_caller(goal_handle).expect("read shell delegation audit");
    let [Some(raw), Some(mcp), None, None] = audit.entries else {
        panic!("expected two shell delegation records");
    };
    assert!(audit.overwritten == 0, "retain both denial records");
    for entry in [raw, mcp] {
        assert!(
            entry.caller == LaunchParent::Shell,
            "attribute the denial to the shell"
        );
        assert!(
            matches!(
                entry.decision.outcome,
                Err(DelegationDenial::GuestOnlyStream)
            ),
            "record guest-only stream denial"
        );
    }
}

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    // The QEMU harness starts the fixture after the boot greeting releases hello.
    while clv::read_console() != Some(b'\n') {
        core::hint::spin_loop();
    }

    let goal_handle = create_search_goal();
    let file = fs::open(b"/guest-only.txt", OPEN_READ).expect("open protected search input");
    assert!(
        goal::grant_file_to_with_arg(goal_handle, file, Program::Grep, LITERAL),
        "grant protected input for the approved search"
    );
    assert!(fs::close(file), "close the shell file handle");
    let launch = agent::launch(
        goal_handle,
        Program::Hello as usize,
        true,
        None,
        Some(agent::RunRequest::Definition(agent::FIND_GREETING_V4)),
    )
    .expect("launch suspended search agent");

    check_shell_denials(goal_handle, launch.agent);
    assert!(
        matches!(
            agent::resume(launch.agent),
            Ok(agent::ControlResult::Applied)
        ),
        "resume the same search agent"
    );
    assert!(
        matches!(
            clv::wait_with_options(launch.child, true),
            Some(WaitCompletion::Collected(ChildStatus::Exited(0)))
        ),
        "complete search using agent-owned MCP stdio"
    );
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let Ok(ChildReply::Received {
        kind: ReplyKind::Matches,
        bytes,
        ..
    }) = clv::receive_reply_with_options(launch.child, &mut buffer, true)
    else {
        panic!("expected protected MCP search result");
    };
    assert!(bytes == REPLY, "read the expected MCP result");
    let audit = goal::audit_with_caller(goal_handle).expect("read search delegation audit");
    let accepted = audit.entries[2].expect("read agent delegation record");
    assert!(
        accepted.caller == LaunchParent::Agent(launch.child) && accepted.decision.outcome.is_ok(),
        "admit the agent-owned MCP stream"
    );
    assert!(
        matches!(goal::close(goal_handle), Some(goal::CloseResult::Closed)),
        "close search goal"
    );

    clv::print(b"guest-only stream test passed\r\n");
    clv::exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    clv::print(b"guest-only stream test failed\r\n");
    if let Some(message) = info.message().as_str() {
        clv::print(message.as_bytes());
        clv::print(b"\r\n");
    }
    clv::exit(1);
}
