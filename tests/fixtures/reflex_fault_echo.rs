#![no_std]
#![no_main]

use clv::LaunchRequest;
use clv_abi::audit::DenialAlert;
use clv_abi::goal::{DenialAction, DenialWatchRequest, GoalMonitorKind};
use clv_abi::{MESSAGE_MAX_BYTES, ReplyKind, RequestKind};
use core::{arch::asm, panic::PanicInfo};

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let Some(LaunchRequest::Received {
        kind: RequestKind::WatchDenials,
        bytes,
        ..
    }) = clv::receive_request(&mut buffer)
    else {
        clv::exit(1);
    };
    let Some(request) = DenialWatchRequest::decode(bytes) else {
        clv::exit(1);
    };
    let revocation = matches!(
        request.action,
        DenialAction::RevokeFile | DenialAction::PreviewRevokeFile
    );
    let fault_before_send = revocation || request.selector == GoalMonitorKind::ReplyBudgetDenial;
    for _ in 0..request.threshold {
        let Some(snapshot) = clv::goal::wait_denial_snapshot() else {
            clv::exit(1);
        };
        if !request.triggered_by(snapshot.first.reason, snapshot.denials) {
            continue;
        }
        // At threshold 1, a second recorded denial lets the replacement send.
        if fault_before_send && request.threshold == 1 && snapshot.denials == 1 {
            breakpoint();
        }
        let alert = DenialAlert {
            first: snapshot.first,
            action: request.action,
        }
        .encode();
        assert!(clv::send_reply(
            ReplyKind::DenialAlert,
            alert.as_flattened()
        ));
        if revocation && request.threshold > 1 {
            breakpoint();
        }
        clv::exit(0);
    }
    clv::exit(1)
}

fn breakpoint() -> ! {
    // SAFETY: This test deliberately takes a breakpoint trap in user mode.
    unsafe { asm!("ebreak", options(nomem, nostack)) };
    clv::exit(1)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(1)
}
