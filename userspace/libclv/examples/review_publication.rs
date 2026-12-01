#![no_std]
#![no_main]

use clv::goal::{
    approve_granted_file_changes, preview_granted_file_changes, reject_granted_file_changes,
};
use clv::{LaunchRequest, receive_request};
use clv_abi::agent::SHA256_BYTES;
use clv_abi::goal::{FILE_CHANGE_BATCH_MAX_BYTES, FileChange, FileChangeDiff};
use clv_abi::{ABI_VERSION, RequestKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    if clv::running_abi_version() != Some(ABI_VERSION) {
        clv::exit(3);
    }
    let mut request_buffer = [0; 1];
    let request = receive_request(&mut request_buffer);
    if !matches!(
        request,
        Some(LaunchRequest::Received {
            kind: RequestKind::ReviewRename,
            bytes: b"",
            ..
        })
    ) {
        clv::exit(1);
    }

    let mut buffer = [0; SHA256_BYTES + FILE_CHANGE_BATCH_MAX_BYTES];
    let Some((changes, batch)) = preview_granted_file_changes(&mut buffer) else {
        clv::exit(1);
    };
    let reported = if changes.iter().flatten().all(allowed) {
        approve_granted_file_changes(&batch.hash).is_some()
    } else {
        reject_granted_file_changes(&batch.hash)
    };
    clv::exit(usize::from(!reported));
}

fn allowed(entry: &FileChangeDiff<'_>) -> bool {
    matches!(entry.change, FileChange::Create(bytes) if bytes.starts_with(b"approved "))
        && entry.source.starts_with(b"/work/")
        && entry.source.ends_with(b".txt")
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
