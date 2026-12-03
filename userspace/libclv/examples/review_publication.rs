#![no_std]
#![no_main]

use clv::goal::{
    approve_granted_file_changes, preview_granted_file_changes, read_granted_original,
    reject_granted_file_changes,
};
use clv::{LaunchRequest, receive_request};
use clv_abi::agent::SHA256_BYTES;
use clv_abi::goal::{
    FILE_CHANGE_BATCH_MAX_BYTES, FILE_REPLACEMENT_MAX_BYTES, FileChange, FileChangeDiff,
};
use clv_abi::{ABI_COMPATIBILITY_BASELINE, RequestKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start() -> ! {
    if !clv::supports_abi_version(ABI_COMPATIBILITY_BASELINE) {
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
    let mut original = [0; FILE_REPLACEMENT_MAX_BYTES];
    let allowed = changes
        .iter()
        .flatten()
        .enumerate()
        .all(|(index, entry)| allowed(entry, index, batch.base_revision, &mut original));
    let reported = if allowed {
        approve_granted_file_changes(&batch.hash).is_some()
    } else {
        reject_granted_file_changes(&batch.hash)
    };
    clv::exit(usize::from(!reported));
}

fn allowed(entry: &FileChangeDiff<'_>, index: usize, base: u64, buffer: &mut [u8]) -> bool {
    if !entry.source.starts_with(b"/work/") || !entry.source.ends_with(b".txt") {
        return false;
    }
    let mut original_starts_with = |prefix: &[u8]| {
        read_granted_original(index, buffer).is_some_and(|(contents, original_base)| {
            original_base == base && contents.starts_with(prefix)
        })
    };
    match entry.change {
        FileChange::Create(bytes) => bytes.starts_with(b"approved "),
        FileChange::Replace(bytes) => {
            bytes.starts_with(b"approved ") && original_starts_with(b"draft ")
        }
        FileChange::Rename(name) => name.ends_with(b".txt") && original_starts_with(b"approved "),
        FileChange::Delete => original_starts_with(b"obsolete "),
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
