#![no_std]
#![no_main]

use clv::LaunchRequest;
use clv_abi::agent::{LAUNCH_REQUEST_MAX_BYTES, decode_rename_pair};
use clv_abi::{ABI_VERSION, GrantKind, RequestKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize, second: usize) -> ! {
    if clv::running_abi_version() != Some(ABI_VERSION) {
        clv::exit(3);
    }

    let mut buffer = [0; LAUNCH_REQUEST_MAX_BYTES];
    let staged = match clv::receive_request(&mut buffer) {
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRename,
            bytes: b"",
            ..
        }) => clv::agent::stage_granted_rename(file),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRename,
            bytes: name,
            ..
        }) => clv::agent::stage_rename(file, name),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRenamePair,
            bytes,
            ..
        }) if grant == GrantKind::RenamePair as usize => {
            decode_rename_pair(bytes).is_some_and(|[first_name, second_name]| {
                clv::agent::stage_rename(file, first_name)
                    && clv::agent::stage_rename(second, second_name)
            })
        }
        _ => false,
    };
    clv::exit(usize::from(!staged));
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
