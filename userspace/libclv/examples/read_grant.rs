#![no_std]
#![no_main]

use clv::LaunchRequest;
use clv_abi::{ABI_VERSION, GrantKind, MESSAGE_MAX_BYTES, ReplyKind, RequestKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, handle: usize, grant: usize) -> ! {
    if clv::running_abi_version() != Some(ABI_VERSION) {
        clv::exit(3);
    }

    let file = match grant {
        kind if kind == GrantKind::File as usize => handle,
        kind if kind == GrantKind::Directory as usize => {
            let Some(file) = open_requested_file(handle) else {
                read_failed();
            };
            file
        }
        _ => clv::exit(2),
    };
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let Some(bytes) = clv::fs::read(file, &mut buffer) else {
        read_failed();
    };
    clv::exit(usize::from(!clv::send_reply(ReplyKind::FileData, bytes)));
}

fn open_requested_file(directory: usize) -> Option<usize> {
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let LaunchRequest::Received {
        kind: RequestKind::ReadFile,
        bytes: path,
        ..
    } = clv::receive_request(&mut buffer)?
    else {
        return None;
    };
    clv::fs::open_at(directory, path)
}

fn read_failed() -> ! {
    clv::send_reply(ReplyKind::ReadFailed, &[]);
    clv::exit(1);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
