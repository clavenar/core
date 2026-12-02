#![no_std]
#![no_main]

use clv::goal::{EgressPolicy, running_create_support};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "C" fn _start() -> ! {
    let Some(support) = running_create_support() else {
        clv::exit(1);
    };
    if support.maximum_bytes < 280
        || ![7, 11]
            .into_iter()
            .all(|version| support.supports_version(version))
        || ![
            EgressPolicy::Scoped,
            EgressPolicy::GuestOnly,
            EgressPolicy::Offline,
        ]
        .into_iter()
        .all(|policy| support.supports_egress(policy))
    {
        clv::exit(2);
    }
    clv::exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(2)
}
