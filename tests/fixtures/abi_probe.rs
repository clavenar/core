#![no_std]
#![no_main]

use clv::goal::{EgressPolicy, running_create_support};
use clv::wasm::{WasmInterpreterLimits, WasmLimits, running_interpreter_limits, running_limits};
use clv_abi::{ABI_COMPATIBILITY_BASELINE, AbiVersion};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "C" fn _start() -> ! {
    if clv::running_abi_version() != Some(clv_abi::ABI_VERSION) {
        clv::exit(1);
    }
    if clv::running_cpu_features().is_none() {
        clv::exit(5);
    }
    if running_limits() != Some(WasmLimits::CURRENT) {
        clv::exit(6);
    }
    if running_interpreter_limits() != Some(WasmInterpreterLimits::CURRENT) {
        clv::exit(8);
    }
    if !clv_abi::compatible_abi_versions().all(clv::supports_abi_version)
        || clv::supports_abi_version(AbiVersion {
            patch: ABI_COMPATIBILITY_BASELINE.patch - 1,
            ..ABI_COMPATIBILITY_BASELINE
        })
    {
        clv::exit(7);
    }
    let Some(support) = running_create_support() else {
        clv::exit(3);
    };
    if support.maximum_bytes != 280
        || !(1..=11).all(|version| support.supports_version(version))
        || support.supports_version(0)
        || support.supports_version(12)
        || ![
            EgressPolicy::Scoped,
            EgressPolicy::GuestOnly,
            EgressPolicy::Offline,
        ]
        .into_iter()
        .all(|policy| support.supports_egress(policy))
    {
        clv::exit(4);
    }
    clv::print(clv_abi::COMPATIBLE_ABI_VERSIONS.as_bytes());
    clv::exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(2)
}
