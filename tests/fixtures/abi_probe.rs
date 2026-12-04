#![no_std]
#![no_main]

use clv::goal::{EgressPolicy, running_create_support};
use clv::wasm::{
    WasmInterpreterLimits, WasmLimits, WasmModuleLimits, hash_wasi_import_list,
    running_command_import, running_interpreter_limits, running_limits, running_module_limits,
};
use clv_abi::{ABI_COMPATIBILITY_BASELINE, AbiVersion, wasm::MAX_WASI_COMMAND_IMPORTS};
use core::fmt::{self, Write};
use core::panic::PanicInfo;

struct Line {
    bytes: [u8; 96],
    length: usize,
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.length + text.len();
        self.bytes
            .get_mut(self.length..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.length = end;
        Ok(())
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "C" fn _start() -> ! {
    if clv::running_abi_version() != Some(clv_abi::ABI_VERSION) {
        clv::exit(1);
    }
    if clv::running_cpu_features().is_none() {
        clv::exit(5);
    }
    let Some(launch) = running_limits() else {
        clv::exit(6);
    };
    if launch != WasmLimits::CURRENT {
        clv::exit(6);
    }
    let Some(interpreter) = running_interpreter_limits() else {
        clv::exit(8);
    };
    if interpreter != WasmInterpreterLimits::CURRENT {
        clv::exit(8);
    }
    let Some(module) = running_module_limits() else {
        clv::exit(10);
    };
    if module != WasmModuleLimits::CURRENT {
        clv::exit(10);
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
    let mut line = Line {
        bytes: [0; 96],
        length: 0,
    };
    if writeln!(
        line,
        "wasm interpreter limits {} {} {}",
        interpreter.instructions, interpreter.memory_pages, interpreter.live_memory_bytes
    )
    .is_err()
    {
        clv::exit(9);
    }
    clv::print(&line.bytes[..line.length]);
    line.length = 0;
    if writeln!(
        line,
        "wasm module limits {} {} {} {} {} {} {}",
        module.imports,
        module.functions,
        module.types,
        module.locals,
        module.operands,
        module.control_blocks,
        module.call_frames,
    )
    .is_err()
    {
        clv::exit(11);
    }
    clv::print(&line.bytes[..line.length]);
    line.length = 0;
    if writeln!(
        line,
        "wasm launch limits {} {} {} {}",
        launch.module_bytes, launch.stdin_bytes, launch.default_fuel, launch.max_fuel
    )
    .is_err()
    {
        clv::exit(12);
    }
    clv::print(&line.bytes[..line.length]);
    line.length = 0;
    let [_, layouts, egress, maximum_bytes] = support.registers();
    if writeln!(
        line,
        "goal create support {layouts} {egress} {maximum_bytes}"
    )
    .is_err()
    {
        clv::exit(13);
    }
    clv::print(&line.bytes[..line.length]);
    let mut expected = clv_wasm::WASI_COMMAND_IMPORTS.iter().peekable();
    for index in 0..MAX_WASI_COMMAND_IMPORTS {
        let Some(import) = running_command_import(index) else {
            break;
        };
        let _ = expected.next_if(|name| import.as_bytes() == name.as_bytes());
        let name = core::str::from_utf8(import.as_bytes()).unwrap();
        line.length = 0;
        if writeln!(line, "wasi command import {index} {name}").is_err() {
            clv::exit(14);
        }
        clv::print(&line.bytes[..line.length]);
    }
    if expected.peek().is_some()
        || running_command_import(MAX_WASI_COMMAND_IMPORTS).is_some()
        || running_command_import(usize::MAX).is_some()
    {
        clv::exit(14);
    }
    let Some(digest) =
        hash_wasi_import_list(b"[\"fd_read\",\"fd_write\",\"proc_exit\",\"proc_exit\"]\n")
    else {
        clv::exit(15);
    };
    line.length = 0;
    line.write_str("wasi import digest probe ").unwrap();
    for byte in digest {
        write!(line, "{byte:02x}").unwrap();
    }
    line.write_char('\n').unwrap();
    clv::print(&line.bytes[..line.length]);
    clv::exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    clv::exit(2)
}
