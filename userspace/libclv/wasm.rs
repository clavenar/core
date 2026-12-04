use crate::{fs, net, send_reply};
use clavenar_kernel_portable::cpio;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::wasm::{
    Arguments, CommandArguments, DEFAULT_FUEL, Entry, MAX_ARGUMENTS, MAX_COMMAND_ARGUMENT_BYTES,
    MAX_COMMAND_ARGUMENTS, MAX_FUEL, MAX_STDIN_BYTES, MAX_STDOUT_BYTES, MAX_WASI_IMPORT_JSON_BYTES,
    Metered, PROBE_WASI_COMMAND_IMPORT, PROBE_WASI_IMPORTS_DIGEST, PROBE_WASI_IMPORTS_HASH,
    PROBE_WASM_INTERPRETER_LIMITS, PROBE_WASM_LIMITS, PROBE_WASM_MODULE_LIMITS, RESULT_BYTES,
};
pub use clv_abi::wasm::{WasiCommandImport, WasmInterpreterLimits, WasmLimits, WasmModuleLimits};
use clv_abi::{FileReadError, MESSAGE_MAX_BYTES, ReplyKind, RequestKind, SYS_PROBE};
use clv_wasm::{MAX_PREOPEN_FILES, WasiInputFile};
use core::fmt;

const _: () = assert!(MAX_ARGUMENTS <= clv_wasm::MAX_PARAMETERS);
const _: () = assert!(clv_abi::wasm::MAX_MODULE_BYTES == clv_wasm::MAX_MODULE_BYTES);
const _: () = assert!(MAX_COMMAND_ARGUMENTS == clv_wasm::MAX_COMMAND_ARGUMENTS);
const _: () = assert!(MAX_COMMAND_ARGUMENT_BYTES == clv_wasm::MAX_COMMAND_ARGUMENT_BYTES);
const _: () = assert!(DEFAULT_FUEL as usize == clv_wasm::DEFAULT_EXECUTION_STEPS);
const _: () = assert!(MAX_FUEL as usize == clv_wasm::MAX_EXECUTION_STEPS);
const _: () = assert!(MAX_STDOUT_BYTES == clv_wasm::MAX_STDOUT_BYTES);
const _: () = assert!(MAX_STDIN_BYTES == clv_wasm::MAX_STDIN_BYTES);
const _: () = assert!(WasmInterpreterLimits::CURRENT.instructions == clv_wasm::MAX_INSTRUCTIONS);
const _: () =
    assert!(WasmInterpreterLimits::CURRENT.memory_pages == clv_wasm::MAX_MEMORY_PAGES as usize);
const _: () =
    assert!(WasmInterpreterLimits::CURRENT.live_memory_bytes == clv_wasm::MAX_LIVE_MEMORY_BYTES);
const _: () = {
    let limits = WasmModuleLimits::CURRENT;
    assert!(limits.imports as usize == clv_wasm::MAX_IMPORTS);
    assert!(limits.functions as usize == clv_wasm::MAX_FUNCTIONS);
    assert!(limits.types as usize == clv_wasm::MAX_TYPES);
    assert!(limits.locals as usize == clv_wasm::MAX_LOCALS);
    assert!(limits.operands as usize == clv_wasm::MAX_OPERANDS);
    assert!(limits.control_blocks as usize == clv_wasm::MAX_NESTING);
    assert!(limits.call_frames as usize == clv_wasm::MAX_CALL_FRAMES);
};

/// Queries the limits of the running native release's packaged Wasm worker.
pub fn running_limits() -> Option<WasmLimits> {
    let (marker, module, stdin, fuel) = crate::ecall(SYS_PROBE, PROBE_WASM_LIMITS, 0, 0, 0, 0);
    WasmLimits::from_registers([marker, module, stdin, fuel])
}

/// Queries the instruction and memory limits of the packaged Wasm interpreter.
pub fn running_interpreter_limits() -> Option<WasmInterpreterLimits> {
    let (marker, instructions, pages, live_bytes) =
        crate::ecall(SYS_PROBE, PROBE_WASM_INTERPRETER_LIMITS, 0, 0, 0, 0);
    WasmInterpreterLimits::from_registers([marker, instructions, pages, live_bytes])
}

/// Queries the module structure and execution stack limits of the packaged Wasm worker.
pub fn running_module_limits() -> Option<WasmModuleLimits> {
    let (marker, module, execution, reserved) =
        crate::ecall(SYS_PROBE, PROBE_WASM_MODULE_LIMITS, 0, 0, 0, 0);
    WasmModuleLimits::from_registers([marker, module, execution, reserved])
}

/// Queries a zero-based WASI command import name from the packaged worker's inventory.
pub fn running_command_import(index: usize) -> Option<WasiCommandImport> {
    let (marker, first, second, third) =
        crate::ecall(SYS_PROBE, PROBE_WASI_COMMAND_IMPORT, index, 0, 0, 0);
    WasiCommandImport::from_registers([marker, first, second, third])
}

/// Hashes a serialized WASI import list with the running native kernel.
pub fn hash_wasi_import_list(bytes: &[u8]) -> Option<[u8; SHA256_BYTES]> {
    let mut digest = [0; SHA256_BYTES];
    probe_import_digest(
        bytes,
        PROBE_WASI_IMPORTS_HASH,
        digest.as_mut_ptr().expose_provenance(),
    )
    .then_some(digest)
}

#[derive(Clone, Copy)]
struct Evaluation<'a> {
    fuel: usize,
    capture_stdout: bool,
    expected_sha256: Option<[u8; SHA256_BYTES]>,
    stdin_path: Option<&'a [u8]>,
    stdin_sha256: Option<[u8; SHA256_BYTES]>,
    imports_sha256: Option<[u8; SHA256_BYTES]>,
    inspect_imports: bool,
    command_arguments: Option<CommandArguments<'a>>,
    preopened_files: bool,
}

const DEFAULT: Evaluation<'static> = Evaluation {
    fuel: DEFAULT_FUEL as usize,
    capture_stdout: false,
    expected_sha256: None,
    stdin_path: None,
    stdin_sha256: None,
    imports_sha256: None,
    inspect_imports: false,
    command_arguments: None,
    preopened_files: false,
};

/// Evaluates a WebAssembly launch request and queues its typed reply.
pub fn reply_to_request(
    kind: RequestKind,
    bytes: &[u8],
    directory: Option<usize>,
) -> Option<usize> {
    match kind {
        RequestKind::Wasm => Some(reply_value(bytes, &[], DEFAULT, None)),
        RequestKind::WasmFile => Some(reply_from_file(directory, bytes, &[], DEFAULT)),
        RequestKind::WasmWithArgs | RequestKind::WasmFileWithArgs => {
            let Some((arguments, input)) = Arguments::decode(bytes) else {
                send_reply(ReplyKind::WasmRejected, &[]);
                return Some(1);
            };
            if kind == RequestKind::WasmFileWithArgs {
                Some(reply_from_file(
                    directory,
                    input,
                    arguments.values(),
                    DEFAULT,
                ))
            } else {
                Some(reply_value(input, arguments.values(), DEFAULT, None))
            }
        }
        RequestKind::WasmMetered | RequestKind::WasmFileMetered => {
            let Some((metered, input)) = Metered::decode(bytes) else {
                send_reply(ReplyKind::WasmRejected, &[]);
                return Some(1);
            };
            let (arguments, command_arguments): (&[i32], _) = match &metered.entry {
                Entry::Function(arguments) => (arguments.values(), None),
                Entry::Command(arguments) | Entry::CommandFiles(arguments) => {
                    (&[], Some(*arguments))
                }
            };
            let evaluation = Evaluation {
                fuel: usize::from(metered.fuel),
                capture_stdout: metered.capture_stdout,
                expected_sha256: metered.expected_sha256,
                stdin_path: metered.stdin_path,
                stdin_sha256: metered.stdin_sha256,
                imports_sha256: metered.imports_sha256,
                inspect_imports: metered.inspect_imports,
                command_arguments,
                preopened_files: matches!(metered.entry, Entry::CommandFiles(_)),
            };
            if kind == RequestKind::WasmFileMetered {
                Some(reply_from_file(directory, input, arguments, evaluation))
            } else if evaluation.expected_sha256.is_some() || evaluation.stdin_path.is_some() {
                send_reply(ReplyKind::WasmRejected, &[]);
                Some(1)
            } else {
                Some(reply_value(input, arguments, evaluation, None))
            }
        }
        _ => None,
    }
}

fn reply_value(
    module: &[u8],
    arguments: &[i32],
    evaluation: Evaluation<'_>,
    stdin: Option<&[u8]>,
) -> usize {
    let mut reply = [0; MESSAGE_MAX_BYTES];
    let result = clv_wasm::Fuel::new(evaluation.fuel).and_then(|mut fuel| {
        let bindings = clv_wasm::WasiBindings {
            stdin: stdin.is_some() && !evaluation.preopened_files,
            stdout: evaluation.capture_stdout,
        };
        let parsed = if evaluation.command_arguments.is_some() {
            clv_wasm::Module::parse_wasi_command(module, bindings)
        } else {
            clv_wasm::Module::parse_with_wasi(module, bindings)
        }?;
        if evaluation.inspect_imports {
            return if import_digest_probe(
                &parsed,
                PROBE_WASI_IMPORTS_HASH,
                reply.as_mut_ptr().expose_provenance(),
            ) {
                Ok((ReplyKind::WasiImportDigest, SHA256_BYTES, false))
            } else {
                Err(clv_wasm::Error::InvalidArgument)
            };
        }
        if let Some(expected) = &evaluation.imports_sha256
            && !import_digest_probe(
                &parsed,
                PROBE_WASI_IMPORTS_DIGEST,
                expected.as_ptr().expose_provenance(),
            )
        {
            return Err(clv_wasm::Error::InvalidArgument);
        }
        let native_riscv = cfg!(all(target_arch = "riscv64", target_os = "none"));
        let needs_float = parsed.requires_float_arithmetic();
        let features = if needs_float || native_riscv {
            crate::running_cpu_features().unwrap_or_default()
        } else {
            clv_abi::NativeCpuFeatures::default()
        };
        if needs_float
            && !features.contains(clv_abi::NativeCpuFeatures::RV64_FD)
            && !features.contains(clv_abi::NativeCpuFeatures::AMD64_SSE2)
        {
            return Err(clv_wasm::Error::UnsupportedModule);
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        let parsed = {
            let mut parsed = parsed;
            if features.contains(clv_abi::NativeCpuFeatures::RV64_V) {
                // SAFETY: The running kernel advertised that it enables and preserves V.
                unsafe { parsed.enable_riscv_vector() };
            }
            parsed
        };
        let (header, payload) = reply.split_at_mut(RESULT_BYTES);
        let stdout = evaluation.capture_stdout.then_some(payload);
        let (kind, status, written, failed) = if let Some(arguments) = evaluation.command_arguments
        {
            let (status, written) = if evaluation.preopened_files {
                let members = cpio::regular_members::<MAX_PREOPEN_FILES>(
                    stdin.ok_or(clv_wasm::Error::InvalidArgument)?,
                )
                .ok_or(clv_wasm::Error::InvalidArgument)?;
                let count = members.iter().flatten().count();
                let files = members.map(|entry| match entry {
                    Some(entry) => WasiInputFile {
                        name: entry.name,
                        bytes: entry.contents,
                    },
                    None => WasiInputFile {
                        name: b"",
                        bytes: b"",
                    },
                });
                parsed.run_wasi_command_with_files(
                    arguments.values(),
                    &mut fuel,
                    None,
                    stdout,
                    &files[..count],
                )?
            } else {
                parsed.run_wasi_command_with_args(arguments.values(), &mut fuel, stdin, stdout)?
            };
            (
                ReplyKind::WasiExited,
                status.to_le_bytes(),
                written,
                status != 0,
            )
        } else {
            let (value, written) = parsed.run_i32_with_wasi(arguments, &mut fuel, stdin, stdout)?;
            let kind = if evaluation.capture_stdout {
                ReplyKind::WasmOutput
            } else {
                ReplyKind::WasmValue
            };
            (kind, value.to_le_bytes(), written, false)
        };
        header.copy_from_slice(&status);
        Ok((kind, RESULT_BYTES + written, failed))
    });
    match result {
        Ok((kind, length, failed)) => {
            let sent = send_reply(kind, &reply[..length]);
            net::erase_secret(&mut reply);
            usize::from(!sent || failed)
        }
        Err(error) => {
            let kind = match error {
                clv_wasm::Error::Trap => ReplyKind::WasmTrapped,
                clv_wasm::Error::FuelExhausted => ReplyKind::WasmFuelExhausted,
                _ => ReplyKind::WasmRejected,
            };
            send_reply(kind, &[]);
            1
        }
    }
}

struct ImportList<'a> {
    bytes: &'a mut [u8],
    length: usize,
}

impl fmt::Write for ImportList<'_> {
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

fn import_digest_probe(
    module: &clv_wasm::Module<'_>,
    selector: usize,
    digest_address: usize,
) -> bool {
    let mut buffer = [0; MAX_WASI_IMPORT_JSON_BYTES];
    let mut list = ImportList {
        bytes: &mut buffer,
        length: 0,
    };
    if module.write_wasi_imports(&mut list).is_err() {
        return false;
    }
    probe_import_digest(&list.bytes[..list.length], selector, digest_address)
}

fn probe_import_digest(bytes: &[u8], selector: usize, digest_address: usize) -> bool {
    let (marker, completed, _, _) = crate::ecall(
        SYS_PROBE,
        selector,
        bytes.as_ptr().expose_provenance(),
        bytes.len(),
        digest_address,
        0,
    );
    marker == selector && completed == 1
}

fn reply_from_file(
    directory: Option<usize>,
    path: &[u8],
    arguments: &[i32],
    evaluation: Evaluation<'_>,
) -> usize {
    // An extra byte keeps a longer file from being evaluated as a truncated module.
    let mut buffer = [0; clv_wasm::MAX_MODULE_BYTES + 1];
    let module = read_granted_file(
        directory,
        path,
        &mut buffer,
        evaluation.expected_sha256.as_ref(),
        fs::read_verified,
    );
    let status = match module {
        Ok(module) => reply_with_input(directory, module, arguments, evaluation),
        Err(error) => {
            let reply = if error == FileReadError::DigestMismatch {
                ReplyKind::WasmDigestMismatch
            } else {
                ReplyKind::ReadFailed
            };
            send_reply(reply, &[]);
            1
        }
    };
    net::erase_secret(&mut buffer);
    status
}

fn reply_with_input(
    directory: Option<usize>,
    module: &[u8],
    arguments: &[i32],
    evaluation: Evaluation<'_>,
) -> usize {
    let Some(path) = evaluation.stdin_path else {
        return reply_value(module, arguments, evaluation, None);
    };
    let mut buffer = [0; MAX_STDIN_BYTES + 1];
    let input = read_granted_file(
        directory,
        path,
        &mut buffer,
        evaluation.stdin_sha256.as_ref(),
        fs::read_verified_wasi_stdin,
    );
    let status = match input {
        Ok(bytes) if bytes.len() <= MAX_STDIN_BYTES => {
            reply_value(module, arguments, evaluation, Some(bytes))
        }
        _ => {
            send_reply(ReplyKind::WasmInputFailed, &[]);
            1
        }
    };
    net::erase_secret(&mut buffer);
    status
}

fn read_granted_file<'a>(
    directory: Option<usize>,
    path: &[u8],
    buffer: &'a mut [u8],
    digest: Option<&[u8; SHA256_BYTES]>,
    verify: impl FnOnce(usize, &'a mut [u8], &[u8; SHA256_BYTES]) -> Result<&'a [u8], FileReadError>,
) -> Result<&'a [u8], FileReadError> {
    let handle = directory
        .and_then(|directory| fs::open_at(directory, path))
        .ok_or(FileReadError::Unavailable)?;
    let result = match digest {
        Some(expected) => verify(handle, buffer, expected),
        None => fs::read_with_options(handle, buffer, false),
    };
    fs::close(handle);
    result
}
