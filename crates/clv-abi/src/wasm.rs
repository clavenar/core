use crate::agent::SHA256_BYTES;
use crate::{CompletionKind, MESSAGE_MAX_BYTES, PATH_MAX_BYTES, ReplyKind};

pub const MAX_ARGUMENTS: usize = 4;
pub const MAX_COMMAND_ARGUMENTS: usize = 4;
pub const MAX_COMMAND_ARGUMENT_BYTES: usize = 64;
pub const MAX_MODULE_BYTES: usize = 16_384;
pub const MIN_REQUEST_BYTES: usize = 2 + size_of::<i32>();
pub const MAX_REQUEST_BYTES: usize = 1 + MAX_ARGUMENTS * size_of::<i32>() + MESSAGE_MAX_BYTES;
pub const DEFAULT_FUEL: u16 = 1_024;
pub const MAX_FUEL: u16 = 16_383;
pub const MIN_METERED_BYTES: usize = 2 + 1 + 1;
pub const MAX_METERED_BYTES: usize =
    6 + 3 * SHA256_BYTES + 1 + PATH_MAX_BYTES + 1 + MAX_COMMAND_ARGUMENT_BYTES + MESSAGE_MAX_BYTES;
pub const RESULT_BYTES: usize = size_of::<i32>();
pub const MAX_STDOUT_BYTES: usize = MESSAGE_MAX_BYTES - RESULT_BYTES;
pub const MAX_STDIN_BYTES: usize = 8_192;
/// Request and result marker for the native Wasm limits query.
pub const PROBE_WASM_LIMITS: usize = 0x434c_5657;
/// Request and result marker for the native Wasm interpreter limits query.
pub const PROBE_WASM_INTERPRETER_LIMITS: usize = 0x434c_564d;
/// Request and result marker for the native Wasm module structure limits query.
pub const PROBE_WASM_MODULE_LIMITS: usize = 0x434c_5654;
/// Request and result marker for a name in the packaged WASI command inventory.
pub const PROBE_WASI_COMMAND_IMPORT: usize = 0x434c_5649;
/// Compares a bounded canonical WASI import list with an approved SHA-256.
pub const PROBE_WASI_IMPORTS_DIGEST: usize = 0x434c_5644;
/// Writes the hash of a canonical WASI import list to a user buffer.
pub const PROBE_WASI_IMPORTS_HASH: usize = 0x434c_5648;
pub const MAX_WASI_COMMAND_IMPORTS: usize = 64;
pub const WASI_COMMAND_IMPORT_NAME_BYTES: usize = 24;
pub const MAX_WASI_IMPORT_JSON_BYTES: usize =
    3 + WasmModuleLimits::CURRENT.imports as usize * (WASI_COMMAND_IMPORT_NAME_BYTES + 3);
const CAPTURE_STDOUT: u16 = 1 << 15;
const PIN_MODULE: u16 = 1 << 14;
const BIND_STDIN: u16 = 1 << 13;
const PIN_STDIN: u16 = 1 << 12;
const COMMAND_ENTRY: u16 = 1 << 11;
const METERED_FLAGS: u16 = CAPTURE_STDOUT | PIN_MODULE | BIND_STDIN | PIN_STDIN | COMMAND_ENTRY;
const PACKED_FUEL_MASK: u16 = !METERED_FLAGS;
// The original encoding rejects a stdin pin without a stdin path.
const EXTENDED_METERED_HEADER: u16 = PIN_STDIN;
// The low bits are flags only in the extended header.
const PIN_IMPORTS: u16 = 1;
const INSPECT_IMPORTS: u16 = 2;
const PREOPEN_FILES: u16 = 4;
const EXTENDED_OPTIONS: u16 = PIN_IMPORTS | INSPECT_IMPORTS | PREOPEN_FILES;
const AUDIT_COMMAND: u8 = 0x80;
pub const GOAL_AUDIT_WASM: usize = 6;
pub const WASM_AUDIT_WITH_STDIN: usize = 1;
pub const WASM_AUDIT_WITH_IMPORTS: usize = 2;
/// Classifies a SHA-256 verified read as the launch's sealed WASI input.
pub const READ_VERIFY_WASI_STDIN: usize = 1 << 2;

/// One name recognized by the packaged WASI Preview 1 command parser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WasiCommandImport {
    bytes: [u8; WASI_COMMAND_IMPORT_NAME_BYTES],
    length: usize,
}

impl WasiCommandImport {
    pub fn from_registers([marker, first, second, third]: [usize; 4]) -> Option<Self> {
        if marker != PROBE_WASI_COMMAND_IMPORT {
            return None;
        }
        let mut bytes = [0; WASI_COMMAND_IMPORT_NAME_BYTES];
        for (chunk, word) in bytes
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip([first, second, third])
        {
            *chunk = (word as u64).to_le_bytes();
        }
        let length = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        if !bytes[0].is_ascii_lowercase()
            || !bytes[..length]
                .iter()
                .all(|&byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
            || bytes[length..].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        Some(Self { bytes, length })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// Module structure and execution stack limits of the packaged Wasm worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WasmModuleLimits {
    pub imports: u8,
    pub functions: u8,
    pub types: u8,
    pub locals: u8,
    pub operands: u8,
    pub control_blocks: u8,
    pub call_frames: u8,
}

impl WasmModuleLimits {
    pub const CURRENT: Self = Self {
        imports: 20,
        functions: 32,
        types: 16,
        locals: 24,
        operands: 12,
        control_blocks: 16,
        call_frames: 4,
    };

    pub const fn registers(self) -> [usize; 4] {
        [
            PROBE_WASM_MODULE_LIMITS,
            u32::from_le_bytes([self.imports, self.functions, self.types, self.locals]) as usize,
            u32::from_le_bytes([self.operands, self.control_blocks, self.call_frames, 0]) as usize,
            0,
        ]
    }

    pub fn from_registers([marker, module, execution, reserved]: [usize; 4]) -> Option<Self> {
        if marker != PROBE_WASM_MODULE_LIMITS || reserved != 0 {
            return None;
        }
        let [imports, functions, types, locals] = u32::try_from(module).ok()?.to_le_bytes();
        let [operands, control_blocks, call_frames, pad] =
            u32::try_from(execution).ok()?.to_le_bytes();
        if pad != 0 || functions == 0 || types == 0 || imports > functions || call_frames == 0 {
            return None;
        }
        Some(Self {
            imports,
            functions,
            types,
            locals,
            operands,
            control_blocks,
            call_frames,
        })
    }
}

/// Module, input and fuel limits of the native release's packaged Wasm worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WasmLimits {
    pub module_bytes: usize,
    pub stdin_bytes: usize,
    pub default_fuel: u16,
    pub max_fuel: u16,
}

impl WasmLimits {
    pub const CURRENT: Self = Self {
        module_bytes: MAX_MODULE_BYTES,
        stdin_bytes: MAX_STDIN_BYTES,
        default_fuel: DEFAULT_FUEL,
        max_fuel: MAX_FUEL,
    };

    pub const fn registers(self) -> [usize; 4] {
        let fuel = (self.max_fuel as usize) << 16 | self.default_fuel as usize;
        [PROBE_WASM_LIMITS, self.module_bytes, self.stdin_bytes, fuel]
    }

    pub fn from_registers([marker, module_bytes, stdin_bytes, fuel]: [usize; 4]) -> Option<Self> {
        let fuel = u32::try_from(fuel).ok()?;
        let default_fuel = fuel as u16;
        let max_fuel = (fuel >> 16) as u16;
        if marker != PROBE_WASM_LIMITS
            || module_bytes == 0
            || default_fuel == 0
            || max_fuel < default_fuel
        {
            return None;
        }
        Some(Self {
            module_bytes,
            stdin_bytes,
            default_fuel,
            max_fuel,
        })
    }
}

/// Decoding and linear memory limits of the packaged Wasm interpreter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WasmInterpreterLimits {
    pub instructions: usize,
    pub memory_pages: usize,
    pub live_memory_bytes: usize,
}

impl WasmInterpreterLimits {
    pub const CURRENT: Self = Self {
        instructions: 1_024,
        memory_pages: 32,
        live_memory_bytes: 8_192,
    };

    pub const fn registers(self) -> [usize; 4] {
        [
            PROBE_WASM_INTERPRETER_LIMITS,
            self.instructions,
            self.memory_pages,
            self.live_memory_bytes,
        ]
    }

    pub fn from_registers(
        [marker, instructions, memory_pages, live_memory_bytes]: [usize; 4],
    ) -> Option<Self> {
        if marker != PROBE_WASM_INTERPRETER_LIMITS
            || instructions == 0
            || live_memory_bytes == 0
            || live_memory_bytes > memory_pages.checked_mul(65_536)?
        {
            return None;
        }
        Some(Self {
            instructions,
            memory_pages,
            live_memory_bytes,
        })
    }
}

pub const LAUNCH_AUDIT_WORDS: usize = 12;
pub const LAUNCH_AUDIT_WITH_STDIN_WORDS: usize = LAUNCH_AUDIT_WORDS + 5;
pub type EncodedLaunchAudit = [[u8; 8]; LAUNCH_AUDIT_WORDS];
pub type EncodedLaunchAuditWithStdin = [[u8; 8]; LAUNCH_AUDIT_WITH_STDIN_WORDS];
pub type EncodedLaunchAuditWithImports = [[u8; 8]; LAUNCH_AUDIT_WITH_STDIN_WORDS + 5];
const MODULE_DIGEST: core::ops::Range<usize> = 3..7;
const VERIFIED_BYTES: usize = 7;
const RESULT_DIGEST: core::ops::Range<usize> = 8..12;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ModuleSource {
    Inline = 1,
    File = 2,
}

#[derive(Clone, Copy)]
pub struct EvaluationReply {
    pub kind: Option<ReplyKind>,
    pub bytes: u8,
    pub queued: bool,
    pub collected: bool,
}

impl EvaluationReply {
    const QUEUED: u8 = 0x80;
    const PROTECTED: u8 = 0x7f;
    const COLLECTED: u8 = 0x80;

    pub fn new(kind: ReplyKind, bytes: usize, queued: bool) -> Option<Self> {
        let valid = match kind {
            ReplyKind::WasmValue => bytes == RESULT_BYTES,
            ReplyKind::WasiImportDigest => bytes == SHA256_BYTES,
            ReplyKind::WasmOutput | ReplyKind::WasiExited => {
                (RESULT_BYTES..=MESSAGE_MAX_BYTES).contains(&bytes)
            }
            ReplyKind::ReadFailed
            | ReplyKind::WasmRejected
            | ReplyKind::WasmTrapped
            | ReplyKind::WasmFuelExhausted
            | ReplyKind::WasmDigestMismatch
            | ReplyKind::WasmInputFailed => bytes == 0,
            _ => false,
        };
        valid.then_some(Self {
            kind: Some(kind),
            bytes: bytes as u8,
            queued,
            collected: false,
        })
    }

    pub fn redacted(self) -> Self {
        Self {
            kind: None,
            bytes: 0,
            ..self
        }
    }

    fn encode(self) -> [u8; 2] {
        [
            self.kind.map_or(Self::PROTECTED, |kind| kind as u8)
                | if self.collected { Self::COLLECTED } else { 0 },
            self.bytes | if self.queued { Self::QUEUED } else { 0 },
        ]
    }

    fn decode(tag: u8, data: u8) -> Option<Self> {
        let kind = tag & !Self::COLLECTED;
        let bytes = data & !Self::QUEUED;
        let queued = data & Self::QUEUED != 0;
        let mut reply = if kind == Self::PROTECTED {
            if bytes != 0 {
                return None;
            }
            Self {
                kind: None,
                bytes: 0,
                queued,
                collected: false,
            }
        } else {
            Self::new(
                ReplyKind::from_raw(usize::from(kind))?,
                usize::from(bytes),
                queued,
            )?
        };
        reply.collected = tag & Self::COLLECTED != 0;
        (!reply.collected || reply.queued).then_some(reply)
    }
}

pub struct LaunchAudit {
    pub agent: usize,
    pub child: usize,
    pub source: ModuleSource,
    pub arguments: u8,
    pub fuel: u16,
    pub capture_stdout: bool,
    pub module_sha256: Option<[u8; SHA256_BYTES]>,
    pub reply: Option<EvaluationReply>,
    pub completion: Option<CompletionKind>,
    pub verified_module_bytes: Option<u16>,
    pub result_sha256: Option<[u8; SHA256_BYTES]>,
    pub command: bool,
}

impl LaunchAudit {
    pub fn encode(self) -> EncodedLaunchAudit {
        let mut row = EncodedLaunchAudit::default();
        let [agent, child, options, ..] = &mut row;
        *agent = (self.agent as u64).to_le_bytes();
        *child = (self.child as u64).to_le_bytes();
        let [low, high] = self.fuel.to_le_bytes();
        let [reply, delivery] = self.reply.map_or([0, 0], EvaluationReply::encode);
        *options = [
            self.source as u8,
            self.arguments,
            low,
            high,
            u8::from(self.capture_stdout)
                | self.completion.map_or(0, |kind| (kind as u8 + 1) << 1)
                | if self.command { AUDIT_COMMAND } else { 0 },
            u8::from(self.module_sha256.is_some()) | (u8::from(self.result_sha256.is_some()) << 1),
            reply,
            delivery,
        ];
        for (sha256, words) in [
            (self.module_sha256, MODULE_DIGEST),
            (self.result_sha256, RESULT_DIGEST),
        ] {
            if let Some(sha256) = sha256 {
                row[words].as_flattened_mut().copy_from_slice(&sha256);
            }
        }
        row[VERIFIED_BYTES] = self
            .verified_module_bytes
            .map_or(0, |bytes| u64::from(bytes) + 1)
            .to_le_bytes();
        row
    }

    pub fn decode(row: &EncodedLaunchAudit) -> Option<Self> {
        let [agent, child, options, ..] = row;
        let [
            source,
            arguments,
            low,
            high,
            stdout,
            hashed,
            reply,
            delivery,
        ] = *options;
        let source = match source {
            1 => ModuleSource::Inline,
            2 => ModuleSource::File,
            _ => return None,
        };
        let fuel = u16::from_le_bytes([low, high]);
        let agent = usize::try_from(u64::from_le_bytes(*agent)).ok()?;
        let child = usize::try_from(u64::from_le_bytes(*child)).ok()?;
        let command = stdout & AUDIT_COMMAND != 0;
        let argument_limit = if command {
            MAX_COMMAND_ARGUMENTS
        } else {
            MAX_ARGUMENTS
        };
        if agent == 0 || child == 0 || usize::from(arguments) > argument_limit || fuel > MAX_FUEL {
            return None;
        }
        if hashed & !3 != 0 {
            return None;
        }
        let module_sha256 = decode_audit_digest(&row[MODULE_DIGEST], hashed & 1 != 0)?;
        let result_sha256 = decode_audit_digest(&row[RESULT_DIGEST], hashed & 2 != 0)?;
        let reply = if reply == 0 && delivery == 0 {
            None
        } else {
            Some(EvaluationReply::decode(reply, delivery)?)
        };
        if result_sha256.is_some()
            && !reply.is_some_and(|reply| {
                reply.queued
                    && matches!(
                        reply.kind,
                        Some(
                            ReplyKind::WasmValue
                                | ReplyKind::WasmOutput
                                | ReplyKind::WasiExited
                                | ReplyKind::WasiImportDigest
                        )
                    )
            })
        {
            return None;
        }
        let completion = match (stdout & !AUDIT_COMMAND) >> 1 {
            0 => None,
            kind => Some(CompletionKind::from_raw(usize::from(kind - 1))?),
        };
        let verified_module_bytes = match u64::from_le_bytes(row[VERIFIED_BYTES]) {
            0 => None,
            count if source == ModuleSource::File => Some(u16::try_from(count - 1).ok()?),
            _ => return None,
        };
        Some(Self {
            agent,
            child,
            source,
            arguments,
            fuel,
            capture_stdout: stdout & 1 != 0,
            module_sha256,
            reply,
            completion,
            verified_module_bytes,
            result_sha256,
            command,
        })
    }
}

pub struct LaunchAuditWithStdin {
    pub launch: LaunchAudit,
    pub stdin: Option<StdinAudit>,
}

pub struct StdinAudit {
    pub expected_sha256: Option<[u8; SHA256_BYTES]>,
    pub verified_bytes: Option<u16>,
    pub preopened_files: bool,
}

impl LaunchAuditWithStdin {
    pub fn encode(self) -> EncodedLaunchAuditWithStdin {
        let mut row = EncodedLaunchAuditWithStdin::default();
        let (launch, stdin) = row.split_at_mut(LAUNCH_AUDIT_WORDS);
        launch.copy_from_slice(&self.launch.encode());
        if let Some(stdin_info) = self.stdin {
            let count = stdin_info
                .verified_bytes
                .map_or(0, |bytes| u64::from(bytes) + 1);
            stdin[0] = ((count << 8) | 1).to_le_bytes();
            if stdin_info.preopened_files {
                stdin[0][0] |= 4;
            }
            if let Some(digest) = stdin_info.expected_sha256 {
                stdin[0][0] |= 2;
                stdin[1..].as_flattened_mut().copy_from_slice(&digest);
            }
        }
        row
    }

    pub fn decode(row: &EncodedLaunchAuditWithStdin) -> Option<Self> {
        let (launch, stdin) = row.split_first_chunk::<LAUNCH_AUDIT_WORDS>()?;
        let launch = LaunchAudit::decode(launch)?;
        let flags_and_count = u64::from_le_bytes(stdin[0]);
        let count = flags_and_count >> 8;
        if count > MAX_STDIN_BYTES as u64 + 1 {
            return None;
        }
        let stdin = match flags_and_count & 0xff {
            0 if count == 0 && stdin[1..].iter().all(|word| *word == [0; 8]) => None,
            flags @ (1 | 3 | 5 | 7)
                if launch.source == ModuleSource::File && (flags & 4 == 0 || launch.command) =>
            {
                Some(StdinAudit {
                    expected_sha256: decode_audit_digest(&stdin[1..], flags & 2 != 0)?,
                    verified_bytes: count.checked_sub(1).map(|bytes| bytes as u16),
                    preopened_files: flags & 4 != 0,
                })
            }
            _ => return None,
        };
        Some(Self { launch, stdin })
    }
}

pub struct LaunchAuditWithImports {
    pub execution: LaunchAuditWithStdin,
    pub imports: Option<ImportAudit>,
}

pub struct ImportAudit {
    pub expected_sha256: [u8; SHA256_BYTES],
    pub matched: Option<bool>,
}

impl LaunchAuditWithImports {
    pub fn encode(self) -> EncodedLaunchAuditWithImports {
        let mut row = EncodedLaunchAuditWithImports::default();
        let (execution, imports) = row.split_at_mut(LAUNCH_AUDIT_WITH_STDIN_WORDS);
        execution.copy_from_slice(&self.execution.encode());
        if let Some(approval) = self.imports {
            imports[0][0] = match approval.matched {
                None => 1,
                Some(false) => 2,
                Some(true) => 3,
            };
            imports[1..]
                .as_flattened_mut()
                .copy_from_slice(&approval.expected_sha256);
        }
        row
    }

    pub fn decode(row: &EncodedLaunchAuditWithImports) -> Option<Self> {
        let (execution, imports) = row.split_first_chunk::<LAUNCH_AUDIT_WITH_STDIN_WORDS>()?;
        let execution = LaunchAuditWithStdin::decode(execution)?;
        let imports = match u64::from_le_bytes(imports[0]) {
            0 if imports[1..].iter().all(|word| *word == [0; 8]) => None,
            flags @ 1..=3 if execution.launch.command => Some(ImportAudit {
                expected_sha256: imports[1..].as_flattened().try_into().ok()?,
                matched: match flags {
                    2 => Some(false),
                    3 => Some(true),
                    _ => None,
                },
            }),
            _ => return None,
        };
        Some(Self { execution, imports })
    }
}

fn decode_audit_digest(words: &[[u8; 8]], present: bool) -> Option<Option<[u8; SHA256_BYTES]>> {
    let bytes = words.as_flattened().try_into().ok()?;
    (present || bytes == [0; SHA256_BYTES]).then_some(present.then_some(bytes))
}

#[derive(Clone, Copy)]
pub struct Arguments {
    values: [i32; MAX_ARGUMENTS],
    length: usize,
}

impl Arguments {
    pub fn new(values: &[i32]) -> Option<Self> {
        let mut arguments = Self {
            values: [0; MAX_ARGUMENTS],
            length: values.len(),
        };
        arguments
            .values
            .get_mut(..values.len())?
            .copy_from_slice(values);
        Some(arguments)
    }

    pub fn values(&self) -> &[i32] {
        &self.values[..self.length]
    }

    /// Encodes the argument count, little-endian i32 values, and module or path bytes.
    pub fn encode<'a>(&self, input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.length == 0 {
            return None;
        }
        self.encode_body(input, output)
    }

    fn encode_body<'a>(&self, input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
        if !(1..=MESSAGE_MAX_BYTES).contains(&input.len()) {
            return None;
        }
        let offset = 1 + self.length * size_of::<i32>();
        let output = output.get_mut(..offset + input.len())?;
        output[0] = self.length as u8;
        for (&value, word) in self
            .values()
            .iter()
            .zip(output[1..offset].chunks_exact_mut(4))
        {
            word.copy_from_slice(&value.to_le_bytes());
        }
        output[offset..].copy_from_slice(input);
        Some(output)
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        Self::decode_body(bytes).filter(|(arguments, _)| arguments.length != 0)
    }

    fn decode_body(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (&length, body) = bytes.split_first()?;
        let length = usize::from(length);
        if length > MAX_ARGUMENTS {
            return None;
        }
        let (encoded, input) = body.split_at_checked(length * size_of::<i32>())?;
        if !(1..=MESSAGE_MAX_BYTES).contains(&input.len()) {
            return None;
        }
        let mut values = [0; MAX_ARGUMENTS];
        for (value, word) in values.iter_mut().zip(encoded.as_chunks::<4>().0) {
            *value = i32::from_le_bytes(*word);
        }
        Some((Self { values, length }, input))
    }
}

#[derive(Clone, Copy, Default)]
pub struct CommandArguments<'a> {
    values: [&'a [u8]; MAX_COMMAND_ARGUMENTS],
    length: usize,
}

impl<'a> CommandArguments<'a> {
    pub fn new(values: &[&'a [u8]]) -> Option<Self> {
        let mut arguments = Self {
            length: values.len(),
            ..Self::default()
        };
        let target = arguments.values.get_mut(..values.len())?;
        let mut bytes = 0;
        for &value in values {
            if value.len() >= MAX_COMMAND_ARGUMENT_BYTES || value.contains(&0) {
                return None;
            }
            bytes += value.len() + 1;
        }
        if bytes > MAX_COMMAND_ARGUMENT_BYTES {
            return None;
        }
        target.copy_from_slice(values);
        Some(arguments)
    }

    pub fn values(&self) -> &[&'a [u8]] {
        &self.values[..self.length]
    }

    fn encode<'out>(&self, input: &[u8], output: &'out mut [u8]) -> Option<&'out [u8]> {
        if !(1..=MESSAGE_MAX_BYTES).contains(&input.len()) {
            return None;
        }
        let (count, mut rest) = output.split_first_mut()?;
        *count = self.length as u8;
        let mut length = 1;
        for value in self.values() {
            let (field, body) = rest.split_at_mut_checked(1 + value.len())?;
            field[0] = value.len() as u8;
            field[1..].copy_from_slice(value);
            length += field.len();
            rest = body;
        }
        rest.get_mut(..input.len())?.copy_from_slice(input);
        Some(&output[..length + input.len()])
    }

    fn decode(bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (&count, mut rest) = bytes.split_first()?;
        let mut values: [&[u8]; MAX_COMMAND_ARGUMENTS] = [b""; MAX_COMMAND_ARGUMENTS];
        let slots = values.get_mut(..usize::from(count))?;
        for slot in &mut *slots {
            let (&length, body) = rest.split_first()?;
            (*slot, rest) = body.split_at_checked(usize::from(length))?;
        }
        if !(1..=MESSAGE_MAX_BYTES).contains(&rest.len()) {
            return None;
        }
        Some((Self::new(slots)?, rest))
    }
}

#[derive(Clone, Copy)]
pub enum Entry<'a> {
    Function(Arguments),
    Command(CommandArguments<'a>),
    CommandFiles(CommandArguments<'a>),
}

#[derive(Clone, Copy)]
pub struct Metered<'a> {
    pub fuel: u16,
    pub entry: Entry<'a>,
    pub capture_stdout: bool,
    pub expected_sha256: Option<[u8; SHA256_BYTES]>,
    pub stdin_path: Option<&'a [u8]>,
    pub stdin_sha256: Option<[u8; SHA256_BYTES]>,
    pub imports_sha256: Option<[u8; SHA256_BYTES]>,
    pub inspect_imports: bool,
}

impl<'a> Metered<'a> {
    pub fn encode<'out>(&self, input: &[u8], output: &'out mut [u8]) -> Option<&'out [u8]> {
        if self.fuel > MAX_FUEL
            || self.stdin_sha256.is_some() && self.stdin_path.is_none()
            || self.imports_sha256.is_some() && matches!(self.entry, Entry::Function(_))
            || !self.valid_options()
        {
            return None;
        }
        let extended = self.fuel > PACKED_FUEL_MASK
            || self.imports_sha256.is_some()
            || self.inspect_imports
            || matches!(self.entry, Entry::CommandFiles(_));
        let header_bytes = if extended { 6 } else { 2 };
        let (prefix, body) = output.split_at_mut_checked(header_bytes)?;
        let (body, mut extra, pin) = if let Some(expected) = &self.expected_sha256 {
            let (digest, rest) = body.split_at_mut_checked(SHA256_BYTES)?;
            digest.copy_from_slice(expected);
            (rest, SHA256_BYTES, PIN_MODULE)
        } else {
            (body, 0, 0)
        };
        let (body, stdin) = if let Some(path) = self.stdin_path {
            if !(1..=PATH_MAX_BYTES).contains(&path.len()) {
                return None;
            }
            let (field, rest) = body.split_at_mut_checked(1 + path.len())?;
            field[0] = path.len() as u8;
            field[1..].copy_from_slice(path);
            extra += field.len();
            (rest, BIND_STDIN)
        } else {
            (body, 0)
        };
        let (body, input_pin) = if let Some(expected) = &self.stdin_sha256 {
            let (digest, rest) = body.split_at_mut_checked(SHA256_BYTES)?;
            digest.copy_from_slice(expected);
            extra += digest.len();
            (rest, PIN_STDIN)
        } else {
            (body, 0)
        };
        let (body, imports_pin) = if let Some(expected) = &self.imports_sha256 {
            let (digest, rest) = body.split_at_mut_checked(SHA256_BYTES)?;
            digest.copy_from_slice(expected);
            extra += digest.len();
            (rest, PIN_IMPORTS)
        } else {
            (body, 0)
        };
        let (length, entry) = match self.entry {
            Entry::Function(arguments) => (arguments.encode_body(input, body)?.len(), 0),
            Entry::Command(arguments) => (arguments.encode(input, body)?.len(), COMMAND_ENTRY),
            Entry::CommandFiles(arguments) => (
                arguments.encode(input, body)?.len(),
                COMMAND_ENTRY | PREOPEN_FILES,
            ),
        };
        let capture = if self.capture_stdout {
            CAPTURE_STDOUT
        } else {
            0
        };
        let inspect = if self.inspect_imports {
            INSPECT_IMPORTS
        } else {
            0
        };
        let flags = capture | pin | stdin | input_pin | imports_pin | entry | inspect;
        if extended {
            prefix[..2].copy_from_slice(&EXTENDED_METERED_HEADER.to_le_bytes());
            prefix[2..4].copy_from_slice(&flags.to_le_bytes());
            prefix[4..].copy_from_slice(&self.fuel.to_le_bytes());
        } else {
            prefix.copy_from_slice(&(self.fuel | flags).to_le_bytes());
        }
        Some(&output[..header_bytes + extra + length])
    }

    pub fn decode(bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (prefix, body) = bytes.split_first_chunk::<2>()?;
        let packed = u16::from_le_bytes(*prefix);
        let (options, fuel, body) = if packed == EXTENDED_METERED_HEADER {
            let (options, body) = body.split_first_chunk::<2>()?;
            let (fuel, body) = body.split_first_chunk::<2>()?;
            let options = u16::from_le_bytes(*options);
            let fuel = u16::from_le_bytes(*fuel);
            if options & !(METERED_FLAGS | EXTENDED_OPTIONS) != 0
                || fuel > MAX_FUEL
                || options & EXTENDED_OPTIONS == 0 && fuel <= PACKED_FUEL_MASK
                || options & EXTENDED_OPTIONS != 0 && options & COMMAND_ENTRY == 0
            {
                return None;
            }
            (options, fuel, body)
        } else {
            (packed & METERED_FLAGS, packed & PACKED_FUEL_MASK, body)
        };
        let (digest, body) = if options & PIN_MODULE != 0 {
            let (digest, rest) = body.split_first_chunk::<SHA256_BYTES>()?;
            (Some(*digest), rest)
        } else {
            (None, body)
        };
        let (stdin_path, body) = if options & BIND_STDIN != 0 {
            let (&length, rest) = body.split_first()?;
            let length = usize::from(length);
            if !(1..=PATH_MAX_BYTES).contains(&length) {
                return None;
            }
            let (path, rest) = rest.split_at_checked(length)?;
            (Some(path), rest)
        } else {
            (None, body)
        };
        let (stdin_sha256, body) = if options & PIN_STDIN != 0 {
            stdin_path?;
            let (digest, rest) = body.split_first_chunk::<SHA256_BYTES>()?;
            (Some(*digest), rest)
        } else {
            (None, body)
        };
        let (imports_sha256, body) = if options & PIN_IMPORTS != 0 {
            let (digest, rest) = body.split_first_chunk::<SHA256_BYTES>()?;
            (Some(*digest), rest)
        } else {
            (None, body)
        };
        let capture_stdout = options & CAPTURE_STDOUT != 0;
        let (entry, input) = if options & COMMAND_ENTRY == 0 {
            let (arguments, input) = Arguments::decode_body(body)?;
            (Entry::Function(arguments), input)
        } else {
            let (arguments, input) = CommandArguments::decode(body)?;
            let entry = if options & PREOPEN_FILES != 0 {
                Entry::CommandFiles(arguments)
            } else {
                Entry::Command(arguments)
            };
            (entry, input)
        };
        let request = Self {
            fuel,
            entry,
            capture_stdout,
            expected_sha256: digest,
            stdin_path,
            stdin_sha256,
            imports_sha256,
            inspect_imports: options & INSPECT_IMPORTS != 0,
        };
        request.valid_options().then_some((request, input))
    }

    fn valid_options(&self) -> bool {
        if matches!(self.entry, Entry::CommandFiles(_)) && self.stdin_path.is_none() {
            return false;
        }
        !self.inspect_imports
            || (matches!(self.entry, Entry::Command(arguments) if arguments.values().is_empty())
                && !self.capture_stdout
                && self.stdin_path.is_none()
                && self.imports_sha256.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_reply_details_without_losing_delivery_state() {
        let reply = EvaluationReply::new(ReplyKind::WasmOutput, 8, true).unwrap();
        let hidden = reply.redacted();
        let [tag, delivery] = hidden.encode();
        let decoded = EvaluationReply::decode(tag, delivery).unwrap();
        assert!(decoded.kind.is_none());
        assert_eq!(decoded.bytes, 0);
        assert!(decoded.queued && !decoded.collected);
        let collected =
            EvaluationReply::decode(tag | EvaluationReply::COLLECTED, delivery).unwrap();
        assert!(collected.collected);
        assert!(EvaluationReply::decode(tag | EvaluationReply::COLLECTED, 0).is_none());
        assert!(EvaluationReply::decode(tag, delivery | 1).is_none());
    }

    #[test]
    fn validates_wasm_launch_audit_words() {
        let mut row = LaunchAudit {
            agent: 17,
            child: 18,
            source: ModuleSource::File,
            arguments: 2,
            fuel: 19,
            capture_stdout: true,
            module_sha256: Some([9; SHA256_BYTES]),
            reply: EvaluationReply::new(ReplyKind::WasmOutput, 5, true),
            completion: Some(CompletionKind::Exited),
            verified_module_bytes: Some(78),
            result_sha256: Some([10; SHA256_BYTES]),
            command: false,
        }
        .encode();
        let decoded = LaunchAudit::decode(&row).unwrap();
        assert_eq!(
            (
                decoded.agent,
                decoded.child,
                decoded.arguments,
                decoded.fuel
            ),
            (17, 18, 2, 19)
        );
        assert!(decoded.source == ModuleSource::File && decoded.capture_stdout);
        assert!(decoded.completion == Some(CompletionKind::Exited));
        assert_eq!(decoded.verified_module_bytes, Some(78));
        assert_eq!(decoded.result_sha256, Some([10; SHA256_BYTES]));
        assert_eq!(decoded.module_sha256, Some([9; SHA256_BYTES]));
        let reply = decoded.reply.unwrap();
        assert!(reply.queued && !reply.collected && reply.kind == Some(ReplyKind::WasmOutput));
        assert_eq!(reply.bytes, 5);
        row[2][6] |= EvaluationReply::COLLECTED;
        assert!(LaunchAudit::decode(&row).unwrap().reply.unwrap().collected);
        row[2][7] &= !EvaluationReply::QUEUED;
        assert!(LaunchAudit::decode(&row).is_none());
        row[2][5] = 0;
        assert!(LaunchAudit::decode(&row).is_none());
    }

    #[test]
    fn encodes_and_validates_the_bounded_request() {
        let values = [i32::MIN, -1, 0, i32::MAX];
        let arguments = Arguments::new(&values).unwrap();
        let module = [b'm'; MESSAGE_MAX_BYTES];
        let mut buffer = [0; MAX_REQUEST_BYTES];
        let bytes = arguments.encode(&module, &mut buffer).unwrap();
        assert_eq!(bytes.len(), MAX_REQUEST_BYTES);
        let (decoded, input) = Arguments::decode(bytes).unwrap();
        assert_eq!(decoded.values(), &values);
        assert_eq!(input, module);
        assert!(Arguments::new(&[0; MAX_ARGUMENTS + 1]).is_none());
        assert!(Arguments::decode(&[0, b'x']).is_none());
        assert!(Arguments::decode(&[1, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn encodes_metered_requests_with_and_without_arguments() {
        let mut buffer = [0; MAX_METERED_BYTES];
        for values in [&[][..], &[1, -2, 3, 4]] {
            let request = Metered {
                fuel: MAX_FUEL,
                entry: if values.is_empty() {
                    Entry::Command(CommandArguments::default())
                } else {
                    Entry::Function(Arguments::new(values).unwrap())
                },
                capture_stdout: !values.is_empty(),
                expected_sha256: (!values.is_empty()).then_some([7; SHA256_BYTES]),
                stdin_path: (!values.is_empty()).then_some(b"stdin.txt"),
                stdin_sha256: (!values.is_empty()).then_some([13; SHA256_BYTES]),
                imports_sha256: None,
                inspect_imports: false,
            };
            let bytes = request.encode(b"module", &mut buffer).unwrap();
            let (decoded, input) = Metered::decode(bytes).unwrap();
            assert_eq!(decoded.fuel, MAX_FUEL);
            assert_eq!(decoded.capture_stdout, request.capture_stdout);
            assert_eq!(decoded.expected_sha256, request.expected_sha256);
            assert_eq!(decoded.stdin_path, request.stdin_path);
            assert_eq!(decoded.stdin_sha256, request.stdin_sha256);
            assert_eq!(decoded.imports_sha256, None);
            match decoded.entry {
                Entry::Command(arguments) => {
                    assert!(values.is_empty() && arguments.values().is_empty())
                }
                Entry::Function(arguments) => assert_eq!(arguments.values(), values),
                Entry::CommandFiles(_) => panic!("a legacy request decoded as a file archive"),
            }
            assert_eq!(input, b"module");
            let above_limit = Metered {
                fuel: MAX_FUEL + 1,
                ..request
            };
            assert!(above_limit.encode(b"module", &mut buffer).is_none());
        }
        let packed = b"\xff\x07\0module";
        let (legacy, module) = Metered::decode(packed).unwrap();
        assert_eq!(legacy.fuel, 2_047);
        assert_eq!(legacy.encode(module, &mut buffer).unwrap(), packed);
        assert!(Metered::decode(&[0, 0, 0]).is_none());
        assert!(Metered::decode(b"\0\x10\0\0\xff\x07\0x").is_none());
        assert!(Metered::decode(b"\0\x10\0\0\0\x40\0x").is_none());
        assert!(Metered::decode(b"\0\x10\x01\0\0\x08\0x").is_none());
    }

    #[test]
    fn encodes_wasi_file_archives_in_the_extended_header() {
        let archive = Metered {
            entry: Entry::CommandFiles(CommandArguments::default()),
            fuel: 8,
            capture_stdout: true,
            expected_sha256: None,
            stdin_path: Some(b"files.cpio"),
            stdin_sha256: Some([9; SHA256_BYTES]),
            imports_sha256: None,
            inspect_imports: false,
        };
        let mut buffer = [0; MAX_METERED_BYTES];
        let bytes = archive.encode(b"command.wasm", &mut buffer).unwrap();
        assert_eq!(bytes[..2], EXTENDED_METERED_HEADER.to_le_bytes());
        let (decoded, target) = Metered::decode(bytes).unwrap();
        assert!(matches!(decoded.entry, Entry::CommandFiles(_)));
        assert_eq!(target, b"command.wasm");
        assert_eq!(decoded.stdin_path, archive.stdin_path);
        assert_eq!(decoded.stdin_sha256, archive.stdin_sha256);
        let without_path = Metered {
            stdin_path: None,
            stdin_sha256: None,
            ..archive
        };
        assert!(without_path.encode(b"command.wasm", &mut buffer).is_none());
    }

    #[test]
    fn encodes_command_argument_bytes_with_a_bounded_count_and_lengths() {
        let full = [b'a'; 61];
        let values = [b"".as_slice(), b"x", full.as_slice()];
        assert!(CommandArguments::new(&values).is_none());
        let values = [b"".as_slice(), b"x", &full[..60]];
        let request = Metered {
            entry: Entry::Command(CommandArguments::new(&values).unwrap()),
            fuel: MAX_FUEL,
            capture_stdout: true,
            expected_sha256: Some([7; SHA256_BYTES]),
            stdin_path: Some(&[b's'; PATH_MAX_BYTES]),
            stdin_sha256: Some([9; SHA256_BYTES]),
            imports_sha256: Some([11; SHA256_BYTES]),
            inspect_imports: false,
        };
        let mut buffer = [0; MAX_METERED_BYTES];
        let path = [b'a'; MESSAGE_MAX_BYTES];
        for fuel in [DEFAULT_FUEL, MAX_FUEL] {
            let request = Metered { fuel, ..request };
            let bytes = request.encode(&path, &mut buffer).unwrap();
            assert_eq!(bytes.len(), MAX_METERED_BYTES);
            let (decoded, input) = Metered::decode(bytes).unwrap();
            assert_eq!(decoded.fuel, fuel);
            assert_eq!(decoded.imports_sha256, request.imports_sha256);
            let Entry::Command(arguments) = decoded.entry else {
                panic!("expected command mode");
            };
            assert_eq!(arguments.values(), &values);
            assert_eq!(input, &path);
        }
        let [lo, hi] = COMMAND_ENTRY.to_le_bytes();
        for invalid in [
            &[lo, hi, 5, b'x'][..],
            &[lo, hi, 1, 1, 0, b'x'],
            &[lo, hi, 1, 1, b'a'],
            &[lo, hi, 1, 2, b'a'],
        ] {
            assert!(Metered::decode(invalid).is_none());
        }
    }

    #[test]
    fn import_inspection_uses_an_extended_command_request() {
        let request = Metered {
            entry: Entry::Command(CommandArguments::default()),
            fuel: DEFAULT_FUEL,
            capture_stdout: false,
            expected_sha256: Some([7; SHA256_BYTES]),
            stdin_path: None,
            stdin_sha256: None,
            imports_sha256: None,
            inspect_imports: true,
        };
        let mut output = [0; MAX_METERED_BYTES];
        let encoded = request.encode(b"command.wasm", &mut output).unwrap();
        let (decoded, name) = Metered::decode(encoded).unwrap();
        assert!(decoded.inspect_imports);
        assert_eq!(decoded.expected_sha256, request.expected_sha256);
        assert_eq!(name, b"command.wasm");
        let length = encoded.len();
        output[2..4].copy_from_slice(
            &(COMMAND_ENTRY | PIN_MODULE | INSPECT_IMPORTS | CAPTURE_STDOUT).to_le_bytes(),
        );
        assert!(Metered::decode(&output[..length]).is_none());
    }
}
