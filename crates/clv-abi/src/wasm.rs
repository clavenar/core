use crate::agent::SHA256_BYTES;
use crate::{CompletionKind, MESSAGE_MAX_BYTES, PATH_MAX_BYTES, ReplyKind};

pub const MAX_ARGUMENTS: usize = 4;
pub const MIN_REQUEST_BYTES: usize = 2 + size_of::<i32>();
pub const MAX_REQUEST_BYTES: usize = 1 + MAX_ARGUMENTS * size_of::<i32>() + MESSAGE_MAX_BYTES;
pub const MAX_FUEL: u16 = 1_024;
pub const MIN_METERED_BYTES: usize = 2 + 1 + 1;
pub const MAX_METERED_BYTES: usize = 2 + 2 * SHA256_BYTES + 1 + PATH_MAX_BYTES + MAX_REQUEST_BYTES;
pub const RESULT_BYTES: usize = size_of::<i32>();
pub const MAX_STDOUT_BYTES: usize = MESSAGE_MAX_BYTES - RESULT_BYTES;
pub const MAX_STDIN_BYTES: usize = 64;
const CAPTURE_STDOUT: u16 = 1 << 15;
const PIN_MODULE: u16 = 1 << 14;
const BIND_STDIN: u16 = 1 << 13;
const PIN_STDIN: u16 = 1 << 12;
const COMMAND_ENTRY: u16 = 1 << 11;
const AUDIT_COMMAND: u8 = 0x80;
pub const GOAL_AUDIT_WASM: usize = 6;

pub type EncodedLaunchAudit = [[u8; 8]; 12];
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
    pub kind: ReplyKind,
    pub bytes: u8,
    pub queued: bool,
    pub collected: bool,
}

impl EvaluationReply {
    const QUEUED: u8 = 0x80;
    const COLLECTED: u8 = 0x80;

    pub fn new(kind: ReplyKind, bytes: usize, queued: bool) -> Option<Self> {
        let valid = match kind {
            ReplyKind::WasmValue => bytes == RESULT_BYTES,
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
            kind,
            bytes: bytes as u8,
            queued,
            collected: false,
        })
    }

    fn encode(self) -> [u8; 2] {
        [
            self.kind as u8 | if self.collected { Self::COLLECTED } else { 0 },
            self.bytes | if self.queued { Self::QUEUED } else { 0 },
        ]
    }

    fn decode(tag: u8, data: u8) -> Option<Self> {
        let kind = ReplyKind::from_raw(usize::from(tag & !Self::COLLECTED))?;
        let mut reply = Self::new(
            kind,
            usize::from(data & !Self::QUEUED),
            data & Self::QUEUED != 0,
        )?;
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
        let mut row = [[0; 8]; 12];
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
        if agent == 0 || child == 0 || usize::from(arguments) > MAX_ARGUMENTS || fuel > MAX_FUEL {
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
                        ReplyKind::WasmValue | ReplyKind::WasmOutput | ReplyKind::WasiExited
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
            command: stdout & AUDIT_COMMAND != 0,
        })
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

#[derive(Clone, Copy)]
pub struct Metered<'a> {
    pub fuel: u16,
    pub arguments: Arguments,
    pub capture_stdout: bool,
    pub expected_sha256: Option<[u8; SHA256_BYTES]>,
    pub stdin_path: Option<&'a [u8]>,
    pub stdin_sha256: Option<[u8; SHA256_BYTES]>,
    pub command: bool,
}

impl<'a> Metered<'a> {
    pub fn encode<'out>(&self, input: &[u8], output: &'out mut [u8]) -> Option<&'out [u8]> {
        if self.fuel > MAX_FUEL
            || self.stdin_sha256.is_some() && self.stdin_path.is_none()
            || self.command && !self.arguments.values().is_empty()
        {
            return None;
        }
        let (prefix, body) = output.split_at_mut_checked(2)?;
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
        let length = self.arguments.encode_body(input, body)?.len();
        let flags = if self.capture_stdout {
            CAPTURE_STDOUT
        } else {
            0
        };
        let entry = if self.command { COMMAND_ENTRY } else { 0 };
        prefix
            .copy_from_slice(&(self.fuel | flags | pin | stdin | input_pin | entry).to_le_bytes());
        Some(&output[..2 + extra + length])
    }

    pub fn decode(bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (prefix, body) = bytes.split_first_chunk::<2>()?;
        let options = u16::from_le_bytes(*prefix);
        let fuel =
            options & !(CAPTURE_STDOUT | PIN_MODULE | BIND_STDIN | PIN_STDIN | COMMAND_ENTRY);
        if fuel > MAX_FUEL {
            return None;
        }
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
        let (arguments, input) = Arguments::decode_body(body)?;
        let capture_stdout = options & CAPTURE_STDOUT != 0;
        let command = options & COMMAND_ENTRY != 0;
        if command && !arguments.values().is_empty() {
            return None;
        }
        Some((
            Self {
                fuel,
                arguments,
                capture_stdout,
                expected_sha256: digest,
                stdin_path,
                stdin_sha256,
                command,
            },
            input,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(reply.queued && !reply.collected && reply.kind == ReplyKind::WasmOutput);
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
                fuel: 42,
                arguments: Arguments::new(values).unwrap(),
                capture_stdout: !values.is_empty(),
                expected_sha256: (!values.is_empty()).then_some([7; SHA256_BYTES]),
                stdin_path: (!values.is_empty()).then_some(b"stdin.txt"),
                stdin_sha256: (!values.is_empty()).then_some([13; SHA256_BYTES]),
                command: values.is_empty(),
            };
            let bytes = request.encode(b"module", &mut buffer).unwrap();
            let (decoded, input) = Metered::decode(bytes).unwrap();
            assert_eq!(decoded.fuel, 42);
            assert_eq!(decoded.capture_stdout, request.capture_stdout);
            assert_eq!(decoded.expected_sha256, request.expected_sha256);
            assert_eq!(decoded.stdin_path, request.stdin_path);
            assert_eq!(decoded.stdin_sha256, request.stdin_sha256);
            assert_eq!(decoded.command, request.command);
            assert_eq!(decoded.arguments.values(), values);
            assert_eq!(input, b"module");
        }
        let above_limit = (MAX_FUEL + 1).to_le_bytes();
        assert!(Metered::decode(&[above_limit[0], above_limit[1], 0, b'x']).is_none());
        assert!(Metered::decode(&[0, 0, 0]).is_none());
    }
}
