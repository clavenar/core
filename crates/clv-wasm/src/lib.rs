//! A bounded interpreter for WebAssembly functions and WASI commands.
//!
//! The interpreter accepts an exported `run` function with integer
//! arguments or a WASI command with an exported `_start`. Binary encodings follow the
//! [WebAssembly specification](https://webassembly.github.io/spec/core/binary/modules.html).

#![no_std]

mod float;
mod math;
mod memory;
mod simd;
mod wasi;

use core::{fmt, ops::Range};
use memory::Memory;
pub use wasi::{
    MAX_COMMAND_ARGUMENT_BYTES, MAX_COMMAND_ARGUMENTS, MAX_PREOPEN_BYTES, MAX_PREOPEN_FILES,
    MAX_STDIN_BYTES, MAX_STDOUT_BYTES, WASI_COMMAND_IMPORTS, WasiBindings, WasiInputFile,
};
use wasi::{SealedInput, Stdout};

pub const MAX_MODULE_BYTES: usize = 16_384;
pub const MAX_PARAMETERS: usize = 4;
pub const DEFAULT_EXECUTION_STEPS: usize = 1_024;
pub const MAX_EXECUTION_STEPS: usize = 16_383;
pub const MAX_INSTRUCTIONS: usize = 1_024;
pub const MAX_MEMORY_PAGES: u32 = 32;
pub const MAX_LIVE_MEMORY_BYTES: usize = 8_192;
// WASI path_open has nine parameters. The caller-facing run ABI stays at four.
const MAX_FUNCTION_PARAMETERS: usize = 9;
const MAX_FUNCTION_RESULTS: usize = 2;
const _: () = assert!(MAX_INSTRUCTIONS < u16::MAX as usize);
pub const MAX_OPERANDS: usize = 12;
pub const MAX_LOCALS: usize = 24;
pub const MAX_NESTING: usize = 16;
pub const MAX_TYPES: usize = 16;
pub const MAX_FUNCTIONS: usize = 32;
const _: () = assert!(MAX_FUNCTIONS <= u32::BITS as usize);
pub const MAX_IMPORTS: usize = 20;
pub const MAX_CALL_FRAMES: usize = 4;
const MAX_TABLE_ELEMENTS: usize = 16;
const MAX_ELEMENT_SEGMENTS: usize = 4;
const MAX_GLOBALS: usize = 4;
const MAX_DATA_SEGMENTS: usize = 4;
const MAX_EXPORTS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ModuleTooLarge,
    InvalidModule,
    UnsupportedModule,
    LimitExceeded,
    Trap,
    FuelExhausted,
    ArgumentCount,
    InvalidArgument,
    MissingStdout,
    MissingStdin,
    EntryKind,
}

/// Instruction allowance that can be shared across evaluations.
pub struct Fuel {
    remaining: usize,
}

impl Fuel {
    pub const fn new(limit: usize) -> Result<Self, Error> {
        if limit > MAX_EXECUTION_STEPS {
            return Err(Error::LimitExceeded);
        }
        Ok(Self { remaining: limit })
    }

    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    fn charge(&mut self, amount: usize) -> Result<(), Error> {
        let next = self.remaining.checked_sub(amount);
        self.remaining = next.unwrap_or(0);
        next.map(|_| ()).ok_or(Error::FuelExhausted)
    }
}

/// Evaluates the validated module's `run` export.
pub fn eval_i32(bytes: &[u8]) -> Result<i32, Error> {
    Module::parse(bytes)?.run_i32()
}

/// Evaluates the validated module's `run` export with typed arguments.
pub fn eval_i32_with_args(bytes: &[u8], arguments: &[i32]) -> Result<i32, Error> {
    Module::parse(bytes)?.run_i32_with_args(arguments)
}

/// A validated, allocation-free module that borrows its passive data from the binary.
pub struct Module<'a> {
    instructions: [Instruction; MAX_INSTRUCTIONS],
    length: usize,
    functions: [Function; MAX_FUNCTIONS],
    function_count: usize,
    declared_references: u32,
    signatures: [Signature; MAX_TYPES],
    type_count: usize,
    table: Option<Table>,
    passive_elements: [ElementSegment; MAX_ELEMENT_SEGMENTS],
    element_count: usize,
    required_streams: WasiBindings,
    bindings: WasiBindings,
    preopens_input: bool,
    entry: usize,
    entry_kind: EntryKind,
    initializer: Option<u8>,
    globals: [Global; MAX_GLOBALS],
    global_count: usize,
    memory: Option<Memory>,
    passive_data: [&'a [u8]; MAX_DATA_SEGMENTS],
    requires_float_arithmetic: bool,
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    riscv_vector: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Function,
    Command,
}

impl EntryKind {
    fn name(self) -> &'static str {
        match self {
            Self::Function => "run",
            Self::Command => "_start",
        }
    }

    fn accepts(self, signature: Signature) -> bool {
        match self {
            Self::Function => {
                signature.results() == [I32] && signature.parameters().iter().all(|&ty| ty == I32)
            }
            Self::Command => signature.arity == 0 && signature.results().is_empty(),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Signature {
    parameters: [OperandType; MAX_FUNCTION_PARAMETERS],
    arity: u8,
    results: [OperandType; MAX_FUNCTION_RESULTS],
    result_count: u8,
}

impl Signature {
    fn parameters(&self) -> &[OperandType] {
        &self.parameters[..usize::from(self.arity)]
    }

    fn results(&self) -> &[OperandType] {
        &self.results[..usize::from(self.result_count)]
    }

    fn read(types: &mut Reader<'_>) -> Result<Self, Error> {
        if types.byte()? != 0x60 {
            return Err(Error::UnsupportedModule);
        }
        let arity = types.count(MAX_FUNCTION_PARAMETERS)?;
        let mut parameters = [I32; MAX_FUNCTION_PARAMETERS];
        for parameter in &mut parameters[..arity] {
            *parameter = OperandType::decode(types.byte()?)?;
        }
        let result_count = types.count(MAX_FUNCTION_RESULTS)?;
        let mut results = [I32; MAX_FUNCTION_RESULTS];
        for result in &mut results[..result_count] {
            *result = OperandType::decode(types.byte()?)?;
        }
        Ok(Self {
            parameters,
            arity: arity as u8,
            results,
            result_count: result_count as u8,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Function {
    signature: Signature,
    start: u16,
    end: u16,
    kind: FunctionKind,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum FunctionKind {
    #[default]
    Defined,
    Wasi(wasi::Import),
    DotI16,
    DotI16Batch {
        compact_rows: bool,
    },
    DotF32,
    DotF32Batch,
}

enum FunctionOutcome {
    Returned([i128; MAX_FUNCTION_RESULTS]),
    Exited(u32),
}

impl FunctionOutcome {
    fn returned_i32(value: i32) -> Self {
        Self::Returned([i128::from(value), 0])
    }
}

#[derive(Clone, Copy, Default)]
struct Global {
    initial: i128,
    kind: OperandType,
    mutable: bool,
}

impl Global {
    fn read(section: &mut Reader<'_>, function_count: usize) -> Result<Self, Error> {
        let kind = OperandType::decode(section.byte()?)?;
        let mutable = match section.byte()? {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidModule),
        };
        let initial = if kind == FuncRef {
            i128::from(reference_value(
                section.reference_expression(function_count)?,
            ))
        } else {
            section.constant_expression(kind)?
        };
        Ok(Self {
            initial,
            kind,
            mutable,
        })
    }
}

struct Execution<'a> {
    fuel: &'a mut Fuel,
    globals: [i128; MAX_GLOBALS],
    memory: Memory,
    table: Option<Table>,
    stdout: Option<Stdout>,
    stdin: Option<SealedInput<'a>>,
    preopen: Option<wasi::Preopen<'a>>,
    command_arguments: wasi::ArgumentList<'a>,
    dropped_data: u8,
    dropped_elements: u8,
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    riscv_vector: bool,
}

#[derive(Clone, Copy)]
struct Table {
    entries: [Option<u8>; MAX_TABLE_ELEMENTS],
    length: usize,
    maximum: usize,
}

impl Table {
    fn read(section: &mut Reader<'_>) -> Result<Self, Error> {
        if section.byte()? != 0x70 {
            return Err(Error::UnsupportedModule);
        }
        let flags = section.byte()?;
        if flags > 1 {
            return Err(Error::UnsupportedModule);
        }
        let length = section.count(MAX_TABLE_ELEMENTS)?;
        let maximum = if flags == 1 {
            section.count(MAX_TABLE_ELEMENTS)?
        } else {
            MAX_TABLE_ELEMENTS
        };
        if maximum < length {
            return Err(Error::InvalidModule);
        }
        Ok(Self {
            entries: [None; MAX_TABLE_ELEMENTS],
            length,
            maximum,
        })
    }

    fn get(&self, index: usize) -> Result<Option<u8>, Error> {
        self.entries[..self.length]
            .get(index)
            .copied()
            .ok_or(Error::Trap)
    }

    fn range(&self, start: usize, length: usize) -> Result<Range<usize>, Error> {
        let end = start.checked_add(length).ok_or(Error::Trap)?;
        (end <= self.length)
            .then_some(start..end)
            .ok_or(Error::Trap)
    }

    fn slots(&mut self, start: usize, length: usize) -> Result<&mut [Option<u8>], Error> {
        let range = self.range(start, length)?;
        Ok(&mut self.entries[range])
    }

    fn copy(
        &mut self,
        destination: usize,
        source: usize,
        length: usize,
        fuel: &mut Fuel,
    ) -> Result<(), Error> {
        let source = self.range(source, length)?;
        self.range(destination, length)?;
        fuel.charge(length)?;
        self.entries.copy_within(source, destination);
        Ok(())
    }

    fn grow(&mut self, value: Option<u8>, count: usize, fuel: &mut Fuel) -> Result<i64, Error> {
        let previous = self.length;
        let Some(next) = previous
            .checked_add(count)
            .filter(|&next| next <= self.maximum)
        else {
            return Ok(-1);
        };
        fuel.charge(count)?;
        self.entries[previous..next].fill(value);
        self.length = next;
        Ok(previous as i64)
    }
}

fn reference_index(reference: i128) -> Option<u8> {
    (reference != 0).then(|| (reference - 1) as u8)
}

fn reference_value(index: Option<u8>) -> i64 {
    // A zero-initialized local is null. Live references carry index + 1.
    index.map_or(0, |index| i64::from(index) + 1)
}

#[derive(Clone, Copy)]
struct ElementSegment {
    entries: [Option<u8>; MAX_TABLE_ELEMENTS],
    length: usize,
}

impl ElementSegment {
    const EMPTY: Self = Self {
        entries: [None; MAX_TABLE_ELEMENTS],
        length: 0,
    };

    fn read(
        elements: &mut Reader<'_>,
        expressions: bool,
        function_count: usize,
    ) -> Result<Self, Error> {
        let length = elements.count(MAX_TABLE_ELEMENTS)?;
        let mut segment = Self {
            length,
            ..Self::EMPTY
        };
        for slot in &mut segment.entries[..length] {
            *slot = if expressions {
                elements.reference_expression(function_count)?
            } else {
                Some(elements.function_index(function_count)?)
            };
        }
        Ok(segment)
    }

    fn references(&self) -> &[Option<u8>] {
        &self.entries[..self.length]
    }
}

#[derive(Clone, Copy)]
struct MemoryLimits {
    initial: u32,
    maximum: u32,
}

impl MemoryLimits {
    fn read(section: &mut Reader<'_>) -> Result<Self, Error> {
        let flags = section.byte()?;
        if flags > 1 {
            return Err(Error::UnsupportedModule);
        }
        let initial = section.leb32(false)?;
        let maximum = if flags == 1 {
            section.leb32(false)?
        } else {
            MAX_MEMORY_PAGES
        };
        if initial > MAX_MEMORY_PAGES || maximum > MAX_MEMORY_PAGES {
            return Err(Error::LimitExceeded);
        }
        if initial > maximum {
            return Err(Error::InvalidModule);
        }
        Ok(Self { initial, maximum })
    }
}

#[derive(Clone, Copy)]
enum Instruction {
    Nop,
    Trap,
    Drop,
    Select,
    If(u16),
    Jump(u16),
    BranchTable(u16),
    Branch {
        target: u16,
        base: u8,
        count: u8,
        conditional: bool,
    },
    LocalGet(u8),
    LocalSet(u8),
    LocalTee(u8),
    GlobalGet(u8),
    GlobalSet(u8),
    MemorySize,
    MemoryGrow,
    MemoryCopy,
    MemoryFill,
    MemoryInit(u8),
    DataDrop(u8),
    TableInit(u8),
    ElementDrop(u8),
    TableCopy,
    TableGrow,
    TableSize,
    TableFill,
    TableGet,
    TableSet,
    RefIsNull,
    Load {
        offset: u32,
        width: u8,
        signed: bool,
        value_type: OperandType,
    },
    Store {
        offset: u32,
        width: u8,
    },
    Call {
        index: u8,
        indirect: bool,
        tail: bool,
    },
    Const(i64),
    Simd(simd::Instruction),
    Unary(u8),
    Binary(u8),
    FloatUnary(u8),
    FloatBinary(u8),
    FloatPromote,
    FloatDemote,
    FloatFromInteger {
        source: OperandType,
        signed: bool,
        double: bool,
    },
    FloatToInteger {
        result: OperandType,
        signed: bool,
        saturating: bool,
        double: bool,
    },
}

impl<'a> Module<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with_wasi(bytes, WasiBindings::default())
    }

    /// Reports whether execution can use hardware floating-point arithmetic.
    pub fn requires_float_arithmetic(&self) -> bool {
        self.requires_float_arithmetic
    }

    /// Selects the native RV64 vector backend for signed dot products and floating-point arithmetic.
    ///
    /// # Safety
    /// The OS must enable and preserve standard V state with 128-bit or 256-bit
    /// registers on the hart that will execute this module. Floating-point
    /// arithmetic also requires enabled and preserved F and D state.
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    pub unsafe fn enable_riscv_vector(&mut self) {
        self.riscv_vector = true;
    }

    /// Lists the validated module's WASI Preview 1 imports in declaration order.
    pub fn wasi_imports(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.functions[..self.function_count]
            .iter()
            .filter_map(|function| match function.kind {
                FunctionKind::Wasi(import) => Some(import.name()),
                _ => None,
            })
    }

    /// Writes the sorted JSON list of declared WASI imports and its trailing newline.
    pub fn write_wasi_imports(&self, output: &mut impl fmt::Write) -> fmt::Result {
        let mut names = [""; MAX_IMPORTS];
        let mut count = 0;
        for name in self.wasi_imports() {
            names[count] = name;
            count += 1;
        }
        let names = &mut names[..count];
        names.sort_unstable();
        output.write_char('[')?;
        for (index, name) in names.iter().enumerate() {
            if index != 0 {
                output.write_char(',')?;
            }
            // These names come from the ASCII identifier table in wasi.rs.
            output.write_char('"')?;
            output.write_str(name)?;
            output.write_char('"')?;
        }
        output.write_str("]\n")
    }

    /// Accepts the WASI Preview 1 stdout import in addition to the core profile.
    pub fn parse_with_wasi_stdout(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with_wasi(
            bytes,
            WasiBindings {
                stdin: false,
                stdout: true,
            },
        )
    }

    /// Validates a module against separately authorized WASI stdin and stdout.
    pub fn parse_with_wasi(bytes: &'a [u8], bindings: WasiBindings) -> Result<Self, Error> {
        Self::parse_entry(bytes, bindings, EntryKind::Function)
    }

    /// Validates a WASI command with a parameterless and resultless `_start`.
    pub fn parse_wasi_command(bytes: &'a [u8], bindings: WasiBindings) -> Result<Self, Error> {
        Self::parse_entry(bytes, bindings, EntryKind::Command)
    }

    fn parse_entry(
        bytes: &'a [u8],
        bindings: WasiBindings,
        entry_kind: EntryKind,
    ) -> Result<Self, Error> {
        if bytes.len() > MAX_MODULE_BYTES {
            return Err(Error::ModuleTooLarge);
        }
        let mut module = Reader(
            bytes
                .strip_prefix(b"\0asm\x01\0\0\0")
                .ok_or(Error::InvalidModule)?,
        );

        let mut types = module.section(1)?;
        let mut signatures = [Signature::default(); MAX_TYPES];
        let type_count = types.count(MAX_TYPES)?;
        for signature in &mut signatures[..type_count] {
            *signature = Signature::read(&mut types)?;
        }
        types.finish()?;

        let mut functions_by_index = [Function::default(); MAX_FUNCTIONS];
        let mut imported = 0;
        let mut required_streams = WasiBindings::default();
        let mut requires_memory = false;
        let mut requires_float_arithmetic = false;
        let mut preopens_input = false;
        if let Some(mut imports) = module.optional_section(2)? {
            imported = imports.count(MAX_IMPORTS)?;
            for index in 0..imported {
                let module_name = imports.vector()?;
                let name = imports.vector()?;
                let (kind, expected): (_, (&[OperandType], Option<OperandType>)) =
                    match (module_name, name) {
                        (b"wasi_snapshot_preview1", name) => {
                            let import =
                                wasi::Import::named(name).ok_or(Error::UnsupportedModule)?;
                            import.check_bindings(entry_kind, bindings, &mut required_streams)?;
                            requires_memory |= import.requires_memory();
                            preopens_input |= import.opens_input_directory();
                            (FunctionKind::Wasi(import), import.signature())
                        }
                        (b"clavenar_math", b"dot_i16") => {
                            requires_memory = true;
                            (FunctionKind::DotI16, (&[I32; 3], Some(I32)))
                        }
                        (b"clavenar_math", b"dot_i16_batch" | b"dot_i16_i8_batch") => {
                            requires_memory = true;
                            (
                                FunctionKind::DotI16Batch {
                                    compact_rows: name == b"dot_i16_i8_batch",
                                },
                                (&[I32; 5], None),
                            )
                        }
                        (b"clavenar_math", b"dot_f32") => {
                            requires_memory = true;
                            requires_float_arithmetic = true;
                            (FunctionKind::DotF32, (&[I32; 3], Some(F32)))
                        }
                        (b"clavenar_math", b"dot_f32_batch") => {
                            requires_memory = true;
                            requires_float_arithmetic = true;
                            (FunctionKind::DotF32Batch, (&[I32; 5], None))
                        }
                        _ => return Err(Error::UnsupportedModule),
                    };
                // Command imports can refer to the same WASI operation from
                // multiple function indices. Each declaration uses one slot.
                let wasi_command_import = matches!(
                    (entry_kind, kind),
                    (EntryKind::Command, FunctionKind::Wasi(_))
                );
                if !wasi_command_import
                    && functions_by_index[..index]
                        .iter()
                        .any(|function| function.kind == kind)
                {
                    return Err(Error::UnsupportedModule);
                }
                if imports.byte()? != 0 {
                    return Err(Error::UnsupportedModule);
                }
                let signature_index = imports.leb32(false)? as usize;
                let signature = *signatures[..type_count]
                    .get(signature_index)
                    .ok_or(Error::InvalidModule)?;
                if (signature.parameters(), signature.results())
                    != (expected.0, expected.1.as_slice())
                {
                    return Err(Error::InvalidModule);
                }
                functions_by_index[index] = Function {
                    signature,
                    kind,
                    ..Function::default()
                };
            }
            imports.finish()?;
        }

        let mut functions = module.section(3)?;
        let defined = functions.count(MAX_FUNCTIONS - imported)?;
        let function_count = imported + defined;
        let mut decoded = Self {
            instructions: [Instruction::Nop; MAX_INSTRUCTIONS],
            length: 0,
            functions: functions_by_index,
            function_count,
            declared_references: 0,
            signatures,
            type_count,
            table: None,
            passive_elements: [ElementSegment::EMPTY; MAX_ELEMENT_SEGMENTS],
            element_count: 0,
            required_streams,
            bindings,
            preopens_input,
            entry: 0,
            entry_kind,
            initializer: None,
            globals: [Global::default(); MAX_GLOBALS],
            global_count: 0,
            memory: None,
            passive_data: [&[]; MAX_DATA_SEGMENTS],
            requires_float_arithmetic,
            #[cfg(all(target_arch = "riscv64", target_os = "none"))]
            riscv_vector: false,
        };
        for function in &mut decoded.functions[imported..function_count] {
            let index = functions.leb32(false)? as usize;
            function.signature = *signatures[..type_count]
                .get(index)
                .ok_or(Error::InvalidModule)?;
        }
        functions.finish()?;

        if let Some(mut tables) = module.optional_section(4)? {
            if tables.count(1)? != 0 {
                decoded.table = Some(Table::read(&mut tables)?);
            }
            tables.finish()?;
        }
        if let Some(mut memories) = module.optional_section(5)? {
            if memories.count(1)? != 0 {
                decoded.memory = Some(Memory::new(Some(MemoryLimits::read(&mut memories)?)));
            }
            memories.finish()?;
        }
        if requires_memory && decoded.memory.is_none() {
            return Err(Error::InvalidModule);
        }
        if let Some(mut globals) = module.optional_section(6)? {
            decoded.global_count = globals.count(MAX_GLOBALS)?;
            for global in &mut decoded.globals[..decoded.global_count] {
                *global = Global::read(&mut globals, function_count)?;
                if global.kind == FuncRef
                    && let Some(index) = reference_index(global.initial)
                {
                    decoded.declared_references |= 1 << index;
                }
            }
            globals.finish()?;
        }

        let mut exports = module.section(7)?;
        decoded.entry = decoded.read_exports(&mut exports)?;
        exports.finish()?;

        if let Some(mut initializer) = module.optional_section(8)? {
            let index = initializer.leb32(false)? as usize;
            initializer.finish()?;
            if index >= function_count || decoded.functions[index].signature != Signature::default()
            {
                return Err(Error::InvalidModule);
            }
            decoded.initializer = Some(index as u8);
        }
        if let Some(mut elements) = module.optional_section(9)? {
            decoded.read_elements(&mut elements)?;
            elements.finish()?;
        }
        let declared_data = if let Some(mut count) = module.optional_section(12)? {
            let segments = count.count(MAX_DATA_SEGMENTS)?;
            count.finish()?;
            Some(segments)
        } else {
            None
        };
        let mut code = module.section(10)?;
        if code.leb32(false)? as usize != defined {
            return Err(Error::InvalidModule);
        }
        for index in imported..function_count {
            let mut body = Reader(code.vector()?);
            let signature = decoded.functions[index].signature;
            let mut locals = [I32; MAX_FUNCTION_PARAMETERS + MAX_LOCALS];
            let parameters = signature.parameters();
            locals[..parameters.len()].copy_from_slice(parameters);
            let count =
                parameters.len() + parse_locals(&mut body, &mut locals[parameters.len()..])?;
            let start = decoded.length as u16;
            let mut labels = [Label::new(0, &[]); MAX_NESTING + 1];
            labels[0] = Label::new(0, signature.results());
            parse_sequence(
                &mut body,
                &mut decoded,
                &locals[..count],
                &mut labels,
                0,
                Signature {
                    arity: 0,
                    ..signature
                },
                declared_data,
            )?
            .expect_end()?;
            labels[0].resolve(&mut decoded);
            body.finish()?;
            decoded.functions[index] = Function {
                signature,
                start,
                end: decoded.length as u16,
                kind: FunctionKind::Defined,
            };
        }
        code.finish()?;
        let mut data_count = 0;
        if let Some(mut data) = module.optional_section(11)? {
            data_count = data.count(MAX_DATA_SEGMENTS)?;
            for segment in &mut decoded.passive_data[..data_count] {
                match data.leb32(false)? {
                    0 => {}
                    1 => {
                        *segment = data.vector()?;
                        continue;
                    }
                    2 if data.leb32(false)? == 0 => {}
                    2 => return Err(Error::InvalidModule),
                    _ => return Err(Error::UnsupportedModule),
                }
                let offset = data.constant_expression(I32)? as u32;
                let bytes = data.vector()?;
                let memory = decoded.memory.as_mut().ok_or(Error::InvalidModule)?;
                memory.write(offset, 0, bytes)?;
            }
            data.finish()?;
        }
        if declared_data.is_some_and(|count| count != data_count) {
            return Err(Error::InvalidModule);
        }
        if module.next_section()?.is_some() {
            return Err(Error::UnsupportedModule);
        }
        Ok(decoded)
    }

    fn read_exports(&mut self, exports: &mut Reader<'_>) -> Result<usize, Error> {
        let count = exports.count(MAX_EXPORTS)?;
        let mut names = [""; MAX_EXPORTS];
        let mut entry = None;
        for i in 0..count {
            let name = core::str::from_utf8(exports.vector()?).map_err(|_| Error::InvalidModule)?;
            if names[..i].contains(&name) {
                return Err(Error::InvalidModule);
            }
            names[i] = name;
            let kind = exports.byte()?;
            let index = exports.leb32(false)? as usize;
            let length = match kind {
                0 => self.function_count,
                1 => usize::from(self.table.is_some()),
                2 => usize::from(self.memory.is_some()),
                3 => self.global_count,
                _ => return Err(Error::UnsupportedModule),
            };
            if index >= length {
                return Err(Error::InvalidModule);
            }
            if kind == 0 {
                self.declared_references |= 1 << index;
            }
            if name == self.entry_kind.name() {
                if kind == 0 && usize::from(self.functions[index].signature.arity) > MAX_PARAMETERS
                {
                    return Err(Error::LimitExceeded);
                }
                if kind != 0
                    || !self.entry_kind.accepts(self.functions[index].signature)
                    || self.functions[index].kind != FunctionKind::Defined
                {
                    return Err(Error::UnsupportedModule);
                }
                entry = Some(index);
            }
        }
        entry.ok_or(Error::UnsupportedModule)
    }

    fn read_elements(&mut self, elements: &mut Reader<'_>) -> Result<(), Error> {
        self.element_count = elements.count(MAX_ELEMENT_SEGMENTS)?;
        for passive in &mut self.passive_elements[..self.element_count] {
            let encoding = elements.leb32(false)?;
            if encoding > 7 {
                return Err(Error::UnsupportedModule);
            }
            // The low two bits select active, passive, explicit-table active or declarative mode.
            let mode = encoding & 3;
            let offset = if mode & 1 == 0 {
                if mode == 2 && elements.leb32(false)? != 0 {
                    return Err(Error::InvalidModule);
                }
                Some(elements.constant_expression(I32)? as u32 as usize)
            } else {
                None
            };
            let expressions = encoding & 4 != 0;
            let element_type = if expressions { 0x70 } else { 0 };
            if mode != 0 && elements.byte()? != element_type {
                return Err(Error::UnsupportedModule);
            }
            let segment = ElementSegment::read(elements, expressions, self.function_count)?;
            for &index in segment.references().iter().flatten() {
                self.declared_references |= 1 << index;
            }
            if let Some(start) = offset {
                let table = self.table.as_mut().ok_or(Error::InvalidModule)?;
                table
                    .slots(start, segment.length)?
                    .copy_from_slice(segment.references());
            } else if mode == 1 {
                *passive = segment;
            }
        }
        Ok(())
    }

    fn push_instruction(&mut self, instruction: Instruction) -> Result<usize, Error> {
        let index = self.length;
        *self
            .instructions
            .get_mut(index)
            .ok_or(Error::LimitExceeded)? = instruction;
        self.length += 1;
        Ok(index)
    }

    pub fn run_i32(&self) -> Result<i32, Error> {
        self.run_i32_with_args(&[])
    }

    pub fn run_i32_with_args(&self, arguments: &[i32]) -> Result<i32, Error> {
        let mut fuel = Fuel::new(DEFAULT_EXECUTION_STEPS)?;
        self.run_i32_metered(arguments, &mut fuel)
    }

    pub fn run_i32_metered(&self, arguments: &[i32], fuel: &mut Fuel) -> Result<i32, Error> {
        self.run_i32_with_wasi(arguments, fuel, None, None)
            .map(|(value, _)| value)
    }

    /// Returns the function result and number of captured stdout bytes.
    /// The output slice is updated only when evaluation completes.
    pub fn run_i32_with_stdout(
        &self,
        arguments: &[i32],
        fuel: &mut Fuel,
        stdout: &mut [u8],
    ) -> Result<(i32, usize), Error> {
        self.run_i32_with_wasi(arguments, fuel, None, Some(stdout))
    }

    /// Evaluates with caller-owned input and output buffers for the bound descriptors.
    pub fn run_i32_with_wasi(
        &self,
        arguments: &[i32],
        fuel: &mut Fuel,
        stdin: Option<&[u8]>,
        stdout: Option<&mut [u8]>,
    ) -> Result<(i32, usize), Error> {
        if self.entry_kind != EntryKind::Function {
            return Err(Error::EntryKind);
        }
        let (outcome, length) = self.evaluate(
            arguments,
            wasi::ArgumentList::default(),
            fuel,
            stdin,
            stdout,
            None,
        )?;
        let FunctionOutcome::Returned([value, ..]) = outcome else {
            unreachable!("only a WASI command can call proc_exit");
        };
        Ok((value as i32, length))
    }

    /// Runs `_start` with its bound descriptors and returns the exit status and output length.
    pub fn run_wasi_command(
        &self,
        fuel: &mut Fuel,
        stdin: Option<&[u8]>,
        stdout: Option<&mut [u8]>,
    ) -> Result<(u32, usize), Error> {
        self.run_wasi_command_with_args(&[], fuel, stdin, stdout)
    }

    /// Runs a command with an explicit argument vector, including any desired argv[0].
    pub fn run_wasi_command_with_args(
        &self,
        arguments: &[&[u8]],
        fuel: &mut Fuel,
        stdin: Option<&[u8]>,
        stdout: Option<&mut [u8]>,
    ) -> Result<(u32, usize), Error> {
        self.run_command(arguments, fuel, stdin, stdout, None)
    }

    /// Runs a command with an explicit read-only directory and optional separate stdin.
    pub fn run_wasi_command_with_files(
        &self,
        arguments: &[&[u8]],
        fuel: &mut Fuel,
        stdin: Option<&[u8]>,
        stdout: Option<&mut [u8]>,
        files: &[WasiInputFile<'_>],
    ) -> Result<(u32, usize), Error> {
        self.run_command(arguments, fuel, stdin, stdout, Some(files))
    }

    fn run_command(
        &self,
        arguments: &[&[u8]],
        fuel: &mut Fuel,
        stdin: Option<&[u8]>,
        stdout: Option<&mut [u8]>,
        files: Option<&[WasiInputFile<'_>]>,
    ) -> Result<(u32, usize), Error> {
        if self.entry_kind != EntryKind::Command {
            return Err(Error::EntryKind);
        }
        let arguments = wasi::ArgumentList::new(arguments)?;
        self.evaluate(&[], arguments, fuel, stdin, stdout, files)
            .map(|(outcome, length)| {
                let status = match outcome {
                    FunctionOutcome::Returned(_) => 0,
                    FunctionOutcome::Exited(status) => status,
                };
                (status, length)
            })
    }

    fn evaluate(
        &self,
        arguments: &[i32],
        command_arguments: wasi::ArgumentList<'_>,
        fuel: &mut Fuel,
        stdin: Option<&[u8]>,
        stdout: Option<&mut [u8]>,
        files: Option<&[WasiInputFile<'_>]>,
    ) -> Result<(FunctionOutcome, usize), Error> {
        if self.required_streams.stdout && stdout.is_none() {
            return Err(Error::MissingStdout);
        }
        if self.required_streams.stdin && stdin.is_none() {
            return Err(Error::MissingStdin);
        }
        let function = self.functions[self.entry];
        if arguments.len() != usize::from(function.signature.arity) {
            return Err(Error::ArgumentCount);
        }
        let directory = files.map(wasi::Preopen::from_files).transpose()?;
        let mut execution = Execution {
            fuel,
            globals: self.globals.map(|global| global.initial),
            memory: self.memory.clone().unwrap_or_else(|| Memory::new(None)),
            table: self.table,
            stdout: stdout
                .as_ref()
                .filter(|_| self.bindings.stdout)
                .map(|bytes| Stdout::new(bytes.len())),
            stdin: stdin
                .filter(|_| self.bindings.stdin)
                .map(SealedInput::new)
                .transpose()?,
            preopen: if self.preopens_input {
                directory.or_else(|| {
                    stdin
                        .filter(|_| self.bindings.stdin)
                        .map(wasi::Preopen::new)
                })
            } else {
                None
            },
            command_arguments,
            dropped_data: 0,
            dropped_elements: 0,
            #[cfg(all(target_arch = "riscv64", target_os = "none"))]
            riscv_vector: self.riscv_vector,
        };
        let mut operands = [0; MAX_PARAMETERS];
        for (slot, &argument) in operands.iter_mut().zip(arguments) {
            *slot = i128::from(argument);
        }
        let initialized = self
            .initializer
            .map(|index| {
                self.run_function(
                    self.functions[usize::from(index)],
                    &[],
                    &mut execution,
                    MAX_CALL_FRAMES,
                )
            })
            .transpose()?;
        let value = match initialized {
            Some(exit @ FunctionOutcome::Exited(_)) => exit,
            _ => self.run_function(
                function,
                &operands[..arguments.len()],
                &mut execution,
                MAX_CALL_FRAMES,
            )?,
        };
        let written = match (stdout, execution.stdout) {
            (Some(output), Some(capture)) => {
                let bytes = capture.captured();
                output[..bytes.len()].copy_from_slice(bytes);
                bytes.len()
            }
            _ => 0,
        };
        Ok((value, written))
    }

    fn run_function(
        &self,
        mut function: Function,
        arguments: &[i128],
        execution: &mut Execution<'_>,
        frames: usize,
    ) -> Result<FunctionOutcome, Error> {
        let frames = frames.checked_sub(1).ok_or(Error::Trap)?;
        let mut operands = [0; MAX_OPERANDS];
        let mut locals = [0; MAX_FUNCTION_PARAMETERS + MAX_LOCALS];
        locals[..arguments.len()].copy_from_slice(arguments);
        let mut depth = 0usize;
        // Parsing checked the height and type of every operand.
        let mut pc = usize::from(function.start);
        while pc < usize::from(function.end) {
            execution.fuel.charge(1)?;
            let instruction = self.instructions[pc];
            pc += 1;
            match instruction {
                Instruction::Nop => {}
                Instruction::Trap => return Err(Error::Trap),
                Instruction::Drop => depth -= 1,
                Instruction::Select => {
                    let first = depth - 3;
                    if operands[first + 2] == 0 {
                        operands[first] = operands[first + 1];
                    }
                    depth -= 2;
                }
                Instruction::If(otherwise) => {
                    depth -= 1;
                    if operands[depth] == 0 {
                        pc = usize::from(otherwise);
                    }
                }
                Instruction::Jump(target) => pc = usize::from(target),
                Instruction::BranchTable(count) => {
                    depth -= 1;
                    let selector = operands[depth] as u32;
                    pc += selector.min(u32::from(count)) as usize;
                }
                Instruction::Branch {
                    target,
                    base,
                    count,
                    conditional,
                } => {
                    if conditional {
                        depth -= 1;
                        if operands[depth] == 0 {
                            continue;
                        }
                    }
                    let base = usize::from(base);
                    let count = usize::from(count);
                    operands.copy_within(depth - count..depth, base);
                    depth = base + count;
                    pc = usize::from(target);
                }
                Instruction::LocalGet(index) => {
                    operands[depth] = locals[usize::from(index)];
                    depth += 1;
                }
                Instruction::LocalSet(index) => {
                    depth -= 1;
                    locals[usize::from(index)] = operands[depth];
                }
                Instruction::LocalTee(index) => {
                    locals[usize::from(index)] = operands[depth - 1];
                }
                Instruction::GlobalGet(index) => {
                    operands[depth] = execution.globals[usize::from(index)];
                    depth += 1;
                }
                Instruction::GlobalSet(index) => {
                    depth -= 1;
                    execution.globals[usize::from(index)] = operands[depth];
                }
                Instruction::MemorySize => {
                    operands[depth] = i128::from(execution.memory.pages());
                    depth += 1;
                }
                Instruction::MemoryGrow => {
                    let top = &mut operands[depth - 1];
                    *top = i128::from(execution.memory.grow(*top as u32));
                }
                Instruction::MemoryCopy | Instruction::MemoryFill => {
                    depth -= 3;
                    let destination = operands[depth] as u32;
                    let value = operands[depth + 1] as u32;
                    let count = operands[depth + 2] as u32 as usize;
                    execution.fuel.charge(count)?;
                    if matches!(instruction, Instruction::MemoryCopy) {
                        execution.memory.copy(destination, value, count)?;
                    } else {
                        execution.memory.fill(destination, value as u8, count)?;
                    }
                }
                Instruction::MemoryInit(segment) => {
                    depth -= 3;
                    let destination = operands[depth] as u32;
                    let source = operands[depth + 1] as u32 as usize;
                    let count = operands[depth + 2] as u32 as usize;
                    let data = if execution.dropped_data & (1 << segment) == 0 {
                        self.passive_data[usize::from(segment)]
                    } else {
                        &[]
                    };
                    let end = source.checked_add(count).ok_or(Error::Trap)?;
                    let bytes = data.get(source..end).ok_or(Error::Trap)?;
                    execution.fuel.charge(count)?;
                    execution.memory.write(destination, 0, bytes)?;
                }
                Instruction::DataDrop(segment) => execution.dropped_data |= 1 << segment,
                Instruction::TableInit(segment) => {
                    depth -= 3;
                    let destination = operands[depth] as u32 as usize;
                    let source = operands[depth + 1] as u32 as usize;
                    let count = operands[depth + 2] as u32 as usize;
                    let entries = if execution.dropped_elements & (1 << segment) == 0 {
                        self.passive_elements[usize::from(segment)].references()
                    } else {
                        &[]
                    };
                    let end = source.checked_add(count).ok_or(Error::Trap)?;
                    let references = entries.get(source..end).ok_or(Error::Trap)?;
                    let table = execution.table.as_mut().expect("validated table.init");
                    let slots = table.slots(destination, count)?;
                    execution.fuel.charge(count)?;
                    slots.copy_from_slice(references);
                }
                Instruction::ElementDrop(segment) => execution.dropped_elements |= 1 << segment,
                Instruction::TableCopy => {
                    depth -= 3;
                    let destination = operands[depth] as u32 as usize;
                    let source = operands[depth + 1] as u32 as usize;
                    let count = operands[depth + 2] as u32 as usize;
                    execution
                        .table
                        .as_mut()
                        .expect("validated table.copy")
                        .copy(destination, source, count, execution.fuel)?;
                }
                Instruction::TableSize => {
                    operands[depth] = execution
                        .table
                        .as_ref()
                        .expect("validated table.size")
                        .length as i128;
                    depth += 1;
                }
                Instruction::TableGrow => {
                    depth -= 1;
                    let count = operands[depth] as u32 as usize;
                    let top = &mut operands[depth - 1];
                    let value = reference_index(*top);
                    let previous = execution
                        .table
                        .as_mut()
                        .expect("validated table.grow")
                        .grow(value, count, execution.fuel)?;
                    *top = i128::from(previous);
                }
                Instruction::TableFill => {
                    depth -= 3;
                    let start = operands[depth] as u32 as usize;
                    let value = reference_index(operands[depth + 1]);
                    let count = operands[depth + 2] as u32 as usize;
                    let table = execution.table.as_mut().expect("validated table.fill");
                    let slots = table.slots(start, count)?;
                    execution.fuel.charge(count)?;
                    slots.fill(value);
                }
                Instruction::TableGet => {
                    let top = &mut operands[depth - 1];
                    let index = execution
                        .table
                        .as_ref()
                        .expect("validated table.get")
                        .get(*top as u32 as usize)?;
                    *top = i128::from(reference_value(index));
                }
                Instruction::TableSet => {
                    depth -= 2;
                    let index = operands[depth] as u32 as usize;
                    let value = reference_index(operands[depth + 1]);
                    execution
                        .table
                        .as_mut()
                        .expect("validated table.set")
                        .slots(index, 1)?[0] = value;
                }
                Instruction::RefIsNull => {
                    let top = &mut operands[depth - 1];
                    *top = i128::from(*top == 0);
                }
                Instruction::Load {
                    offset,
                    width,
                    signed,
                    value_type,
                } => {
                    let top = &mut operands[depth - 1];
                    let mut bytes = [0; 8];
                    execution
                        .memory
                        .read(*top as u32, offset, &mut bytes[..usize::from(width)])?;
                    let mut value = i64::from_le_bytes(bytes);
                    if signed {
                        let shift = 64 - 8 * u32::from(width);
                        value = (value << shift) >> shift;
                    }
                    *top = if matches!(value_type, I32 | F32) {
                        i128::from(value as i32)
                    } else {
                        i128::from(value)
                    };
                }
                Instruction::Store { offset, width } => {
                    depth -= 2;
                    execution.memory.write(
                        operands[depth] as u32,
                        offset,
                        &operands[depth + 1].to_le_bytes()[..usize::from(width)],
                    )?;
                }
                Instruction::Call {
                    index,
                    indirect,
                    tail,
                } => {
                    let index = usize::from(index);
                    let callee = if indirect {
                        depth -= 1;
                        let slot = operands[depth] as u32 as usize;
                        let function_index = execution
                            .table
                            .as_ref()
                            .expect("validated indirect call")
                            .get(slot)?
                            .ok_or(Error::Trap)?;
                        let callee = self.functions[usize::from(function_index)];
                        if callee.signature != self.signatures[index] {
                            return Err(Error::Trap);
                        }
                        callee
                    } else {
                        self.functions[index]
                    };
                    let input = depth - usize::from(callee.signature.arity);
                    let arguments = &operands[input..depth];
                    if tail && callee.kind == FunctionKind::Defined {
                        locals[..arguments.len()].copy_from_slice(arguments);
                        locals[arguments.len()..].fill(0);
                        depth = 0;
                        pc = usize::from(callee.start);
                        function = callee;
                        continue;
                    }
                    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
                    let riscv_vector = execution.riscv_vector;
                    #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
                    let riscv_vector = false;
                    let outcome = match callee.kind {
                        FunctionKind::Defined => {
                            self.run_function(callee, arguments, execution, frames)
                        }
                        FunctionKind::Wasi(import) => import.call(arguments, execution),
                        FunctionKind::DotI16 => math::dot_i16(
                            arguments.try_into().expect("validated dot_i16 signature"),
                            &execution.memory,
                            execution.fuel,
                            riscv_vector,
                        )
                        .map(FunctionOutcome::returned_i32),
                        FunctionKind::DotI16Batch { compact_rows } => math::dot_i16_batch(
                            arguments
                                .try_into()
                                .expect("validated dot_i16_batch signature"),
                            &mut execution.memory,
                            execution.fuel,
                            riscv_vector,
                            compact_rows,
                        )
                        .map(|()| FunctionOutcome::Returned([0; MAX_FUNCTION_RESULTS])),
                        FunctionKind::DotF32 => math::dot_f32(
                            arguments.try_into().expect("validated dot_f32 signature"),
                            &execution.memory,
                            execution.fuel,
                            riscv_vector,
                        )
                        .map(FunctionOutcome::returned_i32),
                        FunctionKind::DotF32Batch => math::dot_f32_batch(
                            arguments
                                .try_into()
                                .expect("validated dot_f32_batch signature"),
                            &mut execution.memory,
                            execution.fuel,
                            riscv_vector,
                        )
                        .map(|()| FunctionOutcome::Returned([0; MAX_FUNCTION_RESULTS])),
                    }?;
                    if tail {
                        return Ok(outcome);
                    }
                    let FunctionOutcome::Returned(values) = outcome else {
                        return Ok(outcome);
                    };
                    let count = usize::from(callee.signature.result_count);
                    depth = input + count;
                    operands[input..depth].copy_from_slice(&values[..count]);
                }
                Instruction::Const(value) => {
                    operands[depth] = i128::from(value);
                    depth += 1;
                }
                Instruction::Simd(operation) => {
                    operation.execute(&mut operands, &mut depth, execution)?;
                }
                Instruction::Unary(opcode) => {
                    let top = depth - 1;
                    let value = match opcode {
                        0x50
                        | 0x79..=0x7b
                        | 0x99..=0x9a
                        | 0xa7
                        | 0xac..=0xad
                        | 0xbd
                        | 0xbf
                        | 0xc2..=0xc4 => unary_wide(opcode, operands[top] as i64),
                        _ => i64::from(unary(opcode, operands[top] as i32)),
                    };
                    operands[top] = i128::from(value);
                }
                Instruction::Binary(opcode) => {
                    let left = depth - 2;
                    let value = match opcode {
                        0x51..=0x5a | 0x7c..=0x8a => {
                            binary_wide(opcode, operands[left] as i64, operands[left + 1] as i64)?
                        }
                        _ => i64::from(binary(
                            opcode,
                            operands[left] as i32,
                            operands[left + 1] as i32,
                        )?),
                    };
                    operands[left] = i128::from(value);
                    depth -= 1;
                }
                Instruction::FloatUnary(opcode) => {
                    let top = &mut operands[depth - 1];
                    *top = i128::from(float::unary(opcode, *top as i64));
                }
                Instruction::FloatBinary(opcode) => {
                    let left = depth - 2;
                    operands[left] = i128::from(float::binary(
                        opcode,
                        operands[left] as i64,
                        operands[left + 1] as i64,
                    ));
                    depth -= 1;
                }
                Instruction::FloatPromote => {
                    let top = &mut operands[depth - 1];
                    *top = i128::from(float::promote(*top as i64));
                }
                Instruction::FloatDemote => {
                    let top = &mut operands[depth - 1];
                    *top = i128::from(float::demote(*top as i64));
                }
                Instruction::FloatFromInteger {
                    source,
                    signed,
                    double,
                } => {
                    let top = &mut operands[depth - 1];
                    let value = if source == I32 && !signed {
                        i64::from(*top as u32)
                    } else {
                        *top as i64
                    };
                    *top = i128::from(float::from_integer(value, signed, double));
                }
                Instruction::FloatToInteger {
                    result,
                    signed,
                    saturating,
                    double,
                } => {
                    let top = &mut operands[depth - 1];
                    let width = if result == I32 { 32 } else { 64 };
                    *top = i128::from(float::to_integer(
                        *top as i64,
                        width,
                        signed,
                        saturating,
                        double,
                    )?);
                }
            }
        }
        Ok(FunctionOutcome::Returned([operands[0], operands[1]]))
    }
}

fn parse_locals(body: &mut Reader<'_>, locals: &mut [OperandType]) -> Result<usize, Error> {
    let groups = body.leb32(false)? as usize;
    if groups > MAX_LOCALS {
        return Err(Error::LimitExceeded);
    }
    let mut total = 0usize;
    for _ in 0..groups {
        let count = body.leb32(false)? as usize;
        let kind = OperandType::decode(body.byte()?)?;
        let end = total
            .checked_add(count)
            .filter(|&count| count <= MAX_LOCALS)
            .ok_or(Error::LimitExceeded)?;
        locals[total..end].fill(kind);
        total = end;
    }
    Ok(total)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Terminator {
    End,
    Else,
}

impl Terminator {
    fn expect_end(self) -> Result<(), Error> {
        (self == Self::End)
            .then_some(())
            .ok_or(Error::InvalidModule)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum OperandType {
    #[default]
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    Unknown,
}

use OperandType::{F32, F64, FuncRef, I32, I64, Unknown, V128};

impl OperandType {
    fn decode(value: u8) -> Result<Self, Error> {
        match value {
            0x7f => Ok(I32),
            0x7e => Ok(I64),
            0x7d => Ok(F32),
            0x7c => Ok(F64),
            0x7b => Ok(V128),
            0x70 => Ok(FuncRef),
            _ => Err(Error::UnsupportedModule),
        }
    }
}

struct Operands {
    types: [OperandType; MAX_OPERANDS],
    base: usize,
    depth: usize,
    unreachable: bool,
}

impl Operands {
    fn new(base: usize) -> Self {
        Self {
            types: [Unknown; MAX_OPERANDS],
            base,
            depth: base,
            unreachable: false,
        }
    }

    fn pop(&mut self, expected: OperandType) -> Result<OperandType, Error> {
        if self.depth == self.base {
            return self
                .unreachable
                .then_some(Unknown)
                .ok_or(Error::InvalidModule);
        }
        self.depth -= 1;
        let actual = self.types[self.depth];
        if actual != expected && actual != Unknown && expected != Unknown {
            return Err(Error::InvalidModule);
        }
        Ok(actual)
    }

    fn push(&mut self, kind: OperandType) -> Result<(), Error> {
        *self.types.get_mut(self.depth).ok_or(Error::LimitExceeded)? = kind;
        self.depth += 1;
        Ok(())
    }

    fn pop_types(&mut self, types: &[OperandType]) -> Result<(), Error> {
        for &kind in types.iter().rev() {
            self.pop(kind)?;
        }
        Ok(())
    }

    fn push_types(&mut self, types: &[OperandType]) -> Result<(), Error> {
        for &kind in types {
            self.push(kind)?;
        }
        Ok(())
    }

    fn mark_unreachable(&mut self) {
        self.unreachable = true;
        self.depth = self.base;
    }

    fn finish(mut self, results: &[OperandType]) -> Result<(), Error> {
        self.pop_types(results)?;
        (self.depth == self.base)
            .then_some(())
            .ok_or(Error::InvalidModule)
    }
}

#[derive(Clone, Copy)]
struct Label {
    base: u8,
    carried: [OperandType; MAX_FUNCTION_PARAMETERS],
    count: u8,
    first_branch: u16,
    continue_at: Option<u16>,
}

impl Label {
    const NO_BRANCH: u16 = u16::MAX;

    fn new(base: usize, types: &[OperandType]) -> Self {
        let mut carried = [Unknown; MAX_FUNCTION_PARAMETERS];
        carried[..types.len()].copy_from_slice(types);
        Self {
            base: base as u8,
            carried,
            count: types.len() as u8,
            first_branch: Self::NO_BRANCH,
            continue_at: None,
        }
    }

    fn types(&self) -> &[OperandType] {
        &self.carried[..usize::from(self.count)]
    }

    fn branch(&mut self, module: &mut Module<'_>, conditional: bool) -> Result<(), Error> {
        // Until the label closes, each branch links to the previous one.
        let branch = module.push_instruction(Instruction::Branch {
            target: self.continue_at.unwrap_or(self.first_branch),
            base: self.base,
            count: self.count,
            conditional,
        })?;
        if self.continue_at.is_none() {
            self.first_branch = branch as u16;
        }
        Ok(())
    }

    fn resolve(self, module: &mut Module<'_>) {
        let mut branch = self.first_branch;
        while branch != Self::NO_BRANCH {
            let Instruction::Branch { target, .. } = &mut module.instructions[usize::from(branch)]
            else {
                unreachable!("pending label branch");
            };
            branch = core::mem::replace(target, module.length as u16);
        }
    }
}

fn parse_sequence(
    body: &mut Reader<'_>,
    module: &mut Module<'_>,
    locals: &[OperandType],
    labels: &mut [Label; MAX_NESTING + 1],
    nesting: usize,
    signature: Signature,
    data_count: Option<usize>,
) -> Result<Terminator, Error> {
    let mut stack = Operands::new(usize::from(labels[nesting].base));
    stack.push_types(signature.parameters())?;
    loop {
        let opcode = body.byte()?;
        match opcode {
            0x00 => {
                module.push_instruction(Instruction::Trap)?;
                stack.mark_unreachable();
                continue;
            }
            0x0b | 0x05 => {
                stack.finish(signature.results())?;
                return Ok(if opcode == 0x0b {
                    Terminator::End
                } else {
                    Terminator::Else
                });
            }
            0x0c | 0x0d | 0x0f => {
                let label = if opcode == 0x0f {
                    0
                } else {
                    let relative = body.leb32(false)? as usize;
                    nesting.checked_sub(relative).ok_or(Error::InvalidModule)?
                };
                let label = &mut labels[label];
                let conditional = opcode == 0x0d;
                if conditional {
                    stack.pop(I32)?;
                }
                stack.pop_types(label.types())?;
                if conditional {
                    stack.push_types(label.types())?;
                } else {
                    stack.mark_unreachable();
                }
                label.branch(module, conditional)?;
                continue;
            }
            0x0e => {
                let count = body.leb32(false)? as usize;
                if count >= MAX_INSTRUCTIONS {
                    return Err(Error::LimitExceeded);
                }
                stack.pop(I32)?;
                module.push_instruction(Instruction::BranchTable(count as u16))?;
                let mut carried = None;
                // The selected entry is followed by a branch. The final
                // entry is the default for every out-of-range selector.
                for _ in 0..=count {
                    let relative = body.leb32(false)? as usize;
                    let index = nesting.checked_sub(relative).ok_or(Error::InvalidModule)?;
                    let label = &mut labels[index];
                    if carried.is_some_and(|first: Label| first.types() != label.types()) {
                        return Err(Error::InvalidModule);
                    }
                    carried = Some(*label);
                    label.branch(module, false)?;
                }
                if let Some(label) = carried {
                    stack.pop_types(label.types())?;
                }
                stack.mark_unreachable();
                continue;
            }
            0x02..=0x04 => {
                if nesting == MAX_NESTING {
                    return Err(Error::LimitExceeded);
                }
                let signature = body.block_signature(&module.signatures[..module.type_count])?;
                let parameters = signature.parameters();
                let results = signature.results();
                if opcode == 0x04 {
                    stack.pop(I32)?;
                }
                stack.pop_types(parameters)?;
                let inner = nesting + 1;
                // A loop branch re-enters with its parameters. Other labels carry their results.
                let carried = if opcode == 0x03 { parameters } else { results };
                labels[inner] = Label::new(stack.depth, carried);
                if opcode == 0x03 {
                    labels[inner].continue_at = Some(module.length as u16);
                }
                if opcode != 0x04 {
                    parse_sequence(body, module, locals, labels, inner, signature, data_count)?
                        .expect_end()?;
                } else {
                    let condition = module.push_instruction(Instruction::If(0))?;
                    let terminator =
                        parse_sequence(body, module, locals, labels, inner, signature, data_count)?;
                    match terminator {
                        Terminator::End if parameters == results => {
                            module.instructions[condition] = Instruction::If(module.length as u16);
                        }
                        Terminator::Else => {
                            let jump = module.push_instruction(Instruction::Jump(0))?;
                            module.instructions[condition] = Instruction::If(module.length as u16);
                            parse_sequence(
                                body, module, locals, labels, inner, signature, data_count,
                            )?
                            .expect_end()?;
                            module.instructions[jump] = Instruction::Jump(module.length as u16);
                        }
                        Terminator::End => return Err(Error::InvalidModule),
                    }
                }
                labels[inner].resolve(module);
                stack.push_types(results)?;
                continue;
            }
            0x10..=0x13 => {
                let index = body.leb32(false)? as usize;
                let indirect = opcode & 1 != 0;
                let tail = opcode & 2 != 0;
                let signature = if indirect {
                    let signature = *module.signatures[..module.type_count]
                        .get(index)
                        .ok_or(Error::InvalidModule)?;
                    if module.table.is_none() || body.leb32(false)? != 0 {
                        return Err(Error::InvalidModule);
                    }
                    stack.pop(I32)?;
                    signature
                } else {
                    module.functions[..module.function_count]
                        .get(index)
                        .ok_or(Error::InvalidModule)?
                        .signature
                };
                stack.pop_types(signature.parameters())?;
                if tail {
                    if signature.results() != labels[0].types() {
                        return Err(Error::InvalidModule);
                    }
                    stack.mark_unreachable();
                } else {
                    stack.push_types(signature.results())?;
                }
                module.push_instruction(Instruction::Call {
                    index: index as u8,
                    indirect,
                    tail,
                })?;
                continue;
            }
            0x1b | 0x1c => {
                let expected = if opcode == 0x1c {
                    if body.leb32(false)? != 1 {
                        return Err(Error::UnsupportedModule);
                    }
                    OperandType::decode(body.byte()?)?
                } else {
                    Unknown
                };
                stack.pop(I32)?;
                let right = stack.pop(expected)?;
                let expected = if right == Unknown { expected } else { right };
                let left = stack.pop(expected)?;
                let selected = if left == Unknown { expected } else { left };
                if opcode == 0x1b && selected == FuncRef {
                    return Err(Error::InvalidModule);
                }
                stack.push(selected)?;
                module.push_instruction(Instruction::Select)?;
                continue;
            }
            _ => {}
        }
        let (instruction, inputs, result): (_, &[OperandType], _) = match opcode {
            0x01 => (Instruction::Nop, &[], None),
            0x1a => (Instruction::Drop, &[Unknown], None),
            0x20..=0x22 => {
                let index = body.leb32(false)? as usize;
                let kind = locals.get(index).ok_or(Error::InvalidModule)?;
                let index = index as u8;
                match opcode {
                    0x20 => (Instruction::LocalGet(index), &[], Some(*kind)),
                    0x21 => (
                        Instruction::LocalSet(index),
                        core::slice::from_ref(kind),
                        None,
                    ),
                    _ => (
                        Instruction::LocalTee(index),
                        core::slice::from_ref(kind),
                        Some(*kind),
                    ),
                }
            }
            0x23 | 0x24 => {
                let index = body.leb32(false)? as usize;
                let global = module.globals[..module.global_count]
                    .get(index)
                    .ok_or(Error::InvalidModule)?;
                if opcode == 0x23 {
                    (Instruction::GlobalGet(index as u8), &[], Some(global.kind))
                } else {
                    if !global.mutable {
                        return Err(Error::InvalidModule);
                    }
                    (
                        Instruction::GlobalSet(index as u8),
                        core::slice::from_ref(&global.kind),
                        None,
                    )
                }
            }
            0x25 | 0x26 => {
                if module.table.is_none() || body.leb32(false)? != 0 {
                    return Err(Error::InvalidModule);
                }
                if opcode == 0x25 {
                    (Instruction::TableGet, &[I32], Some(FuncRef))
                } else {
                    (Instruction::TableSet, &[I32, FuncRef], None)
                }
            }
            0x28..=0x35 => {
                let width = match opcode {
                    0x2c | 0x2d | 0x30 | 0x31 => 1,
                    0x2e | 0x2f | 0x32 | 0x33 => 2,
                    0x29 | 0x2b => 8,
                    _ => 4,
                };
                let offset = memory_offset(body, module, width)?;
                let signed = matches!(opcode, 0x2c | 0x2e | 0x30 | 0x32 | 0x34);
                let value_type = match opcode {
                    0x29 | 0x30..=0x35 => I64,
                    0x2a => F32,
                    0x2b => F64,
                    _ => I32,
                };
                (
                    Instruction::Load {
                        offset,
                        width,
                        signed,
                        value_type,
                    },
                    &[I32],
                    Some(value_type),
                )
            }
            0x36..=0x3e => {
                let width = match opcode {
                    0x3a | 0x3c => 1,
                    0x3b | 0x3d => 2,
                    0x37 | 0x39 => 8,
                    _ => 4,
                };
                let offset = memory_offset(body, module, width)?;
                let inputs = match opcode {
                    0x37 | 0x3c..=0x3e => &[I32, I64],
                    0x38 => &[I32, F32],
                    0x39 => &[I32, F64],
                    _ => &[I32, I32],
                };
                (Instruction::Store { offset, width }, inputs, None)
            }
            0x3f | 0x40 => {
                if body.leb32(false)? != 0 || module.memory.is_none() {
                    return Err(Error::InvalidModule);
                }
                if opcode == 0x3f {
                    (Instruction::MemorySize, &[], Some(I32))
                } else {
                    (Instruction::MemoryGrow, &[I32], Some(I32))
                }
            }
            0x41 => (
                Instruction::Const(i64::from(body.leb32(true)? as i32)),
                &[],
                Some(I32),
            ),
            0x42 => (Instruction::Const(body.signed_i64()?), &[], Some(I64)),
            0x43 => (Instruction::Const(body.f32_bits()?), &[], Some(F32)),
            0x44 => (Instruction::Const(body.f64_bits()?), &[], Some(F64)),
            0x45 | 0x67..=0x69 | 0xc0..=0xc1 => (Instruction::Unary(opcode), &[I32], Some(I32)),
            0x46..=0x4f | 0x6a..=0x78 => (Instruction::Binary(opcode), &[I32, I32], Some(I32)),
            0x50 | 0xa7 => (Instruction::Unary(opcode), &[I64], Some(I32)),
            0x51..=0x5a => (Instruction::Binary(opcode), &[I64, I64], Some(I32)),
            0x5b..=0x60 => (Instruction::FloatBinary(opcode), &[F32, F32], Some(I32)),
            0x61..=0x66 => (Instruction::FloatBinary(opcode), &[F64, F64], Some(I32)),
            0x79..=0x7b | 0xc2..=0xc4 => (Instruction::Unary(opcode), &[I64], Some(I64)),
            0x7c..=0x8a => (Instruction::Binary(opcode), &[I64, I64], Some(I64)),
            0x8b | 0x8c => (Instruction::Unary(opcode), &[F32], Some(F32)),
            0x8d..=0x91 => (Instruction::FloatUnary(opcode), &[F32], Some(F32)),
            0x92..=0x98 => {
                module.requires_float_arithmetic |= opcode <= 0x95;
                (Instruction::FloatBinary(opcode), &[F32, F32], Some(F32))
            }
            0x99 | 0x9a => (Instruction::Unary(opcode), &[F64], Some(F64)),
            0x9b..=0x9f => (Instruction::FloatUnary(opcode), &[F64], Some(F64)),
            0xa0..=0xa6 => {
                module.requires_float_arithmetic |= opcode <= 0xa3;
                (Instruction::FloatBinary(opcode), &[F64, F64], Some(F64))
            }
            0xac..=0xad => (Instruction::Unary(opcode), &[I32], Some(I64)),
            0xa8..=0xab | 0xae..=0xb1 => {
                let result = if opcode <= 0xab { I32 } else { I64 };
                let double = matches!(opcode, 0xaa..=0xab | 0xb0..=0xb1);
                let inputs = if double { &[F64] } else { &[F32] };
                (
                    Instruction::FloatToInteger {
                        result,
                        signed: opcode & 1 == 0,
                        saturating: false,
                        double,
                    },
                    inputs,
                    Some(result),
                )
            }
            0xb2..=0xb5 | 0xb7..=0xba => {
                let double = opcode >= 0xb7;
                let operation = opcode - if double { 0xb7 } else { 0xb2 };
                let source = if operation < 2 { I32 } else { I64 };
                let inputs = if source == I32 { &[I32] } else { &[I64] };
                (
                    Instruction::FloatFromInteger {
                        source,
                        signed: operation & 1 == 0,
                        double,
                    },
                    inputs,
                    Some(if double { F64 } else { F32 }),
                )
            }
            0xb6 => (Instruction::FloatDemote, &[F64], Some(F32)),
            0xbb => (Instruction::FloatPromote, &[F32], Some(F64)),
            0xbc => (Instruction::Unary(opcode), &[F32], Some(I32)),
            0xbd => (Instruction::Unary(opcode), &[F64], Some(I64)),
            0xbe => (Instruction::Unary(opcode), &[I32], Some(F32)),
            0xbf => (Instruction::Unary(opcode), &[I64], Some(F64)),
            0xd0 if body.byte()? == 0x70 => (Instruction::Const(0), &[], Some(FuncRef)),
            0xd1 => (Instruction::RefIsNull, &[FuncRef], Some(I32)),
            0xd2 => {
                let index = body.function_index(module.function_count)?;
                if module.declared_references & (1 << index) == 0 {
                    return Err(Error::InvalidModule);
                }
                (
                    Instruction::Const(reference_value(Some(index))),
                    &[],
                    Some(FuncRef),
                )
            }
            0xfc => {
                let bulk = body.leb32(false)?;
                match bulk {
                    0..=7 => {
                        let result = if bulk < 4 { I32 } else { I64 };
                        let double = bulk & 2 != 0;
                        let inputs = if double { &[F64] } else { &[F32] };
                        (
                            Instruction::FloatToInteger {
                                result,
                                signed: bulk & 1 == 0,
                                saturating: true,
                                double,
                            },
                            inputs,
                            Some(result),
                        )
                    }
                    8 | 9 => {
                        let index = body.leb32(false)? as usize;
                        if !data_count.is_some_and(|count| index < count) {
                            return Err(Error::InvalidModule);
                        }
                        if bulk == 9 {
                            (Instruction::DataDrop(index as u8), &[], None)
                        } else {
                            if module.memory.is_none() || body.leb32(false)? != 0 {
                                return Err(Error::InvalidModule);
                            }
                            (Instruction::MemoryInit(index as u8), &[I32, I32, I32], None)
                        }
                    }
                    10 | 11 => {
                        if module.memory.is_none()
                            || body.leb32(false)? != 0
                            || bulk == 10 && body.leb32(false)? != 0
                        {
                            return Err(Error::InvalidModule);
                        }
                        let instruction = if bulk == 10 {
                            Instruction::MemoryCopy
                        } else {
                            Instruction::MemoryFill
                        };
                        (instruction, &[I32, I32, I32], None)
                    }
                    12 | 13 => {
                        let segment = body.leb32(false)? as usize;
                        if segment >= module.element_count {
                            return Err(Error::InvalidModule);
                        }
                        if bulk == 13 {
                            (Instruction::ElementDrop(segment as u8), &[], None)
                        } else {
                            if module.table.is_none() || body.leb32(false)? != 0 {
                                return Err(Error::InvalidModule);
                            }
                            (
                                Instruction::TableInit(segment as u8),
                                &[I32, I32, I32],
                                None,
                            )
                        }
                    }
                    14..=17 => {
                        if module.table.is_none() || body.leb32(false)? != 0 {
                            return Err(Error::InvalidModule);
                        }
                        match bulk {
                            14 => {
                                if body.leb32(false)? != 0 {
                                    return Err(Error::InvalidModule);
                                }
                                (Instruction::TableCopy, &[I32, I32, I32], None)
                            }
                            15 => (Instruction::TableGrow, &[FuncRef, I32], Some(I32)),
                            16 => (Instruction::TableSize, &[], Some(I32)),
                            17 => (Instruction::TableFill, &[I32, FuncRef, I32], None),
                            _ => unreachable!("decoded table instruction"),
                        }
                    }
                    _ => return Err(Error::UnsupportedModule),
                }
            }
            0xfd => {
                let (operation, inputs, output) = simd::Instruction::decode(body, module)?;
                module.requires_float_arithmetic |= operation.requires_float_arithmetic();
                (Instruction::Simd(operation), inputs, output)
            }
            _ => return Err(Error::UnsupportedModule),
        };
        stack.pop_types(inputs)?;
        if let Some(result) = result {
            stack.push(result)?;
        }
        module.push_instruction(instruction)?;
    }
}

fn memory_offset(body: &mut Reader<'_>, module: &Module<'_>, width: u8) -> Result<u32, Error> {
    if module.memory.is_none() || body.leb32(false)? > width.trailing_zeros() {
        return Err(Error::InvalidModule);
    }
    body.leb32(false)
}

fn unary(opcode: u8, value: i32) -> i32 {
    match opcode {
        0x45 => i32::from(value == 0),
        0x67 => value.leading_zeros() as i32,
        0x68 => value.trailing_zeros() as i32,
        0x69 => value.count_ones() as i32,
        0x8b => value & i32::MAX,
        0x8c => value ^ i32::MIN,
        0xbc | 0xbe => value,
        0xc0 => i32::from(value as i8),
        0xc1 => i32::from(value as i16),
        _ => unreachable!("decoded unary instruction"),
    }
}

fn binary(opcode: u8, lhs: i32, rhs: i32) -> Result<i32, Error> {
    let result = match opcode {
        0x46 => i32::from(lhs == rhs),
        0x47 => i32::from(lhs != rhs),
        0x48 => i32::from(lhs < rhs),
        0x49 => i32::from((lhs as u32) < (rhs as u32)),
        0x4a => i32::from(lhs > rhs),
        0x4b => i32::from((lhs as u32) > (rhs as u32)),
        0x4c => i32::from(lhs <= rhs),
        0x4d => i32::from((lhs as u32) <= (rhs as u32)),
        0x4e => i32::from(lhs >= rhs),
        0x4f => i32::from((lhs as u32) >= (rhs as u32)),
        0x6a => lhs.wrapping_add(rhs),
        0x6b => lhs.wrapping_sub(rhs),
        0x6c => lhs.wrapping_mul(rhs),
        0x6d => lhs.checked_div(rhs).ok_or(Error::Trap)?,
        0x6e => (lhs as u32).checked_div(rhs as u32).ok_or(Error::Trap)? as i32,
        0x6f if rhs == -1 => 0,
        0x6f => lhs.checked_rem(rhs).ok_or(Error::Trap)?,
        0x70 => (lhs as u32).checked_rem(rhs as u32).ok_or(Error::Trap)? as i32,
        0x71 => lhs & rhs,
        0x72 => lhs | rhs,
        0x73 => lhs ^ rhs,
        0x74 => lhs.wrapping_shl(rhs as u32),
        0x75 => lhs.wrapping_shr(rhs as u32),
        0x76 => (lhs as u32).wrapping_shr(rhs as u32) as i32,
        0x77 => lhs.rotate_left(rhs as u32),
        0x78 => lhs.rotate_right(rhs as u32),
        _ => unreachable!("decoded binary instruction"),
    };
    Ok(result)
}

fn unary_wide(opcode: u8, value: i64) -> i64 {
    match opcode {
        0x50 => i64::from(value == 0),
        0x79 => i64::from(value.leading_zeros()),
        0x7a => i64::from(value.trailing_zeros()),
        0x7b => i64::from(value.count_ones()),
        0x99 => value & i64::MAX,
        0x9a => value ^ i64::MIN,
        0xa7 | 0xac | 0xc4 => i64::from(value as i32),
        0xad => i64::from(value as u32),
        0xbd | 0xbf => value,
        0xc2 => i64::from(value as i8),
        0xc3 => i64::from(value as i16),
        _ => unreachable!("decoded wide unary instruction"),
    }
}

fn binary_wide(opcode: u8, lhs: i64, rhs: i64) -> Result<i64, Error> {
    let result = match opcode {
        0x51 => i64::from(lhs == rhs),
        0x52 => i64::from(lhs != rhs),
        0x53 => i64::from(lhs < rhs),
        0x54 => i64::from((lhs as u64) < (rhs as u64)),
        0x55 => i64::from(lhs > rhs),
        0x56 => i64::from((lhs as u64) > (rhs as u64)),
        0x57 => i64::from(lhs <= rhs),
        0x58 => i64::from((lhs as u64) <= (rhs as u64)),
        0x59 => i64::from(lhs >= rhs),
        0x5a => i64::from((lhs as u64) >= (rhs as u64)),
        0x7c => lhs.wrapping_add(rhs),
        0x7d => lhs.wrapping_sub(rhs),
        0x7e => lhs.wrapping_mul(rhs),
        0x7f => lhs.checked_div(rhs).ok_or(Error::Trap)?,
        0x80 => (lhs as u64).checked_div(rhs as u64).ok_or(Error::Trap)? as i64,
        0x81 if rhs == -1 => 0,
        0x81 => lhs.checked_rem(rhs).ok_or(Error::Trap)?,
        0x82 => (lhs as u64).checked_rem(rhs as u64).ok_or(Error::Trap)? as i64,
        0x83 => lhs & rhs,
        0x84 => lhs | rhs,
        0x85 => lhs ^ rhs,
        0x86 => lhs.wrapping_shl(rhs as u32),
        0x87 => lhs.wrapping_shr(rhs as u32),
        0x88 => (lhs as u64).wrapping_shr(rhs as u32) as i64,
        0x89 => lhs.rotate_left(rhs as u32),
        0x8a => lhs.rotate_right(rhs as u32),
        _ => unreachable!("decoded wide binary instruction"),
    };
    Ok(result)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (bytes, remaining) = self
            .0
            .split_at_checked(length)
            .ok_or(Error::InvalidModule)?;
        self.0 = remaining;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn leb32(&mut self, signed: bool) -> Result<u32, Error> {
        let mut value = 0;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            let bits = byte & 0x7f;
            let done = byte & 0x80 == 0;
            if shift == 28 {
                let fits = if signed {
                    bits <= 7 || bits >= 0x78
                } else {
                    bits <= 15
                };
                if !done || !fits {
                    return Err(Error::InvalidModule);
                }
            }
            value |= u32::from(bits) << shift;
            if done {
                if signed && bits & 0x40 != 0 && shift < 28 {
                    value |= u32::MAX << (shift + 7);
                }
                return Ok(value);
            }
        }
        Err(Error::InvalidModule)
    }

    fn signed_i64(&mut self) -> Result<i64, Error> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && !matches!(byte, 0x00 | 0x7f) {
                return Err(Error::InvalidModule);
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if shift < 63 && byte & 0x40 != 0 {
                    value |= u64::MAX << (shift + 7);
                }
                return Ok(value as i64);
            }
        }
        Err(Error::InvalidModule)
    }

    fn f32_bits(&mut self) -> Result<i64, Error> {
        Ok(i64::from(i32::from_le_bytes(
            self.take(4)?.try_into().unwrap(),
        )))
    }

    fn f64_bits(&mut self) -> Result<i64, Error> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn vector(&mut self) -> Result<&'a [u8], Error> {
        let length = self.leb32(false)? as usize;
        self.take(length)
    }

    fn count(&mut self, max: usize) -> Result<usize, Error> {
        let count = self.leb32(false)? as usize;
        if count > max {
            return Err(Error::LimitExceeded);
        }
        Ok(count)
    }

    fn block_signature(&mut self, signatures: &[Signature]) -> Result<Signature, Error> {
        match *self.0.first().ok_or(Error::InvalidModule)? {
            0x40 => {
                self.byte()?;
                Ok(Signature::default())
            }
            0x41..=0x7f => Ok(Signature {
                results: [OperandType::decode(self.byte()?)?, I32],
                result_count: 1,
                ..Signature::default()
            }),
            _ => signatures
                .get(self.leb32(true)? as usize)
                .copied()
                .ok_or(Error::InvalidModule),
        }
    }

    fn function_index(&mut self, function_count: usize) -> Result<u8, Error> {
        let index = self.leb32(false)? as usize;
        (index < function_count)
            .then_some(index as u8)
            .ok_or(Error::InvalidModule)
    }

    fn reference_expression(&mut self, function_count: usize) -> Result<Option<u8>, Error> {
        let index = match self.byte()? {
            0xd0 if self.byte()? == 0x70 => None,
            0xd2 => Some(self.function_index(function_count)?),
            _ => return Err(Error::UnsupportedModule),
        };
        if self.byte()? != 0x0b {
            return Err(Error::InvalidModule);
        }
        Ok(index)
    }

    fn constant_expression(&mut self, kind: OperandType) -> Result<i128, Error> {
        let value = match (kind, self.byte()?) {
            (I32, 0x41) => i128::from(self.leb32(true)? as i32),
            (I64, 0x42) => i128::from(self.signed_i64()?),
            (F32, 0x43) => i128::from(self.f32_bits()?),
            (F64, 0x44) => i128::from(self.f64_bits()?),
            (V128, 0xfd) if self.leb32(false)? == simd::CONST => {
                i128::from_le_bytes(self.take(16)?.try_into().unwrap())
            }
            _ => return Err(Error::UnsupportedModule),
        };
        if self.byte()? != 0x0b {
            return Err(Error::UnsupportedModule);
        }
        Ok(value)
    }

    fn finish(&self) -> Result<(), Error> {
        self.0.is_empty().then_some(()).ok_or(Error::InvalidModule)
    }

    fn next_section(&mut self) -> Result<Option<(u8, Self)>, Error> {
        while !self.0.is_empty() {
            let id = self.byte()?;
            let mut section = Self(self.vector()?);
            if id != 0 {
                return Ok(Some((id, section)));
            }
            core::str::from_utf8(section.vector()?).map_err(|_| Error::InvalidModule)?;
        }
        Ok(None)
    }

    fn section(&mut self, expected: u8) -> Result<Self, Error> {
        let (id, section) = self.next_section()?.ok_or(Error::InvalidModule)?;
        if id != expected {
            return Err(Error::UnsupportedModule);
        }
        Ok(section)
    }

    fn optional_section(&mut self, expected: u8) -> Result<Option<Self>, Error> {
        let mut remaining = Self(self.0);
        match remaining.next_section()? {
            Some((id, section)) if id == expected => {
                *self = remaining;
                Ok(Some(section))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    const MODULE_HEADER: &[u8] =
        b"\0asm\x01\0\0\0\x01\x05\x01\x60\0\x01\x7f\x03\x02\x01\0\x07\x07\x01\x03run\0\0";

    fn module(instructions: &[u8]) -> Vec<u8> {
        module_with_locals(&[0], instructions)
    }

    fn module_with_locals(locals: &[u8], instructions: &[u8]) -> Vec<u8> {
        let mut code = std::vec![1];
        append_leb_count(&mut code, locals.len() + instructions.len());
        code.extend(locals);
        code.extend(instructions);
        let mut bytes = MODULE_HEADER.to_vec();
        bytes.push(10);
        append_leb_count(&mut bytes, code.len());
        bytes.extend(code);
        bytes
    }

    fn append_leb_count(bytes: &mut Vec<u8>, mut count: usize) {
        while count >= 128 {
            bytes.push((count & 127) as u8 | 0x80);
            count >>= 7;
        }
        bytes.push(count as u8);
    }

    fn with_parameters(mut module: Vec<u8>, parameter_types: &[u8]) -> Vec<u8> {
        module[9] += parameter_types.len() as u8;
        module[12] = parameter_types.len() as u8;
        module.splice(13..13, parameter_types.iter().copied());
        module
    }

    fn with_functions(types: &[u8], function_types: &[u8], entry: u8, bodies: &[&[u8]]) -> Vec<u8> {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        bytes.extend([1, types.len() as u8]);
        bytes.extend(types);
        bytes.extend([
            3,
            (function_types.len() + 1) as u8,
            function_types.len() as u8,
        ]);
        bytes.extend(function_types);
        bytes.extend([7, 7, 1, 3, b'r', b'u', b'n', 0, entry]);
        let mut code = std::vec![bodies.len() as u8];
        for body in bodies {
            append_leb_count(&mut code, body.len());
            code.extend(*body);
        }
        bytes.push(10);
        append_leb_count(&mut bytes, code.len());
        bytes.extend(code);
        bytes
    }

    #[test]
    fn runs_the_initializer_with_fresh_globals_and_shared_fuel() {
        let mut bytes = with_functions(
            &[2, 0x60, 0, 0, 0x60, 0, 1, 0x7f],
            &[0, 1],
            1,
            &[b"\0\x23\0\x41\x01\x6a\x24\0\x0b", b"\0\x23\0\x0b"],
        );
        bytes.splice(32..32, [8, 1, 0]);
        bytes.splice(23..23, [6, 6, 1, 0x7f, 1, 0x41, 41, 0x0b]);
        let parsed = Module::parse(&bytes).unwrap();
        assert_eq!(parsed.run_i32(), Ok(42));
        assert_eq!(parsed.run_i32(), Ok(42));
        assert_eq!(
            parsed.run_i32_metered(&[], &mut Fuel::new(4).unwrap()),
            Err(Error::FuelExhausted),
        );

        bytes[42] = 1; // The exported function has a result, so it cannot initialize the module.
        assert!(matches!(Module::parse(&bytes), Err(Error::InvalidModule)));
        bytes[42] = 2;
        assert!(matches!(Module::parse(&bytes), Err(Error::InvalidModule)));
    }

    #[test]
    fn evaluates_signed_constants() {
        assert_eq!(eval_i32(&module(&[0x41, 42, 0x0b])), Ok(42));
        assert_eq!(eval_i32(&module(&[0x41, 0xff, 0x7f, 0x0b])), Ok(-1));
        assert_eq!(
            eval_i32(&module(&[0x41, 0xff, 0xff, 0xff, 0xff, 7, 0x0b])),
            Ok(i32::MAX)
        );
        assert_eq!(
            eval_i32(&module(&[0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x0b])),
            Ok(i32::MIN)
        );
    }

    #[test]
    fn validates_lengths_and_integer_encodings() {
        let complete = module(&[0x41, 42, 0x0b]);
        for end in 0..complete.len() {
            assert!(eval_i32(&complete[..end]).is_err());
        }
        for invalid in [0x08, 0x77, 0x80] {
            let bytes = module(&[0x41, 0xff, 0xff, 0xff, 0xff, invalid, 0x0b]);
            assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
        }
        assert_eq!(
            eval_i32(&[0; MAX_MODULE_BYTES + 1]),
            Err(Error::ModuleTooLarge)
        );
    }

    #[test]
    fn rejects_imports_and_unsupported_instructions() {
        let mut imports = module(&[0x41, 42, 0x0b]);
        imports.splice(15..15, [2, 7, 1, 1, b'm', 1, b'f', 0, 0]);
        assert_eq!(eval_i32(&imports), Err(Error::UnsupportedModule));
        assert_eq!(
            eval_i32(&module(&[0x14, 0, 0x0b])),
            Err(Error::UnsupportedModule)
        );
    }

    #[test]
    fn accepts_custom_sections_and_checks_their_framing() {
        let mut bytes = module(&[0x41, 42, 0x0b]);
        bytes.splice(8..8, [0, 3, 1, b'n', 0x80]);
        assert_eq!(eval_i32(&bytes), Ok(42));
        bytes.extend([0, 1, 0x80]);
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
    }

    #[test]
    fn sign_extends_packed_integer_features() {
        for (opcode, immediate, expected) in [
            (0xc0, &[0x80, 1][..], -128),
            (0xc1, &[0x80, 0x80, 2], -32768),
            (0xc0, &[0xff, 2], 127),
            (0xc1, &[1], 1),
        ] {
            let mut code = Vec::from([0x41]);
            code.extend_from_slice(immediate);
            code.extend_from_slice(&[opcode, 0x0b]);
            assert_eq!(eval_i32(&module(&code)), Ok(expected));
        }
    }

    #[test]
    fn evaluates_wrapping_integer_arithmetic() {
        let bytes = module(&[0x41, 40, 0x41, 2, 0x6a, 0x41, 3, 0x6b, 0x41, 2, 0x6c, 0x0b]);
        assert_eq!(eval_i32(&bytes), Ok(78));
        let bytes = module(&[0x41, 0xff, 0xff, 0xff, 0xff, 7, 0x41, 1, 0x6a, 0x0b]);
        assert_eq!(eval_i32(&bytes), Ok(i32::MIN));
    }

    #[test]
    fn distinguishes_signed_and_unsigned_comparisons() {
        for (opcode, expected) in (0x46..=0x4f).zip([0, 1, 1, 0, 0, 1, 1, 0, 0, 1]) {
            let bytes = module(&[0x41, 0x7f, 0x41, 0, opcode, 0x0b]);
            assert_eq!(eval_i32(&bytes), Ok(expected), "opcode {opcode:#x}");
        }
        assert_eq!(eval_i32(&module(&[0x41, 0, 0x45, 0x0b])), Ok(1));
        assert_eq!(eval_i32(&module(&[0x41, 0x7f, 0x45, 0x0b])), Ok(0));
        assert_eq!(eval_i32(&module(&[0x45, 0x0b])), Err(Error::InvalidModule));
    }

    #[test]
    fn evaluates_bitwise_operations_with_masked_shift_counts() {
        for (opcode, lhs, rhs, expected) in [
            (0x71, 10, 12, 8),
            (0x72, 10, 12, 14),
            (0x73, 10, 12, 6),
            (0x74, 1, 33, 2),
            (0x75, 0x7f, 33, -1),
            (0x76, 0x7f, 33, i32::MAX),
            (0x77, 1, 33, 2),
            (0x78, 1, 33, i32::MIN),
        ] {
            let bytes = module(&[0x41, lhs, 0x41, rhs, opcode, 0x0b]);
            assert_eq!(eval_i32(&bytes), Ok(expected), "opcode {opcode:#x}");
        }
        assert_eq!(eval_i32(&module(&[0x41, 0, 0x67, 0x0b])), Ok(32));
        assert_eq!(eval_i32(&module(&[0x41, 8, 0x68, 0x0b])), Ok(3));
        assert_eq!(eval_i32(&module(&[0x41, 0x7f, 0x69, 0x0b])), Ok(32));
    }

    #[test]
    fn selects_and_drops_integer_operands() {
        let instructions = [0x41, 28, 0x41, 10, 0x41, 0, 0x1b, 0x0b];
        assert_eq!(eval_i32(&module(&instructions)), Ok(10));
        let typed = [0x41, 28, 0x41, 10, 0x41, 0x7f, 0x1c, 1, 0x7f, 0x0b];
        assert_eq!(eval_i32(&module(&typed)), Ok(28));
        let dropped = [0x41, 28, 0x41, 10, 0x1a, 0x0b];
        assert_eq!(eval_i32(&module(&dropped)), Ok(28));
        assert_eq!(eval_i32(&module(&[0x1a, 0x0b])), Err(Error::InvalidModule));
        assert_eq!(eval_i32(&module(&[0x1b, 0x0b])), Err(Error::InvalidModule));
        assert_eq!(
            eval_i32(&module(&[0x1c, 1, 0x6f, 0x0b])),
            Err(Error::UnsupportedModule)
        );
    }

    #[test]
    fn preserves_wide_intermediates_through_memory_and_arithmetic() {
        let instructions = [
            0x41, 0, 0x42, 0x80, 0x80, 0x80, 0x80, 0x10, // i64 value at bit 32
            0x37, 3, 0, 0x41, 0, 0x29, 3, 0, // store and load 8 bytes
            0x42, 32, 0x88, 0xa7, 0x0b, // shift and return the low word
        ];
        assert_eq!(eval_i32(&with_memory(&instructions)), Ok(1));
        let extended = module(&[0x41, 0x7f, 0xad, 0x42, 0x7f, 0x53, 0x0b]);
        assert_eq!(eval_i32(&extended), Ok(0));
        let division = module(&[0x42, 1, 0x42, 0, 0x7f, 0xa7, 0x0b]);
        assert_eq!(eval_i32(&division), Err(Error::Trap));
    }

    #[test]
    fn validates_signed_64_bit_immediates_and_operand_types() {
        for last in [0x00, 0x01, 0x7e, 0x7f, 0x80] {
            let mut instructions = [0x80; 13];
            instructions[0] = 0x42;
            instructions[10..].copy_from_slice(&[last, 0xa7, 0x0b]);
            let result = if matches!(last, 0x00 | 0x7f) {
                Ok(0)
            } else {
                Err(Error::InvalidModule)
            };
            assert_eq!(eval_i32(&module(&instructions)), result);
        }
        for instructions in [
            &[0x42, 1, 0x0b][..],
            &[0x42, 1, 0x41, 1, 0x6a, 0x0b],
            &[0x42, 1, 0x41, 2, 0x41, 1, 0x1b, 0x0b],
            &[0x00, 0x1c, 1, 0x7e, 0x45, 0x0b],
            &[0x02, 0x7f, 0x42, 1, 0x0c, 0, 0x0b, 0x0b],
        ] {
            assert_eq!(eval_i32(&module(instructions)), Err(Error::InvalidModule));
        }
        let select = module(&[0x42, 1, 0x42, 2, 0x41, 0, 0x1c, 1, 0x7e, 0xa7, 0x0b]);
        assert_eq!(eval_i32(&select), Ok(2));
    }

    #[test]
    fn carries_wide_values_through_internal_calls_and_control_flow() {
        let types = [2, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7e, 1, 0x7e];
        let entry = [
            0, 0x42, 0x80, 0x80, 0x80, 0x80, 0x10, // i64 value at bit 32
            0x10, 1, 0x42, 32, 0x88, 0xa7, 0x0b,
        ];
        let helper = [0, 0x02, 0x7e, 0x20, 0, 0x42, 1, 0x7c, 0x0c, 0, 0x0b, 0x0b];
        let valid = with_functions(&types, &[0, 1], 0, &[&entry, &helper]);
        assert_eq!(eval_i32(&valid), Ok(1));
        let unsupported_entry = with_functions(&types, &[0, 1], 1, &[&entry, &helper]);
        assert_eq!(eval_i32(&unsupported_entry), Err(Error::UnsupportedModule));

        let conditional = module(&[
            0x41, 1, 0x04, 0x7e, 0x42, 42, 0x05, 0x42, 3, 0x0b, 0xa7, 0x0b,
        ]);
        assert_eq!(eval_i32(&conditional), Ok(42));
        let incompatible_targets = module(&[
            0x02, 0x7f, 0x02, 0x7e, 0x42, 1, 0x41, 0, 0x0e, 1, 0, 1, 0x0b, 0xa7, 0x0b, 0x0b,
        ]);
        assert_eq!(eval_i32(&incompatible_targets), Err(Error::InvalidModule));
    }

    #[test]
    fn control_blocks_can_select_a_declared_type_index() {
        let types = [2, 0x60, 0, 1, 0x7f, 0x60, 0, 1, 0x7e];
        let entry = [0, 0x02, 0x81, 0, 0x42, 42, 0x0c, 0, 0x0b, 0xa7, 0x0b];
        let valid = with_functions(&types, &[0], 0, &[&entry]);
        assert_eq!(eval_i32(&valid), Ok(42));

        let mut missing_type = entry;
        missing_type[2] = 0x82;
        let invalid = with_functions(&types, &[0], 0, &[&missing_type]);
        assert_eq!(eval_i32(&invalid), Err(Error::InvalidModule));
    }

    #[test]
    fn typed_loops_carry_multiple_operands_and_restore_their_base() {
        let types = [2, 0x60, 0, 1, 0x7f, 0x60, 2, 0x7f, 0x7e, 1, 0x7f];
        let entry = [
            2, 1, 0x7f, 1, 0x7e, // counter and accumulator locals
            0x41, 5, 0x41, 3, 0x42, 40, 0x03, 1, // outer value and loop parameters
            0x21, 1, 0x21, 0, 0x41, 63, // save the parameters and leave a scratch operand
            0x20, 0, 0x41, 1, 0x6b, 0x22, 0, // decrement the counter
            0x20, 1, 0x42, 1, 0x7c, // increment the accumulator
            0x20, 0, 0x0d, 0, // repeat while the counter is nonzero
            0xa7, 0x21, 0, 0x1a, 0x1a, 0x20, 0, 0x0b, 0x6a, 0x0b,
        ];
        let module = with_functions(&types, &[0], 0, &[&entry]);
        assert_eq!(eval_i32(&module), Ok(48));
        let mut wrong_parameter = types;
        wrong_parameter[8] = 0x7f;
        let invalid = with_functions(&wrong_parameter, &[0], 0, &[&entry]);
        assert_eq!(eval_i32(&invalid), Err(Error::InvalidModule));
    }

    #[test]
    fn a_typed_conditional_can_pass_through_an_unchanged_parameter() {
        let types = [2, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f];
        let mut entry = [0, 0x41, 42, 0x41, 0, 0x04, 1, 0x41, 1, 0x6a, 0x0b, 0x0b];
        assert_eq!(
            eval_i32(&with_functions(&types, &[0], 0, &[&entry])),
            Ok(42)
        );
        entry[4] = 1;
        assert_eq!(
            eval_i32(&with_functions(&types, &[0], 0, &[&entry])),
            Ok(43)
        );
    }

    #[test]
    fn calls_and_branches_preserve_both_results_in_order() {
        let types = [2, 0x60, 0, 1, 0x7f, 0x60, 0, 2, 0x7f, 0x7e];
        let entry = [
            0, 0x41, 5, 0x10, 1, 0xa7, 0x6a, 0x6a, // add a direct call's results
            0x41, 0, 0x11, 1, 0, 0xa7, 0x6a, 0x6a, 0x0b, // add the indirect call's results
        ];
        let helper = [0, 0x02, 1, 0x41, 7, 0x41, 40, 0x42, 3, 0x0c, 0, 0x0b, 0x0b];
        let mut bytes = with_functions(&types, &[0, 1], 0, &[&entry, &helper]);
        bytes.splice(25..25, [4, 4, 1, 0x70, 0, 1]);
        bytes.splice(40..40, [9, 7, 1, 0, 0x41, 0, 0x0b, 1, 1]);
        assert_eq!(eval_i32(&bytes), Ok(91));

        let invalid_entry = with_functions(&types, &[0, 1], 1, &[&entry, &helper]);
        assert_eq!(eval_i32(&invalid_entry), Err(Error::UnsupportedModule));
    }

    #[test]
    fn tail_calls_reuse_a_frame_and_preserve_the_instruction_budget() {
        let types = [1, 0x60, 1, 0x7f, 1, 0x7f];
        let mut body = [
            1, 1, 0x7f, 0x20, 0, 0x45, 0x04, 0x40, // if the counter is zero
            0x20, 1, 0x41, 42, 0x6a, 0x0f, 0x0b, // return a fresh local plus 42
            0x41, 63, 0x21, 1, // change the local for this activation
            0x20, 0, 0x41, 1, 0x6b, 0x12, 0, 0x0b, // repeat with the decremented counter
        ];
        let bytes = with_functions(&types, &[0], 0, &[&body]);
        let parsed = Module::parse(&bytes).unwrap();
        assert_eq!(
            parsed.run_i32_metered(&[12], &mut Fuel::new(115).unwrap()),
            Ok(42)
        );
        assert_eq!(
            parsed.run_i32_metered(&[12], &mut Fuel::new(114).unwrap()),
            Err(Error::FuelExhausted)
        );

        body[body.len() - 3] = 0x10;
        let recursive = with_functions(&types, &[0], 0, &[&body]);
        assert_eq!(eval_i32_with_args(&recursive, &[12]), Err(Error::Trap));
    }

    #[test]
    fn indirect_calls_use_the_initialized_table_and_require_matching_types() {
        let types = [
            3, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f, 0x60, 0, 1, 0x7e,
        ];
        let entry = [0, 0x20, 0, 0x11, 1, 0, 0x0b];
        let narrow = [0, 0x41, 42, 0x0b];
        let wide = [0, 0x42, 42, 0x0b];
        let mut bytes = with_functions(&types, &[0, 1, 2], 0, &[&entry, &narrow, &wide]);
        let after_functions = 16 + types.len();
        let table = [4, 4, 1, 0x70, 0, 3];
        bytes.splice(after_functions..after_functions, table);
        let after_exports = after_functions + table.len() + 9;
        bytes.splice(
            after_exports..after_exports,
            [9, 8, 1, 0, 0x41, 0, 0x0b, 2, 1, 2],
        );
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[0]), Ok(42));
        for index in [1, 2, 3, -1] {
            assert_eq!(compiled.run_i32_with_args(&[index]), Err(Error::Trap));
        }
        bytes[after_exports + 9] = 3;
        assert_eq!(eval_i32_with_args(&bytes, &[0]), Err(Error::InvalidModule));

        // An explicit-table segment overwrites one live slot with a null reference.
        let expressions = [
            9, 22, 2, 4, 0x41, 0, 0x0b, 2, 0xd2, 1, 0x0b, 0xd2, 1, 0x0b, 6, 0, 0x41, 1, 0x0b, 0x70,
            1, 0xd0, 0x70, 0x0b,
        ];
        bytes.splice(after_exports..after_exports + 10, expressions);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[0]), Ok(42));
        assert_eq!(compiled.run_i32_with_args(&[1]), Err(Error::Trap));
        bytes[after_exports + 9] = 3;
        assert_eq!(eval_i32_with_args(&bytes, &[0]), Err(Error::InvalidModule));
    }

    #[test]
    fn function_references_are_typed_and_table_mutations_are_local() {
        let types = [1, 0x60, 0, 1, 0x7f];
        let helper = [0, 0x41, 42, 0x0b];
        let build = |body: &[u8]| {
            let mut bytes = with_functions(&types, &[0, 0], 0, &[body, &helper]);
            bytes.splice(20..20, [4, 4, 1, 0x70, 0, 2]);
            bytes.splice(35..35, [9, 7, 1, 0, 0x41, 0, 0x0b, 1, 1]);
            bytes
        };
        let copy_and_clear = [
            1, 1, 0x70, // one local, initially null
            0x41, 1, 0x41, 0, 0x25, 0, 0x26, 0, // copy slot 0 to slot 1
            0x41, 1, 0x11, 0, 0, // call the copied function
            0x41, 0, 0x20, 0, 0x26, 0, // clear slot 0 with the local
            0x41, 0, 0x25, 0, 0xd1, 0x6a, 0x0b, // add its null status
        ];
        let binary = build(&copy_and_clear);
        let parsed = Module::parse(&binary).unwrap();
        assert_eq!(parsed.run_i32(), Ok(43));
        assert_eq!(parsed.run_i32(), Ok(43));

        let null = [0, 0xd0, 0x70, 0xd1, 0x0b];
        assert_eq!(eval_i32(&build(&null)), Ok(1));
        for invalid in [
            &[0, 0x41, 0, 0xd1, 0x0b][..],
            &[0, 0x41, 0, 0x41, 1, 0x26, 0, 0x41, 0, 0x0b],
            &[0, 0xd0, 0x70, 0xd0, 0x70, 0x41, 0, 0x1b, 0xd1, 0x0b],
        ] {
            assert_eq!(eval_i32(&build(invalid)), Err(Error::InvalidModule));
        }
        let missing_slot = [0, 0x41, 2, 0x25, 0, 0xd1, 0x0b];
        assert_eq!(eval_i32(&build(&missing_slot)), Err(Error::Trap));
    }

    #[test]
    fn ref_func_uses_declarations_outside_function_bodies() {
        let types = [1, 0x60, 0, 1, 0x7f];
        let entry = [0, 0x41, 0, 0xd2, 1, 0x26, 0, 0x41, 0, 0x11, 0, 0, 0x0b];
        let helper = [0, 0x41, 42, 0x0b];
        let mut bytes = with_functions(&types, &[0, 0], 0, &[&entry, &helper]);
        bytes.splice(20..20, [4, 4, 1, 0x70, 0, 1]);
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));

        let mut declared_by_element = bytes.clone();
        declared_by_element.splice(35..35, [9, 5, 1, 3, 0, 1, 1]);
        assert_eq!(eval_i32(&declared_by_element), Ok(42));

        let mut declared_by_global = bytes.clone();
        declared_by_global.splice(26..26, [6, 6, 1, 0x70, 0, 0xd2, 1, 0x0b]);
        assert_eq!(eval_i32(&declared_by_global), Ok(42));

        bytes[27] += 4;
        bytes[28] += 1;
        bytes.splice(35..35, [1, b'f', 0, 1]);
        assert_eq!(eval_i32(&bytes), Ok(42));
    }

    #[test]
    fn ref_func_reaches_the_last_function_index() {
        let types = [1, 0x60, 0, 1, 0x7f];
        let last = (MAX_FUNCTIONS - 1) as u8;
        let entry = [0, 0x41, 0, 0xd2, last, 0x26, 0, 0x41, 0, 0x11, 0, 0, 0x0b];
        let helper = [0, 0x41, 42, 0x0b];
        let mut bodies = [helper.as_slice(); MAX_FUNCTIONS];
        bodies[0] = &entry;
        let mut bytes = with_functions(&types, &[0; MAX_FUNCTIONS], 0, &bodies);
        let after_functions = 13 + types.len() + MAX_FUNCTIONS;
        let table = [4, 4, 1, 0x70, 0, 1];
        bytes.splice(after_functions..after_functions, table);
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));

        let after_exports = after_functions + table.len() + 9;
        bytes.splice(after_exports..after_exports, [9, 5, 1, 3, 0, 1, last]);
        assert_eq!(eval_i32(&bytes), Ok(42));
    }

    #[test]
    fn passive_elements_initialize_only_the_current_execution() {
        let types = [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f];
        let mut entry = Vec::from([
            0, 0x20, 0, 0x04, 0x40, 0x41, 15, 0x41, 0, 0x41, 1, 0xfc, 12, 0, 0, 0xfc, 13, 0,
        ]);
        let tail = [0x0b, 0x41, 15, 0x11, 1, 0, 0x0b];
        let helper = [0, 0x41, 42, 0x0b];
        let build = |body: &[u8], mode| {
            let mut bytes = with_functions(&types, &[0, 1], 0, &[body, &helper]);
            let after_functions = 15 + types.len();
            let table = [4, 4, 1, 0x70, 0, 16];
            bytes.splice(after_functions..after_functions, table);
            let after_exports = after_functions + table.len() + 9;
            bytes.splice(
                after_exports..after_exports,
                [9, 7, 1, mode, 0x70, 1, 0xd2, 1, 0x0b],
            );
            bytes
        };
        entry.extend_from_slice(&tail);
        let binary = build(&entry, 5);
        let module = Module::parse(&binary).unwrap();
        assert_eq!(module.run_i32_with_args(&[1]), Ok(42));
        assert_eq!(module.run_i32_with_args(&[0]), Err(Error::Trap));
        assert_eq!(module.run_i32_with_args(&[1]), Ok(42));
        assert_eq!(
            eval_i32_with_args(&build(&entry, 7), &[1]),
            Err(Error::Trap)
        );

        // Dropping the segment preserves the live table but removes its copy source.
        entry.splice(18..18, [0x41, 15, 0x41, 0, 0x41, 1, 0xfc, 12, 0, 0]);
        assert_eq!(
            eval_i32_with_args(&build(&entry, 5), &[1]),
            Err(Error::Trap)
        );
        entry[23] = 0;
        assert_eq!(eval_i32_with_args(&build(&entry, 5), &[1]), Ok(42));
    }

    #[test]
    fn table_copy_preserves_overlap_and_charges_before_mutation() {
        let mut table = Table {
            length: 3,
            maximum: 3,
            entries: [None; MAX_TABLE_ELEMENTS],
        };
        table.entries[0] = Some(1);
        table.entries[2] = Some(2);
        let original = table.entries;
        let mut fuel = Fuel::new(1).unwrap();
        assert_eq!(table.copy(2, 0, 2, &mut fuel), Err(Error::Trap));
        assert_eq!(table.copy(0, 4, 0, &mut fuel), Err(Error::Trap));
        assert_eq!(fuel.remaining(), 1);
        assert_eq!(table.copy(1, 0, 2, &mut fuel), Err(Error::FuelExhausted));
        assert_eq!(table.entries, original);

        let mut fuel = Fuel::new(2).unwrap();
        assert_eq!(table.copy(1, 0, 2, &mut fuel), Ok(()));
        assert_eq!(&table.entries[..3], &[Some(1), Some(1), None]);
        assert_eq!(fuel.remaining(), 0);
    }

    #[test]
    fn table_grow_and_fill_preserve_the_limit_and_meter_written_slots() {
        let types = [1, 0x60, 0, 1, 0x7f];
        let helper = [0, 0x41, 42, 0x0b];
        let entry = [
            0, 0x41, 0, 0x25, 0, 0x41, 2, 0xfc, 15, 0, // grow to three slots
            0x41, 2, 0x11, 0, 0, 0x6a, // call the last slot
            0x41, 0, 0xd0, 0x70, 0x41, 2, 0xfc, 17, 0, // clear the first two slots
            0x41, 1, 0x25, 0, 0xd1, 0x6a, // add a null check
            0xd0, 0x70, 0x41, 1, 0xfc, 15, 0, 0x6a, // growth beyond the limit returns -1
            0xfc, 16, 0, 0x6a, 0x0b,
        ];
        let mut bytes = with_functions(&types, &[0, 0], 0, &[&entry, &helper]);
        bytes.splice(20..20, [4, 5, 1, 0x70, 1, 1, 3]);
        bytes.splice(36..36, [9, 7, 1, 0, 0x41, 0, 0x0b, 1, 1]);
        let parsed = Module::parse(&bytes).unwrap();
        assert_eq!(
            parsed.run_i32_metered(&[], &mut Fuel::new(26).unwrap()),
            Ok(46)
        );
        assert_eq!(
            parsed.run_i32_metered(&[], &mut Fuel::new(25).unwrap()),
            Err(Error::FuelExhausted)
        );
        assert_eq!(parsed.run_i32(), Ok(46));

        let mut table = parsed.table.unwrap();
        assert_eq!(
            table.grow(Some(1), 2, &mut Fuel::new(1).unwrap()),
            Err(Error::FuelExhausted)
        );
        assert_eq!(table.length, 1);
        assert_eq!(table.entries[1], None);
    }

    #[test]
    fn validates_a_complete_body_and_reuses_the_decoded_instructions() {
        let binary = module(&[0x41, 40, 0x41, 2, 0x6a, 0x0b]);
        let compiled = Module::parse(&binary).unwrap();
        assert_eq!(compiled.run_i32(), Ok(42));
        assert_eq!(compiled.run_i32(), Ok(42));
        let trailing = module(&[0x41, 42, 0x0b, 0x01]);
        assert!(matches!(
            Module::parse(&trailing),
            Err(Error::InvalidModule)
        ));
    }

    #[test]
    fn evaluates_f32_with_deterministic_nan_rounding_and_zero_bits() {
        for (opcode, left, right, expected) in [
            (0x92, 0x3f80_0000, 0x3380_0000, 0x3f80_0000_u32), // Halfway to the next value.
            (0x92, 1, 1, 2),                                   // Subnormal inputs and result.
            (0x93, 0x3fa0_0000, 0x4000_0000, 0xbf40_0000),
            (0x94, 0x8000_0000, 0x3f00_0000, 0x8000_0000),
            (0x95, 0x3f80_0000, 0, 0x7f80_0000),
            (0x95, 0, 0, 0x7fc0_0000),
            (0x96, 0, 0x8000_0000, 0x8000_0000),
            (0x97, 0x8000_0000, 0, 0),
            (0x97, 0x7f80_0001, 0x3f80_0000, 0x7fc0_0000),
            (0x98, 0x7f80_0001, 0x8000_0000, 0xff80_0001),
        ] {
            let mut body = std::vec![0x43];
            body.extend(u32::to_le_bytes(left));
            body.push(0x43);
            body.extend(u32::to_le_bytes(right));
            body.extend([opcode, 0xbc, 0x0b]);
            let binary = module(&body);
            let compiled = Module::parse(&binary).unwrap();
            assert_eq!(
                compiled.requires_float_arithmetic(),
                (0x92..=0x95).contains(&opcode)
            );
            assert_eq!(
                compiled.run_i32_metered(&[], &mut Fuel::new(4).unwrap()),
                Ok(expected as i32)
            );
            assert_eq!(
                compiled.run_i32_metered(&[], &mut Fuel::new(3).unwrap()),
                Err(Error::FuelExhausted)
            );
        }
        let body = [0x41, 0, 0x43, 0, 0, 0, 0, 0x92, 0xbc, 0x0b];
        assert_eq!(eval_i32(&module(&body)), Err(Error::InvalidModule));
    }

    #[test]
    fn preserves_f32_locals_globals_and_memory_for_ordered_comparisons() {
        let instructions = [
            0x41, 0, 0x23, 0, 0x38, 2, 0, // Store the global f32 at address zero.
            0x41, 0, 0x2a, 2, 0, 0x21, 0, // Load into the f32 local.
            0x02, 0x7d, 0x20, 0, 0x8c, 0x0b, // Produce a negative f32 block result.
            0x43, 0, 0, 0, 0, 0x5d, // The negative value compares below +0.
            0x43, 1, 0, 0x80, 0x7f, 0x43, 0, 0, 0, 0, 0x5c, // NaN differs from +0.
            0x6a, 0x0b,
        ];
        let mut bytes = module_with_locals(&[1, 1, 0x7d], &instructions);
        bytes.splice(
            19..19,
            [
                5, 3, 1, 0, 1, 6, 9, 1, 0x7d, 0, 0x43, 0, 0, 0x80, 0x3f, 0x0b,
            ],
        );
        let compiled = Module::parse(&bytes).unwrap();
        assert!(!compiled.requires_float_arithmetic());
        assert_eq!(compiled.run_i32(), Ok(2));
    }

    #[test]
    fn evaluates_f64_with_deterministic_nan_rounding_and_zero_bits() {
        let one = 1f64.to_bits();
        let negative_zero = (-0f64).to_bits();
        let signaling_nan = 0x7ff0_0000_0000_0001_u64;
        let canonical_nan = 0x7ff8_0000_0000_0000_u64;
        for (opcode, left, right, expected) in [
            (0xa0, one, 0x3ca0_0000_0000_0000, one), // Halfway to the next value.
            (0xa0, 1, 1, 2),
            (
                0xa1,
                1.25f64.to_bits(),
                2f64.to_bits(),
                (-0.75f64).to_bits(),
            ),
            (0xa2, negative_zero, 0.5f64.to_bits(), negative_zero),
            (0xa3, one, 0, f64::INFINITY.to_bits()),
            (0xa3, 0, 0, canonical_nan),
            (0xa4, 0, negative_zero, negative_zero),
            (0xa5, negative_zero, 0, 0),
            (0xa5, signaling_nan, one, canonical_nan),
            (
                0xa6,
                signaling_nan,
                negative_zero,
                signaling_nan | negative_zero,
            ),
        ] {
            let mut body = std::vec![0x44];
            body.extend(left.to_le_bytes());
            body.push(0x44);
            body.extend(right.to_le_bytes());
            body.extend([opcode, 0xbd, 0x44]);
            body.extend(expected.to_le_bytes());
            body.extend([0xbd, 0x51, 0x0b]);
            let binary = module(&body);
            let compiled = Module::parse(&binary).unwrap();
            assert_eq!(
                compiled.requires_float_arithmetic(),
                (0xa0..=0xa3).contains(&opcode)
            );
            assert_eq!(
                compiled.run_i32_metered(&[], &mut Fuel::new(7).unwrap()),
                Ok(1)
            );
            assert_eq!(
                compiled.run_i32_metered(&[], &mut Fuel::new(6).unwrap()),
                Err(Error::FuelExhausted)
            );
        }
    }

    #[test]
    fn preserves_f64_locals_globals_and_memory_for_ordered_comparisons() {
        let instructions = [
            0x41, 0, 0x23, 0, 0x39, 3, 0, // Store the global f64 at address zero.
            0x41, 0, 0x2b, 3, 0, 0x21, 0, // Load into the f64 local.
            0x02, 0x7c, 0x20, 0, 0x9a, 0x0b, // Produce a negative f64 block result.
            0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x63, 0x0b, // Compare it with +0.
        ];
        let mut bytes = module_with_locals(&[1, 1, 0x7c], &instructions);
        let mut sections = std::vec![5, 3, 1, 0, 1, 6, 13, 1, 0x7c, 0, 0x44];
        sections.extend(1f64.to_le_bytes());
        sections.push(0x0b);
        bytes.splice(19..19, sections);
        let compiled = Module::parse(&bytes).unwrap();
        assert!(!compiled.requires_float_arithmetic());
        assert_eq!(compiled.run_i32(), Ok(1));
        let mixed = module(&[0x43, 0, 0, 0, 0, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x61, 0x0b]);
        assert_eq!(eval_i32(&mixed), Err(Error::InvalidModule));
    }

    #[test]
    fn rounds_f32_and_takes_square_roots_without_hardware_arithmetic() {
        for (opcode, bits, expected) in [
            (0x8d, 0xbe80_0000, 0x8000_0000_u32),
            (0x8e, 0xbe80_0000, 0xbf80_0000),
            (0x8f, 0xbfc0_0000, 0xbf80_0000),
            (0x90, 0x4020_0000, 0x4000_0000),
            (0x90, 0x4060_0000, 0x4080_0000),
            (0x90, 0xbf00_0000, 0x8000_0000),
            (0x90, 0x7f80_0001, 0x7fc0_0000),
            (0x91, 0x4110_0000, 0x4040_0000),
            (0x91, 0x8000_0000, 0x8000_0000),
            (0x91, 0x7f80_0000, 0x7f80_0000),
            (0x91, 0xbf80_0000, 0x7fc0_0000),
            (0x91, 1, f32::from_bits(1).sqrt().to_bits()),
        ] {
            let mut body = std::vec![0x43];
            body.extend(u32::to_le_bytes(bits));
            body.extend([opcode, 0xbc, 0x0b]);
            let binary = module(&body);
            let parsed = Module::parse(&binary).unwrap();
            assert!(!parsed.requires_float_arithmetic());
            assert_eq!(parsed.run_i32(), Ok(expected as i32));
        }
    }

    #[test]
    fn rounds_f64_and_takes_square_roots_without_hardware_arithmetic() {
        let nan = 0x7ff8_0000_0000_0000_u64;
        for (opcode, bits, expected) in [
            (0x9b, (-0.25_f64).to_bits(), (-0.0_f64).to_bits()),
            (0x9c, (-0.25_f64).to_bits(), (-1.0_f64).to_bits()),
            (0x9d, (-1.5_f64).to_bits(), (-1.0_f64).to_bits()),
            (0x9e, 2.5_f64.to_bits(), 2.0_f64.to_bits()),
            (0x9e, 3.5_f64.to_bits(), 4.0_f64.to_bits()),
            (0x9e, (-0.5_f64).to_bits(), (-0.0_f64).to_bits()),
            (0x9e, 0x7ff0_0000_0000_0001, nan),
            (0x9f, 9.0_f64.to_bits(), 3.0_f64.to_bits()),
            (0x9f, (-0.0_f64).to_bits(), (-0.0_f64).to_bits()),
            (0x9f, f64::INFINITY.to_bits(), f64::INFINITY.to_bits()),
            (0x9f, (-1.0_f64).to_bits(), nan),
            (0x9f, 1, f64::from_bits(1).sqrt().to_bits()),
            (0x9f, 2.0_f64.to_bits(), 2.0_f64.sqrt().to_bits()),
        ] {
            let mut body = std::vec![0x44];
            body.extend(bits.to_le_bytes());
            body.extend([opcode, 0xbd, 0x44]);
            body.extend(expected.to_le_bytes());
            body.extend([0xbd, 0x51, 0x0b]);
            let binary = module(&body);
            let parsed = Module::parse(&binary).unwrap();
            assert!(!parsed.requires_float_arithmetic());
            assert_eq!(parsed.run_i32(), Ok(1));
        }
    }

    #[test]
    fn converts_signed_and_unsigned_integer_operands_to_f32() {
        for (constant, operation, expected) in [
            (0x41, 0xb2, 0xbf80_0000_u32),
            (0x41, 0xb3, 0x4f80_0000),
            (0x42, 0xb4, 0xbf80_0000),
            (0x42, 0xb5, 0x5f80_0000),
        ] {
            let bytes = module(&[constant, 0x7f, operation, 0xbc, 0x0b]);
            let parsed = Module::parse(&bytes).unwrap();
            assert!(!parsed.requires_float_arithmetic());
            assert_eq!(parsed.run_i32(), Ok(expected as i32));
        }
        let body = module(&[0x20, 0, 0xb2, 0xbc, 0x0b]);
        let bytes = with_parameters(body, &[0x7f]);
        let parsed = Module::parse(&bytes).unwrap();
        assert_eq!(parsed.run_i32_with_args(&[16_777_217]), Ok(0x4b80_0000));
        assert_eq!(parsed.run_i32_with_args(&[16_777_219]), Ok(0x4b80_0002));
    }

    #[test]
    fn truncates_f32_with_distinct_trapping_and_saturating_limits() {
        for (operation, bits, expected) in [
            (&[0xa8][..], 0xc07f_ffff_u32, Ok(-3)),
            (&[0xa8], 0x4f00_0000, Err(Error::Trap)),
            (&[0xa9], 0xbf7f_ffff, Ok(0)),
            (&[0xa9], 0xbf80_0000, Err(Error::Trap)),
            (&[0xae, 0xa7], 0xdf00_0000, Ok(0)),
            (&[0xaf, 0xa7], 0x5f80_0000, Err(Error::Trap)),
            (&[0xfc, 0], 0x7fc0_0000, Ok(0)),
            (&[0xfc, 0], 0xff80_0000, Ok(i32::MIN)),
            (&[0xfc, 1], 0x7f80_0000, Ok(-1)),
            (&[0xfc, 4, 0xa7], 0x7f80_0000, Ok(-1)),
            (&[0xfc, 5, 0xa7], 0x7f80_0000, Ok(-1)),
        ] {
            let mut body = std::vec![0x43];
            body.extend(bits.to_le_bytes());
            body.extend(operation);
            body.push(0x0b);
            assert_eq!(eval_i32(&module(&body)), expected);
        }
    }

    #[test]
    fn converts_signed_and_unsigned_integer_operands_to_f64() {
        for (constant, operation, expected) in [
            (0x41, 0xb7, -1.0_f64),
            (0x41, 0xb8, 4_294_967_295.0),
            (0x42, 0xb9, -1.0),
            (0x42, 0xba, 18_446_744_073_709_551_616.0),
        ] {
            let mut body = std::vec![constant, 0x7f, operation, 0x44];
            body.extend(expected.to_le_bytes());
            body.extend([0x61, 0x0b]);
            let binary = module(&body);
            let compiled = Module::parse(&binary).unwrap();
            assert!(!compiled.requires_float_arithmetic());
            assert_eq!(compiled.run_i32(), Ok(1));
        }
        assert_eq!(
            float::from_integer((1 << 53) + 1, true, true) as u64,
            0x4340_0000_0000_0000
        );
        assert_eq!(
            float::from_integer((1 << 53) + 3, true, true) as u64,
            0x4340_0000_0000_0002
        );
    }

    #[test]
    fn truncates_f64_with_distinct_trapping_and_saturating_limits() {
        for (operation, value, expected) in [
            (&[0xaa][..], -2_147_483_648.75_f64, Ok(i32::MIN)),
            (&[0xaa], 2_147_483_648.0, Err(Error::Trap)),
            (&[0xab], -0.75, Ok(0)),
            (&[0xab], -1.0, Err(Error::Trap)),
            (&[0xb0, 0xa7], -9_223_372_036_854_775_808.0, Ok(0)),
            (
                &[0xb1, 0xa7],
                18_446_744_073_709_551_616.0,
                Err(Error::Trap),
            ),
            (&[0xfc, 2], f64::NAN, Ok(0)),
            (&[0xfc, 3], f64::INFINITY, Ok(-1)),
            (&[0xfc, 6, 0xa7], f64::NEG_INFINITY, Ok(0)),
            (&[0xfc, 7, 0x42, 0x7f, 0x51], f64::INFINITY, Ok(1)),
        ] {
            let mut body = std::vec![0x44];
            body.extend(value.to_le_bytes());
            body.extend(operation);
            body.push(0x0b);
            assert_eq!(eval_i32(&module(&body)), expected);
        }
    }

    #[test]
    fn promotes_f32_with_exact_sign_and_subnormal_bits() {
        for (bits, expected) in [
            ((-0.0_f32).to_bits(), (-0.0_f64).to_bits()),
            (1, f64::from(f32::from_bits(1)).to_bits()),
            (f32::MAX.to_bits(), f64::from(f32::MAX).to_bits()),
            (f32::NEG_INFINITY.to_bits(), f64::NEG_INFINITY.to_bits()),
            (0xff80_0001, 0x7ff8_0000_0000_0000),
        ] {
            let mut body = std::vec![0x43];
            body.extend(bits.to_le_bytes());
            body.extend([0xbb, 0xbd, 0x44]);
            body.extend(expected.to_le_bytes());
            body.extend([0xbd, 0x51, 0x0b]);
            let binary = module(&body);
            let compiled = Module::parse(&binary).unwrap();
            assert!(!compiled.requires_float_arithmetic());
            assert_eq!(compiled.run_i32(), Ok(1));
        }
    }

    #[test]
    fn demotes_f64_with_ties_to_even_at_fraction_and_exponent_boundaries() {
        let half_subnormal = 2.0_f64.powi(-150).to_bits();
        let overflow_tie = (f64::from(f32::MAX) + 2.0_f64.powi(103)).to_bits();
        for (bits, expected) in [
            (0x3ff0_0000_1000_0000, 0x3f80_0000_u32),
            (0x3ff0_0000_1000_0001, 0x3f80_0001),
            (half_subnormal | (1 << 63), (-0.0_f32).to_bits()),
            (half_subnormal + 1, 1),
            (1, 0),
            (overflow_tie - 1, f32::MAX.to_bits()),
            (overflow_tie, f32::INFINITY.to_bits()),
            (f64::NEG_INFINITY.to_bits(), f32::NEG_INFINITY.to_bits()),
            (0xfff0_0000_0000_0001, 0x7fc0_0000),
        ] {
            let mut body = std::vec![0x44];
            body.extend(bits.to_le_bytes());
            body.extend([0xb6, 0xbc, 0x0b]);
            assert_eq!(eval_i32(&module(&body)), Ok(expected as i32));
        }
    }

    #[test]
    fn divides_and_remainders_with_wasm_traps() {
        for (opcode, lhs, rhs, expected) in [
            (0x6d, 0x79, 3, -2),
            (0x6e, 0x7f, 2, i32::MAX),
            (0x6f, 0x79, 3, -1),
            (0x70, 0x7f, 2, 1),
        ] {
            assert_eq!(
                eval_i32(&module(&[0x41, lhs, 0x41, rhs, opcode, 0x0b])),
                Ok(expected)
            );
        }
        for opcode in 0x6d..=0x70 {
            assert_eq!(
                eval_i32(&module(&[0x41, 1, 0x41, 0, opcode, 0x0b])),
                Err(Error::Trap)
            );
        }
        let overflow = module(&[0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x41, 0x7f, 0x6d, 0x0b]);
        assert_eq!(eval_i32(&overflow), Err(Error::Trap));
        let remainder = module(&[0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x41, 0x7f, 0x6f, 0x0b]);
        assert_eq!(eval_i32(&remainder), Ok(0));
        let malformed = module(&[0x41, 1, 0x41, 0, 0x6d, 0xff, 0x0b]);
        assert_eq!(eval_i32(&malformed), Err(Error::UnsupportedModule));
    }

    #[test]
    fn validates_local_indices_and_resets_values_between_runs() {
        let locals = [1, 1, 0x7f];
        let module = module_with_locals(&locals, &[0x20, 0, 0x41, 1, 0x6a, 0x22, 0, 0x0b]);
        let compiled = Module::parse(&module).unwrap();
        assert_eq!(compiled.run_i32(), Ok(1));
        assert_eq!(compiled.run_i32(), Ok(1));

        let multiple = [2, 1, 0x7f, 1, 0x7f];
        let set_get = module_with_locals(&multiple, &[0x41, 42, 0x21, 1, 0x20, 1, 0x0b]);
        assert_eq!(eval_i32(&set_get), Ok(42));
        let absent = module_with_locals(&locals, &[0x20, 1, 0x0b]);
        assert_eq!(eval_i32(&absent), Err(Error::InvalidModule));
        let overflow = module_with_locals(&[1, (MAX_LOCALS + 1) as u8, 0x7f], &[0x20, 0, 0x0b]);
        assert_eq!(eval_i32(&overflow), Err(Error::LimitExceeded));
        let wrong_type = module_with_locals(&[1, 1, 0x7b], &[0x20, 0, 0x0b]);
        assert_eq!(eval_i32(&wrong_type), Err(Error::InvalidModule));
        let wide = module_with_locals(&[1, 1, 0x7e], &[0x42, 42, 0x22, 0, 0xa7, 0x0b]);
        assert_eq!(eval_i32(&wide), Ok(42));
    }

    #[test]
    fn binds_typed_arguments_before_locals() {
        let subtract = with_parameters(module(&[0x20, 0, 0x20, 1, 0x6b, 0x0b]), &[0x7f; 2]);
        let compiled = Module::parse(&subtract).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[42, 7]), Ok(35));
        assert_eq!(compiled.run_i32_with_args(&[7, 42]), Ok(-35));
        assert_eq!(compiled.run_i32(), Err(Error::ArgumentCount));
        assert_eq!(
            compiled.run_i32_with_args(&[1, 2, 3]),
            Err(Error::ArgumentCount)
        );

        let local = module_with_locals(&[1, 1, 0x7f], &[0x20, 1, 0x0b]);
        let local = with_parameters(local, &[0x7f]);
        assert_eq!(eval_i32_with_args(&local, &[7]), Ok(0));
        let wrong_type = with_parameters(module(&[0x20, 0, 0x0b]), &[0x7d]);
        assert_eq!(
            eval_i32_with_args(&wrong_type, &[7]),
            Err(Error::UnsupportedModule)
        );
        let wide_entry = with_parameters(module(&[0x20, 0, 0xa7, 0x0b]), &[0x7e]);
        assert_eq!(
            eval_i32_with_args(&wide_entry, &[7]),
            Err(Error::UnsupportedModule)
        );
        let overflow = with_parameters(module(&[0x20, 0, 0x0b]), &[0x7f; MAX_PARAMETERS + 1]);
        assert_eq!(eval_i32(&overflow), Err(Error::LimitExceeded));
    }

    #[test]
    fn validates_both_branches_and_runs_only_the_selected_branch() {
        let instructions = [
            0x20, 0, 0x04, 0x7f, 0x41, 1, 0x41, 0, 0x6d, 0x05, 0x41, 42, 0x0b, 0x0b,
        ];
        let module = with_parameters(module(&instructions), &[0x7f]);
        let compiled = Module::parse(&module).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[0]), Ok(42));
        assert_eq!(compiled.run_i32_with_args(&[-1]), Err(Error::Trap));

        let mut malformed = module;
        let alternative_opcode = malformed.len() - 4;
        malformed[alternative_opcode] = 0xff;
        assert!(matches!(
            Module::parse(&malformed),
            Err(Error::UnsupportedModule)
        ));
    }

    #[test]
    fn enforces_branch_stack_and_nesting_limits() {
        let absent_else = module(&[0x41, 1, 0x04, 0x7f, 0x41, 42, 0x0b, 0x0b]);
        assert_eq!(eval_i32(&absent_else), Err(Error::InvalidModule));
        let consumes_outer = module(&[
            0x41, 7, 0x41, 1, 0x04, 0x7f, 0x1a, 0x41, 42, 0x05, 0x41, 1, 0x0b, 0x1a, 0x0b,
        ]);
        assert_eq!(eval_i32(&consumes_outer), Err(Error::InvalidModule));

        for (depth, expected) in [
            (MAX_NESTING, Ok(42)),
            (MAX_NESTING + 1, Err(Error::LimitExceeded)),
        ] {
            let mut instructions = [0x41, 1, 0x04, 0x7f].repeat(depth);
            instructions.extend([0x41, 42]);
            instructions.extend([0x05, 0x41, 7, 0x0b].repeat(depth));
            instructions.push(0x0b);
            assert_eq!(eval_i32(&module(&instructions)), expected);
        }
    }

    #[test]
    fn runs_empty_result_conditionals_with_or_without_else() {
        let locals = [1, 1, 0x7f];
        let then_only = module_with_locals(
            &locals,
            &[0x20, 0, 0x04, 0x40, 0x41, 42, 0x21, 1, 0x0b, 0x20, 1, 0x0b],
        );
        let then_only = with_parameters(then_only, &[0x7f]);
        assert_eq!(eval_i32_with_args(&then_only, &[0]), Ok(0));
        assert_eq!(eval_i32_with_args(&then_only, &[1]), Ok(42));
        let either = module_with_locals(
            &locals,
            &[
                0x20, 0, 0x04, 0x40, 0x41, 42, 0x21, 1, 0x05, 0x41, 7, 0x21, 1, 0x0b, 0x20, 1, 0x0b,
            ],
        );
        let either = with_parameters(either, &[0x7f]);
        assert_eq!(eval_i32_with_args(&either, &[0]), Ok(7));
        assert_eq!(eval_i32_with_args(&either, &[1]), Ok(42));

        let excess = module(&[0x41, 0, 0x04, 0x40, 0x41, 42, 0x0b, 0x41, 7, 0x0b]);
        assert_eq!(eval_i32(&excess), Err(Error::InvalidModule));
    }

    #[test]
    fn validates_typed_blocks_without_consuming_outer_operands() {
        let valid = module(&[
            0x41, 5, 0x02, 0x40, 0x01, 0x0b, 0x02, 0x7f, 0x41, 37, 0x0b, 0x6a, 0x0b,
        ]);
        assert_eq!(eval_i32(&valid), Ok(42));
        for invalid in [
            &[0x41, 5, 0x02, 0x7f, 0x1a, 0x41, 42, 0x0b, 0x0b][..],
            &[0x02, 0x7f, 0x05, 0x41, 42, 0x0b, 0x0b],
            &[0x02, 0x7f, 0x0b, 0x41, 42, 0x0b],
        ] {
            assert_eq!(eval_i32(&module(invalid)), Err(Error::InvalidModule));
        }
        let mut too_deep = [0x02, 0x40].repeat(MAX_NESTING);
        too_deep.extend([0x41, 1, 0x04, 0x40, 0x0b]);
        too_deep.extend([0x0b; MAX_NESTING]);
        too_deep.extend([0x41, 42, 0x0b]);
        assert_eq!(eval_i32(&module(&too_deep)), Err(Error::LimitExceeded));
    }

    #[test]
    fn conditional_branches_preserve_only_the_target_result_on_exit() {
        let instructions = [
            0x41, 5, 0x02, 0x7f, 0x02, 0x40, 0x41, 11, 0x41, 37, 0x20, 0, 0x0d, 1, 0x1a, 0x1a,
            0x0b, 0x41, 7, 0x0b, 0x6a, 0x0b,
        ];
        let bytes = with_parameters(module(&instructions), &[0x7f]);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[-1]), Ok(42));
        assert_eq!(compiled.run_i32_with_args(&[0]), Ok(12));

        let returns = module(&[
            0x41, 42, 0x41, 0, 0x0d, 0, 0x41, 1, 0x0d, 0, 0x1a, 0x41, 7, 0x0b,
        ]);
        assert_eq!(eval_i32(&returns), Ok(42));
        let if_else = module(&[
            0x41, 0, 0x04, 0x7f, 0x41, 7, 0x41, 1, 0x0d, 0, 0x05, 0x41, 42, 0x41, 1, 0x0d, 0, 0x0b,
            0x0b,
        ]);
        assert_eq!(eval_i32(&if_else), Ok(42));
    }

    #[test]
    fn rejects_conditional_branches_without_a_valid_label_and_result() {
        for invalid in [
            &[0x41, 42, 0x41, 1, 0x0d, 1, 0x0b][..],
            &[0x41, 1, 0x0d, 0, 0x41, 42, 0x0b],
            &[0x41, 42, 0x02, 0x40, 0x41, 1, 0x0d, 1, 0x0b, 0x0b],
        ] {
            assert_eq!(eval_i32(&module(invalid)), Err(Error::InvalidModule));
        }
    }

    #[test]
    fn loops_share_fuel_and_restore_the_label_depth() {
        let bytes = module(&[
            0x03, 0x7f, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d, 0, 0x41, 42, 0x0b, 0x0b,
        ]);
        let bytes = with_parameters(bytes, &[0x7f]);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[204]), Ok(42));
        assert_eq!(
            compiled.run_i32_with_args(&[205]),
            Err(Error::FuelExhausted)
        );
        assert_eq!(compiled.run_i32_with_args(&[1]), Ok(42));

        let bytes = module(&[
            0x03, 0x40, 0x02, 0x40, 0x41, 11, 0x41, 1, 0x0d, 1, 0x1a, 0x0b, 0x0b, 0x41, 42, 0x0b,
        ]);
        assert_eq!(eval_i32(&bytes), Err(Error::FuelExhausted));
    }

    #[test]
    fn validates_unreachable_tails_and_traps_only_on_execution() {
        assert_eq!(eval_i32(&module(&[0x00, 0x0b])), Err(Error::Trap));
        assert_eq!(eval_i32(&module(&[0x00, 0x6a, 0x0b])), Err(Error::Trap));
        let omitted = module(&[0x41, 0, 0x04, 0x7f, 0x00, 0x05, 0x41, 42, 0x0b, 0x0b]);
        assert_eq!(eval_i32(&omitted), Ok(42));

        assert_eq!(
            eval_i32(&module(&[0x00, 0x6a, 0x41, 7, 0x0b])),
            Err(Error::InvalidModule)
        );
        assert_eq!(
            eval_i32(&module(&[0x00, 0x02, 0x40, 0x1a, 0x0b, 0x0b])),
            Err(Error::InvalidModule)
        );
        assert_eq!(
            eval_i32(&module(&[0x00, 0x20, 0, 0x0b])),
            Err(Error::InvalidModule)
        );
    }

    #[test]
    fn unconditional_branches_exit_blocks_functions_and_repeat_loops() {
        let branch = module(&[0x02, 0x7f, 0x41, 42, 0x0c, 0, 0x6a, 0x0b, 0x0b]);
        assert_eq!(eval_i32(&branch), Ok(42));
        let returns = module(&[
            0x41, 7, 0x02, 0x40, 0x41, 42, 0x0f, 0x0b, 0x1a, 0x41, 0, 0x0b,
        ]);
        assert_eq!(eval_i32(&returns), Ok(42));
        let infinite = module(&[0x03, 0x40, 0x0c, 0, 0x0b, 0x41, 42, 0x0b]);
        assert_eq!(eval_i32(&infinite), Err(Error::FuelExhausted));
        assert_eq!(eval_i32(&module(&[0x0f, 0x0b])), Err(Error::InvalidModule));
        assert_eq!(
            eval_i32(&module(&[0x02, 0x40, 0x0c, 2, 0x0b, 0x41, 42, 0x0b])),
            Err(Error::InvalidModule)
        );
    }

    #[test]
    fn branch_tables_select_entries_and_validate_every_target() {
        let instructions = [
            0x02, 0x7f, 0x41, 42, 0x20, 0, 0x0e, 1, 0, 1, 0x0b, 0x41, 1, 0x6a, 0x0b,
        ];
        let bytes = with_parameters(module(&instructions), &[0x7f]);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[0]), Ok(43));
        assert_eq!(compiled.run_i32_with_args(&[1]), Ok(42));
        assert_eq!(compiled.run_i32_with_args(&[-1]), Ok(42));

        let mut wide = std::vec![0x02, 0x7f, 0x41, 42, 0x20, 0, 0x0e];
        append_leb_count(&mut wide, 256);
        wide.resize(wide.len() + 255, 0);
        // The last explicit arm returns. The other arms exit the block.
        wide.extend([1, 0, 0x0b, 0x41, 1, 0x6a, 0x0b]);
        let wide = with_parameters(module(&wide), &[0x7f]);
        let compiled = Module::parse(&wide).unwrap();
        assert_eq!(compiled.run_i32_with_args(&[255]), Ok(42));
        assert_eq!(compiled.run_i32_with_args(&[256]), Ok(43));

        for invalid in [
            &[
                0x02, 0x40, 0x41, 42, 0x41, 0, 0x0e, 1, 0, 1, 0x0b, 0x41, 42, 0x0b,
            ][..],
            &[0x41, 42, 0x41, 0, 0x0e, 1, 0, 1, 0x0b],
        ] {
            assert_eq!(eval_i32(&module(invalid)), Err(Error::InvalidModule));
        }
        let mut too_many = std::vec![0x41, 0, 0x0e];
        append_leb_count(&mut too_many, MAX_INSTRUCTIONS);
        too_many.push(0x0b);
        assert_eq!(eval_i32(&module(&too_many)), Err(Error::LimitExceeded));
    }

    #[test]
    fn validates_all_function_bodies_and_resolves_the_exported_index() {
        let types = [2, 0x60, 0, 0, 0x60, 0, 1, 0x7f];
        let bodies: &[&[u8]] = &[&[0, 0x0b], &[0, 0x41, 42, 0x0f, 0x0b]];
        assert_eq!(
            eval_i32(&with_functions(&types, &[0, 1], 1, bodies)),
            Ok(42)
        );
        assert_eq!(
            eval_i32(&with_functions(&types, &[0, 1], 0, bodies)),
            Err(Error::UnsupportedModule)
        );
        assert_eq!(
            eval_i32(&with_functions(&types, &[2, 1], 1, bodies)),
            Err(Error::InvalidModule)
        );
        let invalid = &[&[0, 0x1a, 0x0b][..], bodies[1]];
        assert_eq!(
            eval_i32(&with_functions(&types, &[0, 1], 1, invalid)),
            Err(Error::InvalidModule)
        );
        assert_eq!(
            eval_i32(&with_functions(&types, &[0, 1], 1, &bodies[..1])),
            Err(Error::InvalidModule)
        );
    }

    #[test]
    fn calls_typed_functions_with_separate_locals() {
        let types = [
            3, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0, 0x60, 0, 1, 0x7f,
        ];
        let bodies: &[&[u8]] = &[
            &[0, 0x20, 0, 0x20, 1, 0x6a, 0x0b],
            &[1, 1, 0x7f, 0x41, 5, 0x21, 0, 0x0f, 0x0b],
            &[0, 0x10, 1, 0x41, 19, 0x41, 23, 0x10, 0, 0x0b],
        ];
        assert_eq!(
            eval_i32(&with_functions(&types, &[0, 1, 2], 2, bodies)),
            Ok(42)
        );
        for invalid in [&[0, 0x10, 3, 0x0b][..], &[0, 0x41, 42, 0x10, 0, 0x0b]] {
            let bodies = &[bodies[0], bodies[1], invalid];
            assert_eq!(
                eval_i32(&with_functions(&types, &[0, 1, 2], 2, bodies)),
                Err(Error::InvalidModule)
            );
        }
    }

    #[test]
    fn bounds_recursive_calls_and_shares_fuel_across_calls() {
        let body = [
            0x20, 0, 0x04, 0x7f, 0x20, 0, 0x41, 1, 0x6b, 0x10, 0, 0x05, 0x41, 42, 0x0b, 0x0b,
        ];
        let bytes = with_parameters(module(&body), &[0x7f]);
        let recursive = Module::parse(&bytes).unwrap();
        assert_eq!(recursive.run_i32_with_args(&[3]), Ok(42));
        assert_eq!(recursive.run_i32_with_args(&[4]), Err(Error::Trap));

        let body = [
            0, 0x03, 0x7f, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d, 0, 0x41, 42, 0x0b, 0x0b,
        ];
        let caller = [
            0, 0x41, 0x8c, 1, 0x10, 0, 0x1a, 0x41, 0x8c, 1, 0x10, 0, 0x0b,
        ];
        let types = [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f];
        let bytes = with_functions(&types, &[0, 1], 1, &[&body, &caller]);
        assert_eq!(eval_i32(&bytes), Err(Error::FuelExhausted));
    }

    #[test]
    fn caller_fuel_accounts_for_partial_runs_and_survives_reuse() {
        let bytes = module(&[0x41, 40, 0x41, 2, 0x6a, 0x0b]);
        let compiled = Module::parse(&bytes).unwrap();
        let mut fuel = Fuel::new(4).unwrap();
        assert_eq!(
            compiled.run_i32_metered(&[0], &mut fuel),
            Err(Error::ArgumentCount)
        );
        assert_eq!(fuel.remaining(), 4);
        assert_eq!(compiled.run_i32_metered(&[], &mut fuel), Ok(42));
        assert_eq!(fuel.remaining(), 1);
        assert_eq!(
            compiled.run_i32_metered(&[], &mut fuel),
            Err(Error::FuelExhausted)
        );
        assert_eq!(fuel.remaining(), 0);
        assert!(matches!(
            Fuel::new(MAX_EXECUTION_STEPS + 1),
            Err(Error::LimitExceeded)
        ));
    }

    #[test]
    fn mutable_globals_are_fresh_on_each_run() {
        let instructions = [0x23, 0, 0x41, 1, 0x6a, 0x24, 0, 0x23, 0, 0x0b];
        let mut bytes = module(&instructions);
        bytes.splice(19..19, [6, 6, 1, 0x7f, 1, 0x41, 41, 0x0b]);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32(), Ok(42));
        assert_eq!(compiled.run_i32(), Ok(42));
        bytes[23] = 0;
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
        assert_eq!(
            eval_i32(&module(&[0x23, 0, 0x0b])),
            Err(Error::InvalidModule)
        );
    }

    #[test]
    fn wide_globals_preserve_type_and_reset_the_full_value() {
        let declaration = [6, 10, 1, 0x7e, 1, 0x42, 0x80, 0x80, 0x80, 0x80, 0x10, 0x0b];
        let increment = [
            0x23, 0, 0x42, 0x80, 0x80, 0x80, 0x80, 0x10, 0x7c, 0x24, 0, 0x23, 0, 0x42, 32, 0x88,
            0xa7, 0x0b,
        ];
        let mut bytes = module(&increment);
        bytes.splice(19..19, declaration);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32(), Ok(2));
        assert_eq!(compiled.run_i32(), Ok(2));

        let mut mismatch = module(&[0x41, 1, 0x24, 0, 0x41, 0, 0x0b]);
        mismatch.splice(19..19, declaration);
        assert_eq!(eval_i32(&mismatch), Err(Error::InvalidModule));
    }

    #[test]
    fn memory_growth_respects_limits_and_resets_each_run() {
        let instructions = [0x41, 1, 0x40, 0, 0x3f, 0, 0x6a, 0x0b];
        let mut bytes = module(&instructions);
        bytes.splice(19..19, [5, 4, 1, 1, 0, 1]);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32(), Ok(1));
        assert_eq!(compiled.run_i32(), Ok(1));
        bytes[24] = 0;
        assert_eq!(eval_i32(&bytes), Ok(-1));
        bytes[23] = 1;
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
        bytes[24] = MAX_MEMORY_PAGES as u8;
        assert_eq!(eval_i32(&bytes), Ok(3));
        bytes[24] = (MAX_MEMORY_PAGES + 1) as u8;
        assert_eq!(eval_i32(&bytes), Err(Error::LimitExceeded));
        assert_eq!(
            eval_i32(&module(&[0x3f, 0, 0x0b])),
            Err(Error::InvalidModule)
        );

        let crossed_page = with_memory(&[
            0x41, 1, 0x40, 0, 0x1a, // grow an implicitly bounded memory
            0x41, 0xff, 0xff, 3, 0x41, 42, 0x36, 0, 0, // store across the first page end
            0x41, 0xff, 0xff, 3, 0x28, 0, 0, 0x0b,
        ]);
        assert_eq!(eval_i32(&crossed_page), Ok(42));
    }

    fn with_memory(instructions: &[u8]) -> Vec<u8> {
        let mut bytes = module(instructions);
        bytes.splice(19..19, [5, 3, 1, 0, 1]);
        bytes
    }

    #[test]
    fn simd_dot_product_wraps_lanes_and_meters_unaligned_memory() {
        let mut code = std::vec![0x41, 31, 0xfd, 0x0c];
        code.extend([i16::MIN; 8].map(i16::to_le_bytes).as_flattened());
        code.extend([0xfd, 0x0b, 0, 0, 0x41, 31, 0xfd, 0x00, 4, 0]);
        code.extend([0xfd, 0x0c]);
        code.extend([i16::MIN; 8].map(i16::to_le_bytes).as_flattened());
        code.extend([
            0xfd, 0xba, 1, // i32x4.dot_i16x8_s
            0x41, 3, 0xfd, 0x11, // i32x4.splat
            0xfd, 0xae, 1, // i32x4.add
            0xfd, 0x1b, 3, 0x0b, // i32x4.extract_lane
        ]);
        let binary = with_memory(&code);
        let parsed = Module::parse(&binary).unwrap();
        let mut fuel = Fuel::new(51).unwrap();
        assert_eq!(parsed.run_i32_metered(&[], &mut fuel), Ok(i32::MIN + 3));
        assert_eq!(fuel.remaining(), 0);
        assert_eq!(
            parsed.run_i32_metered(&[], &mut Fuel::new(50).unwrap()),
            Err(Error::FuelExhausted),
        );
    }

    #[test]
    fn vector_arguments_and_results_survive_calls_branches_and_locals() {
        let types = [2, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7b, 1, 0x7b];
        let mut entry = std::vec![0, 0xfd, 0x0c];
        entry.extend([1_i32, 2, 3, -42].map(i32::to_le_bytes).as_flattened());
        entry.extend([0x10, 1, 0xfd, 0x1b, 3, 0x0b]);
        let callee = [
            1, 1, 0x7b, // one local vector
            0x02, 0x7b, 0x20, 0, 0x21, 1, 0x20, 1, 0x0c, 0, 0x0b, 0x0b,
        ];
        let bytes = with_functions(&types, &[0, 1], 0, &[&entry, &callee]);
        assert_eq!(eval_i32(&bytes), Ok(-42));
    }

    #[test]
    fn simd_validates_types_lane_indices_and_memory_bounds() {
        assert_eq!(
            eval_i32(&module(&[0x41, 1, 0xfd, 0x1b, 0, 0x0b])),
            Err(Error::InvalidModule),
        );
        assert_eq!(
            eval_i32(&module(&[0x41, 1, 0xfd, 0x11, 0xfd, 0x1b, 4, 0x0b])),
            Err(Error::InvalidModule),
        );
        let load = [0x41, 0xff, 0xff, 3, 0xfd, 0, 0, 0, 0xfd, 0x1b, 0, 0x0b];
        assert_eq!(eval_i32(&module(&load)), Err(Error::InvalidModule));
        assert_eq!(eval_i32(&with_memory(&load)), Err(Error::Trap));
    }

    #[test]
    fn simd_store_lane_writes_only_the_selected_word() {
        let mut code = std::vec![0x41, 31, 0xfd, 0x0c];
        code.extend(
            [0x0102_i32, 0x0304, 0x0506, 0x0708]
                .map(i32::to_le_bytes)
                .as_flattened(),
        );
        code.extend([0xfd, 0x5a, 2, 0, 3, 0x41, 30, 0x28, 0, 0, 0x0b]);
        let binary = with_memory(&code);
        let verified = Module::parse(&binary).unwrap();
        let mut fuel = Fuel::new(9).unwrap();
        assert_eq!(verified.run_i32_metered(&[], &mut fuel), Ok(0x0007_0800));
        assert_eq!(fuel.remaining(), 0);
        code[24] = 4;
        assert_eq!(eval_i32(&with_memory(&code)), Err(Error::InvalidModule));
    }

    #[test]
    fn simd_partial_loads_touch_and_meter_only_the_input_bytes() {
        let last = [0x41, 0xff, 0xff, 3];
        let mut splat = std::vec::Vec::from(last);
        splat.extend([0x41, 0x7f, 0x3a, 0, 0]); // store one byte at the page end
        splat.extend(last);
        splat.extend([0xfd, 0x07, 0, 0, 0xfd, 0x1b, 3, 0x0b]);
        let binary = with_memory(&splat);
        let module = Module::parse(&binary).unwrap();
        let mut fuel = Fuel::new(7).unwrap();
        assert_eq!(module.run_i32_metered(&[], &mut fuel), Ok(-1));
        assert_eq!(fuel.remaining(), 0);
        splat[14] = 0x08; // a halfword would cross the page boundary
        assert_eq!(eval_i32(&with_memory(&splat)), Err(Error::Trap));

        for (opcode, expected) in [
            (0x01, -1),       // widen signed bytes
            (0x02, 0xff00ff), // widen unsigned bytes
            (0x03, -1),       // widen signed halfwords
            (0x04, 0xffff),   // widen unsigned halfwords
            (0x05, -1),       // widen signed words
            (0x06, 0),        // widen unsigned words
            (0x5c, 0),        // zero-fill a word
            (0x5d, -1),       // zero-fill a doubleword
        ] {
            let end = [0x41, 0xf8, 0xff, 3];
            let mut instructions = std::vec::Vec::from(end);
            instructions.extend([0x42, 0x7f, 0x37, 3, 0]); // store eight bytes
            instructions.extend(end);
            instructions.extend([0xfd, opcode, 0, 0, 0xfd, 0x1b, 1, 0x0b]);
            assert_eq!(eval_i32(&with_memory(&instructions)), Ok(expected));
        }
    }

    #[test]
    fn simd_lane_load_can_update_one_byte_at_the_page_end() {
        let last = [0x41, 0xff, 0xff, 3];
        let mut instructions = std::vec::Vec::from(last);
        instructions.extend([0x41, 42, 0x3a, 0, 0]);
        instructions.extend(last);
        instructions.extend([0x41, 0x7f, 0xfd, 0x11]); // splat all ones
        instructions.extend([0xfd, 0x54, 0, 0, 15, 0xfd, 0x1b, 3, 0x0b]);
        assert_eq!(eval_i32(&with_memory(&instructions)), Ok(0x2aff_ffff));
        instructions[21] = 16;
        assert_eq!(
            eval_i32(&with_memory(&instructions)),
            Err(Error::InvalidModule)
        );
    }

    #[test]
    fn simd_permutations_select_both_vectors_and_zero_unavailable_bytes() {
        let mut instructions = std::vec![0xfd, 0x0c];
        instructions.extend(1..=16);
        instructions.extend([0xfd, 0x0c]);
        instructions.extend(0xa0..=0xaf);
        instructions.extend([0xfd, 0x0d, 31, 0, 17, 15]);
        instructions.extend([0; 12]);
        instructions.extend([0xfd, 0x0c, 3, 0xff, 0, 1]);
        instructions.extend([16; 12]);
        instructions.extend([0xfd, 0x0e, 0xfd, 0x1b, 0, 0x0b]);
        let binary = module(&instructions);
        let parsed = Module::parse(&binary).unwrap();
        let mut fuel = Fuel::new(38).unwrap();
        assert_eq!(parsed.run_i32_metered(&[], &mut fuel), Ok(0x01af_0010));
        assert_eq!(fuel.remaining(), 0);
        instructions[38] = 32;
        assert_eq!(eval_i32(&module(&instructions)), Err(Error::InvalidModule));
    }

    #[test]
    fn simd_float_lane_replacement_preserves_bits_and_checks_types() {
        let mut instructions = std::vec![0x44]; // f64.const
        instructions.extend((-0.0_f64).to_le_bytes());
        instructions.extend([0xfd, 0x14, 0x44]); // f64x2.splat and another f64.const
        instructions.extend(0x7ff8_0000_1234_5678_u64.to_le_bytes());
        instructions.extend([0xfd, 0x22, 1, 0xfd, 0x21, 1, 0xbd, 0xa7, 0x0b]);
        assert_eq!(eval_i32(&module(&instructions)), Ok(0x1234_5678));
        instructions[21] = 0x1e; // i64x2.replace_lane requires an integer
        assert_eq!(eval_i32(&module(&instructions)), Err(Error::InvalidModule));
    }

    #[test]
    fn simd_comparison_masks_keep_signedness_lane_order_and_fuel() {
        let mut instructions = std::vec![0xfd, 0x0c];
        instructions.extend(
            [-1_i32, 0, 1, i32::MIN]
                .map(i32::to_le_bytes)
                .as_flattened(),
        );
        instructions.extend([0xfd, 0x0c]);
        instructions.extend([0_i32, 0, 0, 1].map(i32::to_le_bytes).as_flattened());
        instructions.extend([0xfd, 0x39, 0xfd, 0xa4, 1, 0x0b]); // i32x4.lt_s and bitmask
        let binary = module(&instructions);
        let parsed = Module::parse(&binary).unwrap();
        let mut fuel = Fuel::new(12).unwrap();
        assert_eq!(parsed.run_i32_metered(&[], &mut fuel), Ok(0b1001));
        assert_eq!(fuel.remaining(), 0);
        instructions[37] = 0x3a; // i32x4.lt_u
        assert_eq!(eval_i32(&module(&instructions)), Ok(0));
    }

    #[test]
    fn simd_saturating_arithmetic_and_q15_clamp_at_lane_limits() {
        let bytes = [120, 128, 255, 1];
        let other = [30, 253, 2, 255];
        let q15 = [0, 0x80, 0, 0x40];
        for (opcode, left, right, lanes, expected) in [
            (0x6f, bytes, other, 16, 0x0001_807f_u32),
            (0x70, bytes, other, 16, 0xffff_ff96),
            (0x73, bytes, other, 16, 0x00fd_005a),
            (0x82, q15, q15, 8, 0x2000_7fff),
        ] {
            let mut instructions = std::vec![0xfd, 0x0c];
            instructions.extend([left; 4].as_flattened());
            instructions.extend([0xfd, 0x0c]);
            instructions.extend([right; 4].as_flattened());
            instructions.push(0xfd);
            append_leb_count(&mut instructions, opcode);
            instructions.extend([0xfd, 0x1b, 0, 0x0b]);
            let binary = module(&instructions);
            let parsed = Module::parse(&binary).unwrap();
            let mut fuel = Fuel::new(4 + lanes).unwrap();
            assert_eq!(parsed.run_i32_metered(&[], &mut fuel), Ok(expected as i32));
            assert_eq!(fuel.remaining(), 0);
        }
    }

    #[test]
    fn simd_narrowing_clamps_signed_inputs_and_keeps_both_vectors() {
        let mut instructions = std::vec![0xfd, 0x0c];
        instructions.extend(
            [-300_i16, -1, 200, 300, 0, 0, 0, 0]
                .map(i16::to_le_bytes)
                .as_flattened(),
        );
        instructions.extend([0xfd, 0x0c]);
        instructions.extend(
            [15_i16, -100, 256, 127, 0, 0, 0, 0]
                .map(i16::to_le_bytes)
                .as_flattened(),
        );
        instructions.extend([0xfd, 0x65, 0xfd, 0x1b, 0, 0x0b]);
        assert_eq!(eval_i32(&module(&instructions)), Ok(0x7f7f_ff80));
        instructions[37] = 0x66;
        assert_eq!(eval_i32(&module(&instructions)), Ok(0xffc8_0000_u32 as i32));
        instructions[40] = 2;
        let binary = module(&instructions);
        let parsed = Module::parse(&binary).unwrap();
        let mut fuel = Fuel::new(20).unwrap();
        assert_eq!(parsed.run_i32_metered(&[], &mut fuel), Ok(0x7fff_000f));
        assert_eq!(fuel.remaining(), 0);
    }

    #[test]
    fn simd_float_operations_observe_nan_zero_and_cpu_requirements() {
        let mut instructions = std::vec![0xfd, 0x0c];
        instructions.extend(
            [0_u32, 0x7fc0_1234, 3.0_f32.to_bits(), 0]
                .map(u32::to_le_bytes)
                .as_flattened(),
        );
        instructions.extend([0xfd, 0x0c]);
        instructions.extend(
            [
                (-0.0_f32).to_bits(),
                1.0_f32.to_bits(),
                2.0_f32.to_bits(),
                0,
            ]
            .map(u32::to_le_bytes)
            .as_flattened(),
        );
        instructions.extend([0xfd, 0xe8, 1, 0xfd, 0x1b, 0, 0x0b]); // f32x4.min
        let binary = module(&instructions);
        let minimum = Module::parse(&binary).unwrap();
        assert!(!minimum.requires_float_arithmetic());
        assert_eq!(minimum.run_i32(), Ok(i32::MIN));

        instructions[37] = 0xea; // f32x4.pmin
        assert_eq!(eval_i32(&module(&instructions)), Ok(0));
        instructions[41] = 1;
        assert_eq!(eval_i32(&module(&instructions)), Ok(0x7fc0_1234));

        instructions[37] = 0xe4; // f32x4.add
        let binary = module(&instructions);
        let addition = Module::parse(&binary).unwrap();
        assert!(addition.requires_float_arithmetic());
        let mut fuel = Fuel::new(8).unwrap();
        assert_eq!(addition.run_i32_metered(&[], &mut fuel), Ok(0x7fc0_0000));
        assert_eq!(fuel.remaining(), 0);
    }

    #[test]
    fn simd_wide_truncation_saturates_and_clears_unused_lanes() {
        let mut instructions = std::vec![0xfd, 0x0c];
        instructions.extend(
            [f64::INFINITY, f64::NEG_INFINITY]
                .map(f64::to_le_bytes)
                .as_flattened(),
        );
        instructions.extend([0xfd, 0xfd, 1, 0xfd, 0x1b, 0, 0x0b]);
        assert_eq!(eval_i32(&module(&instructions)), Ok(-1)); // u32::MAX
        instructions[19] = 0xfc; // signed truncation
        assert_eq!(eval_i32(&module(&instructions)), Ok(i32::MAX));
        instructions[23] = 1;
        assert_eq!(eval_i32(&module(&instructions)), Ok(i32::MIN));
        instructions[23] = 3;
        let binary = module(&instructions);
        let parsed = Module::parse(&binary).unwrap();
        assert!(!parsed.requires_float_arithmetic());
        let mut fuel = Fuel::new(5).unwrap();
        assert_eq!(parsed.run_i32_metered(&[], &mut fuel), Ok(0));
        assert_eq!(fuel.remaining(), 0);
    }

    #[test]
    fn memory_bounds_check_addresses_and_accesses_across_chunks() {
        let bytes = with_memory(&[0x41, 31, 0x41, 0x7f, 0x36, 0, 0, 0x41, 30, 0x28, 0, 1, 0x0b]);
        assert_eq!(eval_i32(&bytes), Ok(-1));

        let untouched = with_memory(&[0x41, 0xfc, 0xff, 3, 0x28, 2, 0, 0x0b]);
        assert_eq!(eval_i32(&untouched), Ok(0));
        let out_of_bounds = with_memory(&[0x41, 0xfd, 0xff, 3, 0x28, 2, 0, 0x0b]);
        assert_eq!(eval_i32(&out_of_bounds), Err(Error::Trap));
        let overflow = with_memory(&[0x41, 0x7f, 0x28, 2, 1, 0x0b]);
        assert_eq!(eval_i32(&overflow), Err(Error::Trap));
        let alignment = with_memory(&[0x41, 0, 0x28, 3, 0, 0x0b]);
        assert_eq!(eval_i32(&alignment), Err(Error::InvalidModule));
    }

    #[test]
    fn narrow_memory_accesses_truncate_and_extend_at_their_width() {
        for (store, load, expected) in [
            (0x3a, 0x2c, -1),
            (0x3a, 0x2d, 255),
            (0x3b, 0x2e, -1),
            (0x3b, 0x2f, 65_535),
        ] {
            let bytes = with_memory(&[
                0x41, 31, 0x41, 0x7f, store, 0, 0, 0x41, 31, load, 0, 0, 0x0b,
            ]);
            assert_eq!(eval_i32(&bytes), Ok(expected));
        }
        let last_byte = with_memory(&[0x41, 0xff, 0xff, 3, 0x2d, 0, 0, 0x0b]);
        assert_eq!(eval_i32(&last_byte), Ok(0));
        let last_halfword = with_memory(&[0x41, 0xff, 0xff, 3, 0x2f, 0, 0, 0x0b]);
        assert_eq!(eval_i32(&last_halfword), Err(Error::Trap));
    }

    #[test]
    fn active_data_initializes_memory_in_segment_order_for_each_run() {
        let instructions = [0x41, 31, 0x2d, 0, 0, 0x41, 31, 0x41, 7, 0x3a, 0, 0, 0x0b];
        let mut bytes = with_memory(&instructions);
        bytes.extend([
            11, 15, 2, 0, 0x41, 30, 0x0b, 2, 9, 8, 2, 0, 0x41, 31, 0x0b, 1, 42,
        ]);
        let compiled = Module::parse(&bytes).unwrap();
        assert_eq!(compiled.run_i32(), Ok(42));
        assert_eq!(compiled.run_i32(), Ok(42));

        let end = bytes.len();
        bytes[end - 4] = 0x7f;
        assert_eq!(eval_i32(&bytes), Err(Error::Trap));
        bytes[end - 4] = 31;
        bytes.drain(19..24);
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
    }

    #[test]
    fn validates_extra_exports_and_duplicate_names() {
        let mut bytes = with_memory(&[0x41, 42, 0x0b]);
        bytes.splice(
            24..33,
            [
                7, 16, 2, 3, b'r', b'u', b'n', 0, 0, 6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0,
            ],
        );
        assert_eq!(eval_i32(&bytes), Ok(42));
        bytes[41] = 1;
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
        bytes[41] = 0;
        bytes[34] = 0xff;
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));

        bytes.splice(
            24..42,
            [
                7, 13, 2, 3, b'r', b'u', b'n', 0, 0, 3, b'r', b'u', b'n', 2, 0,
            ],
        );
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
    }

    #[test]
    fn bulk_memory_accounts_for_bytes_and_copies_overlapping_ranges() {
        let filled = with_memory(&[
            0x41, 0, 0x41, 42, 0x41, 4, 0xfc, 11, 0, 0x41, 0, 0x2d, 0, 3, 0x0b,
        ]);
        let compiled = Module::parse(&filled).unwrap();
        let mut fuel = Fuel::new(7).unwrap();
        assert_eq!(
            compiled.run_i32_metered(&[], &mut fuel),
            Err(Error::FuelExhausted)
        );
        assert_eq!(fuel.remaining(), 0);
        assert_eq!(compiled.run_i32(), Ok(42));

        let mut copied = with_memory(&[
            0x41, 1, 0x41, 0, 0x41, 3, 0xfc, 10, 0, 0, 0x41, 3, 0x2d, 0, 0, 0x0b,
        ]);
        copied.extend([11, 9, 1, 0, 0x41, 0, 0x0b, 3, 42, 7, 9]);
        assert_eq!(eval_i32(&copied), Ok(9));
        let out_of_bounds =
            with_memory(&[0x41, 0x7f, 0x41, 0, 0x41, 0, 0xfc, 11, 0, 0x41, 42, 0x0b]);
        assert_eq!(eval_i32(&out_of_bounds), Err(Error::Trap));
    }

    #[test]
    fn passive_data_init_is_metered_and_drop_is_local_to_each_evaluation() {
        let init_and_read = [
            0x41, 16, 0x41, 1, 0x41, 1, 0xfc, 8, 0, 0, 0xfc, 9, 0, 0x41, 16, 0x2d, 0, 0, 0x0b,
        ];
        let mut bytes = with_memory(&init_and_read);
        bytes.extend([11, 6, 1, 1, 3, 5, 42, 99]);
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));
        bytes.splice(33..33, [12, 1, 1]);
        let compiled = Module::parse(&bytes).unwrap();
        let mut fuel = Fuel::new(8).unwrap();
        assert_eq!(compiled.run_i32_metered(&[], &mut fuel), Ok(42));
        assert_eq!(fuel.remaining(), 0);
        assert_eq!(compiled.run_i32(), Ok(42));
        let mut short_fuel = Fuel::new(7).unwrap();
        assert_eq!(
            compiled.run_i32_metered(&[], &mut short_fuel),
            Err(Error::FuelExhausted)
        );
        bytes[35] = 2;
        assert_eq!(eval_i32(&bytes), Err(Error::InvalidModule));

        let dropped = [
            0xfc, 9, 0, 0x41, 16, 0x41, 0, 0x41, 1, 0xfc, 8, 0, 0, 0x41, 42, 0x0b,
        ];
        let mut bytes = with_memory(&dropped);
        bytes.splice(33..33, [12, 1, 1]);
        bytes.extend([11, 4, 1, 1, 1, 42]);
        assert_eq!(eval_i32(&bytes), Err(Error::Trap));
    }

    fn stdio_module(name: &[u8], tail: &[u8]) -> Vec<u8> {
        let types = [1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f];
        let mut body = std::vec![0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 0];
        body.extend(tail);
        let mut bytes = with_functions(&types, &[0], 1, &[&body]);
        let mut import = std::vec![2, 27 + name.len() as u8, 1, 22];
        import.extend(b"wasi_snapshot_preview1");
        import.push(name.len() as u8);
        import.extend(name);
        import.extend([0, 0]);
        let functions_end = 19 + import.len() + 4;
        bytes.splice(19..19, import);
        bytes.splice(functions_end..functions_end, [5, 3, 1, 0, 1]);
        bytes.extend([11, 27, 1, 0, 0x41, 0, 0x0b, 21]);
        for word in [16u32, 2, 18, 3] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.extend(b"Hello");
        bytes
    }

    #[test]
    fn wasi_stdout_requires_an_explicit_capture_and_checks_every_iovec() {
        let bytes = stdio_module(b"fd_write", &[0x0b]);
        assert!(matches!(
            Module::parse(&bytes),
            Err(Error::UnsupportedModule)
        ));
        let module = Module::parse_with_wasi_stdout(&bytes).unwrap();
        let valid = [1, 0, 2, 32];
        assert_eq!(module.run_i32_with_args(&valid), Err(Error::MissingStdout));
        let mut stdout = [0; 5];
        let mut fuel = Fuel::new(10).unwrap();
        assert_eq!(
            module.run_i32_with_stdout(&valid, &mut fuel, &mut stdout),
            Ok((0, 5))
        );
        assert_eq!(&stdout, b"Hello");
        assert_eq!(fuel.remaining(), 0);

        for (arguments, errno) in [
            ([2, 0, 2, 32], 8),
            ([1, -1, 2, 32], 21),
            ([1, 0, 2, -1], 21),
            ([1, 0, 5, 32], 28),
        ] {
            let mut fuel = Fuel::new(16).unwrap();
            assert_eq!(
                module.run_i32_with_stdout(&arguments, &mut fuel, &mut stdout),
                Ok((errno, 0))
            );
        }
        let mut fuel = Fuel::new(16).unwrap();
        let mut too_short = [0; 4];
        assert_eq!(
            module.run_i32_with_stdout(&valid, &mut fuel, &mut too_short),
            Ok((51, 0))
        );
        assert_eq!(too_short, [0; 4]);
    }

    #[test]
    fn wasi_stdout_is_not_copied_out_if_evaluation_traps() {
        let bytes = stdio_module(b"fd_write", &[0x1a, 0x00, 0x0b]);
        let module = Module::parse_with_wasi_stdout(&bytes).unwrap();
        let mut fuel = Fuel::new(16).unwrap();
        let mut stdout = [0; 5];
        assert_eq!(
            module.run_i32_with_stdout(&[1, 0, 2, 32], &mut fuel, &mut stdout),
            Err(Error::Trap)
        );
        assert_eq!(stdout, [0; 5]);
    }

    #[test]
    fn wasi_stdin_has_its_own_binding_and_fuel_charges() {
        let bytes = stdio_module(b"fd_read", &[0x1a, 0x41, 32, 0x28, 2, 0, 0x0b]);
        assert!(matches!(
            Module::parse_with_wasi_stdout(&bytes),
            Err(Error::UnsupportedModule)
        ));
        let module = Module::parse_with_wasi(
            &bytes,
            WasiBindings {
                stdin: true,
                stdout: false,
            },
        )
        .unwrap();
        let arguments = [0, 0, 2, 32];
        let mut fuel = Fuel::new(12).unwrap();
        assert_eq!(
            module.run_i32_metered(&arguments, &mut fuel),
            Err(Error::MissingStdin)
        );
        assert_eq!(
            module.run_i32_with_wasi(&arguments, &mut fuel, Some(&[0; MAX_STDIN_BYTES + 1]), None),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            module.run_i32_with_wasi(&arguments, &mut fuel, Some(b"ABCD"), None),
            Ok((4, 0))
        );
        assert_eq!(fuel.remaining(), 0);
    }

    #[test]
    fn wasi_command_has_a_distinct_start_export_and_normal_exit() {
        let bytes = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x07\x0a\x01\x06_start\0\0\x0a\x04\x01\x02\0\x0b";
        assert!(matches!(
            Module::parse(bytes),
            Err(Error::UnsupportedModule)
        ));
        let command = Module::parse_wasi_command(bytes, WasiBindings::default()).unwrap();
        let mut fuel = Fuel::new(0).unwrap();
        assert_eq!(command.run_wasi_command(&mut fuel, None, None), Ok((0, 0)));
        assert_eq!(command.run_i32(), Err(Error::EntryKind));

        let function = module(&[0x41, 42, 0x0b]);
        let function = Module::parse(&function).unwrap();
        assert_eq!(
            function.run_wasi_command(&mut fuel, None, None),
            Err(Error::EntryKind)
        );
        let mut invalid = module(&[0x41, 42, 0x0b]);
        invalid.splice(19..28, b"\x07\x0a\x01\x06_start\0\0".iter().copied());
        assert!(matches!(
            Module::parse_wasi_command(&invalid, WasiBindings::default()),
            Err(Error::UnsupportedModule)
        ));
    }

    #[test]
    fn wasi_command_can_handle_unbound_streams() {
        for (name, fd) in [(&b"fd_read"[..], 0), (&b"fd_write"[..], 1)] {
            let mut module = b"\0asm\x01\0\0\0\x01\x10\x03\x60\x04\x7f\x7f\x7f\x7f\x01\x7f\x60\x01\x7f\0\x60\0\0".to_vec();
            let namespace = b"wasi_snapshot_preview1";
            let imports: [(&[u8], u8); 2] = [(name, 0), (b"proc_exit", 1)];
            let mut entries = std::vec![2];
            for (import, signature) in imports {
                entries.push(namespace.len() as u8);
                entries.extend(namespace);
                entries.push(import.len() as u8);
                entries.extend(import);
                entries.extend([0, signature]);
            }
            module.extend([2, entries.len() as u8]);
            module.extend(entries);
            module.extend(b"\x03\x02\x01\x02\x05\x03\x01\0\x01\x07\x0a\x01\x06_start\0\x02");
            // Return the errno from an empty read or write as the command status.
            module.extend([
                10, 17, 1, 15, 0, 0x41, fd, 0x41, 0, 0x41, 0, 0x41, 0, 0x10, 0, 0x10, 1, 0x00, 0x0b,
            ]);
            let command = Module::parse_wasi_command(&module, WasiBindings::default()).unwrap();
            let mut fuel = Fuel::new(32).unwrap();
            let mut output = [0xff; 1];
            assert_eq!(
                command.run_wasi_command(&mut fuel, Some(b"sealed"), Some(&mut output)),
                Ok((8, 0))
            );
            assert_eq!(output, [0xff]);
        }
    }

    #[test]
    fn wasi_command_refuses_rename_before_reading_paths() {
        let mut prefix = b"\0asm\x01\0\0\0\x01\x12\x03\x60\x06\x7f\x7f\x7f\x7f\x7f\x7f\x01\x7f\x60\x01\x7f\0\x60\0\0".to_vec();
        let imports = b"\x02\x16wasi_snapshot_preview1\x0bpath_rename\0\0\x16wasi_snapshot_preview1\x09proc_exit\0\x01";
        prefix.extend([2, imports.len() as u8]);
        prefix.extend(imports);
        prefix.extend(b"\x03\x02\x01\x02\x07\x0a\x01\x06_start\0\x02");
        let bound = WasiBindings {
            stdin: true,
            stdout: false,
        };

        for (from, to, bindings, expected) in [
            (3, 3, bound, 76),
            (3, 0, bound, 8),
            (0, 3, bound, 8),
            (3, 3, WasiBindings::default(), 8),
        ] {
            let mut bytes = prefix.clone();
            // The import receives two paths in a module with no linear memory.
            let body = [
                0, 0x41, from, 0x41, 0x7f, 0x41, 1, 0x41, to, 0x41, 0x7f, 0x41, 1, 0x10, 0, 0x10,
                1, 0x00, 0x0b,
            ];
            bytes.extend([10, body.len() as u8 + 2, 1, body.len() as u8]);
            bytes.extend(body);
            let command = Module::parse_wasi_command(&bytes, bindings).unwrap();
            let mut fuel = Fuel::new(8).unwrap();
            assert_eq!(
                command.run_wasi_command(&mut fuel, Some(b"sealed"), None),
                Ok((expected, 0))
            );
        }
    }

    #[test]
    fn wasi_command_can_import_distinct_path_changes_with_the_same_signature() {
        let mut bytes = b"\0asm\x01\0\0\0\x01\x0b\x02\x60\x03\x7f\x7f\x7f\x01\x7f\x60\0\0".to_vec();
        let imports = b"\x02\x16wasi_snapshot_preview1\x15path_create_directory\0\0\x16wasi_snapshot_preview1\x15path_remove_directory\0\0";
        bytes.extend([2, imports.len() as u8]);
        bytes.extend(imports);
        bytes.extend(b"\x03\x02\x01\x01\x07\x0a\x01\x06_start\0\x02\x0a\x04\x01\x02\0\x0b");
        assert!(Module::parse_wasi_command(&bytes, WasiBindings::default()).is_ok());
    }

    #[test]
    fn wasi_command_can_discover_preopen_without_importing_path_operations() {
        let mut bytes =
            b"\0asm\x01\0\0\0\x01\x0e\x03\x60\x02\x7f\x7f\x01\x7f\x60\x01\x7f\0\x60\0\0".to_vec();
        let imports = b"\x02\x16wasi_snapshot_preview1\x0efd_prestat_get\0\0\x16wasi_snapshot_preview1\x09proc_exit\0\x01";
        bytes.extend([2, imports.len() as u8]);
        bytes.extend(imports);
        bytes.extend(b"\x03\x02\x01\x02\x05\x03\x01\0\x01\x07\x0a\x01\x06_start\0\x02");
        bytes.extend([
            10, 13, 1, 11, 0, 0x41, 3, 0x41, 0, 0x10, 0, 0x10, 1, 0x00, 0x0b,
        ]);

        for (bound, expected, remaining) in [(true, 0, 0), (false, 8, 8)] {
            let bindings = WasiBindings {
                stdin: bound,
                stdout: false,
            };
            let command = Module::parse_wasi_command(&bytes, bindings).unwrap();
            let mut fuel = Fuel::new(12).unwrap();
            assert_eq!(
                command.run_wasi_command(&mut fuel, Some(b"sealed"), None),
                Ok((expected, 0))
            );
            assert_eq!(fuel.remaining(), remaining);
        }
    }

    #[test]
    fn wasi_proc_exit_unwinds_calls_with_its_unsigned_status() {
        let mut bytes = b"\0asm\x01\0\0\0\x01\x08\x02\x60\x01\x7f\0\x60\0\0".to_vec();
        bytes.extend([2, 36, 1, 22]);
        bytes.extend(b"wasi_snapshot_preview1");
        bytes.push(9);
        bytes.extend(b"proc_exit");
        bytes.extend([0, 0, 3, 3, 2, 1, 1]);
        bytes.extend(b"\x07\x0a\x01\x06_start\0\x02");
        bytes.extend([
            10, 15, 2, 7, 0, 0x41, 0x7f, 0x10, 0, 0x00, 0x0b, 5, 0, 0x10, 1, 0x00, 0x0b,
        ]);
        let command = Module::parse_wasi_command(&bytes, WasiBindings::default()).unwrap();
        let mut fuel = Fuel::new(3).unwrap();
        assert_eq!(
            command.run_wasi_command(&mut fuel, None, None),
            Ok((u32::MAX, 0))
        );
        assert_eq!(fuel.remaining(), 0);
        let mut fuel = Fuel::new(2).unwrap();
        assert_eq!(
            command.run_wasi_command(&mut fuel, None, None),
            Err(Error::FuelExhausted)
        );
        assert!(matches!(
            Module::parse_with_wasi(&bytes, WasiBindings::default()),
            Err(Error::UnsupportedModule)
        ));
    }

    #[test]
    fn bounds_stack_and_instruction_count() {
        for invalid in [&[0x6a, 0x0b][..], &[0x41, 1, 0x41, 2, 0x0b]] {
            assert_eq!(eval_i32(&module(invalid)), Err(Error::InvalidModule));
        }
        let mut overflow = [0x41, 0].repeat(MAX_OPERANDS + 1);
        overflow.push(0x0b);
        assert_eq!(eval_i32(&module(&overflow)), Err(Error::LimitExceeded));

        let mut instructions = std::vec![0x01; MAX_INSTRUCTIONS - 1];
        instructions.extend([0x41, 42, 0x0b]);
        assert_eq!(eval_i32(&module(&instructions)), Ok(42));
        instructions.insert(0, 0x01);
        assert_eq!(eval_i32(&module(&instructions)), Err(Error::LimitExceeded));
    }
}
