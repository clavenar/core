mod poll;
mod preopen;

pub(crate) use preopen::Preopen;

use crate::memory::Memory;
use crate::{
    EntryKind, Error, Execution, Fuel, FunctionOutcome, MAX_FUNCTION_PARAMETERS, OperandType,
};
use OperandType::{I32, I64};

pub const MAX_STDOUT_BYTES: usize = 60;
pub const MAX_STDIN_BYTES: usize = 4_096;
pub const MAX_COMMAND_ARGUMENTS: usize = 4;
pub const MAX_COMMAND_ARGUMENT_BYTES: usize = 64;
const MAX_IOVECS: usize = 4;
const IOVEC_BYTES: usize = 8;
const STDIN_FD: i32 = 0;
const STDOUT_FD: i32 = 1;
const FDSTAT_BYTES: usize = 24;
const FILESTAT_BYTES: usize = 64;
const FILETYPE_UNKNOWN: u8 = 0;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const DIRECTORY_INODE: u64 = 1;
const INPUT_INODE: u64 = 2;
const FD_DATASYNC: u64 = 1 << 0;
const FD_READ: u64 = 1 << 1;
const FD_SEEK: u64 = 1 << 2;
const FD_SET_FLAGS: u64 = 1 << 3;
const FD_SYNC: u64 = 1 << 4;
const FD_TELL: u64 = 1 << 5;
const FD_WRITE: u64 = 1 << 6;
const FD_ADVISE: u64 = 1 << 7;
const FD_FILESTAT_GET: u64 = 1 << 21;
const FD_POLL: u64 = 1 << 27;
const FDFLAG_APPEND: i32 = 1;
const FDFLAG_NONBLOCK: i32 = 1 << 2;
const FDFLAGS_MASK: i32 = 0x1f;
const STDIN_RIGHTS: u64 =
    FD_READ | FD_SEEK | FD_TELL | FD_FILESTAT_GET | FD_POLL | FD_SET_FLAGS | FD_ADVISE;
const STDOUT_RIGHTS: u64 =
    FD_WRITE | FD_SYNC | FD_DATASYNC | FD_POLL | FD_SET_FLAGS | FD_FILESTAT_GET;

const SUCCESS: i32 = 0;
const BADF: i32 = 8;
const FAULT: i32 = 21;
const INVAL: i32 = 28;
const NOSPC: i32 = 51;
const NOTSOCK: i32 = 57;
const NOTSUP: i32 = 58;
const NOTCAPABLE: i32 = 76;

#[derive(Clone, Copy, Default)]
pub struct WasiBindings {
    pub stdin: bool,
    pub stdout: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathChange {
    CreateDirectory,
    RemoveDirectory,
    UnlinkFile,
    SetTimes,
    Rename,
    Link,
    Symlink,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DescriptorChange {
    PositionedWrite,
    Allocate,
    SetSize,
    SetTimes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketOperation {
    Accept,
    Receive,
    Send,
    Shutdown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Import {
    Read,
    Pread,
    Write,
    Close,
    Renumber,
    Stat,
    SetFlags,
    SetRights,
    Advise,
    Poll,
    FileStat,
    Tell,
    Seek,
    Sync,
    DataSync,
    ChangeDescriptor(DescriptorChange),
    Socket(SocketOperation),
    Prestat,
    PrestatName,
    PathOpen,
    ReadDirectory,
    PathFileStat,
    PathReadLink,
    ChangePath(PathChange),
    ArgSizes,
    Args,
    EnvSizes,
    Env,
    ClockResolution,
    ClockTime,
    Random,
    Yield,
    Raise,
    Exit,
}

const fn import_name(name: &[u8]) -> &str {
    match core::str::from_utf8(name) {
        Ok(name) => name,
        Err(_) => panic!("WASI import names must be valid UTF-8"),
    }
}

macro_rules! define_wasi_command_imports {
    ($($name:literal => $kind:expr),+ $(,)?) => {
        /// Names recognized by the WASI Preview 1 command parser.
        pub const WASI_COMMAND_IMPORTS: &[&str] = &[$(import_name($name)),+];

        impl Import {
            pub(crate) fn named(name: &[u8]) -> Option<Self> {
                match name {
                    $($name => Some($kind),)+
                    _ => None,
                }
            }
        }
    };
}

define_wasi_command_imports! {
    b"args_get" => Import::Args,
    b"args_sizes_get" => Import::ArgSizes,
    b"clock_res_get" => Import::ClockResolution,
    b"clock_time_get" => Import::ClockTime,
    b"environ_get" => Import::Env,
    b"environ_sizes_get" => Import::EnvSizes,
    b"fd_advise" => Import::Advise,
    b"fd_allocate" => Import::ChangeDescriptor(DescriptorChange::Allocate),
    b"fd_close" => Import::Close,
    b"fd_datasync" => Import::DataSync,
    b"fd_fdstat_get" => Import::Stat,
    b"fd_fdstat_set_flags" => Import::SetFlags,
    b"fd_fdstat_set_rights" => Import::SetRights,
    b"fd_filestat_get" => Import::FileStat,
    b"fd_filestat_set_size" => Import::ChangeDescriptor(DescriptorChange::SetSize),
    b"fd_filestat_set_times" => Import::ChangeDescriptor(DescriptorChange::SetTimes),
    b"fd_pread" => Import::Pread,
    b"fd_prestat_dir_name" => Import::PrestatName,
    b"fd_prestat_get" => Import::Prestat,
    b"fd_pwrite" => Import::ChangeDescriptor(DescriptorChange::PositionedWrite),
    b"fd_read" => Import::Read,
    b"fd_readdir" => Import::ReadDirectory,
    b"fd_renumber" => Import::Renumber,
    b"fd_seek" => Import::Seek,
    b"fd_sync" => Import::Sync,
    b"fd_tell" => Import::Tell,
    b"fd_write" => Import::Write,
    b"path_create_directory" => Import::ChangePath(PathChange::CreateDirectory),
    b"path_filestat_get" => Import::PathFileStat,
    b"path_filestat_set_times" => Import::ChangePath(PathChange::SetTimes),
    b"path_link" => Import::ChangePath(PathChange::Link),
    b"path_open" => Import::PathOpen,
    b"path_readlink" => Import::PathReadLink,
    b"path_remove_directory" => Import::ChangePath(PathChange::RemoveDirectory),
    b"path_rename" => Import::ChangePath(PathChange::Rename),
    b"path_symlink" => Import::ChangePath(PathChange::Symlink),
    b"path_unlink_file" => Import::ChangePath(PathChange::UnlinkFile),
    b"poll_oneoff" => Import::Poll,
    b"proc_exit" => Import::Exit,
    b"proc_raise" => Import::Raise,
    b"random_get" => Import::Random,
    b"sched_yield" => Import::Yield,
    b"sock_accept" => Import::Socket(SocketOperation::Accept),
    b"sock_recv" => Import::Socket(SocketOperation::Receive),
    b"sock_send" => Import::Socket(SocketOperation::Send),
    b"sock_shutdown" => Import::Socket(SocketOperation::Shutdown),
}

impl Import {
    pub(crate) fn signature(self) -> (&'static [OperandType], Option<OperandType>) {
        match self {
            Self::Read | Self::Write | Self::Poll => (&[I32; 4], Some(I32)),
            Self::Pread | Self::ReadDirectory => (&[I32, I32, I32, I64, I32], Some(I32)),
            Self::PathFileStat => (&[I32; 5], Some(I32)),
            Self::PathReadLink => (&[I32; 6], Some(I32)),
            Self::ChangePath(change) => (
                match change {
                    PathChange::CreateDirectory
                    | PathChange::RemoveDirectory
                    | PathChange::UnlinkFile => &[I32; 3],
                    PathChange::SetTimes => &[I32, I32, I32, I32, I64, I64, I32],
                    PathChange::Rename => &[I32; 6],
                    PathChange::Link => &[I32; 7],
                    PathChange::Symlink => &[I32; 5],
                },
                Some(I32),
            ),
            Self::Seek => (&[I32, I64, I32, I32], Some(I32)),
            Self::Advise => (&[I32, I64, I64, I32], Some(I32)),
            Self::ClockTime => (&[I32, I64, I32], Some(I32)),
            Self::Yield => (&[], Some(I32)),
            Self::SetRights => (&[I32, I64, I64], Some(I32)),
            Self::PrestatName => (&[I32; 3], Some(I32)),
            Self::PathOpen => (&[I32, I32, I32, I32, I32, I64, I64, I32, I32], Some(I32)),
            Self::Close | Self::Sync | Self::DataSync | Self::Raise => (&[I32], Some(I32)),
            Self::ChangeDescriptor(change) => (
                match change {
                    DescriptorChange::PositionedWrite => &[I32, I32, I32, I64, I32],
                    DescriptorChange::Allocate => &[I32, I64, I64],
                    DescriptorChange::SetSize => &[I32, I64],
                    DescriptorChange::SetTimes => &[I32, I64, I64, I32],
                },
                Some(I32),
            ),
            Self::Socket(operation) => (
                match operation {
                    SocketOperation::Accept => &[I32; 3],
                    SocketOperation::Receive => &[I32; 6],
                    SocketOperation::Send => &[I32; 5],
                    SocketOperation::Shutdown => &[I32; 2],
                },
                Some(I32),
            ),
            Self::Stat
            | Self::Renumber
            | Self::SetFlags
            | Self::FileStat
            | Self::Tell
            | Self::Prestat
            | Self::ArgSizes
            | Self::Args
            | Self::EnvSizes
            | Self::Env
            | Self::ClockResolution
            | Self::Random => (&[I32; 2], Some(I32)),
            Self::Exit => (&[I32], None),
        }
    }

    pub(crate) fn requires_memory(self) -> bool {
        !matches!(
            self,
            Self::Close
                | Self::Renumber
                | Self::SetFlags
                | Self::SetRights
                | Self::Advise
                | Self::Sync
                | Self::DataSync
                | Self::ChangeDescriptor(_)
                | Self::ChangePath(_)
                | Self::Socket(_)
                | Self::ClockResolution
                | Self::ClockTime
                | Self::Random
                | Self::Yield
                | Self::Raise
                | Self::Exit
        )
    }

    pub(crate) fn opens_input_directory(self) -> bool {
        matches!(
            self,
            Self::Prestat
                | Self::PrestatName
                | Self::PathOpen
                | Self::ReadDirectory
                | Self::PathFileStat
                | Self::PathReadLink
                | Self::ChangePath(_)
        )
    }

    pub(crate) fn check_bindings(
        self,
        entry: EntryKind,
        bindings: WasiBindings,
        required: &mut WasiBindings,
    ) -> Result<(), Error> {
        // A declared stream binding requires its buffer on every run. Commands
        // can also import operations on unbound descriptors and handle BADF.
        match self {
            Self::Read | Self::Pread if bindings.stdin => required.stdin = true,
            Self::Write if bindings.stdout => required.stdout = true,
            Self::Close
            | Self::Stat
            | Self::SetFlags
            | Self::SetRights
            | Self::Advise
            | Self::Poll
            | Self::FileStat
            | Self::Tell
            | Self::Seek
            | Self::Sync
            | Self::DataSync
                if bindings.stdin || bindings.stdout || entry == EntryKind::Command => {}
            Self::Read
            | Self::Pread
            | Self::Write
            | Self::Exit
            | Self::ArgSizes
            | Self::Args
            | Self::EnvSizes
            | Self::Env
            | Self::ClockResolution
            | Self::ClockTime
            | Self::Random
            | Self::Yield
            | Self::Raise
            | Self::Prestat
            | Self::PrestatName
            | Self::Renumber
            | Self::ChangeDescriptor(_)
            | Self::Socket(_)
            | Self::PathOpen
            | Self::ReadDirectory
            | Self::PathFileStat
            | Self::PathReadLink
            | Self::ChangePath(_)
                if entry == EntryKind::Command => {}
            _ => return Err(Error::UnsupportedModule),
        }
        Ok(())
    }

    pub(crate) fn call(
        self,
        operands: &[i64],
        execution: &mut Execution<'_>,
    ) -> Result<FunctionOutcome, Error> {
        let Execution {
            memory,
            fuel,
            stdin,
            stdout,
            preopen,
            command_arguments,
            ..
        } = execution;
        // Module validation checked the argument count against this import's signature.
        let mut words = [0; MAX_FUNCTION_PARAMETERS];
        for (word, &operand) in words.iter_mut().zip(operands) {
            *word = operand as i32;
        }
        let arguments = &words[..operands.len()];
        let fd = words[0];
        let result = match self {
            Self::Read | Self::Pread => {
                let offset = (self == Self::Pread).then(|| operands[3] as u64);
                let args = [
                    fd,
                    arguments[1],
                    arguments[2],
                    arguments[arguments.len() - 1],
                ];
                match input_descriptor(fd, stdin.as_mut(), preopen.as_mut()) {
                    Some(input) => input.read(memory, fuel, args, offset)?,
                    None => BADF,
                }
            }
            Self::Write => {
                let args = arguments.try_into().expect("validated fd_write signature");
                stdout
                    .as_mut()
                    .map_or(Ok(BADF), |output| output.write(memory, fuel, args))?
            }
            Self::Close => close(fd, stdin.as_mut(), stdout.as_mut(), preopen.as_mut()),
            Self::Renumber => {
                let target = arguments[1];
                let open = descriptor_mut(fd, stdin.as_mut(), stdout.as_mut(), preopen.as_mut())
                    .is_some_and(|descriptor| !descriptor.closed);
                match (open, fd == target) {
                    (false, _) => BADF,
                    (true, true) => SUCCESS,
                    (true, false) => preopen.as_mut().map_or(NOTCAPABLE, |directory| {
                        directory.renumber_opened(fd, target)
                    }),
                }
            }
            Self::SetFlags => descriptor_mut(fd, stdin.as_mut(), stdout.as_mut(), preopen.as_mut())
                .map_or(BADF, |descriptor| descriptor.set_flags(arguments[1])),
            Self::SetRights => {
                descriptor_mut(fd, stdin.as_mut(), stdout.as_mut(), preopen.as_mut())
                    .map_or(BADF, |descriptor| {
                        descriptor.attenuate(operands[1] as u64, operands[2] as u64)
                    })
            }
            Self::Stat => fdstat(
                [arguments[0], arguments[1]],
                stdin.as_ref(),
                stdout.as_ref(),
                preopen.as_ref(),
                memory,
                fuel,
            )?,
            Self::Poll => poll::poll_oneoff(
                arguments
                    .try_into()
                    .expect("validated poll_oneoff signature"),
                stdin.as_ref(),
                stdout.as_ref(),
                preopen.as_ref(),
                memory,
                fuel,
            )?,
            Self::Advise => descriptor_mut(fd, stdin.as_mut(), stdout.as_mut(), preopen.as_mut())
                .map_or(BADF, |descriptor| {
                    descriptor.advise(operands[1] as u64, operands[2] as u64, arguments[3])
                }),
            Self::FileStat => {
                let result = arguments[1];
                match fd {
                    STDIN_FD => stdin
                        .as_ref()
                        .map_or(Ok(BADF), |input| input.filestat(result, memory, fuel)),
                    STDOUT_FD => stdout
                        .as_ref()
                        .map_or(Ok(BADF), |output| output.filestat(result, memory, fuel)),
                    _ => preopen.as_ref().map_or(Ok(BADF), |directory| {
                        directory.filestat(fd, result, memory, fuel)
                    }),
                }?
            }
            Self::Tell | Self::Seek => {
                match input_descriptor(fd, stdin.as_mut(), preopen.as_mut()) {
                    Some(input) if self == Self::Tell => input.tell(arguments[1], memory, fuel)?,
                    Some(input) => {
                        input.seek(operands[1], arguments[2], arguments[3], memory, fuel)?
                    }
                    _ => BADF,
                }
            }
            Self::Sync | Self::DataSync => {
                let right = if self == Self::Sync {
                    FD_SYNC
                } else {
                    FD_DATASYNC
                };
                sync_stdout(arguments[0], stdout.as_ref(), right)
            }
            Self::ChangeDescriptor(_) | Self::Socket(_) => {
                // Open descriptors refer to sealed input, a read-only directory or an append-only capture.
                let open = descriptor_mut(fd, stdin.as_mut(), stdout.as_mut(), preopen.as_mut())
                    .is_some_and(|descriptor| !descriptor.closed);
                match (open, self) {
                    (true, Self::Socket(_)) => NOTSOCK,
                    (true, _) => NOTCAPABLE,
                    (false, _) => BADF,
                }
            }
            Self::Prestat
            | Self::PrestatName
            | Self::PathOpen
            | Self::ReadDirectory
            | Self::PathFileStat
            | Self::PathReadLink => match preopen.as_mut() {
                Some(directory) => match self {
                    Self::Prestat => directory.prestat(fd, arguments[1], memory, fuel)?,
                    Self::PrestatName => {
                        directory.prestat_name(fd, arguments[1], arguments[2], memory, fuel)?
                    }
                    Self::ReadDirectory => directory.read_directory(
                        [fd, arguments[1], arguments[2], arguments[4]],
                        operands[3] as u64,
                        memory,
                        fuel,
                    )?,
                    Self::PathFileStat => directory.path_filestat(
                        arguments
                            .try_into()
                            .expect("validated path_filestat_get signature"),
                        memory,
                        fuel,
                    )?,
                    Self::PathReadLink => directory.read_link(
                        arguments
                            .try_into()
                            .expect("validated path_readlink signature"),
                        memory,
                        fuel,
                    )?,
                    _ => directory.open(
                        operands.try_into().expect("validated path_open signature"),
                        memory,
                        fuel,
                    )?,
                },
                None => BADF,
            },
            Self::ChangePath(change) => preopen.as_ref().map_or(BADF, |directory| match change {
                PathChange::Rename => directory.refuse_path_change(&[fd, arguments[3]]),
                PathChange::Link => directory.refuse_path_change(&[fd, arguments[4]]),
                PathChange::Symlink => directory.refuse_path_change(&[arguments[2]]),
                PathChange::CreateDirectory
                | PathChange::RemoveDirectory
                | PathChange::UnlinkFile
                | PathChange::SetTimes => directory.refuse_path_change(&[fd]),
            }),
            Self::ArgSizes | Self::EnvSizes => {
                let sizes = if self == Self::ArgSizes {
                    command_arguments.sizes()
                } else {
                    [0, 0]
                };
                list_sizes([arguments[0], arguments[1]], sizes, memory, fuel)?
            }
            Self::Args => command_arguments.write([arguments[0], arguments[1]], memory, fuel)?,
            Self::Env => SUCCESS, // An empty environment has no pointers or strings to copy.
            Self::ClockResolution | Self::ClockTime => clock_unavailable(arguments[0]),
            Self::Random if arguments[1] == 0 => SUCCESS,
            Self::Random => NOTSUP,
            Self::Yield => SUCCESS, // The interpreter executes one bounded command at a time.
            Self::Raise => match arguments[0] {
                0 => SUCCESS,
                1..=30 => NOTSUP,
                _ => INVAL,
            },
            Self::Exit => return Ok(FunctionOutcome::Exited(arguments[0] as u32)),
        };
        Ok(FunctionOutcome::returned_i32(result))
    }
}

fn clock_unavailable(clock: i32) -> i32 {
    if (0..=3).contains(&clock) {
        NOTSUP
    } else {
        INVAL
    }
}

fn list_sizes(
    addresses: [i32; 2],
    values: [u32; 2],
    memory: &mut Memory,
    fuel: &mut Fuel,
) -> Result<i32, Error> {
    let addresses = addresses.map(|address| address as u32);
    if addresses
        .iter()
        .any(|&address| memory.check_range(address, size_of::<u32>()).is_err())
    {
        return Ok(FAULT);
    }
    fuel.charge(size_of_val(&values))?;
    for (address, value) in addresses.into_iter().zip(values) {
        memory.write(address, 0, &value.to_le_bytes())?;
    }
    Ok(SUCCESS)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ArgumentList<'a> {
    arguments: &'a [&'a [u8]],
    bytes: usize,
}

impl<'a> ArgumentList<'a> {
    pub(crate) fn new(arguments: &'a [&[u8]]) -> Result<Self, Error> {
        if arguments.len() > MAX_COMMAND_ARGUMENTS {
            return Err(Error::LimitExceeded);
        }
        let mut bytes = 0;
        for &argument in arguments {
            if argument.len() >= MAX_COMMAND_ARGUMENT_BYTES {
                return Err(Error::LimitExceeded);
            }
            if argument.contains(&0) {
                return Err(Error::InvalidArgument);
            }
            bytes += argument.len() + 1;
        }
        if bytes > MAX_COMMAND_ARGUMENT_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(Self { arguments, bytes })
    }

    fn sizes(self) -> [u32; 2] {
        [self.arguments.len() as u32, self.bytes as u32]
    }

    fn write(
        self,
        [pointers, buffer]: [i32; 2],
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        if self.arguments.is_empty() {
            return Ok(SUCCESS);
        }
        let [pointers, buffer] = [pointers as u32, buffer as u32];
        let pointer_bytes = self.arguments.len() * size_of::<u32>();
        if memory.check_range(pointers, pointer_bytes).is_err()
            || memory.check_range(buffer, self.bytes).is_err()
        {
            return Ok(FAULT);
        }
        fuel.charge(pointer_bytes + self.bytes)?;
        let mut offset = 0;
        for (index, &argument) in self.arguments.iter().enumerate() {
            let pointer = (buffer + offset).to_le_bytes();
            memory.write(pointers, (index * size_of::<u32>()) as u32, &pointer)?;
            memory.write(buffer, offset, argument)?;
            offset += argument.len() as u32;
            memory.write(buffer, offset, &[0])?;
            offset += 1;
        }
        Ok(SUCCESS)
    }
}

struct Descriptor {
    rights: u64,
    inheriting: u64,
    flags: u16,
    closed: bool,
}

impl Descriptor {
    fn new(rights: u64) -> Self {
        Self {
            rights,
            inheriting: 0,
            flags: 0,
            closed: false,
        }
    }

    fn status(&self, required: u64) -> i32 {
        if self.closed {
            BADF
        } else if required & !self.rights != 0 {
            NOTCAPABLE
        } else {
            SUCCESS
        }
    }

    fn attenuate(&mut self, rights: u64, inheriting: u64) -> i32 {
        let rights = implied_rights(rights);
        let inheriting = implied_rights(inheriting);
        let status = self.status(rights);
        if status != SUCCESS {
            return status;
        }
        if inheriting & !self.inheriting != 0 {
            return NOTCAPABLE;
        }
        self.rights = rights;
        self.inheriting = inheriting;
        SUCCESS
    }

    fn set_flags(&mut self, flags: i32) -> i32 {
        let status = self.status(FD_SET_FLAGS);
        if status != SUCCESS {
            return status;
        }
        if flags & !FDFLAGS_MASK != 0 {
            return INVAL;
        }
        // Captured stdout already appends. Sealed descriptors have no write right.
        let mut allowed = FDFLAG_NONBLOCK;
        if self.rights & FD_WRITE != 0 {
            allowed |= FDFLAG_APPEND;
        }
        if flags & !allowed != 0 {
            return NOTSUP;
        }
        self.flags = flags as u16;
        SUCCESS
    }

    fn advise(&self, offset: u64, length: u64, advice: i32) -> i32 {
        let status = self.status(FD_ADVISE);
        if status != SUCCESS {
            return status;
        }
        if !(0..=5).contains(&advice) || offset.checked_add(length).is_none() {
            return INVAL;
        }
        // The entire sealed input is already resident in memory.
        SUCCESS
    }
}

fn implied_rights(rights: u64) -> u64 {
    // WASI seek includes the right to query the current position.
    if rights & FD_SEEK != 0 {
        rights | FD_TELL
    } else {
        rights
    }
}

fn descriptor_mut<'a>(
    fd: i32,
    stdin: Option<&'a mut SealedInput<'_>>,
    stdout: Option<&'a mut Stdout>,
    preopen: Option<&'a mut Preopen<'_>>,
) -> Option<&'a mut Descriptor> {
    match fd {
        STDIN_FD => stdin.map(|input| &mut input.descriptor),
        STDOUT_FD => stdout.map(|output| &mut output.descriptor),
        _ => preopen?.descriptor_mut(fd),
    }
}

fn close(
    fd: i32,
    stdin: Option<&mut SealedInput<'_>>,
    stdout: Option<&mut Stdout>,
    preopen: Option<&mut Preopen<'_>>,
) -> i32 {
    if descriptor_mut(fd, stdin, stdout, preopen)
        .is_some_and(|descriptor| !core::mem::replace(&mut descriptor.closed, true))
    {
        SUCCESS
    } else {
        BADF
    }
}

fn input_descriptor<'a, 'bytes>(
    fd: i32,
    stdin: Option<&'a mut SealedInput<'bytes>>,
    preopen: Option<&'a mut Preopen<'bytes>>,
) -> Option<&'a mut SealedInput<'bytes>> {
    match fd {
        STDIN_FD => stdin,
        _ => preopen?.input_mut(fd),
    }
}

fn sync_stdout(fd: i32, stdout: Option<&Stdout>, required: u64) -> i32 {
    // Captured output is already in its final bounded memory buffer.
    stdout
        .filter(|_| fd == STDOUT_FD)
        .map_or(BADF, |output| output.descriptor.status(required))
}

fn fdstat(
    [fd, result]: [i32; 2],
    stdin: Option<&SealedInput<'_>>,
    stdout: Option<&Stdout>,
    preopen: Option<&Preopen<'_>>,
    memory: &mut Memory,
    fuel: &mut Fuel,
) -> Result<i32, Error> {
    let descriptor = match fd {
        STDIN_FD => stdin.map(|input| (FILETYPE_REGULAR_FILE, &input.descriptor)),
        STDOUT_FD => stdout.map(|output| (FILETYPE_UNKNOWN, &output.descriptor)),
        _ => preopen.and_then(|directory| directory.descriptor(fd)),
    };
    let Some((file_type, descriptor)) = descriptor.filter(|(_, descriptor)| !descriptor.closed)
    else {
        return Ok(BADF);
    };
    let mut stat = [0; FDSTAT_BYTES];
    stat[0] = file_type;
    stat[2..4].copy_from_slice(&descriptor.flags.to_le_bytes());
    stat[8..16].copy_from_slice(&descriptor.rights.to_le_bytes());
    stat[16..24].copy_from_slice(&descriptor.inheriting.to_le_bytes());
    write_descriptor_result(result, &stat, memory, fuel)
}

fn write_descriptor_result(
    address: i32,
    bytes: &[u8],
    memory: &mut Memory,
    fuel: &mut Fuel,
) -> Result<i32, Error> {
    let address = address as u32;
    if memory.check_range(address, bytes.len()).is_err() {
        return Ok(FAULT);
    }
    fuel.charge(bytes.len())?;
    memory.write(address, 0, bytes)?;
    Ok(SUCCESS)
}

fn write_filestat(
    file_type: u8,
    size: usize,
    result: i32,
    memory: &mut Memory,
    fuel: &mut Fuel,
) -> Result<i32, Error> {
    // The sealed input and its directory have one stable identity per evaluation.
    let inode = match file_type {
        FILETYPE_DIRECTORY => DIRECTORY_INODE,
        FILETYPE_REGULAR_FILE => INPUT_INODE,
        _ => 0,
    };
    let mut stat = [0; FILESTAT_BYTES];
    stat[8..16].copy_from_slice(&inode.to_le_bytes());
    stat[16] = file_type;
    stat[24..32].copy_from_slice(&u64::from(inode != 0).to_le_bytes());
    stat[32..40].copy_from_slice(&(size as u64).to_le_bytes());
    write_descriptor_result(result, &stat, memory, fuel)
}

#[derive(Clone, Copy, Default)]
struct Iovec {
    address: u32,
    length: usize,
}

fn read_iovecs(
    memory: &Memory,
    iovecs: i32,
    count: i32,
    result: i32,
) -> Result<([Iovec; MAX_IOVECS], usize), i32> {
    let count = count as u32 as usize;
    if count > MAX_IOVECS {
        return Err(INVAL);
    }
    let mut buffer = [0; MAX_IOVECS * IOVEC_BYTES];
    let bytes = &mut buffer[..count * IOVEC_BYTES];
    memory.read(iovecs as u32, 0, bytes).map_err(|_| FAULT)?;
    memory
        .check_range(result as u32, size_of::<u32>())
        .map_err(|_| FAULT)?;
    let mut descriptors = [Iovec::default(); MAX_IOVECS];
    for (descriptor, raw) in descriptors
        .iter_mut()
        .zip(bytes.as_chunks::<IOVEC_BYTES>().0)
    {
        let (address, length) = raw.split_at(4);
        descriptor.address = u32::from_le_bytes(address.try_into().expect("iovec address"));
        descriptor.length = u32::from_le_bytes(length.try_into().expect("iovec length")) as usize;
    }
    Ok((descriptors, count))
}

pub(crate) struct SealedInput<'a> {
    fd: i32,
    bytes: &'a [u8],
    position: u64,
    descriptor: Descriptor,
}

impl<'a> SealedInput<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_STDIN_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(Self {
            fd: STDIN_FD,
            bytes,
            position: 0,
            descriptor: Descriptor::new(STDIN_RIGHTS),
        })
    }

    fn filestat(&self, result: i32, memory: &mut Memory, fuel: &mut Fuel) -> Result<i32, Error> {
        let status = self.descriptor.status(FD_FILESTAT_GET);
        if status != SUCCESS {
            return Ok(status);
        }
        write_filestat(
            FILETYPE_REGULAR_FILE,
            self.bytes.len(),
            result,
            memory,
            fuel,
        )
    }

    fn tell(&self, result: i32, memory: &mut Memory, fuel: &mut Fuel) -> Result<i32, Error> {
        let status = self.descriptor.status(FD_TELL);
        if status != SUCCESS {
            return Ok(status);
        }
        write_descriptor_result(result, &self.position.to_le_bytes(), memory, fuel)
    }

    fn seek(
        &mut self,
        offset: i64,
        origin: i32,
        result: i32,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let right = if origin == 1 && offset == 0 {
            FD_TELL
        } else {
            FD_SEEK
        };
        let status = self.descriptor.status(right);
        if status != SUCCESS {
            return Ok(status);
        }
        let base = match origin {
            0 => 0,
            1 => self.position,
            2 => self.bytes.len() as u64,
            _ => return Ok(INVAL),
        };
        let Some(position) = base.checked_add_signed(offset) else {
            return Ok(INVAL);
        };
        let status = write_descriptor_result(result, &position.to_le_bytes(), memory, fuel)?;
        if status == SUCCESS {
            self.position = position;
        }
        Ok(status)
    }

    fn read(
        &mut self,
        memory: &mut Memory,
        fuel: &mut Fuel,
        [fd, iovecs, count, result]: [i32; 4],
        offset: Option<u64>,
    ) -> Result<i32, Error> {
        if fd != self.fd {
            return Ok(BADF);
        }
        let required = if offset.is_some() {
            FD_READ | FD_SEEK
        } else {
            FD_READ
        };
        let status = self.descriptor.status(required);
        if status != SUCCESS {
            return Ok(status);
        }
        let (descriptors, count) = match read_iovecs(memory, iovecs, count, result) {
            Ok(value) => value,
            Err(error) => return Ok(error),
        };
        let descriptors = &descriptors[..count];
        let mut capacity = 0;
        for descriptor in descriptors {
            if memory
                .check_range(descriptor.address, descriptor.length)
                .is_err()
            {
                return Ok(FAULT);
            }
            capacity += descriptor.length;
        }
        let start = offset.unwrap_or(self.position).min(self.bytes.len() as u64) as usize;
        let length = capacity.min(self.bytes.len() - start);
        fuel.charge(length)?;
        let mut input = &self.bytes[start..start + length];
        for descriptor in descriptors {
            let (part, rest) = input.split_at(descriptor.length.min(input.len()));
            memory.write(descriptor.address, 0, part)?;
            input = rest;
        }
        memory.write(result as u32, 0, &(length as u32).to_le_bytes())?;
        if offset.is_none() {
            self.position += length as u64;
        }
        Ok(SUCCESS)
    }
}

pub(crate) struct Stdout {
    bytes: [u8; MAX_STDOUT_BYTES],
    length: usize,
    capacity: usize,
    descriptor: Descriptor,
}

impl Stdout {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            bytes: [0; MAX_STDOUT_BYTES],
            length: 0,
            capacity: capacity.min(MAX_STDOUT_BYTES),
            descriptor: Descriptor::new(STDOUT_RIGHTS),
        }
    }

    pub(crate) fn captured(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    fn filestat(&self, result: i32, memory: &mut Memory, fuel: &mut Fuel) -> Result<i32, Error> {
        let status = self.descriptor.status(FD_FILESTAT_GET);
        if status != SUCCESS {
            return Ok(status);
        }
        write_filestat(FILETYPE_UNKNOWN, 0, result, memory, fuel)
    }

    fn write(
        &mut self,
        memory: &mut Memory,
        fuel: &mut Fuel,
        [fd, iovecs, count, written]: [i32; 4],
    ) -> Result<i32, Error> {
        if fd != STDOUT_FD {
            return Ok(BADF);
        }
        let status = self.descriptor.status(FD_WRITE);
        if status != SUCCESS {
            return Ok(status);
        }
        let (descriptors, count) = match read_iovecs(memory, iovecs, count, written) {
            Ok(value) => value,
            Err(error) => return Ok(error),
        };

        let mut pending = [0; MAX_STDOUT_BYTES];
        let mut length: usize = 0;
        for descriptor in &descriptors[..count] {
            let Some(end) = length
                .checked_add(descriptor.length)
                .filter(|&end| end <= self.capacity - self.length)
            else {
                return Ok(NOSPC);
            };
            if memory
                .read(descriptor.address, 0, &mut pending[length..end])
                .is_err()
            {
                return Ok(FAULT);
            }
            length = end;
        }

        fuel.charge(length)?;
        memory.write(written as u32, 0, &(length as u32).to_le_bytes())?;
        self.bytes[self.length..self.length + length].copy_from_slice(&pending[..length]);
        self.length += length;
        Ok(SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryLimits;

    #[test]
    fn argument_copy_checks_both_ranges_and_charges_the_complete_vector() {
        let arguments = ArgumentList::new(&[b"tool", b"", b"arg"]).unwrap();
        assert_eq!(arguments.sizes(), [3, 10]);
        assert!(matches!(
            ArgumentList::new(&[b"a\0b"]),
            Err(Error::InvalidArgument)
        ));
        assert!(matches!(
            ArgumentList::new(&[b"".as_slice(); 5]),
            Err(Error::LimitExceeded)
        ));
        assert!(matches!(
            ArgumentList::new(&[&[b'a'; 63], b""]),
            Err(Error::LimitExceeded)
        ));
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut fuel = Fuel::new(21).unwrap();
        assert_eq!(arguments.write([0, -1], &mut memory, &mut fuel), Ok(FAULT));
        assert_eq!(fuel.remaining(), 21);
        assert_eq!(
            arguments.write([0, 64], &mut memory, &mut fuel),
            Err(Error::FuelExhausted)
        );
        let mut pointers = [255; 12];
        memory.read(0, 0, &mut pointers).unwrap();
        assert_eq!(pointers, [0; 12]);
        let mut fuel = Fuel::new(22).unwrap();
        assert_eq!(
            arguments.write([0, 64], &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        assert_eq!(fuel.remaining(), 0);
        memory.read(0, 0, &mut pointers).unwrap();
        for (pointer, address) in pointers.as_chunks::<4>().0.iter().zip([64, 69, 70]) {
            assert_eq!(u32::from_le_bytes(*pointer), address);
        }
        let mut bytes = [255; 10];
        memory.read(64, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"tool\0\0arg\0");
    }

    #[test]
    fn fdstat_uses_the_preview_1_layout_and_checks_the_destination() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut fuel = Fuel::new(24).unwrap();
        let mut input = SealedInput::new(b"A").unwrap();
        assert_eq!(input.descriptor.set_flags(FDFLAG_NONBLOCK), SUCCESS);
        assert_eq!(input.descriptor.set_flags(FDFLAG_APPEND), NOTSUP);
        assert_eq!(input.descriptor.set_flags(32), INVAL);
        assert_eq!(input.descriptor.advise(0, 0, 1), SUCCESS);
        assert_eq!(input.descriptor.advise(0, 0, 6), INVAL);
        assert_eq!(input.descriptor.advise(u64::MAX, 1, 0), INVAL);
        assert_eq!(input.position, 0);
        assert_eq!(
            fdstat([0, -1], Some(&input), None, None, &mut memory, &mut fuel),
            Ok(FAULT)
        );
        assert_eq!(
            fdstat([1, 8], Some(&input), None, None, &mut memory, &mut fuel),
            Ok(BADF)
        );
        assert_eq!(
            fdstat([0, 8], Some(&input), None, None, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        assert_eq!(fuel.remaining(), 0);
        let mut observed = [255; FDSTAT_BYTES];
        memory.read(8, 0, &mut observed).unwrap();
        let mut expected = [0; FDSTAT_BYTES];
        expected[0] = FILETYPE_REGULAR_FILE;
        expected[2..4].copy_from_slice(&(FDFLAG_NONBLOCK as u16).to_le_bytes());
        expected[8..16].copy_from_slice(&STDIN_RIGHTS.to_le_bytes());
        assert_eq!(observed, expected);
        assert_eq!(input.descriptor.attenuate(FD_READ, 0), SUCCESS);
        assert_eq!(input.descriptor.set_flags(0), NOTCAPABLE);
        assert_eq!(input.descriptor.advise(0, 0, 0), NOTCAPABLE);
        assert_eq!(close(0, Some(&mut input), None, None), SUCCESS);
        assert_eq!(
            fdstat([0, 8], Some(&input), None, None, &mut memory, &mut fuel),
            Ok(BADF)
        );
    }

    #[test]
    fn append_flag_requires_a_writable_capture() {
        let mut output = Stdout::new(3);
        let flags = FDFLAG_APPEND | FDFLAG_NONBLOCK;
        assert_eq!(output.descriptor.set_flags(flags), SUCCESS);
        assert_eq!(output.descriptor.flags, flags as u16);
        assert_eq!(output.descriptor.attenuate(FD_SET_FLAGS, 0), SUCCESS);
        assert_eq!(output.descriptor.set_flags(FDFLAG_APPEND), NOTSUP);
        assert_eq!(output.descriptor.flags, flags as u16);
        assert_eq!(output.descriptor.set_flags(0), SUCCESS);
    }

    #[test]
    fn descriptor_results_never_partially_write_on_fault_or_exhaustion() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut short_fuel = Fuel::new(7).unwrap();
        let position = 64u64.to_le_bytes();
        assert_eq!(
            write_descriptor_result(65532, &position, &mut memory, &mut short_fuel),
            Ok(FAULT)
        );
        assert_eq!(short_fuel.remaining(), 7);
        assert_eq!(
            write_descriptor_result(16, &position, &mut memory, &mut short_fuel),
            Err(Error::FuelExhausted)
        );
        let mut result = [255; 8];
        memory.read(16, 0, &mut result).unwrap();
        assert_eq!(result, [0; 8]);
        let mut exact_fuel = Fuel::new(8).unwrap();
        assert_eq!(
            write_descriptor_result(16, &position, &mut memory, &mut exact_fuel),
            Ok(SUCCESS)
        );
        memory.read(16, 0, &mut result).unwrap();
        assert_eq!(result, position);
        assert_eq!(exact_fuel.remaining(), 0);
    }

    #[test]
    fn descriptor_rights_can_only_shrink_and_gate_later_calls() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut fuel = Fuel::new(32).unwrap();
        let mut input = SealedInput::new(b"AB").unwrap();
        assert_eq!(input.descriptor.attenuate(FD_SEEK, 0), SUCCESS);
        assert_eq!(input.descriptor.rights, FD_SEEK | FD_TELL);
        assert_eq!(input.descriptor.attenuate(FD_TELL, 0), SUCCESS);
        assert_eq!(input.descriptor.attenuate(FD_READ, 0), NOTCAPABLE);
        assert_eq!(input.descriptor.attenuate(0, FD_READ), NOTCAPABLE);
        assert_eq!(
            input.read(&mut memory, &mut fuel, [0, 0, 1, 16], None),
            Ok(NOTCAPABLE)
        );
        assert_eq!(input.filestat(0, &mut memory, &mut fuel), Ok(NOTCAPABLE));
        assert_eq!(input.seek(1, 0, 0, &mut memory, &mut fuel), Ok(NOTCAPABLE));
        assert_eq!(input.seek(0, 1, 0, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(
            fdstat([0, 8], Some(&input), None, None, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut rights = [0; 8];
        memory.read(16, 0, &mut rights).unwrap();
        assert_eq!(u64::from_le_bytes(rights), FD_TELL);
        assert_eq!(close(0, Some(&mut input), None, None), SUCCESS);
        assert_eq!(input.descriptor.attenuate(0, 0), BADF);

        let mut stdout = Stdout::new(16);
        assert_eq!(stdout.descriptor.attenuate(FD_DATASYNC, 0), SUCCESS);
        assert_eq!(
            stdout.write(&mut memory, &mut fuel, [1, 0, 1, 16]),
            Ok(NOTCAPABLE)
        );
        assert_eq!(sync_stdout(1, Some(&stdout), FD_SYNC), NOTCAPABLE);
        assert_eq!(sync_stdout(1, Some(&stdout), FD_DATASYNC), SUCCESS);
        assert!(stdout.captured().is_empty());
        assert_eq!(fuel.remaining(), 0);
    }

    #[test]
    fn stdin_seeks_use_wide_offsets_and_commit_only_after_returning_position() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        let mut input = SealedInput::new(b"ABCD").unwrap();
        let mut fuel = Fuel::new(32).unwrap();
        memory.write(0, 0, &[16, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        assert_eq!(
            input.seek(1 << 32, 0, 24, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        assert_eq!(
            input.read(&mut memory, &mut fuel, [0, 0, 1, 32], None),
            Ok(SUCCESS)
        );
        let mut result = [255; 8];
        memory.read(24, 0, &mut result).unwrap();
        assert_eq!(u64::from_le_bytes(result), 1 << 32);
        assert_eq!(input.position, 1 << 32);
        assert_eq!(input.seek(-1, 2, 24, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(input.seek(-4, 1, 24, &mut memory, &mut fuel), Ok(INVAL));
        assert_eq!(input.seek(0, 0, -1, &mut memory, &mut fuel), Ok(FAULT));
        assert_eq!(input.seek(0, 3, 24, &mut memory, &mut fuel), Ok(INVAL));
        assert_eq!(input.position, 3);
        assert_eq!(
            input.read(&mut memory, &mut fuel, [0, 0, 1, 32], None),
            Ok(SUCCESS)
        );
        let mut byte = [0];
        memory.read(16, 0, &mut byte).unwrap();
        assert_eq!(&byte, b"D");
        let mut short_fuel = Fuel::new(7).unwrap();
        assert_eq!(
            input.seek(0, 0, 24, &mut memory, &mut short_fuel),
            Err(Error::FuelExhausted)
        );
        assert_eq!(input.position, 4);
    }

    #[test]
    fn closing_a_stream_preserves_prior_output_and_other_streams() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(0, 0, &[16, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        memory.write(16, 0, b"A").unwrap();
        let mut fuel = Fuel::new(2).unwrap();
        let mut stdin = SealedInput::new(b"B").unwrap();
        let mut stdout = Stdout::new(2);
        assert_eq!(
            stdout.write(&mut memory, &mut fuel, [1, 0, 1, 32]),
            Ok(SUCCESS)
        );
        assert_eq!(sync_stdout(1, Some(&stdout), FD_SYNC), SUCCESS);
        assert_eq!(sync_stdout(0, Some(&stdout), FD_SYNC), BADF);
        assert_eq!(sync_stdout(1, None, FD_SYNC), BADF);
        assert_eq!(close(1, Some(&mut stdin), Some(&mut stdout), None), SUCCESS);
        assert_eq!(sync_stdout(1, Some(&stdout), FD_SYNC), BADF);
        assert_eq!(close(1, Some(&mut stdin), Some(&mut stdout), None), BADF);
        assert_eq!(close(2, Some(&mut stdin), Some(&mut stdout), None), BADF);
        assert_eq!(close(0, None, Some(&mut stdout), None), BADF);
        assert_eq!(
            stdout.write(&mut memory, &mut fuel, [1, 0, 1, 32]),
            Ok(BADF)
        );
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 1, 32], None),
            Ok(SUCCESS)
        );
        assert_eq!(close(0, Some(&mut stdin), Some(&mut stdout), None), SUCCESS);
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 1, 32], None),
            Ok(BADF)
        );
        assert_eq!(stdout.captured(), b"A");
    }

    #[test]
    fn stdin_scatter_read_advances_only_after_valid_delivery() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        for (index, word) in [16u32, 1, 24, 2].into_iter().enumerate() {
            memory
                .write((index * 4) as u32, 0, &word.to_le_bytes())
                .unwrap();
        }
        let mut fuel = Fuel::new(4).unwrap();
        let mut stdin = SealedInput::new(b"ABCD").unwrap();
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [1, 0, 2, 32], None),
            Ok(BADF)
        );
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 2, -1], None),
            Ok(FAULT)
        );
        assert_eq!(stdin.position, 0);
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 2, 32], None),
            Ok(SUCCESS)
        );
        let mut first = [0; 1];
        let mut second = [0; 2];
        let mut result = [0; 4];
        memory.read(16, 0, &mut first).unwrap();
        memory.read(24, 0, &mut second).unwrap();
        memory.read(32, 0, &mut result).unwrap();
        assert_eq!(
            (&first, &second, u32::from_le_bytes(result)),
            (b"A", b"BC", 3)
        );

        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 2, 32], None),
            Ok(SUCCESS)
        );
        memory.read(16, 0, &mut first).unwrap();
        memory.read(32, 0, &mut result).unwrap();
        assert_eq!((&first, u32::from_le_bytes(result)), (b"D", 1));
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 2, 32], None),
            Ok(SUCCESS)
        );
        memory.read(32, 0, &mut result).unwrap();
        assert_eq!(u32::from_le_bytes(result), 0);
        assert_eq!(stdin.position, 4);
        assert_eq!(fuel.remaining(), 0);

        let mut fuel = Fuel::new(2).unwrap();
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 2, 32], Some(2)),
            Ok(SUCCESS)
        );
        memory.read(16, 0, &mut first).unwrap();
        memory.read(24, 0, &mut second).unwrap();
        memory.read(32, 0, &mut result).unwrap();
        assert_eq!(
            (&first, second[0], u32::from_le_bytes(result)),
            (b"C", b'D', 2)
        );
        assert_eq!(
            stdin.read(&mut memory, &mut fuel, [0, 0, 2, 32], Some(1 << 32)),
            Ok(SUCCESS)
        );
        memory.read(32, 0, &mut result).unwrap();
        assert_eq!(u32::from_le_bytes(result), 0);
        assert_eq!(stdin.position, 4);
        assert_eq!(fuel.remaining(), 0);
    }
}
