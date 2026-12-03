use crate::{Error, Fuel, Memory};

use super::{
    BADF, Descriptor, FAULT, NOTCAPABLE, STDIN_RIGHTS, SUCCESS, SealedInput, implied_rights,
    write_descriptor_result,
};

pub(super) const DIRECTORY_FD: i32 = 3;
pub(super) const INPUT_FD: i32 = 4;
pub(super) const FILETYPE_DIRECTORY: u8 = 3;
const PATH_OPEN: u64 = 1 << 13;
const MFILE: i32 = 33;
const NAMETOOLONG: i32 = 37;
const NOENT: i32 = 44;
const SYMLINK_FOLLOW: i64 = 1;
const MAX_PATH_BYTES: usize = 64;
const DIRECTORY_NAME: &[u8] = b".";
const INPUT_NAME: &[u8] = b"input";

/// One immutable file over the goal's existing sealed input bytes.
pub(crate) struct Preopen<'a> {
    bytes: &'a [u8],
    pub(super) descriptor: Descriptor,
    pub(super) input: Option<SealedInput<'a>>,
}

impl<'a> Preopen<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        let mut descriptor = Descriptor::new(PATH_OPEN);
        descriptor.inheriting = STDIN_RIGHTS;
        Self {
            bytes,
            descriptor,
            input: None,
        }
    }

    fn status(&self, fd: i32, rights: u64) -> i32 {
        if fd == DIRECTORY_FD {
            self.descriptor.status(rights)
        } else {
            BADF
        }
    }

    pub(super) fn prestat(
        &self,
        fd: i32,
        address: i32,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let status = self.status(fd, 0);
        if status != SUCCESS {
            return Ok(status);
        }
        let mut prestat = [0; 8];
        prestat[4..8].copy_from_slice(&(DIRECTORY_NAME.len() as u32).to_le_bytes());
        write_descriptor_result(address, &prestat, memory, fuel)
    }

    pub(super) fn prestat_name(
        &self,
        fd: i32,
        address: i32,
        length: i32,
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let status = self.status(fd, 0);
        if status != SUCCESS {
            return Ok(status);
        }
        let length = length as u32 as usize;
        if length < DIRECTORY_NAME.len() {
            return Ok(NAMETOOLONG);
        }
        if memory.check_range(address as u32, length).is_err() {
            return Ok(FAULT);
        }
        write_descriptor_result(address, DIRECTORY_NAME, memory, fuel)
    }

    pub(super) fn open(
        &mut self,
        &[
            fd,
            lookup,
            path,
            length,
            flags,
            rights,
            inheriting,
            fd_flags,
            result,
        ]: &[i64; 9],
        memory: &mut Memory,
        fuel: &mut Fuel,
    ) -> Result<i32, Error> {
        let status = self.status(fd as i32, PATH_OPEN);
        if status != SUCCESS {
            return Ok(status);
        }
        let rights = implied_rights(rights as u64);
        if flags != 0
            || fd_flags != 0
            || lookup & !SYMLINK_FOLLOW != 0
            || rights & !self.descriptor.inheriting != 0
            || inheriting != 0
        {
            return Ok(NOTCAPABLE);
        }
        let length = length as u32 as usize;
        if length > MAX_PATH_BYTES {
            return Ok(NAMETOOLONG);
        }
        let mut name = [0; MAX_PATH_BYTES];
        let name = &mut name[..length];
        if memory.read(path as u32, 0, name).is_err() {
            return Ok(FAULT);
        }
        fuel.charge(length)?;
        if name != INPUT_NAME {
            return Ok(NOENT);
        }
        if self
            .input
            .as_ref()
            .is_some_and(|input| !input.descriptor.closed)
        {
            return Ok(MFILE);
        }
        let status = write_descriptor_result(result as i32, &INPUT_FD.to_le_bytes(), memory, fuel)?;
        if status == SUCCESS {
            self.input = Some(SealedInput {
                fd: INPUT_FD,
                bytes: self.bytes,
                position: 0,
                descriptor: Descriptor::new(rights),
            });
        }
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MemoryLimits,
        wasi::{FD_READ, FD_WRITE, close},
    };

    #[test]
    fn opens_only_the_sealed_file_with_an_independent_read_cursor() {
        let mut memory = Memory::new(Some(MemoryLimits {
            initial: 1,
            maximum: 1,
        }));
        memory.write(0, 0, b"input../input").unwrap();
        let mut directory = Preopen::new(b"safe");
        let mut args = [
            i64::from(DIRECTORY_FD),
            0,
            0,
            5,
            0,
            FD_READ as i64,
            0,
            0,
            16,
        ];
        let mut fuel = Fuel::new(64).unwrap();
        assert_eq!(
            directory.prestat(DIRECTORY_FD, 20, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        assert_eq!(
            directory.prestat_name(DIRECTORY_FD, 28, 1, &mut memory, &mut fuel),
            Ok(SUCCESS)
        );
        let mut prestat = [0; 9];
        memory.read(20, 0, &mut prestat).unwrap();
        assert_eq!(prestat, [0, 0, 0, 0, 1, 0, 0, 0, b'.']);

        args[2] = 5;
        args[3] = 8;
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(NOENT));
        args[2] = 0;
        args[3] = 5;
        args[5] = FD_WRITE as i64;
        assert_eq!(
            directory.open(&args, &mut memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
        args[5] = FD_READ as i64;
        let mut short_fuel = Fuel::new(8).unwrap();
        assert_eq!(
            directory.open(&args, &mut memory, &mut short_fuel),
            Err(Error::FuelExhausted)
        );
        assert!(directory.input.is_none());
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(MFILE));
        directory.input.as_mut().unwrap().position = 2;
        assert_eq!(close(INPUT_FD, None, None, Some(&mut directory)), SUCCESS);
        assert_eq!(directory.open(&args, &mut memory, &mut fuel), Ok(SUCCESS));
        assert_eq!(directory.input.as_ref().unwrap().position, 0);

        assert_eq!(directory.descriptor.attenuate(PATH_OPEN, 0), SUCCESS);
        assert_eq!(
            directory.open(&args, &mut memory, &mut fuel),
            Ok(NOTCAPABLE)
        );
    }
}
