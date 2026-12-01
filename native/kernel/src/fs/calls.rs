use crate::memory::usercopy::UserMemory;
use clv_abi::PATH_MAX_BYTES;

pub(crate) fn with_user_path(
    memory: UserMemory,
    address: usize,
    length: usize,
    operation: impl FnOnce(&[u8]) -> Option<usize>,
) -> Option<usize> {
    let mut buffer = [0; PATH_MAX_BYTES];
    operation(memory.read_buffer(address, length, &mut buffer)?)
}
