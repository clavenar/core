use core::ptr::without_provenance;

use crate::arch::{monotonic_nanos, order_device_accesses};

/// # Safety
/// The base must address the accessible, aligned low and high Goldfish registers.
pub(crate) unsafe fn monotonic_offset(base: usize) -> Option<i64> {
    let before = monotonic_nanos();
    // SAFETY: The aligned low register latches the high half of the Unix timestamp.
    let (low, high) = unsafe {
        let low = without_provenance::<u32>(base).read_volatile();
        order_device_accesses();
        let high = without_provenance::<u32>(base + size_of::<u32>()).read_volatile();
        (u32::from_le(low), u32::from_le(high))
    };
    let after = monotonic_nanos();
    let unix_nanos = (u64::from(high) << 32) | u64::from(low);
    let offset = i128::from(unix_nanos) - i128::from(before.midpoint(after));
    i64::try_from(offset).ok()
}
