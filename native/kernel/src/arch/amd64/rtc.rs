//! QEMU PC CMOS wall clock, sampled once at boot while it is in UTC.
use super::io::{read_u8, write_u8};
use super::timer::monotonic_nanos;
use clv_abi::net::NO_UNIX_TIME_OFFSET;

fn read(register: u8) -> u8 {
    write_u8(0x70, register);
    read_u8(0x71)
}

fn snapshot() -> Option<[u8; 8]> {
    if read(0x0a) & 0x80 != 0 {
        return None;
    }
    let sample = [0x00, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32, 0x0b].map(read);
    (read(0x0a) & 0x80 == 0).then_some(sample)
}

fn unix_seconds([s, m, h, d, mo, y, century, mode]: [u8; 8]) -> Option<i64> {
    let decode = |v: u8| {
        if mode & 4 != 0 {
            Some(i64::from(v))
        } else {
            (v >> 4 <= 9 && v & 15 <= 9).then(|| i64::from(v >> 4) * 10 + i64::from(v & 15))
        }
    };
    let hour = if mode & 2 != 0 {
        decode(h)?
    } else {
        let hour = decode(h & 0x7f)?;
        if !(1..=12).contains(&hour) {
            return None;
        }
        hour % 12 + if h & 0x80 != 0 { 12 } else { 0 }
    };
    let (year, month, day, minute, second) = (
        decode(century)? * 100 + decode(y)?,
        decode(mo)?,
        decode(d)?,
        decode(m)?,
        decode(s)?,
    );
    if !(1970..=2262).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        31,
        28 + i64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let index = (month - 1) as usize;
    if !(1..=months[index]).contains(&day) {
        return None;
    }
    let leaps_before = |year: i64| (year - 1) / 4 - (year - 1) / 100 + (year - 1) / 400;
    let days = (year - 1970) * 365 + leaps_before(year) - leaps_before(1970)
        + months[..index].iter().sum::<i64>()
        + day
        - 1;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

pub(super) fn monotonic_offset() -> i64 {
    let deadline = monotonic_nanos().saturating_add(25_000_000);
    while monotonic_nanos() < deadline {
        let before = monotonic_nanos();
        if let Some(sample) = snapshot()
            && snapshot() == Some(sample)
        {
            let at = before.midpoint(monotonic_nanos());
            return unix_seconds(sample)
                .and_then(|seconds| {
                    i64::try_from(i128::from(seconds) * 1_000_000_000 - i128::from(at)).ok()
                })
                .unwrap_or(NO_UNIX_TIME_OFFSET);
        }
    }
    NO_UNIX_TIME_OFFSET
}
