//! Linux boot-relative deadlines that survive a daemon restart.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::time::Duration;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootDeadline {
    boot: String,
    expires_ms: u64,
}

impl BootDeadline {
    pub fn after(lifetime_ms: u64) -> io::Result<Self> {
        let (boot, now) = boot_clock()?;
        let expires_ms = now
            .checked_add(lifetime_ms)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "boot deadline overflow"))?;
        Ok(Self { boot, expires_ms })
    }

    pub fn is_current(&self) -> io::Result<bool> {
        let (boot, now) = boot_clock()?;
        Ok(boot == self.boot && now < self.expires_ms)
    }
}

fn boot_clock() -> io::Result<(String, u64)> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let mut time = MaybeUninit::uninit();
    // SAFETY: clock_gettime initializes the supplied timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, time.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The call succeeded and initialized both fields.
    let time = unsafe { time.assume_init() };
    let elapsed = Duration::new(time.tv_sec as u64, time.tv_nsec as u32);
    let millis = u64::try_from(elapsed.as_millis()).map_err(io::Error::other)?;
    Ok((boot.trim().to_owned(), millis))
}
