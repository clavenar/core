//! Acknowledge readiness to the Linux service manager after recovery and bind.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;

pub fn ready() -> io::Result<()> {
    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let socket = UnixDatagram::unbound()?;
    let bytes = address.as_os_str().as_bytes();
    if let Some(name) = bytes.strip_prefix(b"@").filter(|name| !name.is_empty()) {
        socket.connect_addr(&SocketAddr::from_abstract_name(name)?)?;
    } else {
        let path = Path::new(&address);
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid service notification address",
            ));
        }
        socket.connect(path)?;
    }
    socket.send(b"READY=1")?;
    Ok(())
}
