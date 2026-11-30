//! Extract one message from a bounded MCP server-sent event response.

use super::Failure;

pub(super) fn message(bytes: &mut [u8]) -> Result<usize, Failure> {
    core::str::from_utf8(bytes).map_err(|_| Failure::InvalidResponse)?;
    let mut read = if bytes.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    let mut written = 0;
    let mut delivered = 0;
    let mut message_event = true;

    while let Some(line_len) = bytes[read..]
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
    {
        let start = read;
        let end = start + line_len;
        read = end + 1 + usize::from(bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n'));
        if line_len == 0 {
            match written - delivered {
                0 | 1 => written = delivered,
                _ if message_event && delivered == 0 => {
                    // A blank line dispatches the data with its final newline removed.
                    written -= 1;
                    delivered = written;
                }
                _ => return Err(Failure::InvalidResponse),
            }
            message_event = true;
            continue;
        }

        let line = &bytes[start..end];
        let field = line
            .iter()
            .position(|&byte| byte == b':')
            .unwrap_or(line_len);
        let mut value = start + field;
        if value < end {
            value += 1;
            value += usize::from(bytes[value] == b' ');
        }
        match &line[..field] {
            b"data" => {
                bytes.copy_within(value..end, written);
                written += end - value;
                bytes[written] = b'\n';
                written += 1;
            }
            b"event" => message_event = matches!(&bytes[value..end], b"" | b"message"),
            _ => {}
        }
    }

    // Discard any event that lacked its final blank line.
    (delivered != 0)
        .then_some(delivered)
        .ok_or(Failure::InvalidResponse)
}
