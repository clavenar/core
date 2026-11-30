//! Extract the reply from a bounded MCP server-sent event response.

use clv::mcp::Request;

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
            if written - delivered > 1 {
                if !message_event {
                    return Err(Failure::InvalidResponse);
                }
                // A blank line dispatches the data with its final newline removed.
                let end = written - 1;
                let notification = Request::parse(&bytes[delivered..end])
                    .is_ok_and(|request| request.id.is_none());
                if !notification {
                    if delivered != 0 {
                        return Err(Failure::InvalidResponse);
                    }
                    delivered = end;
                }
            }
            written = delivered;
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
