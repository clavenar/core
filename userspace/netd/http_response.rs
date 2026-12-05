use core::ops::Range;

const MAX_HEAD_BYTES: usize = 1024;
const MAX_INFORMATIONAL_RESPONSES: usize = 2;
const MAX_BODY_BYTES: usize = 1024;
const MAX_CHUNK_LINE_BYTES: usize = 128;
const MAX_CHUNKED_BYTES: usize = MAX_BODY_BYTES + 512;
pub(super) const RESPONSE_BYTES: usize = MAX_HEAD_BYTES + MAX_CHUNKED_BYTES;
#[cfg(feature = "tls-probe")]
pub(super) const MAX_SESSION_ID_BYTES: usize = 128;

pub(super) enum ResponseError {
    InvalidResponse,
    NotFound,
    #[cfg(feature = "tls-probe")]
    AuthenticationRequired,
    #[cfg(feature = "tls-probe")]
    Forbidden,
    #[cfg(feature = "tls-probe")]
    RateLimited,
    #[cfg(feature = "tls-probe")]
    RedirectDenied,
}

use ResponseError::InvalidResponse;

pub(super) struct Response {
    pub body: Range<usize>,
    #[cfg(feature = "tls-probe")]
    pub event_stream: bool,
    #[cfg(feature = "tls-probe")]
    pub session: Option<Range<usize>>,
}

pub(super) struct ResponseDecoder {
    expected: ExpectedResponse,
    head: Option<ResponseHead>,
    chunks: ChunkedBody,
}

impl ResponseDecoder {
    pub fn new(expected: ExpectedResponse) -> Self {
        Self {
            expected,
            head: None,
            chunks: ChunkedBody::default(),
        }
    }

    /// Advances over the populated prefix of the same response buffer.
    pub fn advance(&mut self, bytes: &mut [u8]) -> Result<Option<Response>, ResponseError> {
        if self.head.is_none() {
            self.head = response_head(bytes, self.expected)?;
        }
        let Some(head) = &self.head else {
            return Ok(None);
        };
        let length = match head.framing {
            Framing::Fixed(length) => match (bytes.len() - head.end).cmp(&length) {
                core::cmp::Ordering::Less => return Ok(None),
                core::cmp::Ordering::Equal => length,
                core::cmp::Ordering::Greater => return Err(InvalidResponse),
            },
            Framing::Chunked => {
                let Some(length) = self
                    .chunks
                    .advance(&mut bytes[head.end..], self.expected.max_body_bytes())?
                else {
                    return Ok(None);
                };
                length
            }
        };
        Ok(Some(Response {
            body: head.end..head.end + length,
            #[cfg(feature = "tls-probe")]
            event_stream: head.event_stream,
            #[cfg(feature = "tls-probe")]
            session: head.session.clone(),
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ExpectedResponse {
    Ok,
    #[cfg(feature = "tls-probe")]
    Text(usize),
    #[cfg(feature = "tls-probe")]
    Json,
    #[cfg(feature = "tls-probe")]
    McpInitialize,
    #[cfg(feature = "tls-probe")]
    McpReply,
    #[cfg(feature = "tls-probe")]
    McpAccepted,
}

impl ExpectedResponse {
    fn status(self) -> u16 {
        match self {
            #[cfg(feature = "tls-probe")]
            Self::McpAccepted => 202,
            _ => 200,
        }
    }

    fn max_body_bytes(self) -> usize {
        match self {
            #[cfg(feature = "tls-probe")]
            Self::McpAccepted => 0,
            #[cfg(feature = "tls-probe")]
            Self::Text(limit) => limit,
            _ => MAX_BODY_BYTES,
        }
    }

    #[cfg(feature = "tls-probe")]
    fn requires_media_type(self) -> bool {
        matches!(
            self,
            Self::Text(_) | Self::Json | Self::McpInitialize | Self::McpReply
        )
    }
}

enum Framing {
    Fixed(usize),
    Chunked,
}

struct ResponseHead {
    end: usize,
    framing: Framing,
    #[cfg(feature = "tls-probe")]
    event_stream: bool,
    #[cfg(feature = "tls-probe")]
    session: Option<Range<usize>>,
}

fn response_head(
    bytes: &[u8],
    expected: ExpectedResponse,
) -> Result<Option<ResponseHead>, ResponseError> {
    let head = &bytes[..bytes.len().min(MAX_HEAD_BYTES)];
    let mut start = 0;
    for _ in 0..=MAX_INFORMATIONAL_RESPONSES {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut headers);
        let end = match response.parse(&head[start..]) {
            Ok(httparse::Status::Complete(length)) => start + length,
            Ok(httparse::Status::Partial) if head.len() < MAX_HEAD_BYTES => return Ok(None),
            _ => return Err(InvalidResponse),
        };
        if response.version != Some(1) {
            return Err(InvalidResponse);
        }
        match response.code {
            Some(code) if code == expected.status() => {
                return final_response_head(bytes, end, expected, response.headers).map(Some);
            }
            Some(100 | 102..=199) => {
                if response.headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("Content-Length")
                        || header.name.eq_ignore_ascii_case("Transfer-Encoding")
                }) {
                    return Err(InvalidResponse);
                }
                start = end;
            }
            #[cfg(feature = "tls-probe")]
            Some(300..=303 | 307 | 308) => return Err(ResponseError::RedirectDenied),
            #[cfg(feature = "tls-probe")]
            Some(401)
                if response.headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("WWW-Authenticate")
                        && !header.value.trim_ascii().is_empty()
                }) =>
            {
                return Err(ResponseError::AuthenticationRequired);
            }
            #[cfg(feature = "tls-probe")]
            Some(403) => return Err(ResponseError::Forbidden),
            Some(404) => return Err(ResponseError::NotFound),
            #[cfg(feature = "tls-probe")]
            Some(429) => return Err(ResponseError::RateLimited),
            _ => return Err(InvalidResponse),
        }
    }
    Err(InvalidResponse)
}

fn final_response_head(
    _input: &[u8],
    end: usize,
    expected: ExpectedResponse,
    headers: &[httparse::Header<'_>],
) -> Result<ResponseHead, ResponseError> {
    let mut framing = None;
    let mut has_content_encoding = false;
    #[cfg(feature = "tls-probe")]
    let mut event_stream = None;
    #[cfg(feature = "tls-probe")]
    let mut session = None;
    for header in headers {
        if header.name.eq_ignore_ascii_case("Content-Encoding") {
            if has_content_encoding || !header.value.trim_ascii().eq_ignore_ascii_case(b"identity")
            {
                return Err(InvalidResponse);
            }
            has_content_encoding = true;
        }
        if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            if framing.is_some() || !header.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                return Err(InvalidResponse);
            }
            framing = Some(Framing::Chunked);
        }
        #[cfg(feature = "tls-probe")]
        if !matches!(
            expected,
            ExpectedResponse::Ok | ExpectedResponse::Text(_) | ExpectedResponse::Json
        ) && header.name.eq_ignore_ascii_case("MCP-Session-Id")
        {
            if session.is_some()
                || header.value.is_empty()
                || header.value.len() > MAX_SESSION_ID_BYTES
                || !header.value.iter().all(|byte| (0x21..=0x7e).contains(byte))
            {
                return Err(InvalidResponse);
            }
            // httparse borrows header values from the same buffer.
            let start = header.value.as_ptr().addr() - _input.as_ptr().addr();
            session = Some(start..start + header.value.len());
        }
        #[cfg(feature = "tls-probe")]
        if expected.requires_media_type() && header.name.eq_ignore_ascii_case("Content-Type") {
            let mime = header
                .value
                .split(|&byte| byte == b';')
                .next()
                .unwrap_or_default();
            let mime = mime.trim_ascii();
            let sse = mime.eq_ignore_ascii_case(b"text/event-stream");
            let supported = match expected {
                ExpectedResponse::Text(_) => mime.eq_ignore_ascii_case(b"text/plain"),
                ExpectedResponse::Json => mime.eq_ignore_ascii_case(b"application/json"),
                _ => sse || mime.eq_ignore_ascii_case(b"application/json"),
            };
            if event_stream.replace(sse).is_some() || !supported {
                return Err(InvalidResponse);
            }
        }
        if header.name.eq_ignore_ascii_case("Content-Length") {
            let value = header.value.trim_ascii();
            if framing.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(InvalidResponse);
            }
            let length = core::str::from_utf8(value)
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|length| *length <= expected.max_body_bytes())
                .ok_or(InvalidResponse)?;
            framing = Some(Framing::Fixed(length));
        }
    }
    #[cfg(feature = "tls-probe")]
    if expected.requires_media_type() && event_stream.is_none() {
        return Err(InvalidResponse);
    }
    Ok(ResponseHead {
        end,
        framing: framing.ok_or(InvalidResponse)?,
        #[cfg(feature = "tls-probe")]
        event_stream: event_stream.unwrap_or(false),
        #[cfg(feature = "tls-probe")]
        session,
    })
}

#[derive(Default)]
struct ChunkedBody {
    read: usize,
    written: usize,
    trailers: bool,
}

impl ChunkedBody {
    fn advance(&mut self, bytes: &mut [u8], limit: usize) -> Result<Option<usize>, ResponseError> {
        if bytes.len() > MAX_CHUNKED_BYTES {
            return Err(InvalidResponse);
        }
        while !self.trailers {
            let input = &bytes[self.read..];
            let line = &input[..input.len().min(MAX_CHUNK_LINE_BYTES)];
            let (start, size) = match httparse::parse_chunk_size(line) {
                Ok(httparse::Status::Complete(size)) => size,
                Ok(httparse::Status::Partial)
                    if line.len() < MAX_CHUNK_LINE_BYTES && bytes.len() < MAX_CHUNKED_BYTES =>
                {
                    return Ok(None);
                }
                _ => return Err(InvalidResponse),
            };
            if !line[0].is_ascii_hexdigit() || size > (limit - self.written) as u64 {
                return Err(InvalidResponse);
            }
            if size == 0 {
                self.read += start;
                self.trailers = true;
                break;
            }
            let end = start + size as usize;
            let Some(delimiter) = input.get(end..end + 2) else {
                return if bytes.len() < MAX_CHUNKED_BYTES {
                    Ok(None)
                } else {
                    Err(InvalidResponse)
                };
            };
            if delimiter != b"\r\n" {
                return Err(InvalidResponse);
            }
            bytes.copy_within(self.read + start..self.read + end, self.written);
            self.read += end + 2;
            self.written += size as usize;
        }

        // Ignore trailers after parsing their boundaries. They cannot change response metadata.
        let input = &bytes[self.read..];
        let mut headers = [httparse::EMPTY_HEADER; 32];
        match httparse::parse_headers(input, &mut headers) {
            Ok(httparse::Status::Complete((end, _))) if end == input.len() => {
                Ok(Some(self.written))
            }
            Ok(httparse::Status::Partial) if bytes.len() < MAX_CHUNKED_BYTES => Ok(None),
            _ => Err(InvalidResponse),
        }
    }
}
