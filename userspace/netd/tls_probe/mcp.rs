//! MCP initialization, tool discovery and search over HTTPS.

use clv::mcp::{self, FRAME_BYTES, Frame};
use clv::net::MESSAGE_MAX_BYTES;
use core::fmt::{self, Write};

use super::{ExpectedResponse, Failure, HttpsConnection, RESPONSE_BYTES, sse};
use crate::http_response::MAX_SESSION_ID_BYTES;

// Invocation keeps ID 3 on both the single-page and paginated paths.
const PAGE_IDS: [(u8, &str); 3] = [(2, "2"), (4, "4"), (5, "5")];
// Two setup attempts may each use two initialization requests and all discovery pages.
pub(super) const MAX_HTTPS_REQUESTS: usize = 2 * (2 + PAGE_IDS.len()) + 1;

impl From<fmt::Error> for Failure {
    fn from(_: fmt::Error) -> Self {
        Self::InvalidResponse
    }
}

pub(super) struct SessionId {
    bytes: [u8; MAX_SESSION_ID_BYTES],
    length: usize,
}

impl SessionId {
    fn copy_from(value: &[u8]) -> Self {
        let length = value.len();
        let mut bytes = [0; MAX_SESSION_ID_BYTES];
        bytes[..length].copy_from_slice(value);
        Self { bytes, length }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.length]).expect("session IDs are validated ASCII")
    }
}

struct McpResponse<'a> {
    body: &'a [u8],
    session: Option<&'a [u8]>,
}

pub(super) fn initialize(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<Option<SessionId>, Failure> {
    retry_expired_session(|| initialize_once(https, response))
}

fn retry_expired_session<T>(mut prepare: impl FnMut() -> Result<T, Failure>) -> Result<T, Failure> {
    match prepare() {
        Err(Failure::SessionExpired) => {
            clv::print(b"netd renewing expired MCP session\r\n");
            prepare()
        }
        outcome => outcome,
    }
}

fn initialize_once(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<Option<SessionId>, Failure> {
    let mut buffer = [0; FRAME_BYTES];
    let mut request = Frame::new(&mut buffer);
    request.initialize_request("clavenar-netd")?;
    let result = https.post(
        request.into_bytes(),
        None,
        ExpectedResponse::McpInitialize,
        response,
    )?;
    if !mcp::result(result.body, "1").is_some_and(mcp::accepts_initialize) {
        return Err(Failure::InvalidResponse);
    }
    let session = result.session.map(SessionId::copy_from);
    https.post(
        mcp::INITIALIZED_NOTIFICATION.as_bytes(),
        session.as_ref(),
        ExpectedResponse::McpAccepted,
        response,
    )?;
    Ok(session)
}

pub(super) fn discover(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<Option<SessionId>, Failure> {
    retry_expired_session(|| {
        let session = initialize_once(https, response)?;
        find_search(https, session.as_ref(), response)?;
        Ok(session)
    })
}

fn find_search(
    https: &mut HttpsConnection<'_, '_>,
    session: Option<&SessionId>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<(), Failure> {
    let mut buffer = [0; FRAME_BYTES];
    let mut request = mcp::LIST_TOOLS_REQUEST.as_bytes();
    let mut found = false;
    for (index, &(_, response_id)) in PAGE_IDS.iter().enumerate() {
        let result = https.post(request, session, ExpectedResponse::McpReply, response)?;
        let page = mcp::result(result.body, response_id)
            .and_then(mcp::validate_search_page)
            .ok_or(Failure::InvalidResponse)?;
        if found && page.contains_search {
            return Err(Failure::InvalidResponse);
        }
        found |= page.contains_search;
        let Some(cursor) = page.next_cursor else {
            return found.then_some(()).ok_or(Failure::InvalidResponse);
        };
        let &(id, _) = PAGE_IDS.get(index + 1).ok_or(Failure::InvalidResponse)?;
        let mut frame = Frame::new(&mut buffer);
        frame.list_tools_page_request(id, cursor)?;
        request = frame.into_bytes();
    }
    Err(Failure::InvalidResponse)
}

pub(super) fn call_search(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
    output: &mut [u8; MESSAGE_MAX_BYTES],
) -> Result<usize, Failure> {
    let session = discover(https, response)?;
    let mut buffer = [0; FRAME_BYTES];
    let mut request = Frame::new(&mut buffer);
    request.search_request("Hello")?;
    let result = https.post(
        request.into_bytes(),
        session.as_ref(),
        ExpectedResponse::McpReply,
        response,
    )?;
    let length = mcp::result(result.body, "3")
        .and_then(|result| mcp::decode_search_result(result, output))
        .ok_or(Failure::InvalidResponse)?;
    let text = core::str::from_utf8(&output[..length]).map_err(|_| Failure::InvalidResponse)?;
    // Keep console output to one line, with an optional final newline.
    if text
        .strip_suffix('\n')
        .unwrap_or(text)
        .chars()
        .any(|character| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}'))
    {
        return Err(Failure::InvalidResponse);
    }
    Ok(length)
}

impl HttpsConnection<'_, '_> {
    fn post<'a>(
        &mut self,
        body: &[u8],
        session: Option<&SessionId>,
        expected: ExpectedResponse,
        response: &'a mut [u8; RESPONSE_BYTES],
    ) -> Result<McpResponse<'a>, Failure> {
        let mut buffer = [0; FRAME_BYTES];
        let mut header = self.header(&mut buffer, "POST", self.endpoint.mcp_path)?;
        header.write_str(concat!(
            "Content-Type: application/json\r\n",
            "Accept: application/json, text/event-stream\r\n"
        ))?;
        if expected != ExpectedResponse::McpInitialize {
            let version = mcp::VERSION;
            write!(header, "MCP-Protocol-Version: {version}\r\n")?;
        }
        let request_session = session.map(SessionId::as_str);
        if let Some(id) = request_session {
            write!(header, "MCP-Session-Id: {id}\r\n")?;
        }
        write!(header, "Content-Length: {}\r\n\r\n", body.len())?;
        let mut head = match self.request(header.into_bytes(), body, expected, response) {
            Err(Failure::HttpNotFound) if request_session.is_some() => {
                return Err(Failure::SessionExpired);
            }
            result => result?,
        };
        if head.event_stream {
            let length = sse::message(&mut response[head.body.clone()])?;
            head.body.end = head.body.start + length;
        }
        let response_session = head.session.map(|range| &response[range]);
        if expected != ExpectedResponse::McpInitialize
            && response_session.is_some_and(|id| request_session.map(str::as_bytes) != Some(id))
        {
            return Err(Failure::InvalidResponse);
        }
        Ok(McpResponse {
            body: &response[head.body],
            session: response_session,
        })
    }
}
