//! MCP initialization, tool discovery and search over HTTPS.

use clv::mcp::{self, FRAME_BYTES, Frame};
use clv::net::MESSAGE_MAX_BYTES;
use core::fmt::{self, Write};

use super::{ExpectedResponse, Failure, HttpsConnection, RESPONSE_BYTES};
use crate::http_response::MAX_SESSION_ID_BYTES;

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
    let session = initialize(https, response)?;
    let result = https.post(
        mcp::LIST_TOOLS_REQUEST.as_bytes(),
        session.as_ref(),
        ExpectedResponse::McpJson,
        response,
    )?;
    mcp::result(result.body, "2")
        .and_then(mcp::validate_search_list)
        .ok_or(Failure::InvalidResponse)?;
    Ok(session)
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
        ExpectedResponse::McpJson,
        response,
    )?;
    let length = mcp::result(result.body, "3")
        .and_then(|result| mcp::decode_search_result(result, output))
        .ok_or(Failure::InvalidResponse)?;
    let text = &output[..length];
    // The shell writes the result to the console, so reject embedded controls.
    if !text
        .strip_suffix(b"\n")
        .unwrap_or(text)
        .iter()
        .all(|byte| (b' '..=b'~').contains(byte))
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
        let mut header = self.header(&mut buffer, "POST /mcp HTTP/1.1")?;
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
        let head = self.request(header.into_bytes(), body, expected, response)?;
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
