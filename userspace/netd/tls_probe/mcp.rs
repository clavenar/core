//! MCP initialization, tool discovery, search and resource reads over HTTPS.

use base64ct::{Base64, Encoding};
use clv::mcp::{self, FRAME_BYTES, Frame, Value};
use clv::net::{
    MAX_MCP_CATALOG_PAGES, MCP_ARGUMENT_VALUE_MAX_BYTES, MESSAGE_MAX_BYTES, erase_secret,
    valid_mcp_result_text,
};
use core::fmt::{self, Write};

use super::{ExpectedResponse, Failure, HttpsConnection, RESPONSE_BYTES, sse};
use crate::http_response::MAX_SESSION_ID_BYTES;
use crate::profile::McpVersion;

const PER_REQUEST_VERSION: &str = "2026-07-28";
const ARGUMENT_HEADER_BYTES: usize = 64;
const ENCODED_ARGUMENT_BYTES: usize = MCP_ARGUMENT_VALUE_MAX_BYTES.div_ceil(3) * 4;
// The request may include a maximum-size path, tool name, two argument headers and bearer token.
const REQUEST_HEADER_BYTES: usize = 1024;
// Two 64-byte strings can each double in size when escaped in the JSON call.
const TOOL_CALL_BYTES: usize = 768;
// Invocation keeps ID 3 on both the single-page and paginated paths.
const PAGE_IDS: [(u8, &str); MAX_MCP_CATALOG_PAGES] = [(2, "2"), (4, "4"), (5, "5")];
// Two setup attempts may each use two initialization requests and all discovery pages.
pub(super) const MAX_HTTPS_REQUESTS: usize = 2 * (2 + PAGE_IDS.len()) + 1;

#[derive(Clone, Copy)]
enum Method<'a> {
    Initialize,
    Initialized,
    Discover,
    List,
    Search([Option<&'a str>; 2]),
    ReadResource(&'a str),
}

impl Method<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::Initialized => "notifications/initialized",
            Self::Discover => "server/discover",
            Self::List => "tools/list",
            Self::Search(_) => "tools/call",
            Self::ReadResource(_) => "resources/read",
        }
    }

    fn expected(self) -> ExpectedResponse {
        match self {
            Self::Initialize => ExpectedResponse::McpInitialize,
            Self::Initialized => ExpectedResponse::McpAccepted,
            _ => ExpectedResponse::McpReply,
        }
    }

    fn per_request(self, buffer: &mut [u8], id: u8) -> Result<Frame<'_>, Failure> {
        let mut frame = Frame::new(buffer);
        write!(
            frame,
            concat!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"{}","params":{{"_meta":{{"#,
                r#""io.modelcontextprotocol/protocolVersion":"{}","#,
                r#""io.modelcontextprotocol/clientInfo":{{"name":"clavenar-netd","version":"1"}},"#,
                r#""io.modelcontextprotocol/clientCapabilities":{{}}}}"#
            ),
            id,
            self.name(),
            PER_REQUEST_VERSION
        )?;
        Ok(frame)
    }
}

impl From<fmt::Error> for Failure {
    fn from(_: fmt::Error) -> Self {
        Self::InvalidResponse
    }
}

struct SessionId {
    bytes: [u8; MAX_SESSION_ID_BYTES],
    length: usize,
}

struct ArgumentHeader {
    name: [u8; ARGUMENT_HEADER_BYTES],
    length: usize,
}

impl ArgumentHeader {
    fn decode(value: Value<'_>) -> Result<Self, Failure> {
        let mut name = [0; ARGUMENT_HEADER_BYTES];
        let length = value
            .decode_string(&mut name)
            .ok_or(Failure::InvalidResponse)?;
        if length == 0
            || !name[..length]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(byte))
        {
            return Err(Failure::InvalidResponse);
        }
        Ok(Self { name, length })
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.length]).expect("header names are validated ASCII")
    }
}

struct PreparedSearch {
    session: Option<SessionId>,
    argument_headers: [Option<ArgumentHeader>; 2],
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

impl<'a> McpResponse<'a> {
    fn result(
        &self,
        id: &str,
        version: McpVersion,
        method: Method<'_>,
    ) -> Result<Value<'a>, Failure> {
        let result = match mcp::reply(self.body, id) {
            Some(mcp::RpcReply::Result(result)) => result,
            Some(mcp::RpcReply::Error) => return Err(Failure::McpRpcError),
            None => return Err(Failure::InvalidResponse),
        };
        if version == McpVersion::Handshake {
            return Ok(result);
        }
        let kind = result
            .field(b"resultType")
            .ok_or(Failure::InvalidResponse)?;
        if kind.string_is(b"complete") {
            return Ok(result);
        }
        if matches!(method, Method::Search(_) | Method::ReadResource(_))
            && kind.string_is(b"input_required")
        {
            let [requests, state] = result
                .fields([b"inputRequests", b"requestState"])
                .ok_or(Failure::InvalidResponse)?;
            if (requests.is_some() || state.is_some())
                && requests.is_none_or(Value::is_object)
                && state.is_none_or(Value::is_string)
            {
                return Err(Failure::McpInputRequired);
            }
        }
        Err(Failure::InvalidResponse)
    }
}

pub(super) fn initialize(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<(), Failure> {
    if https.endpoint.mcp_version == McpVersion::PerRequest {
        let mut buffer = [0; FRAME_BYTES];
        let mut request = Method::Discover.per_request(&mut buffer, 1)?;
        request.write_str("}}")?;
        let result = https.post(Method::Discover, request.into_bytes(), None, response)?;
        let result = result.result("1", McpVersion::PerRequest, Method::Discover)?;
        return mcp::accepts_discovery(result, PER_REQUEST_VERSION)
            .then_some(())
            .ok_or(Failure::InvalidResponse);
    }
    retry_expired_session(|| initialize_once(https, response, b"tools")).map(|_| ())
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
    capability: &[u8],
) -> Result<Option<SessionId>, Failure> {
    let mut buffer = [0; FRAME_BYTES];
    let mut request = Frame::new(&mut buffer);
    request.initialize_request("clavenar-netd")?;
    let result = https.post(Method::Initialize, request.into_bytes(), None, response)?;
    if !mcp::accepts_initialize_capability(
        result.result("1", McpVersion::Handshake, Method::Initialize)?,
        capability,
    ) {
        return Err(Failure::InvalidResponse);
    }
    let session = result.session.map(SessionId::copy_from);
    https.post(
        Method::Initialized,
        mcp::INITIALIZED_NOTIFICATION.as_bytes(),
        session.as_ref(),
        response,
    )?;
    Ok(session)
}

pub(super) fn discover(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
    output: &mut [u8; MESSAGE_MAX_BYTES],
) -> Result<usize, Failure> {
    prepare_search(https, response)?;
    let name = https.endpoint.mcp_tool.as_bytes();
    if name == mcp::SEARCH_TOOL.as_bytes() {
        // The default profile keeps the original status-only discovery reply.
        return Ok(0);
    }
    let (text, rest) = output.split_at_mut(name.len());
    text.copy_from_slice(name);
    rest[0] = b'\n';
    Ok(name.len() + 1)
}

fn prepare_search(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<PreparedSearch, Failure> {
    if https.endpoint.mcp_version == McpVersion::PerRequest {
        return find_search(https, None, response);
    }
    retry_expired_session(|| {
        let session = initialize_once(https, response, b"tools")?;
        find_search(https, session, response)
    })
}

fn find_search(
    https: &mut HttpsConnection<'_, '_>,
    session: Option<SessionId>,
    response: &mut [u8; RESPONSE_BYTES],
) -> Result<PreparedSearch, Failure> {
    let version = https.endpoint.mcp_version;
    let per_request = version == McpVersion::PerRequest;
    let pages = &PAGE_IDS[..https.endpoint.mcp_catalog_pages];
    let arguments = https.endpoint.mcp_arguments;
    let mut field_types = [("", &[][..]); 2];
    let types = field_types
        .get_mut(..arguments.len())
        .ok_or(Failure::InvalidResponse)?;
    for (field, &(name, value)) in types.iter_mut().zip(arguments) {
        *field = (name, value.schema_type());
    }
    let mut buffer = [0; FRAME_BYTES];
    let mut request = if per_request {
        list_per_request(&mut buffer, PAGE_IDS[0].0, None)?
    } else {
        mcp::LIST_TOOLS_REQUEST.as_bytes()
    };
    let mut found = false;
    let mut argument_headers = [None, None];
    for (index, &(_, response_id)) in pages.iter().enumerate() {
        let result = https.post(Method::List, request, session.as_ref(), response)?;
        let list = result.result(response_id, version, Method::List)?;
        let page =
            mcp::validate_pinned_tool_page(list, https.endpoint.mcp_tool, types, per_request)
                .ok_or(Failure::InvalidResponse)?;
        if page.contains_tool {
            if found {
                return Err(Failure::InvalidResponse);
            }
            found = true;
            let [first, second] = page.argument_headers;
            argument_headers = [
                first.map(ArgumentHeader::decode).transpose()?,
                second.map(ArgumentHeader::decode).transpose()?,
            ];
            if let [Some(first), Some(second)] = &argument_headers
                && first.as_str().eq_ignore_ascii_case(second.as_str())
            {
                return Err(Failure::InvalidResponse);
            }
        }
        let Some(cursor) = page.next_cursor else {
            return found
                .then_some(PreparedSearch {
                    session,
                    argument_headers,
                })
                .ok_or(Failure::InvalidResponse);
        };
        let &(id, _) = pages.get(index + 1).ok_or(Failure::McpCatalogLimit)?;
        request = if per_request {
            list_per_request(&mut buffer, id, Some(cursor))?
        } else {
            let mut frame = Frame::new(&mut buffer);
            frame.list_tools_page_request(id, cursor)?;
            frame.into_bytes()
        };
    }
    Err(Failure::InvalidResponse)
}

fn list_per_request<'a>(
    buffer: &'a mut [u8; FRAME_BYTES],
    id: u8,
    cursor: Option<Value<'_>>,
) -> Result<&'a [u8], Failure> {
    let mut frame = Method::List.per_request(buffer, id)?;
    if let Some(cursor) = cursor {
        frame.write_str(r#","cursor":"#)?;
        frame.string_value(cursor)?;
    }
    frame.write_str("}}")?;
    Ok(frame.into_bytes())
}

pub(super) fn call_search(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
    output: &mut [u8; MESSAGE_MAX_BYTES],
) -> Result<usize, Failure> {
    let search = prepare_search(https, response)?;
    let version = https.endpoint.mcp_version;
    let tool = https.endpoint.mcp_tool;
    let arguments = https.endpoint.mcp_arguments;
    let headers = search
        .argument_headers
        .each_ref()
        .map(|header| header.as_ref().map(ArgumentHeader::as_str));
    let method = Method::Search(headers);
    let mut buffer = [0; TOOL_CALL_BYTES];
    let request = if version == McpVersion::PerRequest {
        let mut frame = method.per_request(&mut buffer, 3)?;
        frame.write_char(',')?;
        frame.tool_call_parameters(tool, arguments)?;
        frame.write_str("}}")?;
        frame
    } else {
        let mut frame = Frame::new(&mut buffer);
        frame.tool_request_with_arguments(tool, arguments)?;
        frame
    };
    let result = https.post(
        method,
        request.into_bytes(),
        search.session.as_ref(),
        response,
    )?;
    let result = result.result("3", version, method)?;
    let bounded = &mut output[..https.endpoint.mcp_result_max_bytes];
    let result = mcp::decode_search_result(result, bounded).ok_or(Failure::InvalidResponse)?;
    let length = match result {
        mcp::SearchResult::Text(length) => length,
        mcp::SearchResult::ToolError => return Err(Failure::McpToolFailed),
    };
    validate_result_text(https.token.as_bytes(), &output[..length])?;
    Ok(length)
}

pub(super) fn read_resource(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
    output: &mut [u8; MESSAGE_MAX_BYTES],
) -> Result<usize, Failure> {
    let resource = https
        .endpoint
        .mcp_resource
        .ok_or(Failure::InvalidResponse)?;
    let version = https.endpoint.mcp_version;
    let method = Method::ReadResource(resource.uri);
    let mut buffer = [0; FRAME_BYTES];
    let (mut request, session) = match version {
        McpVersion::Handshake => {
            let session = retry_expired_session(|| initialize_once(https, response, b"resources"))?;
            let mut frame = Frame::new(&mut buffer);
            frame.write_str(r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"#)?;
            (frame, session)
        }
        McpVersion::PerRequest => {
            let mut frame = method.per_request(&mut buffer, 2)?;
            frame.write_char(',')?;
            (frame, None)
        }
    };
    request.write_str(r#""uri":"#)?;
    request.string(resource.uri)?;
    request.write_str("}}")?;
    let result = https.post(method, request.into_bytes(), session.as_ref(), response)?;
    let result = result.result("2", version, method)?;
    let length = decode_resource(result, resource.uri, &mut output[..resource.max_bytes])
        .ok_or(Failure::InvalidResponse)?;
    validate_result_text(https.token.as_bytes(), &output[..length])?;
    Ok(length)
}

fn decode_resource(result: Value<'_>, expected_uri: &str, output: &mut [u8]) -> Option<usize> {
    let [uri, mime, text, blob] =
        result
            .field(b"contents")?
            .sole_item()?
            .fields([b"uri", b"mimeType", b"text", b"blob"])?;
    if !uri?.string_is(expected_uri.as_bytes())
        || mime.is_some_and(|value| !value.string_is(b"text/plain"))
        || blob.is_some()
    {
        return None;
    }
    text?.decode_string(output)
}

fn validate_result_text(token: &[u8], text: &[u8]) -> Result<(), Failure> {
    if !valid_mcp_result_text(text)
        || (!token.is_empty() && text.windows(token.len()).any(|part| part == token))
    {
        return Err(Failure::InvalidResponse);
    }
    Ok(())
}

impl HttpsConnection<'_, '_> {
    fn post<'a>(
        &mut self,
        method: Method<'_>,
        body: &[u8],
        session: Option<&SessionId>,
        response: &'a mut [u8; RESPONSE_BYTES],
    ) -> Result<McpResponse<'a>, Failure> {
        let expected = method.expected();
        let request_session = session.map(SessionId::as_str);
        let mut buffer = [0; REQUEST_HEADER_BYTES];
        let result = (|| {
            let mut header = self.header(&mut buffer, "POST", self.endpoint.mcp_path)?;
            header.write_str(concat!(
                "Content-Type: application/json\r\n",
                "Accept: application/json, text/event-stream\r\n"
            ))?;
            if self.endpoint.mcp_version == McpVersion::PerRequest {
                write!(
                    header,
                    "MCP-Protocol-Version: {PER_REQUEST_VERSION}\r\nMcp-Method: {}\r\n",
                    method.name()
                )?;
                match method {
                    Method::Search(argument_headers) => {
                        write!(header, "Mcp-Name: {}\r\n", self.endpoint.mcp_tool)?;
                        for (name, &(_, value)) in argument_headers
                            .into_iter()
                            .zip(self.endpoint.mcp_arguments)
                        {
                            if let Some(name) = name {
                                write_argument_header(&mut header, name, value)?;
                            }
                        }
                    }
                    Method::ReadResource(uri) => write!(header, "Mcp-Name: {uri}\r\n")?,
                    _ => {}
                }
            } else if expected != ExpectedResponse::McpInitialize {
                let version = mcp::VERSION;
                write!(header, "MCP-Protocol-Version: {version}\r\n")?;
            }
            if let Some(id) = request_session {
                write!(header, "MCP-Session-Id: {id}\r\n")?;
            }
            write!(header, "Content-Length: {}\r\n", body.len())?;
            if !self.token.is_empty() {
                write!(header, "Authorization: Bearer {}\r\n", self.token)?;
            }
            header.write_str("\r\n")?;
            self.request(header.into_bytes(), body, expected, response)
        })();
        if !self.token.is_empty() {
            erase_secret(&mut buffer);
        }
        let mut head = match result {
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

fn write_argument_header(
    header: &mut Frame<'_>,
    name: &str,
    value: mcp::ToolArgument<'_>,
) -> Result<(), Failure> {
    if let mcp::ToolArgument::Text(text) = value
        && (!text.is_ascii() || (text.starts_with("=?base64?") && text.ends_with("?=")))
    {
        let mut encoded = [0; ENCODED_ARGUMENT_BYTES];
        let value =
            Base64::encode(text.as_bytes(), &mut encoded).map_err(|_| Failure::InvalidResponse)?;
        write!(header, "Mcp-Param-{name}: =?base64?{value}?=\r\n")?;
    } else {
        write!(header, "Mcp-Param-{name}: {value}\r\n")?;
    }
    Ok(())
}
