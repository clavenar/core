//! MCP JSON-RPC messages and local stdio framing.

mod client;
mod json;

use clv_abi::PIPE_CAPACITY;
use core::fmt::{self, Write};

pub use client::search_granted_file;
pub use json::Value;

use crate::pipe;

pub const VERSION: &str = "2025-11-25";
pub const SEARCH_TOOL: &str = clv_abi::net::MCP_SEARCH_TOOL;
pub const INITIALIZED_NOTIFICATION: &str =
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
pub const LIST_TOOLS_REQUEST: &str =
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;

// Includes the newline. A 64-byte result can occupy 384 escaped bytes.
pub const FRAME_BYTES: usize = 576;
const MAX_ID_BYTES: usize = 64;

/// One scalar argument approved by the caller before discovery.
#[derive(Clone, Copy)]
pub enum ToolArgument<'a> {
    Text(&'a str),
    Integer(i32),
    Boolean(bool),
}

impl ToolArgument<'_> {
    pub fn schema_type(self) -> &'static [u8] {
        match self {
            Self::Text(_) => b"string",
            Self::Integer(_) => b"integer",
            Self::Boolean(_) => b"boolean",
        }
    }
}

impl fmt::Display for ToolArgument<'_> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(value) => output.write_str(value),
            Self::Integer(value) => value.fmt(output),
            Self::Boolean(value) => value.fmt(output),
        }
    }
}

pub struct Stdio {
    handle: usize,
    pending: [u8; PIPE_CAPACITY],
    start: usize,
    end: usize,
}

impl Stdio {
    pub fn new(handle: usize) -> Self {
        Self {
            handle,
            pending: [0; PIPE_CAPACITY],
            start: 0,
            end: 0,
        }
    }

    /// Returns clean EOF only between frames.
    pub fn receive<'a>(&mut self, frame: &'a mut [u8; FRAME_BYTES]) -> Option<Option<&'a [u8]>> {
        let frame = &mut frame[..FRAME_BYTES - 1];
        let mut length = 0;
        loop {
            if self.start == self.end {
                self.start = 0;
                self.end = pipe::read(self.handle, &mut self.pending)?.len();
                if self.end == 0 {
                    return (length == 0).then_some(None);
                }
            }
            let bytes = &self.pending[self.start..self.end];
            let newline = bytes.iter().position(|&byte| byte == b'\n');
            let count = newline.unwrap_or(bytes.len());
            let end = length + count;
            frame.get_mut(length..end)?.copy_from_slice(&bytes[..count]);
            length = end;
            self.start += count;
            if newline.is_some() {
                self.start += 1;
                return Some(Some(&frame[..length]));
            }
        }
    }

    pub fn send(
        &self,
        buffer: &mut [u8; FRAME_BYTES],
        message: impl FnOnce(&mut Frame<'_>) -> fmt::Result,
    ) -> Option<()> {
        let mut frame = Frame::new(buffer);
        message(&mut frame).ok()?;
        frame.write_char('\n').ok()?;
        pipe::write_all(self.handle, frame.into_bytes())
    }

    pub fn send_result(
        &self,
        buffer: &mut [u8; FRAME_BYTES],
        id: &str,
        result: impl FnOnce(&mut Frame<'_>) -> fmt::Result,
    ) -> Option<()> {
        self.send(buffer, |frame| {
            write!(frame, r#"{{"jsonrpc":"2.0","id":{id},"result":"#)?;
            result(frame)?;
            frame.write_char('}')
        })
    }

    pub fn send_error(
        &self,
        buffer: &mut [u8; FRAME_BYTES],
        id: Option<&str>,
        error: RpcError,
    ) -> Option<()> {
        let (code, message) = error.details();
        self.send(buffer, |frame| {
            frame.write_str(r#"{"jsonrpc":"2.0","#)?;
            if let Some(id) = id {
                write!(frame, r#""id":{id},"#)?;
            }
            write!(frame, r#""error":{{"code":{code},"message":"#)?;
            frame.string(message)?;
            frame.write_str("}}")
        })
    }
}

pub struct Frame<'a> {
    buffer: &'a mut [u8],
    length: usize,
}

impl<'a> Frame<'a> {
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, length: 0 }
    }

    pub fn into_bytes(self) -> &'a [u8] {
        &self.buffer[..self.length]
    }

    pub fn initialize_request(&mut self, client_name: &str) -> fmt::Result {
        self.write_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"#,
        )?;
        self.string(VERSION)?;
        self.write_str(r#","capabilities":{},"clientInfo":{"name":"#)?;
        self.string(client_name)?;
        self.write_str(r#","version":"1"}}}"#)
    }

    pub fn search_request(&mut self, pattern: &str) -> fmt::Result {
        self.named_search_request(SEARCH_TOOL, pattern)
    }

    pub fn named_search_request(&mut self, name: &str, pattern: &str) -> fmt::Result {
        self.tool_request(name, "pattern", pattern)
    }

    pub fn tool_request(&mut self, name: &str, argument: &str, value: &str) -> fmt::Result {
        self.typed_tool_request(name, argument, ToolArgument::Text(value))
    }

    pub fn typed_tool_request(
        &mut self,
        name: &str,
        argument: &str,
        value: ToolArgument<'_>,
    ) -> fmt::Result {
        self.tool_request_with_arguments(name, &[(argument, value)])
    }

    pub fn tool_request_with_arguments(
        &mut self,
        name: &str,
        arguments: &[(&str, ToolArgument<'_>)],
    ) -> fmt::Result {
        self.write_str(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"#)?;
        self.tool_call_parameters(name, arguments)?;
        self.write_str("}}")
    }

    pub fn tool_arguments(&mut self, name: &str, argument: &str, value: &str) -> fmt::Result {
        self.typed_tool_arguments(name, argument, ToolArgument::Text(value))
    }

    pub fn typed_tool_arguments(
        &mut self,
        name: &str,
        argument: &str,
        value: ToolArgument<'_>,
    ) -> fmt::Result {
        self.tool_call_parameters(name, &[(argument, value)])
    }

    pub fn tool_call_parameters(
        &mut self,
        name: &str,
        arguments: &[(&str, ToolArgument<'_>)],
    ) -> fmt::Result {
        self.write_str(r#""name":"#)?;
        self.string(name)?;
        self.write_str(r#","arguments":{"#)?;
        for (index, &(argument, value)) in arguments.iter().enumerate() {
            if index != 0 {
                self.write_char(',')?;
            }
            self.string(argument)?;
            self.write_char(':')?;
            if let ToolArgument::Text(text) = value {
                self.string(text)?;
            } else {
                write!(self, "{value}")?;
            }
        }
        self.write_char('}')
    }

    pub fn list_tools_page_request(&mut self, id: u8, cursor: Value<'_>) -> fmt::Result {
        let id = char::from_digit(u32::from(id), 10).ok_or(fmt::Error)?;
        self.write_str(r#"{"jsonrpc":"2.0","id":"#)?;
        self.write_char(id)?;
        self.write_str(r#","method":"tools/list","params":{"cursor":"#)?;
        self.string_value(cursor)?;
        self.write_str("}}")
    }

    pub fn string_value(&mut self, value: Value<'_>) -> fmt::Result {
        let encoded = value
            .encoded()
            .filter(|_| value.is_string())
            .ok_or(fmt::Error)?;
        self.write_str(encoded)
    }

    fn append(&mut self, bytes: &[u8]) -> fmt::Result {
        let end = self.length + bytes.len();
        self.buffer
            .get_mut(self.length..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(bytes);
        self.length = end;
        Ok(())
    }

    pub fn string(&mut self, text: &str) -> fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";

        self.write_char('"')?;
        let bytes = text.as_bytes();
        let mut start = 0;
        for (index, &byte) in bytes.iter().enumerate() {
            let escape: &[u8] = match byte {
                b'"' => br#"\""#,
                b'\\' => br"\\",
                b'\n' => br"\n",
                b'\r' => br"\r",
                b'\t' => br"\t",
                0..=31 => &[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(byte >> 4)],
                    HEX[usize::from(byte & 15)],
                ],
                _ => continue,
            };
            self.append(&bytes[start..index])?;
            self.append(escape)?;
            start = index + 1;
        }
        self.append(&bytes[start..])?;
        self.write_char('"')
    }
}

impl Write for Frame<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.append(text.as_bytes())
    }
}

#[derive(Clone, Copy)]
pub enum RpcError {
    Parse,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    NotInitialized,
}

impl RpcError {
    fn details(self) -> (i32, &'static str) {
        match self {
            Self::Parse => (-32700, "parse error"),
            Self::InvalidRequest => (-32600, "invalid request"),
            Self::MethodNotFound => (-32601, "method not found"),
            Self::InvalidParams => (-32602, "invalid parameters"),
            Self::NotInitialized => (-32002, "session not initialized"),
        }
    }
}

pub struct Request<'a> {
    pub id: Option<&'a str>,
    pub method: Value<'a>,
    pub params: Option<Value<'a>>,
}

impl<'a> Request<'a> {
    pub fn parse(frame: &'a [u8]) -> Result<Self, (Option<&'a str>, RpcError)> {
        let value = json::parse(frame).ok_or((None, RpcError::Parse))?;
        let [version, id, method, params, result, error] = value
            .fields([b"jsonrpc", b"id", b"method", b"params", b"result", b"error"])
            .ok_or_else(|| {
                (
                    value.field(b"id").and_then(request_id),
                    RpcError::InvalidRequest,
                )
            })?;
        let id = match id {
            None => None,
            Some(id) => Some(request_id(id).ok_or((None, RpcError::InvalidRequest))?),
        };
        let invalid = (id, RpcError::InvalidRequest);
        let method = method.filter(|method| method.is_string()).ok_or(invalid)?;
        if !version.is_some_and(|value| value.string_is(b"2.0"))
            || params.is_some_and(|value| !value.is_object())
            || result.is_some()
            || error.is_some()
        {
            return Err(invalid);
        }
        Ok(Self { id, method, params })
    }
}

fn request_id(value: Value<'_>) -> Option<&str> {
    let encoded = value.encoded()?;
    (encoded.len() <= MAX_ID_BYTES && (value.is_string() || value.integer())).then_some(encoded)
}

pub enum RpcReply<'a> {
    Result(Value<'a>),
    Error,
}

/// Validates a response to a specific JSON-RPC request.
pub fn reply<'a>(frame: &'a [u8], expected_id: &str) -> Option<RpcReply<'a>> {
    let [version, id, result, error, method] =
        json::parse(frame)?.fields([b"jsonrpc", b"id", b"result", b"error", b"method"])?;
    if !version?.string_is(b"2.0") || request_id(id?)? != expected_id || method.is_some() {
        return None;
    }
    match (result, error) {
        (Some(result), None) if result.is_object() => Some(RpcReply::Result(result)),
        (None, Some(error)) => {
            let [Some(code), Some(message)] = error.fields([b"code", b"message"])? else {
                return None;
            };
            (code.integer() && message.is_string()).then_some(RpcReply::Error)
        }
        _ => None,
    }
}

/// Extracts a successful response for the local MCP client.
pub fn result<'a>(frame: &'a [u8], expected_id: &str) -> Option<Value<'a>> {
    let RpcReply::Result(result) = reply(frame, expected_id)? else {
        return None;
    };
    Some(result)
}

pub fn is_implementation(value: Value<'_>) -> bool {
    let Some([Some(name), Some(version)]) = value.fields([b"name", b"version"]) else {
        return false;
    };
    name.is_string() && version.is_string()
}

pub fn accepts_initialize(result: Value<'_>) -> bool {
    accepts_initialize_capability(result, b"tools")
}

pub fn accepts_initialize_capability(result: Value<'_>, capability: &[u8]) -> bool {
    let Some([Some(version), Some(capabilities), Some(server)]) =
        result.fields([b"protocolVersion", b"capabilities", b"serverInfo"])
    else {
        return false;
    };
    version.string_is(VERSION.as_bytes())
        && capabilities.field(capability).is_some_and(Value::is_object)
        && is_implementation(server)
}

/// Checks that a discovery reply advertises the pinned protocol and tools.
pub fn accepts_discovery(result: Value<'_>, version: &str) -> bool {
    let Some([Some(versions), Some(capabilities)]) =
        result.fields([b"supportedVersions", b"capabilities"])
    else {
        return false;
    };
    let mut supported = false;
    versions
        .try_for_each_item(|value| {
            if !value.is_string() {
                return None;
            }
            supported |= value.string_is(version.as_bytes());
            Some(())
        })
        .is_some()
        && supported
        && capabilities
            .field(b"tools")
            .is_some_and(|tools| tools.is_object())
}

/// Finds the search tool's schema in a complete, single-tool list.
pub fn search_tool_schema(list: Value<'_>) -> Option<Value<'_>> {
    let [tools, None] = list.fields([b"tools", b"nextCursor"])? else {
        return None;
    };
    let [name, schema] = tools?.sole_item()?.fields([b"name", b"inputSchema"])?;
    name?.string_is(SEARCH_TOOL.as_bytes()).then_some(schema?)
}

pub struct SearchPage<'a> {
    pub contains_search: bool,
    pub pattern_header: Option<Value<'a>>,
    pub next_cursor: Option<Value<'a>>,
}

pub struct ToolPage<'a> {
    pub contains_tool: bool,
    pub argument_headers: [Option<Value<'a>>; 2],
    pub next_cursor: Option<Value<'a>>,
}

/// Checks a page for the pinned HTTPS tool and preserves its opaque continuation.
pub fn validate_search_page(list: Value<'_>, allow_pattern_header: bool) -> Option<SearchPage<'_>> {
    validate_named_search_page(list, SEARCH_TOOL, allow_pattern_header)
}

/// Checks a page for the build-approved tool with the required string pattern.
pub fn validate_named_search_page<'a>(
    list: Value<'a>,
    pinned_name: &str,
    allow_pattern_header: bool,
) -> Option<SearchPage<'a>> {
    validate_tool_page(list, pinned_name, "pattern", allow_pattern_header)
}

/// Checks a page for the approved tool and its single required string argument.
pub fn validate_tool_page<'a>(
    list: Value<'a>,
    pinned_name: &str,
    argument: &str,
    allow_argument_header: bool,
) -> Option<SearchPage<'a>> {
    validate_typed_tool_page(
        list,
        pinned_name,
        argument,
        b"string",
        allow_argument_header,
    )
}

/// Checks a page for the approved tool and the exact name and type of its required argument.
pub fn validate_typed_tool_page<'a>(
    list: Value<'a>,
    pinned_name: &str,
    argument: &str,
    argument_type: &[u8],
    allow_argument_header: bool,
) -> Option<SearchPage<'a>> {
    let page = validate_pinned_tool_page(
        list,
        pinned_name,
        &[(argument, argument_type)],
        allow_argument_header,
    )?;
    Some(SearchPage {
        contains_search: page.contains_tool,
        pattern_header: page.argument_headers[0],
        next_cursor: page.next_cursor,
    })
}

/// Checks the complete input schema of a tool with one or two approved scalar arguments.
pub fn validate_pinned_tool_page<'a>(
    list: Value<'a>,
    pinned_name: &str,
    arguments: &[(&str, &[u8])],
    allow_argument_header: bool,
) -> Option<ToolPage<'a>> {
    let [tools, next_cursor] = list.fields([b"tools", b"nextCursor"])?;
    if next_cursor.is_some_and(|cursor| !cursor.is_string()) {
        return None;
    }
    let mut selected = None;
    tools?.try_for_each_item(|tool| {
        let [name, schema] = tool.fields([b"name", b"inputSchema"])?;
        let name = name.filter(|name| name.is_string())?;
        let schema = schema.filter(|schema| schema.is_object())?;
        if name.string_is(pinned_name.as_bytes()) && selected.replace(schema).is_some() {
            return None;
        }
        Some(())
    })?;
    let argument_headers = match (selected, arguments) {
        (None, [_] | [_, _]) => [None, None],
        (Some(schema), [argument]) => {
            let [header] = validate_tool_schema(schema, [*argument], allow_argument_header)?;
            [header, None]
        }
        (Some(schema), [first, second]) => {
            validate_tool_schema(schema, [*first, *second], allow_argument_header)?
        }
        _ => return None,
    };
    Some(ToolPage {
        contains_tool: selected.is_some(),
        argument_headers,
        next_cursor,
    })
}

fn validate_tool_schema<'a, const N: usize>(
    schema: Value<'a>,
    arguments: [(&str, &[u8]); N],
    allow_argument_header: bool,
) -> Option<[Option<Value<'a>>; N]> {
    let [kind, properties, required, additional, _] = schema.fields_only([
        b"type",
        b"properties",
        b"required",
        b"additionalProperties",
        b"title",
    ])?;
    if !kind?.string_is(b"object") || additional.is_some_and(|value| value.boolean() != Some(false))
    {
        return None;
    }
    let names = arguments.map(|(name, _)| name.as_bytes());
    let properties = properties?.fields_only(names)?;
    let mut remaining = names.map(Some);
    required?.try_for_each_item(|name| {
        let matched = remaining
            .iter_mut()
            .find(|field| field.is_some_and(|field| name.string_is(field)))?;
        *matched = None;
        Some(())
    })?;
    if remaining.iter().any(Option::is_some) {
        return None;
    }
    let mut headers = [None; N];
    for (index, (_, argument_type)) in arguments.into_iter().enumerate() {
        let [value_type, _, header] =
            properties[index]?.fields_only([b"type", b"title", b"x-mcp-header"])?;
        if !value_type?.string_is(argument_type)
            || header.is_some_and(|value| !allow_argument_header || !value.is_string())
        {
            return None;
        }
        headers[index] = header;
    }
    Some(headers)
}

pub enum SearchResult {
    Text(usize),
    ToolError,
}

/// Decodes the search result and copies its text on success.
pub fn decode_search_result(result: Value<'_>, output: &mut [u8]) -> Option<SearchResult> {
    let [content, is_error] = result.fields([b"content", b"isError"])?;
    let content = content?;
    if let Some(is_error) = is_error
        && is_error.boolean()?
    {
        return content.is_array().then_some(SearchResult::ToolError);
    }
    let [kind, text] = content.sole_item()?.fields([b"type", b"text"])?;
    if !kind?.string_is(b"text") {
        return None;
    }
    text?.decode_string(output).map(SearchResult::Text)
}
