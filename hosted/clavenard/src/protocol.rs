//! Versioned requests and replies on the local control socket.

use crate::cgroup::ResourceUsage;
use crate::goals::{GoalId, GoalSummary};
use crate::sandbox::SandboxInfo;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};

pub const VERSION: u16 = 1;
pub const MAX_REQUEST: usize = 8 * 1024;
const MAX_RESPONSE: usize = 16 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u16,
    pub request: Operation,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Operation {
    Features {},
    GoalCreate {
        name: String,
        timeout_ms: Option<u32>,
        cpu_ms: Option<u32>,
    },
    GoalForget {
        id: GoalId,
    },
    GoalList {},
    GoalStatus {
        id: GoalId,
    },
    GoalStart {
        id: GoalId,
    },
    GoalResult {
        id: GoalId,
    },
    GoalUsage {
        id: GoalId,
    },
    GoalCancel {
        id: GoalId,
    },
    GoalClose {
        id: GoalId,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u16,
    pub result: Reply,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reply {
    Features {
        backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox: Option<SandboxInfo>,
    },
    Goal {
        goal: GoalSummary,
    },
    GoalResult {
        id: GoalId,
        stdout_hex: String,
    },
    GoalUsage {
        id: GoalId,
        complete: bool,
        usage: ResourceUsage,
    },
    GoalForgotten {
        id: GoalId,
    },
    GoalList {
        goals: Vec<GoalSummary>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    InvalidState,
    NotFound,
    Limit,
    Unavailable,
}

impl Reply {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
        }
    }
}

impl From<Reply> for Response {
    fn from(result: Reply) -> Self {
        Self {
            version: VERSION,
            result,
        }
    }
}

pub fn decode_request(frame: &[u8]) -> serde_json::Result<Request> {
    serde_json::from_slice(frame)
}

pub fn read_response(input: &mut impl BufRead) -> io::Result<Response> {
    read_frame(input, MAX_RESPONSE)
}

pub fn write_request(output: impl Write, request: &Request) -> io::Result<()> {
    write_frame(output, request, MAX_REQUEST)
}

pub fn write_response(output: impl Write, response: &Response) -> io::Result<()> {
    write_frame(output, response, MAX_RESPONSE)
}

fn read_frame<T: serde::de::DeserializeOwned>(
    input: &mut impl BufRead,
    limit: usize,
) -> io::Result<T> {
    let mut line = Vec::new();
    input.take(limit as u64).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one bounded JSON line",
        ));
    }
    Ok(serde_json::from_slice(&line)?)
}

fn write_frame<T: Serialize>(mut output: impl Write, value: &T, limit: usize) -> io::Result<()> {
    let frame = serde_json::to_vec(value)?;
    if frame.len() >= limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON line exceeds the limit",
        ));
    }
    output.write_all(&frame)?;
    output.write_all(b"\n")
}
