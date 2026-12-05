//! A bounded planning exchange with the approved Ollama server.

use clv::mcp::{FRAME_BYTES, Frame, Value};
use clv::model::{GENERATION_TOKEN_LIMIT, ModelAction, ModelPlan, PLAN_BYTES, PROMPT_TOKEN_LIMIT};
use core::fmt::Write as _;

use super::{ExpectedResponse, Failure, HttpsConnection, MESSAGE_MAX_BYTES, RESPONSE_BYTES};

const SYSTEM: &str = "Choose an action and return only a JSON object.";
const PROMPT: &str = concat!(
    "Goal: check whether a granted file contains Hello. ",
    "The search action checks the file. The skip action leaves it alone. ",
    "Choose the action that checks the file."
);

pub(super) fn plan(
    https: &mut HttpsConnection<'_, '_>,
    response: &mut [u8; RESPONSE_BYTES],
    output: &mut [u8; MESSAGE_MAX_BYTES],
) -> Result<usize, Failure> {
    let model = https
        .endpoint
        .ollama_model
        .ok_or(Failure::PeerUnavailable)?;
    let mut headers = [0; FRAME_BYTES];
    let mut header = https.header(&mut headers, "GET", "/api/status")?;
    header.write_str("Accept: application/json\r\n\r\n")?;
    let head = https.request(header.into_bytes(), b"", ExpectedResponse::Json, response)?;
    let local = Value::parse(&response[head.body])
        .and_then(|status| status.field(b"cloud")?.field(b"disabled")?.boolean())
        .ok_or(Failure::InvalidResponse)?;
    if !local {
        return Err(Failure::PeerUnavailable);
    }

    let mut body = [0; FRAME_BYTES];
    let mut request = Frame::new(&mut body);
    request.write_str(r#"{"model":"#)?;
    request.string(model)?;
    request.write_str(r#","messages":[{"role":"system","content":"#)?;
    request.string(SYSTEM)?;
    request.write_str(r#"},{"role":"user","content":"#)?;
    request.string(PROMPT)?;
    request.write_str(concat!(
        r#"}],"format":{"type":"object","properties":{"action":{"type":"string","enum":["search","skip"]}},"#,
        r#""required":["action"],"additionalProperties":false},"stream":false,"think":false,"options":{"num_ctx":"#
    ))?;
    write!(
        request,
        r#"{PROMPT_TOKEN_LIMIT},"num_predict":{GENERATION_TOKEN_LIMIT},"temperature":0}}}}"#
    )?;
    let request = request.into_bytes();
    let mut header = https.header(&mut headers, "POST", "/api/chat")?;
    write!(
        header,
        "Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        request.len()
    )?;
    let head = https.request(
        header.into_bytes(),
        request,
        ExpectedResponse::Json,
        response,
    )?;
    let plan = validate_plan(&response[head.body], model).ok_or(Failure::InvalidResponse)?;
    output[..PLAN_BYTES].copy_from_slice(&plan.encode());
    Ok(PLAN_BYTES)
}

fn validate_plan(bytes: &[u8], model: &str) -> Option<ModelPlan> {
    let [
        name,
        message,
        done,
        reason,
        prompt,
        generated,
        remote_model,
        remote_host,
    ] = Value::parse(bytes)?.fields([
        b"model",
        b"message",
        b"done",
        b"done_reason",
        b"prompt_eval_count",
        b"eval_count",
        b"remote_model",
        b"remote_host",
    ])?;
    if !name?.string_is(model.as_bytes())
        || done?.boolean() != Some(true)
        || !reason?.string_is(b"stop")
        || remote_model.is_some()
        || remote_host.is_some()
    {
        return None;
    }
    let [role, content, calls] = message?.fields([b"role", b"content", b"tool_calls"])?;
    if !role?.string_is(b"assistant")
        || calls.is_some_and(|calls| !calls.is_empty_array() && !calls.is_null())
    {
        return None;
    }
    let mut decision = [0; MESSAGE_MAX_BYTES];
    let length = content?.decode_string(&mut decision)?;
    let [action] = Value::parse(&decision[..length])?.fields_only([b"action"])?;
    let action = action?;
    let action = if action.string_is(ModelAction::Search.name()) {
        ModelAction::Search
    } else if action.string_is(ModelAction::Skip.name()) {
        ModelAction::Skip
    } else {
        return None;
    };
    let prompt_tokens = prompt?.unsigned_u16()?;
    let generated_tokens = generated?.unsigned_u16()?;
    (prompt_tokens <= PROMPT_TOKEN_LIMIT && generated_tokens <= GENERATION_TOKEN_LIMIT).then_some(
        ModelPlan {
            action,
            prompt_tokens,
            generated_tokens,
        },
    )
}
