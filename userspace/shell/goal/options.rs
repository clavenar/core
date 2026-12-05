use super::parse_digest;
use crate::command::GoalFlag;
use crate::{number, split_literal, split_word};
use clv_abi::Program;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::goal::{EgressPolicy, MAX_CHILDREN, MAX_GOAL_RENAMES, ReadLimits, RenameText};
use clv_abi::net::HttpsPeer;
use clv_abi::tool::ToolId;

pub(crate) enum GoalCommand {
    Create,
    Run,
    AgentRun,
    AgentDelegate,
}

#[derive(Default)]
pub(crate) struct GoalOptions<'a> {
    pub children: Option<usize>,
    pub timeout_ms: Option<usize>,
    pub cpu_limit_ms: Option<usize>,
    pub helper_cpu_limit_ms: Option<usize>,
    pub writable_page_limit: Option<usize>,
    pub helper_writable_page_limit: Option<usize>,
    pub reply_bytes: Option<usize>,
    pub read_limits: ReadLimits,
    pub read_under: Option<&'a [u8]>,
    pub allowed_helper: Option<Program>,
    pub allowed_tools: [Option<ToolId>; 2],
    pub https_peer: Option<HttpsPeer>,
    pub https_tx_bytes: Option<usize>,
    pub https_rx_bytes: Option<usize>,
    pub egress: EgressPolicy,
    pub allow_https_probe: bool,
    pub allow_mcp_init: bool,
    pub allow_mcp_list: bool,
    pub allow_mcp_call: bool,
    pub allow_mcp_read: bool,
    pub allow_native_model_plan: bool,
    pub model_tokens: Option<usize>,
    pub preserve_files: [Option<&'a [u8]>; MAX_GOAL_RENAMES],
    pub required_text: Option<RenameText>,
    pub replacement_bytes: Option<usize>,
    pub rename_under: Option<&'a [u8]>,
    pub rename_limit: Option<usize>,
    pub required_reviewer: Option<Program>,
    pub reviewer_digest: Option<[u8; SHA256_BYTES]>,
    pub agent_digest: Option<[u8; SHA256_BYTES]>,
    pub durable: bool,
    pub suspended: bool,
    pub checkpoint: bool,
    pub replace_checkpoint_generation: Option<u64>,
    pub with_file: bool,
}

impl<'a> GoalOptions<'a> {
    pub fn parse(mut arguments: &'a [u8], command: GoalCommand) -> Option<(Self, &'a [u8])> {
        let mut options = Self::default();
        loop {
            let (word, rest) = split_word(arguments);
            if !word.starts_with(b"--") {
                break;
            }
            let flag = GoalFlag::parse(word);
            arguments = match flag {
                GoalFlag::ReplyBytes => parse_count(rest, &mut options.reply_bytes)?,
                GoalFlag::HttpsTxBytes if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.https_tx_bytes)?
                }
                GoalFlag::HttpsRxBytes if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.https_rx_bytes)?
                }
                GoalFlag::ModelTokens if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.model_tokens)?
                }
                GoalFlag::Egress
                    if matches!(command, GoalCommand::Create)
                        && options.egress == EgressPolicy::Scoped =>
                {
                    let (mode, rest) = split_word(rest);
                    options.egress = match mode {
                        b"guest-only" => EgressPolicy::GuestOnly,
                        b"offline" => EgressPolicy::Offline,
                        _ => return None,
                    };
                    rest
                }
                GoalFlag::Classification
                    if matches!(command, GoalCommand::Create)
                        && options.egress == EgressPolicy::Scoped =>
                {
                    let (label, rest) = split_word(rest);
                    options.egress = match label {
                        b"internal" => EgressPolicy::Internal,
                        b"confidential" => EgressPolicy::Confidential,
                        b"secret" => EgressPolicy::Secret,
                        _ => return None,
                    };
                    rest
                }
                GoalFlag::Children if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.children)?
                }
                GoalFlag::TimeoutMs if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.timeout_ms)?
                }
                GoalFlag::CpuMs if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.cpu_limit_ms)?
                }
                GoalFlag::HelperCpuMs if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.helper_cpu_limit_ms)?
                }
                GoalFlag::WritablePages if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.writable_page_limit)?
                }
                GoalFlag::HelperWritablePages if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.helper_writable_page_limit)?
                }
                GoalFlag::ReadBytes if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.read_limits.goal)?
                }
                GoalFlag::ReadUnder if matches!(command, GoalCommand::Create) => {
                    parse_path(rest, &mut options.read_under)?
                }
                GoalFlag::HelperReadBytes if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.read_limits.helpers)?
                }
                GoalFlag::AllowHelper
                    if matches!(command, GoalCommand::Create)
                        && options.allowed_helper.is_none()
                        && options.allowed_tools == [None, None] =>
                {
                    let (name, rest) = split_word(rest);
                    options.allowed_helper = Some(Program::named(name)?);
                    rest
                }
                GoalFlag::AllowTool
                    if matches!(command, GoalCommand::Create)
                        && options.allowed_helper.is_none() =>
                {
                    let (name, rest) = split_word(rest);
                    let tool = Some(ToolId::named(name)?);
                    if options.allowed_tools.contains(&tool) {
                        return None;
                    }
                    *options
                        .allowed_tools
                        .iter_mut()
                        .find(|slot| slot.is_none())? = tool;
                    rest
                }
                GoalFlag::PreserveFile if matches!(command, GoalCommand::Create) => {
                    let slot = options
                        .preserve_files
                        .iter_mut()
                        .find(|slot| slot.is_none())?;
                    parse_path(rest, slot)?
                }
                GoalFlag::RequireText
                    if matches!(command, GoalCommand::Create)
                        && options.required_text.is_none() =>
                {
                    let (literal, rest) = split_literal(rest)?;
                    options.required_text = Some(RenameText::new(literal)?);
                    rest
                }
                GoalFlag::AllowHttpsProbe
                    if matches!(command, GoalCommand::Create) && !options.allow_https_probe =>
                {
                    options.allow_https_probe = true;
                    rest
                }
                GoalFlag::AllowMcpInit
                    if matches!(command, GoalCommand::Create) && !options.allow_mcp_init =>
                {
                    options.allow_mcp_init = true;
                    rest
                }
                GoalFlag::AllowMcpList
                    if matches!(command, GoalCommand::Create) && !options.allow_mcp_list =>
                {
                    options.allow_mcp_list = true;
                    rest
                }
                GoalFlag::AllowMcpCall
                    if matches!(command, GoalCommand::Create) && !options.allow_mcp_call =>
                {
                    options.allow_mcp_call = true;
                    rest
                }
                GoalFlag::AllowMcpRead
                    if matches!(command, GoalCommand::Create) && !options.allow_mcp_read =>
                {
                    options.allow_mcp_read = true;
                    rest
                }
                GoalFlag::AllowNativeModelPlan
                    if matches!(command, GoalCommand::Create)
                        && !options.allow_native_model_plan =>
                {
                    options.allow_native_model_plan = true;
                    rest
                }
                GoalFlag::HttpsPeer
                    if matches!(command, GoalCommand::Create) && options.https_peer.is_none() =>
                {
                    let (name, rest) = split_word(rest);
                    options.https_peer = Some(HttpsPeer::from_name(name)?);
                    rest
                }
                GoalFlag::RenameUnder | GoalFlag::PublishUnder
                    if matches!(command, GoalCommand::Create) =>
                {
                    parse_path(rest, &mut options.rename_under)?
                }
                GoalFlag::RenameLimit | GoalFlag::PublishLimit
                    if matches!(command, GoalCommand::Create) =>
                {
                    parse_count(rest, &mut options.rename_limit)?
                }
                GoalFlag::ReplacementBytes if matches!(command, GoalCommand::Create) => {
                    parse_count(rest, &mut options.replacement_bytes)?
                }
                GoalFlag::RequireRenameReview
                    if matches!(command, GoalCommand::Create)
                        && options.required_reviewer.is_none() =>
                {
                    let (name, rest) = split_word(rest);
                    options.required_reviewer = Some(reviewer_program(name)?);
                    rest
                }
                GoalFlag::ReviewerSha256
                    if matches!(command, GoalCommand::Create)
                        && options.reviewer_digest.is_none() =>
                {
                    let (digest, rest) = split_word(rest);
                    options.reviewer_digest = Some(parse_digest(digest)?);
                    rest
                }
                GoalFlag::AgentSha256
                    if matches!(command, GoalCommand::Create) && options.agent_digest.is_none() =>
                {
                    let (digest, rest) = split_word(rest);
                    options.agent_digest = Some(parse_digest(digest)?);
                    rest
                }
                GoalFlag::Durable if matches!(command, GoalCommand::Create) && !options.durable => {
                    options.durable = true;
                    rest
                }
                GoalFlag::Suspended
                    if matches!(command, GoalCommand::AgentRun) && !options.suspended =>
                {
                    options.suspended = true;
                    rest
                }
                GoalFlag::Checkpoint
                    if matches!(command, GoalCommand::AgentRun) && !options.checkpoint =>
                {
                    options.checkpoint = true;
                    rest
                }
                GoalFlag::ReplaceCheckpoint
                    if matches!(command, GoalCommand::AgentRun)
                        && options.replace_checkpoint_generation.is_none() =>
                {
                    let (digits, rest) = split_word(rest);
                    let (digits, radix) = digits
                        .strip_prefix(b"0x")
                        .map_or((digits, 10), |digits| (digits, 16));
                    let digits = core::str::from_utf8(digits).ok()?;
                    let generation = u64::from_str_radix(digits, radix).ok()?;
                    if generation == 0 {
                        return None;
                    }
                    options.replace_checkpoint_generation = Some(generation);
                    rest
                }
                GoalFlag::WithFile
                    if matches!(command, GoalCommand::AgentDelegate) && !options.with_file =>
                {
                    options.with_file = true;
                    rest
                }
                _ => return None,
            };
        }
        if options.timeout_ms == Some(0)
            || options.cpu_limit_ms == Some(0)
            || options.helper_cpu_limit_ms == Some(0)
            || (options.reviewer_digest.is_some()
                && options.required_reviewer != Some(Program::External))
            || options
                .children
                .is_some_and(|n| !(1..=MAX_CHILDREN).contains(&n))
            || options
                .rename_limit
                .is_some_and(|n| !(1..=MAX_GOAL_RENAMES).contains(&n))
        {
            return None;
        }
        Some((options, arguments))
    }
}

pub(super) fn reviewer_program(name: &[u8]) -> Option<Program> {
    Program::named(name).filter(|program| matches!(program, Program::Echo | Program::External))
}

fn parse_count<'a>(arguments: &'a [u8], slot: &mut Option<usize>) -> Option<&'a [u8]> {
    let (digits, rest) = split_word(arguments);
    if slot.is_some() {
        return None;
    }
    *slot = Some(number(digits)?);
    Some(rest)
}

fn parse_path<'a>(arguments: &'a [u8], slot: &mut Option<&'a [u8]>) -> Option<&'a [u8]> {
    if slot.is_some() || arguments.starts_with(b"--") {
        return None;
    }
    let (path, rest) = split_literal(arguments)?;
    if path.is_empty() {
        return None;
    }
    *slot = Some(path);
    Some(rest)
}
