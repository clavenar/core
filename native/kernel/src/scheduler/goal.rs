mod audit;
mod budget;
mod checkpoint;
mod delegation;
mod https;
mod monitor;
mod reads;
mod rename;

use self::audit::{GoalAudit, WasmReadPins};
use self::budget::{CpuUsage, ReplyReservation};
pub(super) use self::checkpoint::{CheckpointJournal, CheckpointLaunch};
pub(crate) use self::https::HttpsServiceTimeout;
pub(super) use self::https::HttpsState;
pub(super) use self::monitor::{DenialWatch, MonitorReport};
use self::reads::{GoalReads, ReadHistory};
pub(super) use self::rename::DurableCommit;
use self::rename::PendingRenames;
use clv_abi::agent::{
    AgentStatus, CURRENT_AGENT, CheckpointResumeError, ControlResult, DefinitionPin,
    EncodedDefinitionPin, FIND_GREETING_V5, FIND_GREETING_V6, FIND_GREETING_V7, FIND_GREETING_V8,
    FileToolInvocation, ORGANIZE_FILE_V2, ORGANIZE_FILE_V4, ResumeReceipt, SHA256_BYTES,
    decode_granted_file_pair,
};
use clv_abi::audit::{
    DenialDetail, DenialEvent, DenialReason, EgressDenial, EgressOperation, FileGrantAction,
    FileGrantDecision, FileGrantDenial, PublicationObservation, PublicationOutcome, ReplyRecord,
};
use clv_abi::bridge::{BridgeFailure, HostRequest, SEARCH_GREETING, plan_action, tool_text};
use clv_abi::budget::{
    CpuTimeNanos, GoalBudgetScope, HttpsRxBudget, HttpsTxBudget, MODEL_TOKEN_RESERVATION,
    ModelTokenBudget, ReadBudget, ReplacementBudget, ReplyBudget, WritablePages,
};
use clv_abi::goal::{
    CancelOutcome, CancelResult, CheckpointCancelError, CloseResult, CreateOptions, CreatePolicy,
    DiscardResult, EgressPolicy, GoalCancelReason, GoalCreateRequest, GoalDeadline,
    GoalObservation, GoalStatus, MAX_CHILDREN, MAX_GOAL_RENAMES,
};
use clv_abi::net::{HttpsPeer, HttpsRequest, McpToken};
use clv_abi::tool::{FileSearchExit, HOST_TEXT_SEARCH_V1, TEXT_SEARCH_V1, ToolId};
use clv_abi::{
    ChildCancelReason, GrantKind, LaunchParent, Program, ReplyKind, RequestKind, TaskCompletion,
};
use core::task::Poll;

use super::definition::ORGANIZE_FILE_V4_ACTION;
use super::{
    AgentBinding, AgentControlOutcome, LaunchGrant, SHELL_TASK_INDEX, Scheduler, TaskState,
};
use crate::arch::monotonic_nanos;
use crate::fs::ramfs::{
    DirectoryId, DurableRename, FileCreationGrant, FileGrant, FileGrantMode, FileProtection, RamFs,
    RenamePolicy, RenameSourceVersion, TaskFs,
};
use crate::ipc::{Message, MessageKind};
use crate::programs::GOAL_MONITOR_TASK_INDEX;

pub(crate) enum DelegationTarget {
    Program { selector: usize, with_file: bool },
    FileTool(ToolId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemberRole {
    Child,
    Agent(AgentBinding),
    Helper(HelperBinding),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct HelperBinding {
    /// The original launch handle of the agent funding this helper.
    parent: usize,
    mcp_tool: Option<ToolId>,
    issued_by_agent: bool,
    search_source: Option<RenameSourceVersion>,
}

impl MemberRole {
    fn is_helper(self) -> bool {
        matches!(self, Self::Helper(_))
    }
}

struct Member {
    handle: usize,
    role: MemberRole,
    replies: ReplyReservation,
    completion: Option<TaskCompletion>,
    host_step: HostStep,
    native_search_source: Option<RenameSourceVersion>,
    wasm_pins: WasmReadPins,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HostStep {
    Ready,
    AwaitingDecision,
    SearchApproved,
    ToolSubmitted,
    ToolConfirmed,
}

impl Member {
    fn is_live(&self, handle: usize) -> bool {
        self.handle == handle && self.completion.is_none()
    }

    fn completed_with(&self, code: usize) -> bool {
        code == 0
            || (code == FileSearchExit::NoMatch as usize
                && matches!(self.role, MemberRole::Helper(binding) if binding.mcp_tool == Some(TEXT_SEARCH_V1.id)))
    }

    fn status(&self, guest_only: bool, cancel_reason: GoalCancelReason) -> GoalStatus {
        let child = self.handle;
        match self.completion {
            None => GoalStatus::Running { child },
            Some(TaskCompletion::Exited(code)) if self.completed_with(code) => {
                GoalStatus::Completed { child }
            }
            Some(TaskCompletion::Cancelled(_)) => GoalStatus::Cancelled {
                child: Some(child),
                reason: cancel_reason,
            },
            Some(completion) => {
                let (kind, value) = completion.kind_and_value();
                GoalStatus::Failed {
                    child,
                    kind,
                    value: (!guest_only).then_some(value),
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GoalFileRevocation {
    revoked_descriptors: usize,
    rename_discarded: bool,
}

pub(super) struct Goal {
    handle: usize,
    options: CreateOptions,
    deadline: GoalDeadline,
    allowed_tools: [Option<ToolId>; 2],
    egress: EgressPolicy,
    https_peer: HttpsPeer,
    https_tx: HttpsTxBudget,
    https_rx: HttpsRxBudget,
    https_grants: u8,
    model_token_limit: Option<usize>,
    model_tokens: Option<ModelTokenBudget>,
    mcp_token: Option<McpToken>,
    reads: GoalReads,
    cpu: CpuUsage,
    helper_cpu: CpuUsage,
    writable_page_limit: Option<usize>,
    helper_writable_page_limit: Option<usize>,
    members: [Option<Member>; MAX_CHILDREN],
    checkpoint_child: Option<usize>,
    cancel_reason: GoalCancelReason,
    file_grants: [Option<FileGrant>; MAX_GOAL_RENAMES],
    creation_grant: Option<FileCreationGrant>,
    rename_policy: RenamePolicy,
    required_reviewer: Option<Program>,
    pub(super) agent_digest: Option<[u8; SHA256_BYTES]>,
    rename_limit: usize,
    rename: Option<PendingRenames>,
    publication_report: Option<PublicationObservation>,
    audit: GoalAudit,
}

#[derive(Clone, Copy)]
pub(crate) struct GoalBudgets {
    pub(crate) reply: ReplyBudget,
    pub(crate) https_tx: HttpsTxBudget,
    pub(crate) https_rx: HttpsRxBudget,
    pub(crate) model_tokens: Option<(ModelTokenBudget, Option<usize>)>,
    pub(crate) cpu: CpuTimeNanos,
    pub(crate) helper_cpu: CpuTimeNanos,
    writable_page_limit: Option<usize>,
    pub(crate) helper_writable_page_limit: Option<usize>,
    pub(crate) read: ReadBudget,
    pub(crate) helper_read: ReadBudget,
    pub(crate) replacement: ReplacementBudget,
}

pub(super) struct ClosedGoalAudit {
    handle: usize,
    protected_output: bool,
    budgets: GoalBudgets,
    reads: ReadHistory,
    audit: GoalAudit,
}

impl Goal {
    fn protects_output(&self) -> bool {
        self.egress.protects_output()
    }

    fn egress_denial(&self, operation: EgressOperation) -> Option<EgressDenial> {
        match self.egress {
            EgressPolicy::Scoped => None,
            EgressPolicy::GuestOnly | EgressPolicy::Confidential => Some(EgressDenial::GuestOnly),
            EgressPolicy::Offline => Some(EgressDenial::Offline),
            EgressPolicy::Secret => Some(EgressDenial::Secret),
            EgressPolicy::Internal if operation == EgressOperation::NativeModelPlan => None,
            EgressPolicy::Internal => Some(EgressDenial::Internal),
        }
    }

    fn can_reserve_model_tokens(&self) -> bool {
        self.model_token_limit
            .is_none_or(|limit| limit >= MODEL_TOKEN_RESERVATION)
    }

    fn new(
        handle: usize,
        policy: CreatePolicy,
        deadline: GoalDeadline,
        reads: GoalReads,
        rename_policy: RenamePolicy,
    ) -> Self {
        let https_grants = [
            (policy.allow_https_probe, HttpsRequest::Probe),
            (policy.allow_mcp_init, HttpsRequest::McpInit),
            (policy.allow_mcp_list, HttpsRequest::McpList),
            (policy.allow_mcp_call, HttpsRequest::McpCall),
            (policy.allow_mcp_read, HttpsRequest::McpRead),
            (policy.allow_native_model_plan, HttpsRequest::ModelPlan),
        ]
        .into_iter()
        .filter(|(allowed, _)| *allowed)
        .fold(0, |grants, (_, operation)| grants | operation.grant_bit());
        Self {
            handle,
            options: policy.options,
            deadline,
            allowed_tools: policy.allowed_tools,
            egress: policy.egress,
            https_peer: policy.https_peer,
            https_tx: HttpsTxBudget {
                remaining: policy.https_tx_limit,
                sent: 0,
            },
            https_rx: HttpsRxBudget {
                remaining: policy.https_rx_limit,
                received: 0,
            },
            https_grants,
            model_token_limit: policy.model_token_limit,
            model_tokens: policy
                .allow_native_model_plan
                .then_some(ModelTokenBudget::Available),
            mcp_token: None,
            reads,
            cpu: CpuUsage::new(policy.cpu_limit_ms),
            helper_cpu: CpuUsage::new(policy.helper_cpu_limit_ms),
            writable_page_limit: policy.writable_page_limit,
            helper_writable_page_limit: policy.helper_writable_page_limit,
            members: [const { None }; MAX_CHILDREN],
            checkpoint_child: None,
            cancel_reason: GoalCancelReason::Unspecified,
            file_grants: [const { None }; MAX_GOAL_RENAMES],
            creation_grant: None,
            rename_policy,
            required_reviewer: policy.publication_reviewer(),
            agent_digest: policy.agent_digest,
            rename_limit: policy.rename_limit,
            rename: None,
            publication_report: None,
            audit: GoalAudit::default(),
        }
    }

    pub(super) fn pins_directory(&self, directory: DirectoryId) -> bool {
        self.rename_policy.directory == directory
            || self.reads.pins_directory(directory)
            || self
                .file_grants
                .iter()
                .flatten()
                .any(|grant| grant.pins_directory(directory))
    }

    fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().flatten()
    }

    fn live_member(&self, child: usize) -> Option<&Member> {
        self.members().find(|member| member.is_live(child))
    }

    fn has_local_search_match(&self, parent: usize, source: Option<RenameSourceVersion>) -> bool {
        self.members().any(|member| {
            matches!(member.role, MemberRole::Helper(binding)
                if binding.parent == parent && binding.mcp_tool == Some(TEXT_SEARCH_V1.id)
                    && binding.issued_by_agent && source.is_none_or(|source| binding.search_source == Some(source)))
                && matches!(member.completion, Some(TaskCompletion::Exited(code)) if code == FileSearchExit::Matched as usize)
        })
    }

    fn organizer_input(&self, files: &TaskFs, action: &[u8]) -> Option<usize> {
        let Some((file, GrantKind::File, _)) = files.startup_grant() else {
            return None;
        };
        let invocation = FileToolInvocation::decode(action)?;
        let (helper, _) = crate::programs::file_tool(invocation.tool)?;
        files
            .permits_rename_and_helper(file, self.handle, helper, invocation.argument)
            .then_some(file)
    }

    fn status(&self) -> GoalStatus {
        // Ties report the first matching member in launch order.
        let representative = self.members().min_by_key(|member| match member.completion {
            None => 0,
            Some(TaskCompletion::Cancelled(_)) => 1,
            Some(TaskCompletion::Exited(code)) if member.completed_with(code) => 3,
            Some(_) => 2,
        });
        match representative {
            Some(member) => member.status(self.protects_output(), self.cancel_reason),
            None if self.cancel_reason != GoalCancelReason::Unspecified => GoalStatus::Cancelled {
                child: None,
                reason: self.cancel_reason,
            },
            None => GoalStatus::Ready,
        }
    }

    fn budget(&self) -> ReplyBudget {
        budget::balance(
            self.options.reply_limit,
            self.members().map(|member| &member.replies),
        )
    }

    fn budgets(&self) -> GoalBudgets {
        let (read, helper_read) = self.reads.balances();
        GoalBudgets {
            reply: self.budget(),
            https_tx: self.https_tx,
            https_rx: self.https_rx,
            model_tokens: self
                .model_tokens
                .map(|tokens| (tokens, self.model_token_limit)),
            cpu: self.cpu.balance(),
            helper_cpu: self.helper_cpu.balance(),
            writable_page_limit: self.writable_page_limit,
            helper_writable_page_limit: self.helper_writable_page_limit,
            read,
            helper_read,
            replacement: ReplacementBudget {
                limit: self.rename_policy.replacement_limit(),
                staged: self
                    .rename
                    .as_ref()
                    .map_or(0, PendingRenames::replacement_bytes),
            },
        }
    }

    fn writable_pages(&self, tasks: &[super::Task]) -> WritablePages {
        let mut pages = WritablePages {
            limit: self.writable_page_limit,
            ..WritablePages::default()
        };
        for task in tasks {
            let Some(member) = task
                .launch
                .as_ref()
                .and_then(|launch| self.live_member(launch.handle))
            else {
                continue;
            };
            let writable = task.address_space.writable_user_pages();
            pages.total += writable;
            pages.helpers += usize::from(member.role.is_helper()) * writable;
        }
        pages
    }

    pub(super) fn admits_writable_pages(
        &self,
        tasks: &[super::Task],
        additional: usize,
        helper: bool,
    ) -> bool {
        let helper_limit = if helper {
            self.helper_writable_page_limit
        } else {
            None
        };
        if self.writable_page_limit.is_none() && helper_limit.is_none() {
            return true;
        }
        let fits = |used, limit: Option<usize>| {
            limit.is_none_or(|limit| {
                limit
                    .checked_sub(additional)
                    .is_some_and(|available| used <= available)
            })
        };
        let pages = self.writable_pages(tasks);
        fits(pages.total, self.writable_page_limit) && fits(pages.helpers, helper_limit)
    }

    fn observation(&self) -> GoalObservation {
        GoalObservation {
            status: self.status(),
            deadline: self.deadline,
            budget: self.budget(),
        }
    }

    fn is_active(&self) -> bool {
        matches!(
            self.status(),
            GoalStatus::Ready | GoalStatus::Running { .. }
        )
    }

    pub(super) fn start(
        &mut self,
        handle: usize,
        child: usize,
        agent: Option<AgentBinding>,
        reply_bytes: Option<usize>,
        request: Option<&Message>,
        fs: &mut RamFs,
    ) -> Option<TaskFs> {
        if self.handle != handle || !self.is_active() || self.checkpoint_child.is_some() {
            return None;
        }
        if agent.is_some()
            && self
                .members()
                .any(|member| matches!(member.role, MemberRole::Agent(_)))
        {
            return None;
        }
        if request.is_some_and(|request| {
            matches!(
                request.kind,
                MessageKind::Request(
                    RequestKind::ReadFile
                        | RequestKind::WasmFile
                        | RequestKind::WasmFileWithArgs
                        | RequestKind::WasmFileMetered
                )
            )
        }) && (self.file_grants[1].is_some()
            || self.file_grants[0]
                .as_ref()
                .is_none_or(|grant| !grant.is_directory()))
        {
            return None;
        }
        let slot = self.free_slot()?;
        let replies = ReplyReservation::new(self.budget().available, reply_bytes)?;
        let child_fs = match (request, &self.file_grants) {
            (Some(request), grants)
                if matches!(
                    request.kind,
                    MessageKind::Request(
                        RequestKind::StageRenamePair | RequestKind::StageGrantedFilePair
                    )
                ) =>
            {
                let [Some(first), Some(second)] = grants else {
                    return None;
                };
                let matches_grants = match request.kind {
                    MessageKind::Request(RequestKind::StageRenamePair) => {
                        first.is_for_rename() && second.is_for_rename()
                    }
                    _ => decode_granted_file_pair(request.bytes(false)).is_some_and(|changes| {
                        [first.exact_file_change(), second.exact_file_change()] == changes.map(Some)
                    }),
                };
                if agent.is_none() || !matches_grants {
                    return None;
                }
                first.open_for_child(fs, true, Some(second))?
            }
            (_, [Some(first), Some(second)]) if first.is_plain_read() && second.is_plain_read() => {
                first.open_for_child(fs, agent.is_some(), Some(second))?
            }
            (_, [Some(file), _]) => file.open_for_child(fs, agent.is_some(), None)?,
            (_, [None, _]) => TaskFs::empty(),
        };
        let role = agent.map_or(MemberRole::Child, MemberRole::Agent);
        self.admit(slot, child, role, replies, fs);
        if let (Some(agent), Some(request)) = (agent, request) {
            let expected =
                self.audit
                    .record_wasm_launch(agent.handle, child, request, self.protects_output());
            self.members[slot]
                .as_mut()
                .expect("admitted child")
                .wasm_pins = expected.unwrap_or_default();
        }
        Some(child_fs)
    }

    fn free_slot(&self) -> Option<usize> {
        self.members[..self.options.child_limit]
            .iter()
            .position(Option::is_none)
    }

    fn admit(
        &mut self,
        slot: usize,
        child: usize,
        role: MemberRole,
        replies: ReplyReservation,
        fs: &mut RamFs,
    ) {
        self.members[slot] = Some(Member {
            handle: child,
            role,
            replies,
            completion: None,
            host_step: HostStep::Ready,
            native_search_source: None,
            wasm_pins: WasmReadPins::default(),
        });
        if slot + 1 == self.options.child_limit {
            // Launch slots are never reused. Issued handles keep their own file references.
            self.release_files(fs);
        }
    }

    fn release_files(&mut self, fs: &mut RamFs) {
        for file in self.file_grants.iter_mut().filter_map(Option::take) {
            file.release(fs);
        }
    }

    fn grant_file(
        &mut self,
        files: &TaskFs,
        fs: &mut RamFs,
        fd: usize,
        mode: FileGrantMode,
    ) -> Result<(), FileGrantDenial> {
        if self.status() != GoalStatus::Ready {
            return Err(FileGrantDenial::GoalNotReady);
        }
        let rename = mode.is_for_rename();
        let deletion = mode.is_for_deletion();
        if (self.protects_output() && (rename || mode.is_for_replacement() || deletion))
            || (deletion && self.required_reviewer.is_none())
        {
            return Err(FileGrantDenial::OutsidePolicy);
        }
        if mode == FileGrantMode::Directory {
            let directory = files
                .directory_for_handle(fd)
                .ok_or(FileGrantDenial::InvalidSource)?;
            if !self.reads.permits_directory(fs, Some(directory)) {
                return Err(FileGrantDenial::OutsidePolicy);
            }
        }
        let slot = match &self.file_grants {
            [None, None] => 0,
            [Some(first), None]
                if self.rename_limit == MAX_GOAL_RENAMES
                    && ((first.is_for_rename() && rename)
                        || (first.exact_file_change().is_some()
                            && mode.exact_file_change().is_some())) =>
            {
                1
            }
            _ => return Err(FileGrantDenial::NoSlot),
        };
        let grant = files.retain_file(
            fs,
            self.handle,
            fd,
            mode,
            FileProtection::for_goal(self.egress),
        )?;
        if self.file_grants[0]
            .as_ref()
            .is_some_and(|first| first.same_file(&grant))
        {
            grant.release(fs);
            return Err(FileGrantDenial::DuplicateSource);
        }
        self.file_grants[slot] = Some(grant);
        Ok(())
    }

    fn grant_read_pair(
        &mut self,
        files: &TaskFs,
        fs: &mut RamFs,
        handles: [usize; 2],
    ) -> Result<(), FileGrantDenial> {
        if self.status() != GoalStatus::Ready {
            return Err(FileGrantDenial::GoalNotReady);
        }
        if self.file_grants.iter().any(Option::is_some) {
            return Err(FileGrantDenial::NoSlot);
        }
        let grants = files.retain_read_pair(
            fs,
            self.handle,
            handles,
            FileProtection::for_goal(self.egress),
            |fs, parent| self.reads.permits_directory(fs, parent),
        )?;
        self.file_grants = grants.map(Some);
        Ok(())
    }

    fn live_member_mut(&mut self, child: usize) -> Option<&mut Member> {
        self.members
            .iter_mut()
            .flatten()
            .find(|member| member.is_live(child))
    }

    pub(super) fn charge_reply(&mut self, child: usize, bytes: usize) -> Result<(), DenialEvent> {
        let Some(member) = self.live_member_mut(child) else {
            return Ok(());
        };
        let remaining_before = member.replies.remaining();
        let charged = member.replies.charge(bytes);
        let record = ReplyRecord {
            child,
            bytes,
            remaining_before,
            sent: charged.is_some(),
        };
        self.audit.replies.record(record);
        charged.ok_or_else(|| DenialEvent {
            goal: self.handle,
            detail: DenialDetail::ByteRequest {
                child,
                requested: bytes,
                reason: DenialReason::ReplyBudget,
            },
        })
    }

    /// Returns true when this completion leaves no live goal members.
    pub(super) fn finish_child(
        &mut self,
        child: usize,
        completion: TaskCompletion,
        fs: &mut RamFs,
    ) -> bool {
        let Some(member) = self.live_member_mut(child) else {
            return false;
        };
        let unused = member.replies.release();
        member.completion = Some(completion);
        if let MemberRole::Helper(binding) = member.role
            && let Some(bytes) = unused
            && let Some(parent) = self.live_member_mut(binding.parent)
        {
            parent.replies.refund(bytes);
        }
        self.audit
            .record_wasm_completion(child, completion.kind_and_value().0);
        if self.members().any(|member| member.completion.is_none()) {
            return false;
        }
        self.release_files(fs);
        true
    }
}

impl Scheduler {
    pub(crate) fn create_goal(
        &mut self,
        request: GoalCreateRequest,
        fs: &mut RamFs,
    ) -> Option<usize> {
        let GoalCreateRequest {
            policy,
            files,
            timeout_ms,
        } = request;
        if self.current != SHELL_TASK_INDEX
            || self.goal.is_some()
            || (policy.egress.protects_output() && policy.durable)
            || !(1..=MAX_CHILDREN).contains(&policy.options.child_limit)
            || policy
                .agent_digest
                .is_some_and(|digest| !self.external_elf_digests.contains(&Some(digest)))
            || files.rename.preserve_files.iter().flatten().count() > policy.rename_limit
        {
            return None;
        }
        match policy.required_reviewer.and_then(Program::external_slot) {
            Some(slot) => {
                let loaded = self.external_elf_digests[slot]?;
                if files
                    .rename
                    .reviewer_digest
                    .is_some_and(|expected| expected != loaded)
                {
                    return None;
                }
            }
            None if files.rename.reviewer_digest.is_some() => return None,
            None => {}
        }
        let durable = if policy.durable {
            let count = policy.rename_limit;
            let format = self.durable_disk.as_ref()?.writable_rename_format(count)?;
            Some(DurableRename { format, count })
        } else {
            None
        };
        let (_, _, _, resource_enabled, model_enabled) = https::peer_settings(policy.https_peer)?;
        if policy.allow_mcp_read && !resource_enabled
            || policy.allow_native_model_plan && !model_enabled
        {
            return None;
        }
        for id in policy.allowed_tools.into_iter().flatten() {
            if id != HOST_TEXT_SEARCH_V1 {
                crate::programs::file_tool(id)?;
            }
        }
        let handle = self.next_handle;
        let next_handle = handle.checked_add(1)?;
        let caller = &self.tasks[self.current].fs;
        let read_directory = match files.read_directory {
            Some(fd) => Some(caller.directory_for_handle(fd)?),
            None => None,
        };
        let deadline = match timeout_ms {
            Some(ms) => GoalDeadline::after_millis(monotonic_nanos(), ms)?,
            None => GoalDeadline::Unlimited,
        };
        let rename_policy = RenamePolicy::capture(caller, fs, files.rename, durable)?;
        let reads = GoalReads::new(policy.read_limits, read_directory);
        self.next_handle = next_handle;
        self.goal = Some(Goal::new(handle, policy, deadline, reads, rename_policy));
        Some(handle)
    }

    pub(super) fn shell_goal(&self, handle: usize) -> Option<&Goal> {
        if self.current != SHELL_TASK_INDEX {
            return None;
        }
        self.goal.as_ref().filter(|goal| goal.handle == handle)
    }

    fn shell_closed_goal_audit(&self, handle: usize) -> Option<&ClosedGoalAudit> {
        if !self.is_shell() {
            return None;
        }
        self.last_closed_audit
            .as_ref()
            .filter(|audit| audit.handle == handle)
    }

    pub(crate) fn goal_status(&self, handle: usize) -> Option<(GoalStatus, GoalDeadline)> {
        let goal = self.shell_goal(handle)?;
        Some((goal.status(), goal.deadline))
    }

    pub(crate) fn goal_egress(&self, handle: usize) -> Option<EgressPolicy> {
        Some(self.shell_goal(handle)?.egress)
    }

    pub(crate) fn goal_https_status(&self, handle: usize) -> Option<(HttpsPeer, u8, usize)> {
        let goal = self.shell_goal(handle)?;
        let (_, _, timeout_ns, _, _) = https::peer_settings(goal.https_peer)?;
        Some((
            goal.https_peer,
            goal.https_grants,
            (timeout_ns / 1_000_000) as usize,
        ))
    }

    pub(crate) fn current_protected_launch(&self) -> Option<usize> {
        let child = self.tasks[self.current].launch.as_ref()?.handle;
        self.protected_member(child).then_some(child)
    }

    pub(crate) fn ramfs_protection(&self) -> FileProtection {
        if self.is_shell() {
            return FileProtection::Secret;
        }
        match (&self.tasks[self.current].launch, &self.goal) {
            (Some(launch), Some(goal)) if goal.live_member(launch.handle).is_some() => {
                FileProtection::for_goal(goal.egress)
            }
            _ => FileProtection::Ordinary,
        }
    }

    pub(super) fn protected_member(&self, handle: usize) -> bool {
        self.goal
            .as_ref()
            .is_some_and(|goal| goal.protects_output() && goal.live_member(handle).is_some())
    }

    pub(crate) fn goal_budgets(
        &self,
        handle: usize,
        scope: GoalBudgetScope,
    ) -> Option<GoalBudgets> {
        match scope {
            GoalBudgetScope::Open => self.shell_goal(handle).map(Goal::budgets),
            GoalBudgetScope::LastClosed => self
                .shell_closed_goal_audit(handle)
                .map(|audit| audit.budgets),
        }
    }

    pub(crate) fn goal_writable_pages(
        &self,
        handle: usize,
        scope: GoalBudgetScope,
    ) -> Option<WritablePages> {
        if scope == GoalBudgetScope::LastClosed {
            let limit = self
                .shell_closed_goal_audit(handle)?
                .budgets
                .writable_page_limit;
            return Some(WritablePages {
                limit,
                ..WritablePages::default()
            });
        }
        Some(self.shell_goal(handle)?.writable_pages(self.tasks))
    }

    /// The tightest CPU allowance that applies to the current launch.
    pub(crate) fn current_cpu_remaining_ns(&self) -> Option<u64> {
        let launch = self.tasks[self.current].launch.as_ref()?;
        let goal = self.goal.as_ref()?;
        let member = goal.live_member(launch.handle)?;
        let goal_remaining = goal.cpu.remaining_ns();
        if member.role.is_helper() {
            goal_remaining
                .into_iter()
                .chain(goal.helper_cpu.remaining_ns())
                .min()
        } else {
            goal_remaining
        }
    }

    /// Returns true when budget exhaustion stops the interrupted task.
    pub(crate) fn charge_goal_cpu_time(&mut self, elapsed_ns: u64, fs: &mut RamFs) -> bool {
        let Some(launch) = &self.tasks[self.current].launch else {
            return false;
        };
        let Some(goal) = &mut self.goal else {
            return false;
        };
        let Some(member) = goal.live_member(launch.handle) else {
            return false;
        };
        let is_helper = member.role.is_helper();
        let goal_exhausted = goal.cpu.charge(elapsed_ns);
        let helpers_exhausted = is_helper && goal.helper_cpu.charge(elapsed_ns);
        if goal_exhausted {
            self.stop_goal_work(fs, GoalCancelReason::CpuBudget)
                .expect("every live goal member has its original task slot");
        } else if helpers_exhausted {
            self.cancel_running_children(
                fs,
                ChildCancelReason::HelperCpuBudget,
                MemberRole::is_helper,
            )
            .expect("every live helper has its original task slot");
            self.wake_goal_monitor();
        } else {
            return false;
        }
        true
    }

    pub(crate) fn grant_goal_file(
        &mut self,
        handle: usize,
        fd: usize,
        mode: FileGrantMode,
        fs: &mut RamFs,
    ) -> Option<()> {
        self.shell_goal(handle)?;
        let goal = self.goal.as_mut()?;
        let action = mode.audit_action();
        let outcome = goal.grant_file(&self.tasks[self.current].fs, fs, fd, mode);
        goal.audit
            .file_grants
            .record(FileGrantDecision { action, outcome }.encode());
        outcome.ok()
    }

    pub(crate) fn grant_goal_read_pair(
        &mut self,
        handle: usize,
        handles: [usize; 2],
        fs: &mut RamFs,
    ) -> Option<()> {
        self.shell_goal(handle)?;
        let goal = self.goal.as_mut()?;
        let outcome = goal.grant_read_pair(&self.tasks[self.current].fs, fs, handles);
        goal.audit.file_grants.record(
            FileGrantDecision {
                action: FileGrantAction::ReadPair,
                outcome,
            }
            .encode(),
        );
        outcome.ok()
    }

    pub(crate) fn revoke_goal_file(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
    ) -> Option<(bool, usize)> {
        let kinds = self
            .shell_goal(handle)?
            .staged_change_counts()
            .discard_flags();
        let discarded = self.revoke_current_goal_files(fs).rename_discarded;
        Some((discarded, if discarded { kinds } else { 0 }))
    }

    fn preview_current_goal_file_revocation(&self) -> GoalFileRevocation {
        let goal = self
            .goal
            .as_ref()
            .expect("preview requires the current goal");
        GoalFileRevocation {
            revoked_descriptors: self
                .tasks
                .iter()
                .map(|task| task.fs.goal_file_descriptor_count(goal.handle))
                .sum(),
            rename_discarded: goal.has_granted_rename(),
        }
    }

    /// The caller has checked the current goal and its own authority to revoke the files.
    fn revoke_current_goal_files(&mut self, fs: &mut RamFs) -> GoalFileRevocation {
        let goal = self
            .goal
            .as_mut()
            .expect("revocation requires the current goal");
        let handle = goal.handle;
        goal.release_files(fs);
        goal.creation_grant = None;
        let rename_discarded = goal.discard_granted_rename(fs);
        // A full goal has released its pins. Issued handles still carry the goal ID.
        let revoked_descriptors = self
            .tasks
            .iter_mut()
            .map(|task| task.fs.revoke_goal_file(fs, handle))
            .sum();
        self.revoke_organizer_https(handle);
        if rename_discarded {
            self.wake_goal_monitor();
        }
        GoalFileRevocation {
            revoked_descriptors,
            rename_discarded,
        }
    }

    fn agent_member(&self, handle: usize) -> Option<(&Goal, &Member, AgentBinding)> {
        if self.current != SHELL_TASK_INDEX {
            return None;
        }
        let goal = self.goal.as_ref()?;
        goal.members().find_map(|member| match member.role {
            MemberRole::Agent(binding) if binding.handle == handle => Some((goal, member, binding)),
            _ => None,
        })
    }

    fn current_agent_member(&self) -> Option<(&Goal, &Member, AgentBinding)> {
        let child = self.tasks[self.current].launch.as_ref()?.handle;
        self.live_agent_member(child)
    }

    pub(crate) fn submit_host_request(&mut self, tool: bool) -> Result<usize, BridgeFailure> {
        let (goal, member, binding) = self
            .current_agent_member()
            .ok_or(BridgeFailure::Unavailable)?;
        let launch = member.handle;
        let host_step = member.host_step;
        let operation = if tool {
            EgressOperation::HostTool
        } else {
            EgressOperation::HostPlan
        };
        if let Some(denial) = goal.egress_denial(operation) {
            self.record_egress_denial(Some(launch), operation, denial);
            return Err(match denial {
                EgressDenial::GuestOnly | EgressDenial::Secret => BridgeFailure::EgressDenied,
                EgressDenial::Offline => BridgeFailure::Offline,
                EgressDenial::Internal => BridgeFailure::InternalEgressDenied,
            });
        }
        let pin = binding
            .definition
            .and_then(DefinitionPin::decode)
            .ok_or(BridgeFailure::Unavailable)?;
        let owned_request = matches!(
            pin.id,
            FIND_GREETING_V8 | ORGANIZE_FILE_V2 | ORGANIZE_FILE_V4
        );
        let host_granted = goal.allowed_tools.contains(&Some(HOST_TEXT_SEARCH_V1));
        let (request, timeout_ns) = match (pin.id, tool) {
            (FIND_GREETING_V5, false) => (HostRequest::MockGreeting, 2_000_000_000),
            (FIND_GREETING_V6, false) => (HostRequest::ModelGreeting, 30_000_000_000),
            (ORGANIZE_FILE_V2, false) if host_step == HostStep::Ready => {
                let task_fs = &self.tasks[self.current].fs;
                let Some((file, GrantKind::File, _)) = task_fs.startup_grant() else {
                    return Err(BridgeFailure::Unavailable);
                };
                task_fs
                    .granted_rename_destination(file, goal.handle)
                    .map_err(|_| BridgeFailure::Unavailable)?;
                (
                    HostRequest::OrganizeFile {
                        goal: goal.handle as u64,
                        launch: launch as u64,
                    },
                    30_000_000_000,
                )
            }
            (FIND_GREETING_V7, _) if host_granted => (
                HostRequest::SearchFixture {
                    goal: goal.handle as u64,
                },
                10_000_000_000,
            ),
            (FIND_GREETING_V7, _) => return Err(BridgeFailure::ToolNotAllowed),
            (FIND_GREETING_V8 | ORGANIZE_FILE_V4, _) => {
                if !host_granted || !goal.allowed_tools.contains(&Some(TEXT_SEARCH_V1.id)) {
                    return Err(BridgeFailure::ToolNotAllowed);
                }
                let (required_step, timeout) = if tool {
                    (HostStep::SearchApproved, 10_000_000_000)
                } else {
                    (HostStep::Ready, 30_000_000_000)
                };
                if host_step != required_step {
                    return Err(BridgeFailure::Unavailable);
                }
                let goal_id = goal.handle as u64;
                let launch_id = launch as u64;
                let request = if pin.id == ORGANIZE_FILE_V4 {
                    if tool && !goal.has_local_search_match(launch, None) {
                        return Err(BridgeFailure::Unavailable);
                    }
                    if goal
                        .organizer_input(&self.tasks[self.current].fs, ORGANIZE_FILE_V4_ACTION)
                        .is_none()
                    {
                        return Err(BridgeFailure::Unavailable);
                    }
                    HostRequest::OrganizeWithMcp {
                        goal: goal_id,
                        launch: launch_id,
                        tool,
                    }
                } else {
                    HostRequest::Combined {
                        goal: goal_id,
                        launch: launch_id,
                        tool,
                    }
                };
                (request, timeout)
            }
            _ => return Err(BridgeFailure::Unavailable),
        };
        let limit = monotonic_nanos().saturating_add(timeout_ns);
        let deadline = match goal.deadline {
            GoalDeadline::Unlimited => limit,
            GoalDeadline::At(at) => limit.min(at),
            GoalDeadline::Expired => return Err(BridgeFailure::TimedOut),
        };
        // A request with explicit owner fields gets its own ID for the broker journal.
        let (request_id, next_handle) = if owned_request {
            (
                self.next_handle,
                self.next_handle
                    .checked_add(1)
                    .ok_or(BridgeFailure::Unavailable)?,
            )
        } else {
            (launch, self.next_handle)
        };
        self.host_bridge
            .as_mut()
            .ok_or(BridgeFailure::Unavailable)?
            .submit(LaunchParent::Agent(launch), request_id, request, deadline)?;
        self.next_handle = next_handle;
        if owned_request {
            *self.host_step_mut(launch) = if tool {
                HostStep::ToolSubmitted
            } else {
                HostStep::AwaitingDecision
            };
        }
        Ok(request_id)
    }

    pub(crate) fn poll_host_reply(
        &mut self,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Result<usize, BridgeFailure> {
        let (_, member, _) = self
            .current_agent_member()
            .ok_or(BridgeFailure::Unavailable)?;
        let launch = member.handle;
        let step = member.host_step;
        let mut next_step = None;
        let length = self
            .host_bridge
            .as_mut()
            .ok_or(BridgeFailure::Unavailable)?
            .poll(LaunchParent::Agent(launch), |id, bytes| {
                let copied = copy(bytes);
                if copied {
                    next_step = match step {
                        HostStep::AwaitingDecision
                            if plan_action(bytes, id) == Some(SEARCH_GREETING) =>
                        {
                            Some(HostStep::SearchApproved)
                        }
                        HostStep::ToolSubmitted
                            if tool_text(bytes, id).is_ok_and(|text| !text.is_empty()) =>
                        {
                            Some(HostStep::ToolConfirmed)
                        }
                        _ => None,
                    };
                }
                copied
            })?;
        if let Some(next_step) = next_step {
            *self.host_step_mut(launch) = next_step;
        }
        Ok(length)
    }

    fn host_step_mut(&mut self, launch: usize) -> &mut HostStep {
        &mut self
            .goal
            .as_mut()
            .and_then(|goal| goal.live_member_mut(launch))
            .expect("a host exchange belongs to a live goal member")
            .host_step
    }

    /// The boot-unique child handle identifies both the original goal and its agent.
    fn live_agent_member(&self, child: usize) -> Option<(&Goal, &Member, AgentBinding)> {
        let goal = self.goal.as_ref()?;
        let member = goal.live_member(child)?;
        let MemberRole::Agent(binding) = member.role else {
            return None;
        };
        Some((goal, member, binding))
    }

    pub(crate) fn agent_status(
        &self,
        handle: usize,
    ) -> Option<(AgentStatus, Option<&'static EncodedDefinitionPin>)> {
        let (goal, member, binding) = self.agent_member(handle)?;
        let suspended = member.completion.is_none()
            && self.tasks[self.launch_index(member.handle)?].state == TaskState::Suspended;
        Some((
            AgentStatus {
                goal: goal.handle,
                status: member.status(goal.protects_output(), GoalCancelReason::Unspecified),
                suspended,
            },
            binding.definition,
        ))
    }

    pub(crate) fn control_agent(
        &mut self,
        fs: &mut RamFs,
        handle: usize,
        suspended: bool,
    ) -> Result<Poll<AgentControlOutcome>, CheckpointResumeError> {
        use CheckpointResumeError::Unavailable;

        if !suspended {
            if self.has_pending_checkpoint_resume() {
                return self.collect_checkpoint_resume(fs, handle);
            }
            if handle == CURRENT_AGENT {
                return self
                    .begin_recovered_checkpoint_resume(fs)
                    .map(|()| Poll::Pending);
            }
        }
        let (_, member, _) = self.agent_member(handle).ok_or(Unavailable)?;
        if member.completion.is_some() {
            return Ok(Poll::Ready(AgentControlOutcome::Control(
                ControlResult::AlreadyFinished,
            )));
        }
        let child = member.handle;
        let index = self.launch_index(child).ok_or(Unavailable)?;
        let state = self.tasks[index].state;
        if state == TaskState::SavingCheckpoint {
            return Ok(Poll::Pending);
        }
        if state != TaskState::Suspended && !state.can_finish(child) {
            return Err(Unavailable);
        }
        if suspended {
            self.tasks[index].state = TaskState::Suspended;
        } else if state == TaskState::Suspended {
            if self.has_live_checkpoint(child) {
                return self
                    .begin_live_checkpoint_resume(index)
                    .map(|()| Poll::Pending);
            }
            self.resume_suspended_child(index, child);
        }
        Ok(Poll::Ready(AgentControlOutcome::Control(
            ControlResult::Applied,
        )))
    }

    pub(super) fn agent_resume_grant(&self, agent: usize) -> Option<LaunchGrant> {
        let (_, member, _) = self.agent_member(agent)?;
        let child = member.handle;
        let index = self.launch_index(child)?;
        (member.completion.is_none()
            && self.tasks[index].state == TaskState::Suspended
            && !self.has_live_checkpoint(child))
        .then_some(LaunchGrant::ResumeAgent(child))
    }

    pub(crate) fn resume_granted_agent(&mut self) -> Option<()> {
        let supervisor = self.tasks[self.current].launch.as_ref()?;
        let LaunchGrant::ResumeAgent(child) = supervisor.grant? else {
            return None;
        };
        let (goal, _, binding) = self.live_agent_member(child)?;
        let index = self.launch_index(child)?;
        if self.tasks[index].state != TaskState::Suspended || self.has_live_checkpoint(child) {
            return None;
        }
        let receipt = ResumeReceipt {
            supervisor: supervisor.handle,
            goal: goal.handle,
            agent: binding.handle,
            child,
        }
        .encode();
        let bytes = receipt.as_flattened();
        // Queue the receipt before changing state so a full mailbox permits a retry.
        // Both operations finish in this trap before the parent or agent can run.
        self.send_reply(Some(ReplyKind::AgentResumed), bytes.len(), |reply| {
            reply.copy_from_slice(bytes);
            true
        })?;
        self.resume_suspended_child(index, child);
        Some(())
    }

    fn resume_suspended_child(&mut self, index: usize, child: usize) {
        // A suspended blocking syscall retries at its saved PC after resume.
        self.tasks[index].state = TaskState::Runnable;
        // A later suspension of the same live child must require a fresh grant.
        for launch in self
            .tasks
            .iter_mut()
            .filter_map(|task| task.launch.as_mut())
        {
            if launch.grant == Some(LaunchGrant::ResumeAgent(child)) {
                launch.grant = None;
            }
        }
    }

    pub(crate) fn close_goal(&mut self, handle: usize, fs: &mut RamFs) -> Option<CloseResult> {
        if matches!(
            self.shell_goal(handle)?.status(),
            GoalStatus::Running { .. }
        ) {
            return Some(CloseResult::Busy);
        }
        self.drop_goal(fs, true);
        Some(CloseResult::Closed)
    }

    pub(crate) fn cancel_goal(
        &mut self,
        handle: usize,
        fs: &mut RamFs,
    ) -> Result<Poll<CancelOutcome>, CheckpointCancelError> {
        use CheckpointCancelError::Unavailable;

        if let Some(child) = self.shell_goal(handle).ok_or(Unavailable)?.checkpoint_child {
            if self
                .launch_index(child)
                .is_some_and(|slot| self.tasks[slot].state == TaskState::SavingCheckpoint)
            {
                return Ok(Poll::Pending);
            }
            if self.has_live_checkpoint(child) && self.cancel_checkpoint()?.is_pending() {
                return Ok(Poll::Pending);
            }
        }
        self.stop_goal_work(fs, GoalCancelReason::Requested)
            .map(Poll::Ready)
            .ok_or(Unavailable)
    }

    pub(crate) fn goal_deadline_ns(&self) -> Option<u64> {
        // A commit admitted before expiry holds its batch until storage settles.
        if self.durable_commit.is_some() {
            return None;
        }
        match self.goal.as_ref()?.deadline {
            GoalDeadline::At(at) => Some(at),
            GoalDeadline::Unlimited | GoalDeadline::Expired => None,
        }
    }

    pub(super) fn child_has_goal_deadline(&self, child: usize) -> bool {
        self.goal.as_ref().is_some_and(|goal| {
            matches!(goal.deadline, GoalDeadline::At(_)) && goal.live_member(child).is_some()
        })
    }

    /// Check on trap entry, before admitting a syscall or scheduling more user work.
    /// Returns true when the interrupted task was itself stopped by the deadline.
    pub(crate) fn expire_goal_if_due(&mut self, fs: &mut RamFs) -> bool {
        let Some(at) = self.goal_deadline_ns() else {
            return false;
        };
        if monotonic_nanos() < at {
            return false;
        }
        self.goal
            .as_mut()
            .expect("deadline belongs to a goal")
            .deadline = GoalDeadline::Expired;
        self.stop_goal_work(fs, GoalCancelReason::Deadline)
            .expect("every live goal member has its original task slot");
        self.tasks[self.current].state == TaskState::Stopped
    }

    fn stop_goal_work(
        &mut self,
        fs: &mut RamFs,
        reason: GoalCancelReason,
    ) -> Option<CancelOutcome> {
        let status = self.goal.as_ref()?.status();
        let execution = match status {
            GoalStatus::Ready | GoalStatus::Cancelled { .. } => CancelResult::Cancelled,
            GoalStatus::Running { .. } => {
                let child_reason = match reason {
                    GoalCancelReason::Unspecified => ChildCancelReason::Unspecified,
                    GoalCancelReason::Requested => ChildCancelReason::Requested,
                    GoalCancelReason::Deadline => ChildCancelReason::Deadline,
                    GoalCancelReason::CpuBudget => ChildCancelReason::CpuBudget,
                };
                self.cancel_running_children(fs, child_reason, |_| true)?;
                CancelResult::Cancelled
            }
            GoalStatus::Completed { .. } | GoalStatus::Failed { .. } => {
                CancelResult::AlreadyFinished
            }
        };
        let goal = self.goal.as_mut()?;
        // Latch the cause of the terminal transition before waking the finish monitor.
        goal.mcp_token = None;
        if matches!(status, GoalStatus::Ready | GoalStatus::Running { .. }) {
            goal.cancel_reason = reason;
        }
        let outcome = if reason == GoalCancelReason::Deadline {
            PublicationOutcome::DiscardedByExpiry
        } else {
            PublicationOutcome::DiscardedByCancel
        };
        // Stopping the members closed their descriptors. A ready goal can still hold its pins.
        goal.release_files(fs);
        let counts = goal.staged_change_counts();
        let discarded = goal.release_transaction(fs, Some(outcome));
        self.revoke_denial_watch(fs);
        self.wake_goal_monitor();
        Some(CancelOutcome {
            execution,
            rename_discarded: discarded == DiscardResult::Discarded,
            replacement_discarded: counts.replacements != 0,
            creation_discarded: counts.creations != 0,
            deletion_discarded: counts.deletions != 0,
        })
    }

    pub(super) fn release_shell_goal(&mut self, fs: &mut RamFs) {
        if self.tasks[GOAL_MONITOR_TASK_INDEX].state != TaskState::Stopped {
            self.stop_task(GOAL_MONITOR_TASK_INDEX, fs, TaskCompletion::CANCELLED);
        }
        self.denial_watch = None;
        let _ = self.cancel_running_children(fs, ChildCancelReason::Unspecified, |_| true);
        self.drop_goal(fs, false);
        self.last_closed_audit = None;
    }

    fn drop_goal(&mut self, fs: &mut RamFs, retain_audit: bool) {
        let Some(goal) = &mut self.goal else {
            return;
        };
        let handle = goal.handle;
        goal.release_files(fs);
        goal.release_transaction(fs, retain_audit.then_some(PublicationOutcome::Discarded));
        self.revoke_denial_watch(fs);
        self.wake_goal_monitor();
        if retain_audit {
            let goal = self
                .goal
                .as_mut()
                .expect("a closing goal remains present after cleanup");
            self.last_closed_audit = Some(ClosedGoalAudit {
                handle,
                protected_output: goal.protects_output(),
                budgets: goal.budgets(),
                reads: core::mem::take(&mut goal.reads.history),
                audit: core::mem::take(&mut goal.audit),
            });
        }
        self.goal = None;
        if self.tasks[GOAL_MONITOR_TASK_INDEX].state == TaskState::WaitingForGoal(handle) {
            self.stop_task(GOAL_MONITOR_TASK_INDEX, fs, TaskCompletion::CANCELLED);
        }
    }

    pub(super) fn cancel_delegated_helpers(&mut self, parent: usize, fs: &mut RamFs) {
        let _ = self.cancel_running_children(
            fs,
            ChildCancelReason::Unspecified,
            |role| matches!(role, MemberRole::Helper(binding) if binding.parent == parent),
        );
    }

    fn cancel_running_children(
        &mut self,
        fs: &mut RamFs,
        reason: ChildCancelReason,
        include: impl Fn(MemberRole) -> bool,
    ) -> Option<()> {
        let goal = self.goal.as_ref()?;
        let mut targets = [None; MAX_CHILDREN];
        // Resolve the original launch handles before stopping any of the selected members.
        let live = goal
            .members()
            .filter(|member| member.completion.is_none() && include(member.role));
        for (target, member) in targets.iter_mut().zip(live) {
            let index = self.launch_index(member.handle)?;
            if self.tasks[index].state == TaskState::Stopped {
                return None;
            }
            *target = Some(index);
        }
        for index in targets.into_iter().flatten() {
            self.stop_task(index, fs, TaskCompletion::Cancelled(reason));
        }
        Some(())
    }
}
