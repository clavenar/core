use clv_abi::agent::CURRENT_AGENT;
use clv_abi::audit::{
    DelegationDenial, DelegationRecord, DelegationRecordWithCaller, DelegationRecordWithTool,
    DelegationRequest, RequestedTool, UNRESOLVED_TOOL_PROGRAM,
};
use clv_abi::tool::{TEXT_SEARCH_V1, ToolId};
use clv_abi::{LaunchParent, Program, RequestKind};

use super::{DelegationTarget, Goal, HelperBinding, MemberRole};
use crate::fs::ramfs::{RamFs, TaskFs};
use crate::ipc::{Message, MessageKind};
use crate::scheduler::{LaunchPipes, PreparedLaunch, Scheduler, Task, TaskState};

impl Scheduler {
    pub(crate) fn delegate(
        &mut self,
        fs: &mut RamFs,
        agent_handle: usize,
        target: DelegationTarget,
        reply_bytes: usize,
        argument: Result<Option<Message>, DelegationDenial>,
    ) -> Option<usize> {
        let (goal, agent, owner, agent_handle) = if agent_handle == CURRENT_AGENT {
            let (goal, member, binding) = self.current_agent_member()?;
            (
                goal,
                member,
                LaunchParent::Agent(member.handle),
                binding.handle,
            )
        } else {
            let (goal, member, _) = self.agent_member(agent_handle)?;
            (goal, member, LaunchParent::Shell, agent_handle)
        };
        let (request, tool) = target.resolve(agent_handle, reply_bytes);
        let parent = agent.handle;
        let launch = if agent.completion.is_some() {
            Err(DelegationDenial::AgentFinished)
        } else {
            goal.helper_program(request.program, tool.as_ref().map(|requested| requested.id))
                .and_then(|program| self.prepare_launch(program, None, owner, None))
        };
        let goal = self.goal.as_mut()?;
        let admission = launch.and_then(|launch| {
            let argument = argument?;
            let with_pipes = argument.as_ref().is_some_and(|message| {
                matches!(
                    message.kind,
                    MessageKind::Request(RequestKind::FileToolStdio | RequestKind::FileToolMcp)
                )
            });
            if with_pipes && goal.protects_output() && owner == LaunchParent::Shell {
                return Err(DelegationDenial::GuestOnlyStream);
            }
            let mcp_tool = tool.as_ref().and_then(|tool| {
                argument
                    .as_ref()
                    .is_some_and(|message| {
                        message.kind == MessageKind::Request(RequestKind::FileToolMcp)
                    })
                    .then_some(tool.id)
            });
            let binding = HelperBinding {
                parent,
                mcp_tool,
                issued_by_agent: owner == LaunchParent::Agent(parent),
                search_source: None,
            };
            let child_fs = goal.admit_helper(
                fs,
                self.tasks,
                binding,
                &launch,
                request,
                argument.as_ref().map(|message| message.bytes(false)),
            )?;
            Ok((launch, child_fs, argument, with_pipes))
        });
        let outcome = match &admission {
            Ok((launch, ..)) => Ok(launch.handle),
            Err(reason) => Err(*reason),
        };
        goal.audit.delegations.record(
            DelegationRecordWithTool {
                delegation: DelegationRecordWithCaller {
                    decision: DelegationRecord { request, outcome },
                    caller: owner,
                },
                tool,
            }
            .encode(),
        );
        let (launch, child_fs, argument, with_pipes) = admission.ok()?;
        let pipes = if with_pipes {
            LaunchPipes::stdio()
        } else {
            LaunchPipes::default()
        };
        Some(self.install_child(launch, child_fs, argument, pipes, TaskState::Runnable))
    }
}

impl DelegationTarget {
    fn resolve(
        self,
        agent: usize,
        reply_bytes: usize,
    ) -> (DelegationRequest, Option<RequestedTool<'static>>) {
        let (program, with_file, tool) = match self {
            Self::Program {
                selector,
                with_file,
            } => (selector, with_file, None),
            Self::FileTool(id) => {
                let binding = crate::programs::file_tool(id);
                let tool = RequestedTool {
                    id,
                    image_sha256: binding.map(|(_, hash)| hash),
                };
                let selector =
                    binding.map_or(UNRESOLVED_TOOL_PROGRAM, |(program, _)| program as usize);
                (selector, true, Some(tool))
            }
        };
        (
            DelegationRequest {
                agent,
                program,
                reply_bytes,
                with_file,
            },
            tool,
        )
    }
}

impl Goal {
    pub(super) fn helper_program(
        &self,
        selector: usize,
        requested_tool: Option<ToolId>,
    ) -> Result<Program, DelegationDenial> {
        let program = Program::from_raw(selector).ok_or(DelegationDenial::UnknownProgram)?;
        if self.allowed_tools[0].is_some()
            && (requested_tool.is_none() || !self.allowed_tools.contains(&requested_tool))
        {
            return Err(DelegationDenial::ToolNotAllowed);
        }
        if self
            .options
            .allowed_helper
            .is_some_and(|allowed| allowed != program)
        {
            return Err(DelegationDenial::HelperNotAllowed);
        }
        Ok(program)
    }

    fn admit_helper(
        &mut self,
        fs: &mut RamFs,
        tasks: &[Task],
        mut binding: HelperBinding,
        launch: &PreparedLaunch,
        request: DelegationRequest,
        argument: Option<&[u8]>,
    ) -> Result<TaskFs, DelegationDenial> {
        let parent = binding.parent;
        if self.helper_cpu.remaining_ns() == Some(0) {
            return Err(DelegationDenial::HelperCpuBudget);
        }
        let slot = self.free_slot().ok_or(DelegationDenial::GoalFull)?;
        let requested = tasks[launch.slot].address_space.writable_user_pages();
        if !self.admits_writable_pages(tasks, requested, true) {
            return Err(DelegationDenial::WritablePageBudget);
        }
        let agent = self
            .members
            .iter_mut()
            .flatten()
            .find(|member| member.is_live(parent))
            .ok_or(DelegationDenial::AgentFinished)?;
        let (retained, delegated) = agent
            .replies
            .split(request.reply_bytes)
            .ok_or(DelegationDenial::InsufficientReplyBytes)?;
        let child_fs = if request.with_file {
            let task = tasks
                .iter()
                .find(|task| task.has_launch(parent))
                .ok_or(DelegationDenial::AgentFinished)?;
            let grant = self.file_grants[0]
                .as_ref()
                .ok_or(DelegationDenial::NoDelegableFile)?;
            if binding.issued_by_agent && binding.mcp_tool == Some(TEXT_SEARCH_V1.id) {
                binding.search_source = grant.rename_source_version(fs);
            }
            grant.delegate(fs, &task.fs, launch.program, argument)?
        } else {
            TaskFs::empty()
        };
        agent.replies = retained;
        self.admit(
            slot,
            launch.handle,
            MemberRole::Helper(binding),
            delegated,
            fs,
        );
        Ok(child_fs)
    }
}
