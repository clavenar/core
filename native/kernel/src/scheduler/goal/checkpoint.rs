mod host;
mod native;

use clv_abi::agent::{
    AgentLaunch, AgentLaunchError, CURRENT_AGENT, CheckpointReply, CheckpointResumeError,
    CheckpointState, CheckpointStatus, ControlResult, DefinitionPin, EncodedDefinitionPin,
    FIND_GREETING_V2, NativeCheckpointStatus, SHA256_BYTES,
};
use clv_abi::audit::EgressOperation;
use clv_abi::bridge::{CheckpointId, SearchReceipt};
use clv_abi::goal::{
    CheckpointCancelError, CreateOptions, CreatePolicy, EgressPolicy, GoalDeadline, GoalStatus,
    ReadLimits, RenameOptions,
};
use clv_abi::model::ModelUsage;
use clv_abi::net::{HttpsRequest, HttpsStatus};
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{LaunchParent, Program, ReplyKind, RequestKind, TaskCompletion};
use core::task::Poll;

use super::{CpuUsage, Goal, GoalReads, MemberRole, ReplyReservation};
use crate::console::write_hex;
use crate::drivers::uart;
use crate::drivers::virtio::block::{
    JournalDevice, JournalDisk, JournalLoadError, JournalRecord, JournalSaveError,
};
use crate::fs::ramfs::{HELLO_FILE_CONTENTS, RamFs, RenamePolicy, TaskFs};
use crate::ipc::{Message, MessageKind};
use crate::scheduler::definition::{AgentBinding, FIND_GREETING_V2_PIN, FIND_GREETING_V7_PIN};
use crate::scheduler::{
    AgentControlOutcome, AgentRunOptions, LaunchPipes, PreparedLaunch, SHELL_TASK_INDEX, Scheduler,
    TaskState, task_index,
};

use self::host::HostCheckpoint;
pub(super) use self::native::NativeReceipt;
use self::native::{NativeCheckpoint, NativeOutcome};

const PAUSED: u8 = 1;
const CONSUMED: u8 = 2;
const COMPLETED: u8 = 3;
const CANCELLED: u8 = 4;
// Local checkpoint tags carry the egress policy in their high bits.
const GUEST_ONLY: u8 = 1 << 7;
const GUEST_ONLY_PAUSED: u8 = PAUSED | GUEST_ONLY;
const GUEST_ONLY_COMPLETED: u8 = COMPLETED | GUEST_ONLY;
const OFFLINE: u8 = 1 << 6;
const OFFLINE_PAUSED: u8 = PAUSED | OFFLINE;
const OFFLINE_COMPLETED: u8 = COMPLETED | OFFLINE;
const CONFIDENTIAL: u8 = 1 << 5;
const CONFIDENTIAL_PAUSED: u8 = PAUSED | CONFIDENTIAL;
const CONFIDENTIAL_COMPLETED: u8 = COMPLETED | CONFIDENTIAL;
const INTERNAL: u8 = 0xa0;
const INTERNAL_PAUSED: u8 = PAUSED | INTERNAL;
const INTERNAL_COMPLETED: u8 = COMPLETED | INTERNAL;
const LEGACY_INTERNAL: u8 = 1 << 4;
const LEGACY_INTERNAL_PAUSED: u8 = PAUSED | LEGACY_INTERNAL;
const LEGACY_INTERNAL_COMPLETED: u8 = COMPLETED | LEGACY_INTERNAL;
const PIN_BYTES: usize = size_of::<EncodedDefinitionPin>();
const BUDGET_BYTES: usize = 5 * size_of::<u64>();
const REPLY_BYTES: usize = HELLO_FILE_CONTENTS.len();
const PLAN_REPLY_BUDGET: usize = 2 * REPLY_BYTES;
const CPU_BUDGET_BYTES: usize = 4 * size_of::<u64>();
const BUDGET_SUFFIX_BYTES: usize = CPU_BUDGET_BYTES + size_of::<u64>();
const PAGE_LIMIT_BYTES: usize = size_of::<u64>();
const CAPPED_BUDGET_SUFFIX_BYTES: usize = BUDGET_SUFFIX_BYTES + PAGE_LIMIT_BYTES;
const HELPER_CAPPED_BUDGET_SUFFIX_BYTES: usize = CAPPED_BUDGET_SUFFIX_BYTES + PAGE_LIMIT_BYTES;
const RESULT_RECORD_BYTES: usize = 1 + PIN_BYTES + BUDGET_BYTES + REPLY_BYTES + BUDGET_SUFFIX_BYTES;
const EXECUTABLE_BYTES: usize = 1 + SHA256_BYTES;
const MAX_RESULT_RECORD_BYTES: usize =
    RESULT_RECORD_BYTES + 2 * PAGE_LIMIT_BYTES + EXECUTABLE_BYTES;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CheckpointCpu {
    goal: CpuUsage,
    helpers: CpuUsage,
}

impl CheckpointCpu {
    fn encode(self) -> [[u8; 8]; 4] {
        let [goal_limit, goal_used] = self.goal.checkpoint_words();
        let [helper_limit, helper_used] = self.helpers.checkpoint_words();
        [goal_limit, goal_used, helper_limit, helper_used].map(u64::to_le_bytes)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        let ([goal_limit, goal_used, helper_limit, helper_used], []) = bytes.as_chunks::<8>()
        else {
            return None;
        };
        let goal_used = u64::from_le_bytes(*goal_used);
        let helper_used = u64::from_le_bytes(*helper_used);
        if helper_used > goal_used {
            return None;
        }
        Some(Self {
            goal: CpuUsage::from_checkpoint(u64::from_le_bytes(*goal_limit), goal_used)?,
            helpers: CpuUsage::from_checkpoint(u64::from_le_bytes(*helper_limit), helper_used)?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CheckpointExecutable {
    program: Program,
    digest: [u8; SHA256_BYTES],
}

impl CheckpointExecutable {
    fn encode(self) -> [u8; EXECUTABLE_BYTES] {
        let mut bytes = [0; EXECUTABLE_BYTES];
        bytes[0] = self.program as u8;
        bytes[1..].copy_from_slice(&self.digest);
        bytes
    }

    fn decode(bytes: &[u8; EXECUTABLE_BYTES]) -> Option<Self> {
        let (&program, digest) = bytes.split_first()?;
        let program = Program::from_raw(program as usize)
            .filter(|program| program.external_slot().is_some())?;
        Some(Self {
            program,
            digest: digest.try_into().ok()?,
        })
    }

    fn boot_image_matches(self, scheduler: &Scheduler) -> bool {
        self.program
            .external_slot()
            .is_some_and(|slot| scheduler.external_elf_digests[slot] == Some(self.digest))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GreetingCheckpoint {
    definition: EncodedDefinitionPin,
    executable: Option<CheckpointExecutable>,
    egress: EgressPolicy,
    read_limit: usize,
    read_spent: usize,
    helper_read_limit: Option<usize>,
    reply_limit: usize,
    reply_spent: usize,
    reply_reserved: usize,
    reply: [u8; REPLY_BYTES],
    cpu: CheckpointCpu,
    writable_page_limit: Option<usize>,
    helper_writable_page_limit: Option<usize>,
}

impl GreetingCheckpoint {
    fn capture(
        goal: &Goal,
        binding: AgentBinding,
        message: &Message,
        executable: Option<CheckpointExecutable>,
    ) -> Option<Self> {
        if message.kind != MessageKind::Reply(ReplyKind::Matches) {
            return None;
        }
        let (reads, helper_reads) = goal.reads.balances();
        // The local checkpoint stores one read count for the pinned helper search.
        if reads.spent != helper_reads.spent {
            return None;
        }
        let budget = goal.budget();
        let checkpoint = Self {
            definition: *binding.definition?,
            executable,
            egress: goal.egress,
            read_limit: reads.limit?,
            read_spent: reads.spent,
            helper_read_limit: helper_reads.limit,
            reply_limit: goal.options.reply_limit?,
            reply_spent: budget.spent,
            reply_reserved: budget.reserved?,
            reply: message.bytes(false).try_into().ok()?,
            cpu: CheckpointCpu {
                goal: goal.cpu,
                helpers: goal.helper_cpu,
            },
            writable_page_limit: goal.writable_page_limit,
            helper_writable_page_limit: goal.helper_writable_page_limit,
        };
        (checkpoint.valid() && checkpoint.valid_paused()).then_some(checkpoint)
    }

    fn valid(&self) -> bool {
        self.egress != EgressPolicy::Secret
            && DefinitionPin::decode(&self.definition).is_some_and(|pin| pin.id == FIND_GREETING_V2)
            && self.reply == HELLO_FILE_CONTENTS
            && self.read_spent == REPLY_BYTES
            && self.read_spent <= self.read_limit
            && self
                .helper_read_limit
                .is_none_or(|limit| self.read_spent <= limit)
            && self.writable_page_limit.is_none_or(|limit| limit > 0)
            && self
                .helper_writable_page_limit
                .is_none_or(|limit| limit > 0)
            && self
                .reply_spent
                .checked_add(self.reply_reserved)
                .is_some_and(|charged| charged <= self.reply_limit)
    }

    fn valid_paused(&self) -> bool {
        self.reply_spent == REPLY_BYTES && self.reply_reserved >= REPLY_BYTES
    }

    fn completed(self) -> Self {
        // The paused record reserves the bytes for forwarding this reply.
        Self {
            reply_spent: self.reply_spent + self.reply.len(),
            reply_reserved: 0,
            ..self
        }
    }

    fn encode(self, tag: u8) -> Option<([u8; MAX_RESULT_RECORD_BYTES], usize)> {
        let mut encoded = [0; MAX_RESULT_RECORD_BYTES];
        let bytes = &mut encoded[..RESULT_RECORD_BYTES];
        bytes[0] = tag
            | match self.egress {
                EgressPolicy::Scoped => 0,
                EgressPolicy::GuestOnly => GUEST_ONLY,
                EgressPolicy::Offline => OFFLINE,
                EgressPolicy::Confidential => CONFIDENTIAL,
                EgressPolicy::Internal => INTERNAL,
                EgressPolicy::Secret => return None,
            };
        bytes[1..1 + PIN_BYTES].copy_from_slice(&self.definition);
        let (budget, rest) = bytes[1 + PIN_BYTES..].split_at_mut(BUDGET_BYTES);
        let (fields, _) = budget.as_chunks_mut::<8>();
        for (field, value) in fields.iter_mut().zip([
            self.read_limit,
            self.read_spent,
            self.reply_limit,
            self.reply_spent,
            self.reply_reserved,
        ]) {
            field.copy_from_slice(&(value as u64).to_le_bytes());
        }
        let (reply, suffix) = rest.split_at_mut(REPLY_BYTES);
        reply.copy_from_slice(&self.reply);
        let (cpu, helper_read_limit) = suffix.split_at_mut(CPU_BUDGET_BYTES);
        cpu.copy_from_slice(self.cpu.encode().as_flattened());
        helper_read_limit
            .copy_from_slice(&(self.helper_read_limit.unwrap_or(0) as u64).to_le_bytes());
        let mut length = RESULT_RECORD_BYTES;
        if self.writable_page_limit.is_some() || self.helper_writable_page_limit.is_some() {
            let limit = self.writable_page_limit.unwrap_or(0);
            encoded[length..length + PAGE_LIMIT_BYTES]
                .copy_from_slice(&(limit as u64).to_le_bytes());
            length += PAGE_LIMIT_BYTES;
        }
        if let Some(limit) = self.helper_writable_page_limit {
            encoded[length..length + PAGE_LIMIT_BYTES]
                .copy_from_slice(&(limit as u64).to_le_bytes());
            length += PAGE_LIMIT_BYTES;
        }
        if let Some(saved) = self.executable {
            encoded[length..length + EXECUTABLE_BYTES].copy_from_slice(&saved.encode());
            length += EXECUTABLE_BYTES;
        }
        Some((encoded, length))
    }

    fn decode(bytes: &[u8], tag: u8) -> Option<Self> {
        let egress = match tag & (GUEST_ONLY | OFFLINE | CONFIDENTIAL) {
            0 => EgressPolicy::Scoped,
            GUEST_ONLY => EgressPolicy::GuestOnly,
            OFFLINE => EgressPolicy::Offline,
            CONFIDENTIAL => EgressPolicy::Confidential,
            INTERNAL => EgressPolicy::Internal,
            _ => return None,
        };
        let (definition, rest) = bytes.split_first_chunk::<PIN_BYTES>()?;
        let (budget, rest) = rest.split_at_checked(BUDGET_BYTES)?;
        let (reply, suffix) = rest.split_first_chunk::<REPLY_BYTES>()?;
        let (suffix, executable) = if matches!(
            suffix.len().checked_sub(EXECUTABLE_BYTES),
            Some(
                BUDGET_SUFFIX_BYTES
                    | CAPPED_BUDGET_SUFFIX_BYTES
                    | HELPER_CAPPED_BUDGET_SUFFIX_BYTES
            )
        ) {
            let (suffix, executable) = suffix.split_last_chunk::<EXECUTABLE_BYTES>()?;
            (suffix, Some(CheckpointExecutable::decode(executable)?))
        } else {
            (suffix, None)
        };
        let (
            [
                read_limit,
                read_spent,
                reply_limit,
                reply_spent,
                reply_reserved,
            ],
            [],
        ) = budget.as_chunks::<8>()
        else {
            return None;
        };
        let count = |bytes: &[u8; 8]| usize::try_from(u64::from_le_bytes(*bytes)).ok();
        let (suffix, helper_writable_page_limit) =
            if suffix.len() == HELPER_CAPPED_BUDGET_SUFFIX_BYTES {
                let (suffix, limit) = suffix.split_last_chunk::<PAGE_LIMIT_BYTES>()?;
                (suffix, Some(count(limit)?))
            } else {
                (suffix, None)
            };
        let (suffix, writable_page_limit) = if suffix.len() == CAPPED_BUDGET_SUFFIX_BYTES {
            let (suffix, limit) = suffix.split_last_chunk::<PAGE_LIMIT_BYTES>()?;
            let limit = count(limit)?;
            // Only the two-ceiling layout permits an unlimited whole goal.
            let unlimited = limit == 0 && helper_writable_page_limit.is_some();
            (suffix, (!unlimited).then_some(limit))
        } else {
            (suffix, None)
        };
        let (cpu, helper_read_limit) = match suffix.len() {
            0 | CPU_BUDGET_BYTES => (suffix, None),
            BUDGET_SUFFIX_BYTES => {
                let (cpu, limit) = suffix.split_last_chunk::<8>()?;
                let limit = count(limit)?;
                (cpu, (limit != 0).then_some(limit))
            }
            _ => return None,
        };
        let checkpoint = Self {
            definition: *definition,
            executable,
            egress,
            read_limit: count(read_limit)?,
            read_spent: count(read_spent)?,
            helper_read_limit,
            reply_limit: count(reply_limit)?,
            reply_spent: count(reply_spent)?,
            reply_reserved: count(reply_reserved)?,
            reply: *reply,
            cpu: CheckpointCpu::decode(cpu)?,
            writable_page_limit,
            helper_writable_page_limit,
        };
        checkpoint.valid().then_some(checkpoint)
    }

    fn definition_is_current(&self) -> bool {
        &self.definition == FIND_GREETING_V2_PIN
    }
}

enum CheckpointRecord {
    Paused(GreetingCheckpoint),
    Completed(GreetingCheckpoint),
    Host(HostCheckpoint, Option<SearchReceipt>),
    Native(NativeCheckpoint, NativeOutcome),
    Cancelled,
    // Older kernels used this marker for either completion or cancellation.
    Consumed,
}

impl CheckpointRecord {
    fn decode(payload: &[u8], operation: Option<CheckpointId>) -> Option<Self> {
        if let Some(operation) = operation {
            return match payload {
                [CANCELLED] => Some(Self::Cancelled),
                _ => HostCheckpoint::decode(payload, operation)
                    .map(|(pending, receipt)| Self::Host(pending, receipt)),
            };
        }
        let (&tag, bytes) = payload.split_first()?;
        // Core 0.11.238 used tags that also identify two shorter native MCP failures.
        let tag = if matches!(tag, LEGACY_INTERNAL_PAUSED | LEGACY_INTERNAL_COMPLETED)
            && (payload.len() == RESULT_RECORD_BYTES
                || payload.len() == RESULT_RECORD_BYTES + EXECUTABLE_BYTES)
        {
            (tag & !LEGACY_INTERNAL) | INTERNAL
        } else {
            tag
        };
        match tag {
            PAUSED | GUEST_ONLY_PAUSED | OFFLINE_PAUSED | CONFIDENTIAL_PAUSED | INTERNAL_PAUSED => {
                let checkpoint = GreetingCheckpoint::decode(bytes, tag)?;
                checkpoint
                    .valid_paused()
                    .then_some(Self::Paused(checkpoint))
            }
            COMPLETED
            | GUEST_ONLY_COMPLETED
            | OFFLINE_COMPLETED
            | CONFIDENTIAL_COMPLETED
            | INTERNAL_COMPLETED => {
                let checkpoint = GreetingCheckpoint::decode(bytes, tag)?;
                (checkpoint.reply_spent == PLAN_REPLY_BUDGET && checkpoint.reply_reserved == 0)
                    .then_some(Self::Completed(checkpoint))
            }
            CANCELLED if bytes.is_empty() => Some(Self::Cancelled),
            CONSUMED if bytes.is_empty() => Some(Self::Consumed),
            _ => NativeCheckpoint::decode(payload)
                .map(|(saved, outcome)| Self::Native(saved, outcome)),
        }
    }

    fn valid_history(&self, entry: JournalRecord, previous: Option<&Self>) -> bool {
        // The journal verifies slot parity and adjacency before checking the transition.
        match (self, previous, entry.sector, entry.generation) {
            (
                Self::Paused(_) | Self::Host(_, None) | Self::Native(_, NativeOutcome::Pending),
                None,
                1,
                1,
            ) => true,
            (
                Self::Paused(_) | Self::Native(_, NativeOutcome::Pending),
                Some(Self::Cancelled | Self::Native(_, NativeOutcome::Cancelled)),
                1,
                generation,
            ) => generation != u64::MAX,
            (
                Self::Native(_, NativeOutcome::Pending),
                Some(Self::Native(_, NativeOutcome::Completed(_))),
                1,
                generation,
            ) => generation != u64::MAX,
            (Self::Completed(completed), Some(Self::Paused(paused)), 2, _) => {
                *completed == paused.completed()
            }
            (
                Self::Native(settled, NativeOutcome::Completed(_) | NativeOutcome::Cancelled),
                Some(Self::Native(pending, NativeOutcome::Pending)),
                2,
                _,
            ) => settled == pending,
            (
                Self::Cancelled,
                Some(Self::Paused(_) | Self::Native(_, NativeOutcome::Pending)),
                2,
                _,
            )
            | (Self::Consumed, Some(Self::Paused(_)), 2, 2)
            | (Self::Cancelled, Some(Self::Host(_, None)), 2, 2) => true,
            (Self::Host(completed, Some(_)), Some(Self::Host(pending, None)), 2, 2) => {
                completed == pending
            }
            _ => false,
        }
    }

    fn reply(&self) -> Option<CheckpointReply<'_>> {
        match self {
            Self::Completed(saved) if saved.definition_is_current() => Some(CheckpointReply {
                kind: ReplyKind::Matches,
                bytes: &saved.reply,
                read_spent: saved.read_spent,
                reply_spent: saved.reply_spent,
                host_calls: None,
            }),
            Self::Host(saved, Some(receipt)) if saved.definition_is_current() => {
                let (kind, bytes) = receipt.reply();
                Some(CheckpointReply {
                    kind,
                    bytes,
                    read_spent: 0,
                    reply_spent: bytes.len(),
                    host_calls: Some(receipt.used_calls()),
                })
            }
            Self::Native(saved, NativeOutcome::Completed(result)) if saved.peer_matches() => {
                let (kind, bytes) = result.reply(saved.operation);
                Some(CheckpointReply {
                    kind,
                    bytes,
                    read_spent: 0,
                    reply_spent: bytes.len(),
                    host_calls: None,
                })
            }
            _ => None,
        }
    }

    fn egress(&self) -> Option<EgressPolicy> {
        match self {
            Self::Paused(saved) | Self::Completed(saved) => Some(saved.egress),
            Self::Native(saved, _) => saved.egress(),
            _ => None,
        }
    }

    fn executable(&self) -> Option<CheckpointExecutable> {
        match self {
            Self::Paused(saved) | Self::Completed(saved) => saved.executable,
            Self::Host(saved, _) => saved.executable,
            Self::Native(saved, _) => saved.executable,
            _ => None,
        }
    }

    fn message(&self, slot: usize) -> Option<(Message, TaskCompletion)> {
        let reply = self.reply()?;
        let status = match reply.kind {
            ReplyKind::Matches => usize::from(reply.bytes.is_empty()),
            _ => 2,
        };
        let message = Message::new(
            slot + 1,
            MessageKind::Reply(reply.kind),
            reply.bytes.len(),
            |bytes| {
                bytes.copy_from_slice(reply.bytes);
                true
            },
        )?;
        Some((message, TaskCompletion::Exited(status)))
    }

    fn with_payload<T>(&self, use_payload: impl FnOnce(&[u8]) -> T) -> Option<T> {
        Some(match self {
            Self::Paused(checkpoint) | Self::Completed(checkpoint) => {
                let tag = if matches!(self, Self::Paused(_)) {
                    PAUSED
                } else {
                    COMPLETED
                };
                let (bytes, length) = checkpoint.encode(tag)?;
                use_payload(&bytes[..length])
            }
            Self::Host(pending, receipt) => {
                let (bytes, length) = pending.encode(receipt.as_ref());
                use_payload(&bytes[..length])
            }
            Self::Native(saved, outcome) => {
                let (bytes, length) = saved.encode(outcome);
                use_payload(&bytes[..length])
            }
            Self::Cancelled => use_payload(&[CANCELLED]),
            Self::Consumed => unreachable!("legacy checkpoint marker is read-only"),
        })
    }
}

struct RecoveredGoal {
    program: Program,
    agent_digest: Option<[u8; SHA256_BYTES]>,
    definition: &'static EncodedDefinitionPin,
    egress: EgressPolicy,
    read_limits: ReadLimits,
    reply_limit: usize,
    reply_reserved: usize,
    cpu: CheckpointCpu,
    writable_page_limit: Option<usize>,
    helper_writable_page_limit: Option<usize>,
}

struct PreparedRecovery {
    goal: usize,
    launch: PreparedLaunch,
    recovered: RecoveredGoal,
    rename_policy: RenamePolicy,
    read_spent: usize,
    helper_read_spent: usize,
    reservation: ReplyReservation,
}

enum ResumeTarget {
    Live { agent: usize, slot: usize },
    Recovered(PreparedRecovery),
}

enum CheckpointSaveAction {
    Pause {
        child: usize,
    },
    Launch {
        goal: usize,
        agent: usize,
        child: usize,
    },
    NativeResult {
        child: usize,
    },
    Resume {
        target: ResumeTarget,
        reply: Message,
        completion: TaskCompletion,
    },
    Cancel,
}

struct PendingCheckpointSave {
    action: CheckpointSaveAction,
    record: CheckpointRecord,
    result: Option<Result<JournalRecord, JournalSaveError>>,
}

pub(in crate::scheduler) enum CheckpointLaunch {
    Local,
    Host(HostCheckpoint),
    Native(NativeCheckpoint),
}

pub(in crate::scheduler) struct CheckpointJournal {
    pub(in crate::scheduler) disk: JournalDisk,
    operation: Option<CheckpointId>,
    record: Option<CheckpointRecord>,
    pending_save: Option<PendingCheckpointSave>,
}

impl CheckpointJournal {
    fn can_start(&self) -> bool {
        self.disk.is_writable()
            && match self.record {
                None => true,
                Some(
                    CheckpointRecord::Cancelled
                    | CheckpointRecord::Native(_, NativeOutcome::Cancelled),
                ) if self.operation.is_none() => self
                    .disk
                    .latest_record()
                    .is_some_and(|entry| entry.generation.checked_add(2).is_some()),
                _ => false,
            }
    }

    fn can_replace_native(&self, generation: u64) -> bool {
        self.disk.is_writable()
            && matches!(
                self.record,
                Some(CheckpointRecord::Native(_, NativeOutcome::Completed(_)))
            )
            && self.disk.latest_record().is_some_and(|entry| {
                entry.generation == generation && generation.checked_add(2).is_some()
            })
    }

    fn is_pending(&self) -> bool {
        matches!(
            self.record,
            Some(
                CheckpointRecord::Paused(_)
                    | CheckpointRecord::Host(_, None)
                    | CheckpointRecord::Native(_, NativeOutcome::Pending)
            )
        )
    }

    fn paused(&self) -> Option<GreetingCheckpoint> {
        match self.record {
            Some(CheckpointRecord::Paused(checkpoint)) => Some(checkpoint),
            _ => None,
        }
    }

    fn host_pending(&self) -> Option<HostCheckpoint> {
        match self.record {
            Some(CheckpointRecord::Host(pending, None)) => Some(pending),
            _ => None,
        }
    }

    fn require_resume_write(&self) -> Result<(), CheckpointResumeError> {
        self.disk
            .is_writable()
            .then_some(())
            .ok_or(CheckpointResumeError::JournalWritesUnavailable)
    }

    fn begin_resume(&mut self, record: CheckpointRecord, target: ResumeTarget) -> Option<()> {
        let slot = match &target {
            ResumeTarget::Live { slot, .. } => *slot,
            ResumeTarget::Recovered(recovery) => recovery.launch.slot,
        };
        let (reply, completion) = record.message(slot)?;
        self.begin_save(
            record,
            CheckpointSaveAction::Resume {
                target,
                reply,
                completion,
            },
        )
    }

    fn begin_save(&mut self, record: CheckpointRecord, action: CheckpointSaveAction) -> Option<()> {
        assert!(
            self.pending_save.is_none(),
            "one checkpoint operation owns the journal"
        );
        if let Err(error) = record.with_payload(|payload| self.disk.begin_save(payload))? {
            return self.finish_save(record, Err(error));
        }
        self.pending_save = Some(PendingCheckpointSave {
            action,
            record,
            result: None,
        });
        Some(())
    }

    fn collect_save(&mut self) -> Poll<(CheckpointSaveAction, bool)> {
        let Some(pending) = self
            .pending_save
            .take_if(|pending| pending.result.is_some())
        else {
            return Poll::Pending;
        };
        let flushed = self
            .finish_save(
                pending.record,
                pending.result.expect("checkpoint save has a result"),
            )
            .is_some();
        Poll::Ready((pending.action, flushed))
    }

    fn finish_save(
        &mut self,
        record: CheckpointRecord,
        result: Result<JournalRecord, JournalSaveError>,
    ) -> Option<()> {
        match result {
            Ok(_) => {
                self.record = Some(record);
                Some(())
            }
            Err(JournalSaveError::Failed) => {
                uart::write(b"agent checkpoint storage failed\r\n");
                None
            }
            Err(JournalSaveError::OutcomeUnknown { attempt, cause }) => {
                uart::write(cause.diagnostic());
                uart::write(b"agent checkpoint storage outcome unknown generation=");
                write_hex(attempt.generation as usize);
                uart::write(b" checksum=");
                write_hex(attempt.checksum as usize);
                uart::write(b"\r\n");
                None
            }
        }
    }
}

impl Scheduler {
    pub(crate) fn attach_checkpoint_disk(&mut self, disk: JournalDevice) {
        let operation = disk.checkpoint_operation();
        let (disk, record, previous) = match disk
            .open_journal(|payload| CheckpointRecord::decode(payload, operation))
        {
            Ok(recovered) => recovered,
            Err(error) => {
                uart::write(match error {
                    JournalLoadError::TooSmall => {
                        b"agent checkpoint journal needs three sectors\r\n"
                    }
                    JournalLoadError::InvalidSlots => b"agent checkpoint journal invalid slots\r\n",
                    JournalLoadError::Io(_) => b"agent checkpoint journal read failed\r\n",
                });
                return;
            }
        };
        if let Some((entry, checkpoint)) = disk.latest_record().zip(record.as_ref())
            && !checkpoint.valid_history(entry, previous.as_ref())
        {
            disk.reject_recovery();
            uart::write(b"agent checkpoint journal invalid generation\r\n");
            return;
        }
        let recovery: Option<&[u8]> = match &record {
            Some(CheckpointRecord::Consumed) => Some(b"agent checkpoint consumed\r\n"),
            Some(CheckpointRecord::Cancelled) => Some(b"agent checkpoint cancelled\r\n"),
            Some(CheckpointRecord::Paused(checkpoint)) if checkpoint.definition_is_current() => {
                Some(b"agent checkpoint recovered (paused)\r\n")
            }
            Some(CheckpointRecord::Completed(checkpoint)) if checkpoint.definition_is_current() => {
                Some(b"agent checkpoint completed\r\n")
            }
            Some(CheckpointRecord::Host(pending, receipt)) if pending.definition_is_current() => {
                Some(if receipt.is_some() {
                    b"agent host checkpoint completed\r\n"
                } else {
                    b"agent host checkpoint recovered (pending)\r\n"
                })
            }
            Some(CheckpointRecord::Native(saved, outcome)) => {
                saved.report(match outcome {
                    NativeOutcome::Pending => b"recovered (pending)\r\n",
                    NativeOutcome::Completed(_) if saved.peer_matches() => b"completed\r\n",
                    NativeOutcome::Completed(_) => b"peer policy mismatch\r\n",
                    NativeOutcome::Cancelled => b"cancelled\r\n",
                });
                None
            }
            Some(
                CheckpointRecord::Paused(_)
                | CheckpointRecord::Completed(_)
                | CheckpointRecord::Host(..),
            ) => Some(b"agent checkpoint definition mismatch\r\n"),
            None if disk.is_writable() => Some(b"agent checkpoint journal ready\r\n"),
            None => Some(b"agent checkpoint journal writes unavailable\r\n"),
        };
        if let Some(recovery) = recovery {
            uart::write(recovery);
        }
        self.checkpoint_disk = Some(CheckpointJournal {
            disk,
            operation,
            record,
            pending_save: None,
        });
    }

    pub(in crate::scheduler) fn check_checkpoint_launch(
        &mut self,
        handle: usize,
        binding: AgentBinding,
        program: Program,
        options: &AgentRunOptions,
    ) -> Result<CheckpointLaunch, AgentLaunchError> {
        use AgentLaunchError::{EgressDenied, Unavailable};

        self.shell_goal(handle).ok_or(Unavailable)?;
        let goal = self.goal.as_mut().ok_or(Unavailable)?;
        if goal.status() != GoalStatus::Ready {
            return Err(Unavailable);
        }
        if goal.egress == EgressPolicy::Secret {
            self.record_egress_denial(
                None,
                EgressOperation::CheckpointSave,
                clv_abi::audit::EgressDenial::Secret,
            );
            return Err(AgentLaunchError::SecretCheckpoint);
        }
        let journal = self.checkpoint_disk.as_ref().ok_or(Unavailable)?;
        let executable = goal
            .agent_digest
            .map(|digest| CheckpointExecutable { program, digest });
        let native_operation = options
            .request
            .as_ref()
            .and_then(|request| match request.kind {
                MessageKind::Request(RequestKind::McpCall) => Some(HttpsRequest::McpCall),
                MessageKind::Request(RequestKind::McpRead) => Some(HttpsRequest::McpRead),
                MessageKind::Request(RequestKind::NativeModelPlan) => Some(HttpsRequest::ModelPlan),
                _ => None,
            });
        if let Some(operation) = native_operation {
            if goal.helper_writable_page_limit.is_some() {
                return Err(Unavailable);
            }
            match options.replace_checkpoint_generation {
                Some(generation) if !journal.can_replace_native(generation) => {
                    return Err(AgentLaunchError::CheckpointGenerationMismatch);
                }
                None if !journal.can_start() => return Err(Unavailable),
                _ => {}
            }
            if let Some(denial) = goal.egress_denial(operation.into()) {
                self.record_egress_denial(None, operation.into(), denial);
                return Err(match denial {
                    clv_abi::audit::EgressDenial::GuestOnly => AgentLaunchError::NativeEgressDenied,
                    clv_abi::audit::EgressDenial::Offline => {
                        AgentLaunchError::OfflineNativeCheckpoint
                    }
                    clv_abi::audit::EgressDenial::Secret => AgentLaunchError::SecretCheckpoint,
                    clv_abi::audit::EgressDenial::Internal => AgentLaunchError::InternalCheckpoint,
                });
            }
            if operation == HttpsRequest::ModelPlan && !goal.can_reserve_model_tokens() {
                return Err(AgentLaunchError::ModelTokenBudgetExhausted);
            }
            if journal.operation.is_some()
                || options.suspended
                || (program != Program::Hello && executable.is_none())
            {
                return Err(Unavailable);
            }
            if operation.is_mcp()
                && super::https::peer_settings(goal.https_peer)
                    .is_some_and(|(_, bearer_required, _, _, _)| bearer_required)
                && goal.mcp_token.is_none()
            {
                return Err(AgentLaunchError::CheckpointAuthenticationRequired);
            }
            return NativeCheckpoint::prepare(goal, operation, options.reply_bytes, executable)
                .map(CheckpointLaunch::Native)
                .ok_or(Unavailable);
        }
        if !journal.can_start() || goal.deadline != GoalDeadline::Unlimited {
            return Err(Unavailable);
        }
        if let Some(operation) = journal.operation {
            if goal.cpu.remaining_ns().is_some()
                || goal.helper_cpu.remaining_ns().is_some()
                || goal.helper_writable_page_limit.is_some()
            {
                return Err(Unavailable);
            }
            if let Some(denial) = goal.egress_denial(EgressOperation::HostCheckpoint) {
                self.record_egress_denial(None, EgressOperation::HostCheckpoint, denial);
                return Err(match denial {
                    clv_abi::audit::EgressDenial::GuestOnly => EgressDenied,
                    clv_abi::audit::EgressDenial::Offline => {
                        AgentLaunchError::OfflineHostCheckpoint
                    }
                    clv_abi::audit::EgressDenial::Secret => AgentLaunchError::SecretCheckpoint,
                    clv_abi::audit::EgressDenial::Internal => AgentLaunchError::InternalCheckpoint,
                });
            }
            if options.suspended || self.host_bridge.is_none() {
                return Err(Unavailable);
            }
            return HostCheckpoint::prepare(
                operation,
                goal,
                binding,
                options.reply_bytes,
                executable,
            )
            .map(CheckpointLaunch::Host)
            .ok_or(Unavailable);
        }
        let (read, helper_read) = goal.reads.balances();
        let read_remaining = read.remaining().ok_or(Unavailable)?;
        let reply_limit = goal.options.reply_limit.ok_or(Unavailable)?;
        let input = goal.file_grants[0].as_ref().ok_or(Unavailable)?;
        if binding.definition != Some(FIND_GREETING_V2_PIN)
            || goal.options.child_limit != 2
            || read_remaining < REPLY_BYTES
            || helper_read
                .remaining()
                .is_some_and(|remaining| remaining < REPLY_BYTES)
            || options.reply_bytes.unwrap_or(reply_limit) < PLAN_REPLY_BUDGET
            || !input.delegates_boot_file(b"hello.txt", Program::Grep, b"Hello")
        {
            return Err(Unavailable);
        }
        goal.helper_program(Program::Grep as usize, Some(TEXT_SEARCH_V1.id))
            .map_err(|_| Unavailable)?;
        Ok(CheckpointLaunch::Local)
    }

    pub(in crate::scheduler) fn arm_checkpoint(&mut self, child: usize) {
        self.goal
            .as_mut()
            .expect("agent started in a goal")
            .checkpoint_child = Some(child);
    }

    pub(in crate::scheduler) fn begin_checkpoint_launch(
        &mut self,
        checkpoint: CheckpointLaunch,
        goal: usize,
        launch: AgentLaunch,
        fs: &mut RamFs,
    ) -> Poll<AgentLaunch> {
        let record = match checkpoint {
            CheckpointLaunch::Local => return Poll::Ready(launch),
            CheckpointLaunch::Host(pending) => CheckpointRecord::Host(pending, None),
            CheckpointLaunch::Native(pending) => {
                CheckpointRecord::Native(pending, NativeOutcome::Pending)
            }
        };
        let journal = self
            .checkpoint_disk
            .as_mut()
            .expect("checkpoint launch requires a journal");
        let action = CheckpointSaveAction::Launch {
            goal,
            agent: launch.agent,
            child: launch.child,
        };
        if journal.begin_save(record, action).is_some() {
            return Poll::Pending;
        }
        self.fail_checkpoint_launch(launch.child, fs);
        Poll::Ready(launch)
    }

    pub(crate) fn collect_checkpoint_launch(
        &mut self,
        goal: usize,
        fs: &mut RamFs,
    ) -> Option<Poll<AgentLaunch>> {
        if !self.is_shell() {
            return None;
        }
        let journal = self.checkpoint_disk.as_mut()?;
        if !matches!(journal.pending_save.as_ref()?.action, CheckpointSaveAction::Launch { goal: owner, .. } if owner == goal)
        {
            return None;
        }
        let Poll::Ready((action, flushed)) = journal.collect_save() else {
            return Some(Poll::Pending);
        };
        let CheckpointSaveAction::Launch { agent, child, .. } = action else {
            unreachable!("the checkpoint save belongs to a launch");
        };
        if !flushed {
            self.fail_checkpoint_launch(child, fs);
        } else if let Some(pending) = journal.host_pending() {
            self.dispatch_host_checkpoint(pending, goal, child);
        } else {
            if let Some(CheckpointRecord::Native(saved, _)) = &journal.record {
                saved.report(b"saved (pending)\r\n");
            }
            let slot = self
                .launch_index(child)
                .expect("checkpoint child is installed");
            self.tasks[slot].state.wake_from(TaskState::Suspended);
        }
        Some(Poll::Ready(AgentLaunch { agent, child }))
    }

    fn fail_checkpoint_launch(&mut self, child: usize, fs: &mut RamFs) {
        let slot = self
            .launch_index(child)
            .expect("checkpoint child is installed");
        self.stop_task(slot, fs, TaskCompletion::Exited(2));
        self.wake_goal_monitor();
    }

    pub(super) fn write_native_checkpoint_result(&mut self, child: usize, receipt: NativeReceipt) {
        if self.goal.as_ref().and_then(|goal| goal.checkpoint_child) != Some(child) {
            return;
        }
        let Some(journal) = &mut self.checkpoint_disk else {
            return;
        };
        if let Some(CheckpointRecord::Native(saved, NativeOutcome::Pending)) = journal.record {
            journal.begin_save(
                CheckpointRecord::Native(saved, NativeOutcome::Completed(receipt)),
                CheckpointSaveAction::NativeResult { child },
            );
        }
    }

    pub(super) fn poll_native_checkpoint_result(&self, child: usize) -> Option<Poll<HttpsStatus>> {
        if self.goal.as_ref()?.checkpoint_child != Some(child) {
            return None;
        }
        let journal = self.checkpoint_disk.as_ref()?;
        match journal.record.as_ref()? {
            CheckpointRecord::Native(_, NativeOutcome::Completed(receipt)) => {
                Some(Poll::Ready(receipt.status()))
            }
            CheckpointRecord::Native(_, NativeOutcome::Pending) => {
                Some(if journal.pending_save.is_some() {
                    Poll::Pending
                } else {
                    Poll::Ready(HttpsStatus::CheckpointUnconfirmed)
                })
            }
            _ => None,
        }
    }

    pub(in crate::scheduler) fn checkpoint_after_helper_exit(
        &mut self,
        index: usize,
        completion: TaskCompletion,
        fs: &mut RamFs,
    ) {
        if index != task_index(Program::Grep) {
            return;
        }
        let Some(launch) = self.tasks[index].launch.as_ref() else {
            return;
        };
        let LaunchParent::Agent(child) = launch.parent else {
            return;
        };
        let Some((goal, _, binding)) = self.live_agent_member(child) else {
            return;
        };
        if goal.checkpoint_child != Some(child) {
            return;
        }
        let parent = self
            .launch_index(child)
            .expect("live checkpoint agent has a slot");
        let executable = goal.agent_digest.map(|digest| CheckpointExecutable {
            program: [Program::External, Program::External2]
                .into_iter()
                .find(|&program| task_index(program) == parent)
                .expect("pinned checkpoint runs in an external slot"),
            digest,
        });
        let saved = match (completion, &launch.reply) {
            (TaskCompletion::Exited(0), Some(reply)) => {
                GreetingCheckpoint::capture(goal, binding, reply, executable)
            }
            _ => None,
        };
        let Some(saved) = saved else {
            uart::write(b"agent checkpoint search incomplete\r\n");
            self.stop_task(parent, fs, TaskCompletion::Exited(2));
            return;
        };
        let journal = self
            .checkpoint_disk
            .as_mut()
            .expect("checkpoint launch required a journal");
        if journal
            .begin_save(
                CheckpointRecord::Paused(saved),
                CheckpointSaveAction::Pause { child },
            )
            .is_some()
        {
            // Hold the agent before it can consume and forward the helper's reply.
            self.tasks[parent].state = TaskState::SavingCheckpoint;
        } else {
            self.stop_task(parent, fs, TaskCompletion::Exited(2));
        }
    }

    pub(in crate::scheduler) fn finish_checkpoint_write(
        &mut self,
        result: Result<JournalRecord, JournalSaveError>,
        fs: &mut RamFs,
    ) {
        let journal = self
            .checkpoint_disk
            .as_mut()
            .expect("a save without a rename commit belongs to the checkpoint journal");
        let pending = journal
            .pending_save
            .as_mut()
            .expect("checkpoint write has a pending operation");
        pending.result = Some(result);
        if let CheckpointSaveAction::NativeResult { child } = pending.action {
            let Poll::Ready((_, flushed)) = journal.collect_save() else {
                unreachable!("native checkpoint already has a storage result");
            };
            if flushed && let Some(CheckpointRecord::Native(saved, _)) = &journal.record {
                saved.report(b"saved (completed)\r\n");
            }
            if let Some(slot) = self.launch_index(child) {
                self.tasks[slot]
                    .state
                    .wake_from(TaskState::WaitingForHttpsResult);
            }
            return;
        }
        let CheckpointSaveAction::Pause { child } = pending.action else {
            // The shell collects the other actions when it retries the saved syscall.
            return;
        };
        let Poll::Ready((_, flushed)) = journal.collect_save() else {
            unreachable!("the pause has a storage result");
        };

        // The helper has already exited. Finish the pause here even if the shell exited too.
        if let Some(slot) = self
            .launch_index(child)
            .filter(|&slot| self.tasks[slot].state == TaskState::SavingCheckpoint)
        {
            if flushed {
                self.tasks[slot].state = TaskState::Suspended;
                let shell = &mut self.tasks[SHELL_TASK_INDEX].state;
                if shell.waits_for_result(child) {
                    *shell = TaskState::Runnable;
                }
            } else {
                self.stop_task(slot, fs, TaskCompletion::Exited(2));
                self.wake_goal_monitor();
            }
        }
        if flushed {
            uart::write(b"agent checkpoint saved (paused)\r\n");
        }
    }

    pub(super) fn has_live_checkpoint(&self, child: usize) -> bool {
        self.goal
            .as_ref()
            .is_some_and(|goal| goal.checkpoint_child == Some(child))
            && self.checkpoint_disk.as_ref().is_some_and(|journal| {
                journal.paused().is_some() || journal.host_pending().is_some()
            })
    }

    pub(super) fn cancel_checkpoint(&mut self) -> Result<Poll<()>, CheckpointCancelError> {
        use CheckpointCancelError::{Unavailable, Unconfirmed, WritesUnavailable};

        let journal = self
            .checkpoint_disk
            .as_mut()
            .filter(|journal| journal.is_pending())
            .ok_or(Unavailable)?;
        match journal.pending_save.as_ref().map(|save| &save.action) {
            None => {
                if !journal.disk.is_writable() {
                    return Err(WritesUnavailable);
                }
                let record = match journal.record {
                    Some(CheckpointRecord::Native(saved, NativeOutcome::Pending)) => {
                        CheckpointRecord::Native(saved, NativeOutcome::Cancelled)
                    }
                    _ => CheckpointRecord::Cancelled,
                };
                journal
                    .begin_save(record, CheckpointSaveAction::Cancel)
                    .ok_or(Unconfirmed)?;
                return Ok(Poll::Pending);
            }
            Some(CheckpointSaveAction::Cancel) => {}
            Some(_) => return Err(Unavailable),
        }
        let Poll::Ready((_, flushed)) = journal.collect_save() else {
            return Ok(Poll::Pending);
        };
        if !flushed {
            return Err(Unconfirmed);
        }
        if journal.operation.is_some()
            && let Some(bridge) = self.host_bridge.as_mut()
        {
            bridge.release(LaunchParent::Shell);
        }
        Ok(Poll::Ready(()))
    }

    pub(crate) fn cancel_recovered_checkpoint(
        &mut self,
    ) -> Result<Poll<()>, CheckpointCancelError> {
        use CheckpointCancelError::{GoalOpen, Unavailable};

        if !self.is_shell() {
            return Err(Unavailable);
        }
        if self.goal.is_some() {
            return Err(GoalOpen);
        }
        self.cancel_checkpoint()
    }

    fn checkpoint_for_status(&self) -> Option<&CheckpointJournal> {
        if !self.is_shell() || self.goal.is_some() {
            return None;
        }
        self.checkpoint_disk.as_ref()
    }

    pub(crate) fn checkpoint_health(&self) -> Option<clv_abi::goal::JournalHealth> {
        Some(self.checkpoint_for_status()?.disk.health())
    }

    pub(crate) fn checkpoint_failure(&self) -> Option<clv_abi::goal::JournalFailure> {
        self.checkpoint_for_status()?.disk.failure()
    }

    pub(crate) fn checkpoint_status(&self) -> Option<CheckpointStatus> {
        use CheckpointState::{
            Cancelled, Completed, Consumed, HostCancelled, HostCompleted, HostPending,
            NativeCancelled, NativeCompleted, NativeFailed, NativePending, Paused,
        };

        let journal = self.checkpoint_for_status()?;
        let record = journal.record.as_ref()?;
        let state = match record {
            CheckpointRecord::Paused(_) => Paused,
            CheckpointRecord::Completed(_) => Completed,
            CheckpointRecord::Cancelled if journal.operation.is_some() => HostCancelled,
            CheckpointRecord::Cancelled => Cancelled,
            CheckpointRecord::Consumed => Consumed,
            CheckpointRecord::Host(_, None) => HostPending,
            CheckpointRecord::Host(_, Some(_)) => HostCompleted,
            CheckpointRecord::Native(_, NativeOutcome::Pending) => NativePending,
            CheckpointRecord::Native(_, NativeOutcome::Completed(receipt)) => {
                if receipt.status() == HttpsStatus::Complete {
                    NativeCompleted
                } else {
                    NativeFailed
                }
            }
            CheckpointRecord::Native(_, NativeOutcome::Cancelled) => NativeCancelled,
        };
        Some(CheckpointStatus {
            state,
            egress: record.egress(),
            writable: journal.disk.is_writable(),
            generation: journal.disk.latest_record()?.generation,
        })
    }

    pub(crate) fn checkpoint_executable(
        &self,
        deliver: impl FnOnce(&[u8; SHA256_BYTES]) -> bool,
    ) -> Option<(Program, bool, u64)> {
        let status = self.checkpoint_status()?;
        let executable = self
            .checkpoint_disk
            .as_ref()?
            .record
            .as_ref()?
            .executable()?;
        let matches = executable.boot_image_matches(self);
        deliver(&executable.digest).then_some((executable.program, matches, status.generation))
    }

    pub(crate) fn checkpoint_native(&self) -> Option<NativeCheckpointStatus> {
        let status = self.checkpoint_status()?;
        let record = self.checkpoint_disk.as_ref()?.record.as_ref()?;
        let CheckpointRecord::Native(saved, outcome) = record else {
            return None;
        };
        Some(saved.status(outcome, status.generation))
    }

    pub(crate) fn checkpoint_model_usage(&self) -> Option<(ModelUsage, u64)> {
        let status = self.checkpoint_status()?;
        let record = self.checkpoint_disk.as_ref()?.record.as_ref()?;
        let CheckpointRecord::Native(saved, NativeOutcome::Completed(receipt)) = record else {
            return None;
        };
        if saved.operation != HttpsRequest::ModelPlan || !saved.peer_matches() {
            return None;
        }
        Some((receipt.model_usage()?, status.generation))
    }

    pub(crate) fn checkpoint_model_ceiling(&self) -> Option<(u64, u64)> {
        let status = self.checkpoint_status()?;
        let CheckpointRecord::Native(saved, _) = self.checkpoint_disk.as_ref()?.record.as_ref()?
        else {
            return None;
        };
        saved
            .peer_matches()
            .then_some((saved.model_token_ceiling?.get(), status.generation))
    }

    pub(crate) fn checkpoint_reply(
        &self,
        program: Option<Program>,
    ) -> Option<(CheckpointReply<'_>, bool)> {
        if self.current != SHELL_TASK_INDEX {
            return None;
        }
        let record = self.checkpoint_disk.as_ref()?.record.as_ref()?;
        let executable = record.executable();
        if matches!(record, CheckpointRecord::Native(..))
            && executable.is_some_and(|image| !image.boot_image_matches(self))
        {
            return None;
        }
        let saved = executable.map_or(Program::Hello, |image| image.program);
        if program.is_some_and(|program| program != saved) {
            return None;
        }
        let protected = record.egress().is_some_and(EgressPolicy::protects_output);
        Some((record.reply()?, protected))
    }

    pub(super) fn has_pending_checkpoint_resume(&self) -> bool {
        self.checkpoint_disk
            .as_ref()
            .and_then(|journal| journal.pending_save.as_ref())
            .is_some_and(|save| matches!(save.action, CheckpointSaveAction::Resume { .. }))
    }

    pub(super) fn collect_checkpoint_resume(
        &mut self,
        fs: &mut RamFs,
        handle: usize,
    ) -> Result<Poll<AgentControlOutcome>, CheckpointResumeError> {
        use CheckpointResumeError::Unavailable;

        if !self.is_shell() {
            return Err(Unavailable);
        }
        let journal = self.checkpoint_disk.as_mut().ok_or(Unavailable)?;
        let CheckpointSaveAction::Resume { target, .. } =
            &journal.pending_save.as_ref().ok_or(Unavailable)?.action
        else {
            return Err(Unavailable);
        };
        let agent = match target {
            ResumeTarget::Live { agent, .. } => *agent,
            ResumeTarget::Recovered(_) => CURRENT_AGENT,
        };
        if handle != agent {
            return Err(Unavailable);
        }
        let Poll::Ready((action, flushed)) = journal.collect_save() else {
            return Ok(Poll::Pending);
        };
        if !flushed {
            return Err(Unavailable);
        }
        let CheckpointSaveAction::Resume {
            target,
            reply,
            completion,
        } = action
        else {
            unreachable!("the checkpoint save belongs to a resume");
        };
        let (slot, outcome) = match target {
            ResumeTarget::Live { slot, .. } => {
                (slot, AgentControlOutcome::Control(ControlResult::Applied))
            }
            ResumeTarget::Recovered(recovery) => {
                let slot = recovery.launch.slot;
                (slot, self.install_checkpoint_recovery(fs, recovery))
            }
        };
        self.publish_checkpoint_reply(slot, fs, reply, completion);
        Ok(Poll::Ready(outcome))
    }

    pub(super) fn begin_live_checkpoint_resume(
        &mut self,
        slot: usize,
    ) -> Result<(), CheckpointResumeError> {
        let journal = self
            .checkpoint_disk
            .as_ref()
            .ok_or(CheckpointResumeError::Unavailable)?;
        if let Some(pending) = journal.host_pending() {
            return self.begin_host_checkpoint_resume(slot, pending);
        }
        let saved = journal.paused().ok_or(CheckpointResumeError::Unavailable)?;
        if saved
            .executable
            .is_some_and(|executable| task_index(executable.program) != slot)
        {
            return Err(CheckpointResumeError::ProgramDigestMismatch);
        }
        journal.require_resume_write()?;
        self.prepare_live_checkpoint_resume(
            slot,
            FIND_GREETING_V2_PIN,
            CheckpointRecord::Completed(saved.completed()),
        )
        .ok_or(CheckpointResumeError::Unavailable)
    }

    fn prepare_live_checkpoint_resume(
        &mut self,
        slot: usize,
        definition: &EncodedDefinitionPin,
        record: CheckpointRecord,
    ) -> Option<()> {
        let reply = record.reply()?;
        let launch = self.tasks[slot].launch.as_ref()?;
        let (_, member, binding) = self.live_agent_member(launch.handle)?;
        if launch.reply.is_some()
            || binding.definition != Some(definition)
            || member
                .replies
                .remaining()
                .is_none_or(|remaining| remaining < reply.bytes.len())
        {
            return None;
        }
        let target = ResumeTarget::Live {
            agent: binding.handle,
            slot,
        };
        self.checkpoint_disk.as_mut()?.begin_resume(record, target)
    }

    pub(super) fn begin_recovered_checkpoint_resume(
        &mut self,
        fs: &mut RamFs,
    ) -> Result<(), CheckpointResumeError> {
        if self.current != SHELL_TASK_INDEX || self.goal.is_some() {
            return Err(CheckpointResumeError::Unavailable);
        }
        let journal = self
            .checkpoint_disk
            .as_ref()
            .ok_or(CheckpointResumeError::Unavailable)?;
        if let Some(CheckpointRecord::Native(saved, NativeOutcome::Pending)) = journal.record {
            self.checkpoint_program(saved.executable, None)?;
            return Err(CheckpointResumeError::NativeOutcomeUnknown);
        }
        let (recovered, completed) = if let Some(pending) = journal.host_pending() {
            let (program, agent_digest) =
                self.checkpoint_program(pending.executable, pending.writable_page_limit)?;
            journal.require_resume_write()?;
            let receipt = self.reconcile_host_checkpoint(pending)?;
            (
                RecoveredGoal {
                    program,
                    agent_digest,
                    definition: FIND_GREETING_V7_PIN,
                    egress: EgressPolicy::Scoped,
                    read_limits: ReadLimits {
                        goal: Some(0),
                        helpers: None,
                    },
                    reply_limit: pending.reply_limit,
                    reply_reserved: pending.reply_reserved,
                    cpu: CheckpointCpu::default(),
                    writable_page_limit: pending.writable_page_limit,
                    helper_writable_page_limit: None,
                },
                CheckpointRecord::Host(pending, Some(receipt)),
            )
        } else {
            let saved = journal.paused().ok_or(CheckpointResumeError::Unavailable)?;
            let (program, agent_digest) =
                self.checkpoint_program(saved.executable, saved.writable_page_limit)?;
            journal.require_resume_write()?;
            (
                RecoveredGoal {
                    program,
                    agent_digest,
                    definition: FIND_GREETING_V2_PIN,
                    egress: saved.egress,
                    read_limits: ReadLimits {
                        goal: Some(saved.read_limit),
                        helpers: saved.helper_read_limit,
                    },
                    reply_limit: saved.reply_limit,
                    reply_reserved: saved.reply_reserved,
                    cpu: saved.cpu,
                    writable_page_limit: saved.writable_page_limit,
                    helper_writable_page_limit: saved.helper_writable_page_limit,
                },
                CheckpointRecord::Completed(saved.completed()),
            )
        };
        self.prepare_checkpoint_recovery(fs, recovered, completed)
            .ok_or(CheckpointResumeError::Unavailable)
    }

    fn checkpoint_program(
        &self,
        executable: Option<CheckpointExecutable>,
        writable_page_limit: Option<usize>,
    ) -> Result<(Program, Option<[u8; SHA256_BYTES]>), CheckpointResumeError> {
        let (program, digest) = match executable {
            Some(saved) if saved.boot_image_matches(self) => (saved.program, Some(saved.digest)),
            Some(_) => return Err(CheckpointResumeError::ProgramDigestMismatch),
            None => (Program::Hello, None),
        };
        // Check the receiving footprint before asking the broker or advancing the journal.
        if writable_page_limit.is_some_and(|limit| {
            self.tasks[task_index(program)]
                .address_space
                .writable_user_pages()
                > limit
        }) {
            return Err(CheckpointResumeError::Unavailable);
        }
        Ok((program, digest))
    }

    fn prepare_checkpoint_recovery(
        &mut self,
        fs: &mut RamFs,
        recovered: RecoveredGoal,
        completed: CheckpointRecord,
    ) -> Option<()> {
        let goal = self.next_handle;
        let agent = goal.checked_add(1)?;
        let launch = self
            .prepare_launch(recovered.program, Some(agent), LaunchParent::Shell, None)
            .ok()?;
        let saved = completed.reply()?;
        let rename_policy = RenamePolicy::capture(
            &self.tasks[self.current].fs,
            fs,
            RenameOptions::default(),
            None,
        )?;
        // The pinned local search performs its RamFS read in the grep helper.
        let helper_read_spent = match completed {
            CheckpointRecord::Completed(_) => saved.read_spent,
            _ => 0,
        };
        let spent_before_reply = saved.reply_spent.checked_sub(saved.bytes.len())?;
        let reservation = ReplyReservation::restored(recovered.reply_reserved, spent_before_reply);
        let recovery = PreparedRecovery {
            goal,
            launch,
            recovered,
            rename_policy,
            read_spent: saved.read_spent,
            helper_read_spent,
            reservation,
        };
        self.checkpoint_disk
            .as_mut()?
            .begin_resume(completed, ResumeTarget::Recovered(recovery))
    }

    fn install_checkpoint_recovery(
        &mut self,
        fs: &mut RamFs,
        recovery: PreparedRecovery,
    ) -> AgentControlOutcome {
        let PreparedRecovery {
            goal: handle,
            launch,
            recovered,
            rename_policy,
            read_spent,
            helper_read_spent,
            reservation,
        } = recovery;
        // Recovery has no active goal, so the sleeping shell has exclusive launch authority.
        debug_assert_eq!(self.next_handle, handle);
        debug_assert!(self.tasks[launch.slot].state == TaskState::Stopped);
        let child = launch.handle;
        let agent = handle + 1;
        let binding = AgentBinding {
            handle: agent,
            definition: Some(recovered.definition),
        };
        let policy = CreatePolicy {
            options: CreateOptions {
                child_limit: 1,
                reply_limit: Some(recovered.reply_limit),
                allowed_helper: None,
            },
            allowed_tools: [None, None],
            read_limits: recovered.read_limits,
            durable: false,
            required_reviewer: None,
            agent_digest: recovered.agent_digest,
            rename_limit: 1,
            allow_https_probe: false,
            allow_mcp_init: false,
            allow_mcp_list: false,
            allow_mcp_call: false,
            allow_mcp_read: false,
            allow_native_model_plan: false,
            model_token_limit: None,
            https_peer: Default::default(),
            https_tx_limit: None,
            https_rx_limit: None,
            cpu_limit_ms: None,
            helper_cpu_limit_ms: None,
            writable_page_limit: recovered.writable_page_limit,
            helper_writable_page_limit: recovered.helper_writable_page_limit,
            egress: recovered.egress,
        };
        let reads = GoalReads::restored(recovered.read_limits, read_spent, helper_read_spent);
        let mut goal = Goal::new(
            handle,
            policy,
            GoalDeadline::Unlimited,
            reads,
            rename_policy,
        );
        goal.cpu = recovered.cpu.goal;
        goal.helper_cpu = recovered.cpu.helpers;
        goal.admit(0, child, MemberRole::Agent(binding), reservation, fs);
        self.goal = Some(goal);
        self.install_child(
            launch,
            TaskFs::empty(),
            None,
            LaunchPipes::default(),
            TaskState::Suspended,
        );
        AgentControlOutcome::Recovered {
            goal: handle,
            launch: AgentLaunch { agent, child },
            program: recovered.program,
        }
    }

    fn publish_checkpoint_reply(
        &mut self,
        slot: usize,
        fs: &mut RamFs,
        reply: Message,
        completion: TaskCompletion,
    ) {
        let launch = self.tasks[slot]
            .launch
            .as_mut()
            .expect("checkpoint child is installed");
        assert!(
            self.goal
                .as_mut()
                .expect("checkpoint child has a goal")
                .charge_reply(launch.handle, reply.bytes(false).len())
                .is_ok(),
            "checkpoint reply fits its reserved budget"
        );
        launch.reply = Some(reply);
        self.stop_task(slot, fs, completion);
        self.wake_goal_monitor();
    }
}
