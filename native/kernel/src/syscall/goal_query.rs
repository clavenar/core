//! Decode goal query selectors and copy their results to the caller.

use clv_abi::agent::SHA256_BYTES;
use clv_abi::audit::{
    EgressOperation, EncodedPublicationRecord, EncodedPublicationRecordWithDigest,
    EncodedPublicationRecordWithStager, GOAL_AUDIT_EGRESS, GOAL_AUDIT_FILE_GRANTS,
    GOAL_AUDIT_HTTPS, GOAL_AUDIT_HTTPS_DENIALS, GOAL_AUDIT_REFLEXES, PUBLICATION_AUDIT_WITH_DIGEST,
    PUBLICATION_AUDIT_WITH_STAGER, PublicationAuditView, ReadAuditView, ReadLimitScope,
};
use clv_abi::budget::{
    CPU_TIME_NANOSECONDS, CPU_TIME_USAGE, GoalBudgetScope, HTTPS_RX_BUDGET, HTTPS_TX_BUDGET,
    MODEL_TOKEN_BUDGET, MODEL_TOKEN_LIMIT_CONFIGURED, READ_BYTES_BUDGET, REPLACEMENT_BYTES_BUDGET,
    WRITABLE_HELPER_LIMIT, WRITABLE_PAGE_USAGE, WritablePages,
};
use clv_abi::goal::{
    GOAL_STATUS_DURABLE, GOAL_STATUS_DURABLE_DIGEST, GOAL_STATUS_DURABLE_FAILURE,
    GOAL_STATUS_DURABLE_HEALTH, GOAL_STATUS_EGRESS, GOAL_STATUS_GUEST_ONLY, GOAL_STATUS_HTTPS,
    GOAL_STATUS_HTTPS_FINGERPRINT, GoalMonitorKind,
};
use clv_abi::net::HttpsRequest;
use clv_abi::{
    SYS_GOAL_AUDIT, SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER, SYS_GOAL_READ_AUDIT,
    SYS_GOAL_RENAME_AUDIT, SYS_GOAL_REPLY_AUDIT, SYSCALL_ERROR,
};

use crate::arch::TrapFrame;
use crate::fs::ramfs::RamFs;
use crate::memory::usercopy::UserMemory;
use crate::scheduler::Scheduler;

pub(super) fn budget(scheduler: &Scheduler, frame: &mut TrapFrame) -> usize {
    let [goal, view, scope, selector, ..] = frame.arguments();
    let Some(scope) = GoalBudgetScope::from_register(scope) else {
        return SYSCALL_ERROR;
    };
    if view == WRITABLE_PAGE_USAGE {
        let pages = match selector {
            0 => scheduler.goal_writable_pages(goal, scope),
            WRITABLE_HELPER_LIMIT => {
                scheduler
                    .goal_budgets(goal, scope)
                    .map(|budgets| WritablePages {
                        limit: budgets.helper_writable_page_limit,
                        ..WritablePages::default()
                    })
            }
            _ => None,
        };
        let Some(pages) = pages else {
            return SYSCALL_ERROR;
        };
        let (version, total, helpers, limit) = pages.registers();
        frame.results()[1..].copy_from_slice(&[total, helpers, limit]);
        return version;
    }
    let Some(budgets) = scheduler.goal_budgets(goal, scope) else {
        return SYSCALL_ERROR;
    };
    let (flags, allowance, used) = match view {
        HTTPS_TX_BUDGET => budgets.https_tx.registers(),
        HTTPS_RX_BUDGET => budgets.https_rx.registers(),
        CPU_TIME_USAGE => {
            let divisor = match selector {
                0 => core::time::Duration::from_millis(1).as_nanos() as usize,
                CPU_TIME_NANOSECONDS => 1,
                _ => return SYSCALL_ERROR,
            };
            frame.results()[1..].copy_from_slice(&[
                budgets.cpu.limit_ns.unwrap_or(0) / divisor,
                budgets.helper_cpu.used_ns / divisor,
                budgets.helper_cpu.limit_ns.unwrap_or(0) / divisor,
            ]);
            return budgets.cpu.used_ns / divisor;
        }
        READ_BYTES_BUDGET => match selector {
            scope if scope == ReadLimitScope::Goal as usize => budgets.read.registers(),
            scope if scope == ReadLimitScope::Helper as usize => budgets.helper_read.registers(),
            _ => return SYSCALL_ERROR,
        },
        REPLACEMENT_BYTES_BUDGET => budgets.replacement.registers(),
        MODEL_TOKEN_BUDGET => {
            let Some((tokens, limit)) = budgets.model_tokens else {
                return SYSCALL_ERROR;
            };
            let (mut flags, prompt, generated) = tokens.registers();
            if let Some(limit) = limit {
                flags |= MODEL_TOKEN_LIMIT_CONFIGURED;
                frame.results()[3] = limit;
            }
            (flags, prompt, generated)
        }
        _ => {
            let (flags, available, reserved, spent) = budgets.reply.registers();
            frame.results()[1..].copy_from_slice(&[available, reserved, spent]);
            return flags;
        }
    };
    frame.results()[1..3].copy_from_slice(&[allowance, used]);
    flags
}

pub(super) fn audit(
    number: usize,
    scheduler: &Scheduler,
    memory: UserMemory,
    frame: &mut TrapFrame,
) -> usize {
    let [goal, address, capacity, view, selector, ..] = frame.arguments();
    let copy = |bytes: &[u8]| memory.copy_to_user(bytes, address, capacity);
    let with_total = |(count, overwritten, total)| {
        frame.results()[2] = total;
        (count, overwritten)
    };
    let report = match number {
        SYS_GOAL_AUDIT => match view {
            0 => scheduler.goal_delegation_audit(goal, copy),
            GOAL_AUDIT_EGRESS => {
                let operation = match selector {
                    0 => Some(None),
                    code => EgressOperation::from_code(code as u64).map(Some),
                };
                operation
                    .and_then(|operation| scheduler.goal_egress_audit(goal, operation, copy))
                    .map(with_total)
            }
            GOAL_AUDIT_REFLEXES => scheduler.goal_reflex_audit(goal, copy),
            GOAL_AUDIT_HTTPS => scheduler.goal_https_audit(goal, selector, copy),
            GOAL_AUDIT_HTTPS_DENIALS => {
                let operation = match selector {
                    0 => Some(None),
                    code => HttpsRequest::from_raw(code - 1).map(Some),
                };
                operation
                    .and_then(|operation| scheduler.goal_https_denials(goal, operation, copy))
                    .map(with_total)
            }
            GOAL_AUDIT_FILE_GRANTS if selector == 0 => scheduler.goal_file_grant_audit(goal, copy),
            clv_abi::wasm::GOAL_AUDIT_WASM => scheduler.goal_wasm_audit(goal, selector, copy),
            _ => None,
        },
        SYS_GOAL_REPLY_AUDIT => scheduler.goal_reply_audit(goal, copy).map(with_total),
        SYS_GOAL_RENAME_AUDIT => scheduler.goal_staging_audit(goal, view, copy),
        SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER => {
            let record_bytes = if selector & PUBLICATION_AUDIT_WITH_DIGEST != 0 {
                size_of::<EncodedPublicationRecordWithDigest>()
            } else if selector & PUBLICATION_AUDIT_WITH_STAGER != 0 {
                size_of::<EncodedPublicationRecordWithStager>()
            } else {
                size_of::<EncodedPublicationRecord>()
            };
            PublicationAuditView::from_register(
                selector & !(PUBLICATION_AUDIT_WITH_STAGER | PUBLICATION_AUDIT_WITH_DIGEST),
            )
            .and_then(|projection| {
                // This call uses the fourth argument as the row index.
                scheduler.goal_publication_audit(goal, view, projection, record_bytes, copy)
            })
            .map(|(count, overwritten, reviewer)| {
                frame.results()[2] = reviewer;
                frame.results()[3] = goal;
                (count, overwritten)
            })
        }
        SYS_GOAL_READ_AUDIT => ReadAuditView::from_register(view)
            .and_then(|view| {
                let kind = match selector {
                    0 => None,
                    code => Some(
                        GoalMonitorKind::from_register(code)
                            .filter(|kind| kind.is_read_denial_watch())?,
                    ),
                };
                scheduler.goal_read_audit(goal, view, kind, copy)
            })
            .map(|(count, overwritten, spent, denials)| {
                frame.results()[2] = spent;
                frame.results()[3] = denials;
                (count, overwritten)
            }),
        _ => None,
    };
    report.map_or(SYSCALL_ERROR, |(count, overwritten)| {
        frame.results()[1] = overwritten;
        count
    })
}

pub(super) fn status(
    scheduler: &Scheduler,
    fs: &RamFs,
    memory: UserMemory,
    frame: &mut TrapFrame,
) -> usize {
    let [goal, view, address, capacity, ..] = frame.arguments();
    // Handle zero selects the filesystem journal.
    if goal != 0
        && matches!(
            view,
            GOAL_STATUS_DURABLE
                | GOAL_STATUS_DURABLE_HEALTH
                | GOAL_STATUS_DURABLE_DIGEST
                | GOAL_STATUS_DURABLE_FAILURE
        )
    {
        return SYSCALL_ERROR;
    }
    let report = match view {
        GOAL_STATUS_GUEST_ONLY => {
            return scheduler
                .goal_egress(goal)
                .map_or(SYSCALL_ERROR, |policy| usize::from(policy.is_guest_only()));
        }
        GOAL_STATUS_EGRESS => {
            return scheduler
                .goal_egress(goal)
                .map_or(SYSCALL_ERROR, |policy| policy as usize);
        }
        GOAL_STATUS_HTTPS => {
            return scheduler.goal_https_status(goal).map_or(
                SYSCALL_ERROR,
                |(peer, grants, timeout_ms)| {
                    frame.results()[1..3].copy_from_slice(&[usize::from(grants), timeout_ms]);
                    peer as usize
                },
            );
        }
        GOAL_STATUS_HTTPS_FINGERPRINT => {
            return scheduler
                .goal_https_fingerprint(goal, |digest| {
                    memory.copy_to_user(digest, address, capacity)
                })
                .map_or(SYSCALL_ERROR, |()| SHA256_BYTES);
        }
        GOAL_STATUS_DURABLE => scheduler
            .durable_rename_status()
            .map(|status| status.registers()),
        GOAL_STATUS_DURABLE_HEALTH => scheduler
            .durable_rename_health()
            .map(|health| health.registers()),
        GOAL_STATUS_DURABLE_FAILURE => scheduler.durable_rename_failure().map(|failure| {
            let (cause, generation, checksum) = failure.registers();
            (cause, generation, checksum, 0)
        }),
        GOAL_STATUS_DURABLE_DIGEST => scheduler.durable_rename_status().and_then(|status| {
            let receipt = status.receipt?;
            let (digest, revision) = fs.durable_batch()?;
            memory.copy_to_user(digest, address, capacity).then_some((
                SHA256_BYTES,
                receipt.generation.get() as usize,
                receipt.checksum as usize,
                revision.map_or(0, |revision| revision.get() as usize),
            ))
        }),
        _ => scheduler.goal_status(goal).map(|(status, deadline)| {
            let (state, child, value) = status.registers();
            (state, child, value, deadline.register())
        }),
    };
    report.map_or(SYSCALL_ERROR, |(primary, second, third, fourth)| {
        frame.results()[1..].copy_from_slice(&[second, third, fourth]);
        primary
    })
}
