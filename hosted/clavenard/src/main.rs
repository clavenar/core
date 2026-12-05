mod audit;
mod backend;
mod backup;
mod boot_deadline;
mod broker;
mod cgroup;
mod checkpoint;
mod definitions;
mod events;
mod goals;
mod ledger;
mod linux_elf;
mod local;
mod machine;
mod mcp;
mod notify;
mod process;
mod protocol;

mod publication;
mod reflex;
mod sandbox;
mod seccomp;
mod signals;

mod store;

mod tool_ledger;

use definitions::DefinitionPin;
use events::EventQuery;
use goals::{EgressPolicy, GoalId};
use protocol::{CreateGoal, Operation, Reply};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage: clavenard serve ABSOLUTE_RUNTIME_DIR [--config FILE | --sandbox PROFILE | --machine PROFILE] [--state DIRECTORY] [--agents FILE] [--broker FILE] [--publish-dir DIRECTORY]
       clavenard --ledger-schema
       clavenard backup STATE_DIRECTORY NEW_BACKUP_DIRECTORY [--publish-dir DIRECTORY | --preserve-archive HASH]
       clavenard extract-publication BACKUP GOAL_ID NEW_FILE --sha256 HASH --review-sha256 HASH
       clavenard verify-backup DIRECTORY [--check-migration] --sha256 HASH
       clavenard restore DIRECTORY NEW_STATE_DIRECTORY --sha256 HASH
       clavenard inspect-machine PROFILE
       clavenard mcp ABSOLUTE_RUNTIME_DIR GOAL_ID --audit-sha256 HASH
       clavenard verify-audit FILE [--sha256 HASH]
       clavenard verify-audit FILE --sha256 HASH --source-audit FILE --source-sha256 HASH [--backup DIRECTORY [--backup-sha256 HASH]]
       clavenard <features|definitions> ABSOLUTE_RUNTIME_DIR
       clavenard goal ABSOLUTE_RUNTIME_DIR create NAME [--timeout-ms N] [--cpu-ms N] [--workspace-bytes N] [--model-tokens N] [--inference-requests N] [--model-cost-usd-micros N] [--tool-calls N] [--egress offline | --classification LABEL] [--sandbox-sha256 HASH] [--definition NAME --definition-sha256 HASH]
       clavenard goal ABSOLUTE_RUNTIME_DIR create NAME --egress offline (--child-cpu-ms N [--child-memory-mib N] [--child-deadline-ms N] [--child-limit N] | --parent GOAL_ID --cpu-ms N [--parent-input GRANT_ID] [--workspace-bytes N]) [--timeout-ms N] [--sandbox-sha256 HASH]
       clavenard goal ABSOLUTE_RUNTIME_DIR <status|close|start|pause|cancel|usage|input-status|audit> ID
       clavenard goal ABSOLUTE_RUNTIME_DIR result ID [--show-protected]
       clavenard goal ABSOLUTE_RUNTIME_DIR events ID [--after SEQ] [--limit N] [--category NAME] [--reason CODE]
       clavenard goal ABSOLUTE_RUNTIME_DIR revoke-input ID [--grant-id GRANT]
       clavenard goal ABSOLUTE_RUNTIME_DIR release-claim ID GENERATION CLAIM
       clavenard goal ABSOLUTE_RUNTIME_DIR claim ID GENERATION CHECKPOINT_SHA256
       clavenard goal ABSOLUTE_RUNTIME_DIR forget ID [--audit-sha256 HASH]
       clavenard goal ABSOLUTE_RUNTIME_DIR checkpoint ID [--show-protected]
       clavenard goal ABSOLUTE_RUNTIME_DIR resume ID GENERATION [--checkpoint-sha256 HASH] [--claim-id CLAIM]
       clavenard goal DIRECTORY grant-publication-input GOAL_ID SOURCE_ID --review-sha256 HASH [--archive-sha256 HASH]
       clavenard goal ABSOLUTE_RUNTIME_DIR grant-tool-input ID REQUEST
       clavenard goal ABSOLUTE_RUNTIME_DIR grant-input ID FILE [--native-tree-receipt FILE | --reissue-grant GRANT_ID]
       clavenard model ABSOLUTE_RUNTIME_DIR reserve GOAL REQUEST TOKENS
       clavenard model ABSOLUTE_RUNTIME_DIR budget GOAL
       clavenard model ABSOLUTE_RUNTIME_DIR <dispatch|cancel> GOAL REQUEST
       clavenard model ABSOLUTE_RUNTIME_DIR status GOAL REQUEST [--show-protected]
       clavenard tool ABSOLUTE_RUNTIME_DIR reserve GOAL REQUEST PLAN
       clavenard tool ABSOLUTE_RUNTIME_DIR budget GOAL
       clavenard tool ABSOLUTE_RUNTIME_DIR <dispatch|status|cancel> GOAL REQUEST
       clavenard publication ABSOLUTE_RUNTIME_DIR stage GOAL TARGET [--mcp-evidence REQUEST]
       clavenard publication ABSOLUTE_RUNTIME_DIR <approve|commit> GOAL REVIEW_SHA256
       clavenard publication ABSOLUTE_RUNTIME_DIR diff GOAL [--base-archive FILE]
       clavenard publication ABSOLUTE_RUNTIME_DIR <status|discard> GOAL
       clavenard reflex ABSOLUTE_RUNTIME_DIR arm GOAL CATEGORY REASON THRESHOLD [--mode observe|preview|revoke-input] [--timeout-ms N]
       clavenard reflex ABSOLUTE_RUNTIME_DIR <collect|disarm> GOAL GENERATION
       clavenard reflex ABSOLUTE_RUNTIME_DIR <status|metrics> GOAL
       clavenard goal ABSOLUTE_RUNTIME_DIR list";

fn goal_operation(args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let arguments = args
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "goal arguments must be UTF-8"))?;
    match arguments.as_slice() {
        [action] if action == "list" => Ok(Operation::GoalList {}),
        [action, name, options @ ..] if action == "create" => goal_create(name, options),
        [action, raw_id, request_id] if action == "grant-tool-input" => {
            let id = GoalId::try_from(raw_id.clone())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            Ok(Operation::GoalGrantToolInput {
                id,
                request_id: request_id.clone(),
            })
        }
        [action, target, source, flag, digest, tail @ ..]
            if action == "grant-publication-input" && flag == "--review-sha256" =>
        {
            let invalid = |detail| io::Error::new(io::ErrorKind::InvalidInput, detail);
            let archive_manifest_sha256 = match tail {
                [] => None,
                [flag, hash] if flag == "--archive-sha256" && protocol::valid_sha256(hash) => {
                    Some(hash.clone())
                }
                _ => {
                    return Err(invalid(
                        "expected --archive-sha256 with a lowercase SHA-256",
                    ));
                }
            };
            if !protocol::valid_sha256(digest) {
                return Err(invalid("expected the lowercase review SHA-256"));
            }
            Ok(Operation::GoalGrantPublicationInput {
                id: GoalId::try_from(target.clone()).map_err(invalid)?,
                archive_manifest_sha256,
                source_goal: GoalId::try_from(source.clone()).map_err(invalid)?,
                review_sha256: digest.clone(),
            })
        }
        [action, raw_id, path, receipt @ ..] if action == "grant-input" => {
            let id = GoalId::try_from(raw_id.clone())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let path = std::env::current_dir()?.join(path);
            let bytes = sandbox::InputGrant::read_file(&path)?;
            let (native_tree, reissue_grant) = match receipt {
                [] => (None, None),
                [flag, file] if flag == "--native-tree-receipt" => (
                    Some(sandbox::NativeTreeSource::from_export(
                        &std::env::current_dir()?.join(file),
                        &bytes,
                    )?),
                    None,
                ),
                [flag, grant] if flag == "--reissue-grant" && protocol::valid_id(grant) => {
                    (None, Some(grant.clone()))
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "expected --native-tree-receipt FILE or --reissue-grant GRANT_ID",
                    ));
                }
            };
            Ok(Operation::GoalGrantInput {
                id,
                data_hex: protocol::encode_hex(&bytes),
                native_tree,
                reissue_grant,
            })
        }
        [action, value, generation, claim] if action == "release-claim" => {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            Ok(Operation::CheckpointRelease {
                id: GoalId::try_from(value.clone()).map_err(|_| invalid())?,
                generation: generation.parse().map_err(|_| invalid())?,
                claim_id: claim.clone(),
            })
        }
        [action, value, generation, digest] if action == "claim" => {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            Ok(Operation::CheckpointClaim {
                id: GoalId::try_from(value.clone()).map_err(|_| invalid())?,
                generation: generation.parse().map_err(|_| invalid())?,
                checkpoint_sha256: digest.clone(),
            })
        }
        [action, value, generation, proof @ ..] if action == "resume" => {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            let mut checkpoint_sha256 = None;
            let mut claim_id = None;
            let options = proof.chunks_exact(2);
            if !options.remainder().is_empty() {
                return Err(invalid());
            }
            for [flag, value] in options.map(|pair| [&pair[0], &pair[1]]) {
                match flag.as_str() {
                    "--checkpoint-sha256" if checkpoint_sha256.is_none() => {
                        checkpoint_sha256 = Some(value.clone())
                    }
                    "--claim-id" if claim_id.is_none() => claim_id = Some(value.clone()),
                    _ => return Err(invalid()),
                }
            }
            Ok(Operation::GoalResume {
                id: GoalId::try_from(value.clone()).map_err(|_| invalid())?,
                generation: generation.parse().map_err(|_| invalid())?,
                checkpoint_sha256,
                claim_id,
            })
        }
        [action, value, options @ ..] if action == "events" => event_query(value, options),
        [action, value, options @ ..] if action == "revoke-input" => {
            let id = GoalId::try_from(value.clone())
                .map_err(|detail| io::Error::new(io::ErrorKind::InvalidInput, detail))?;
            let grant_id = match options {
                [] => None,
                [flag, id] if flag == "--grant-id" => Some(id.clone()),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
            };
            Ok(Operation::GoalRevokeInput { id, grant_id })
        }
        [action, value, options @ ..] if action == "forget" => {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            let audit_sha256 = match options {
                [] => None,
                [flag, hash] if flag == "--audit-sha256" => Some(hash.clone()),
                _ => return Err(invalid()),
            };
            Ok(Operation::GoalForget {
                id: GoalId::try_from(value.clone()).map_err(|_| invalid())?,
                audit_sha256,
            })
        }
        [action, value, options @ ..] if matches!(action.as_str(), "result" | "checkpoint") => {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            let show_protected = match options {
                [] => false,
                [flag] if flag == "--show-protected" => true,
                _ => return Err(invalid()),
            };
            let id = GoalId::try_from(value.clone())
                .map_err(|detail| io::Error::new(io::ErrorKind::InvalidInput, detail))?;
            Ok(if action == "checkpoint" {
                Operation::CheckpointInspect { id, show_protected }
            } else {
                Operation::GoalResult { id, show_protected }
            })
        }
        [action, value] => {
            let id = GoalId::try_from(value.clone())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            match action.as_str() {
                "cancel" => Ok(Operation::GoalCancel { id }),
                "usage" => Ok(Operation::GoalUsage { id }),
                "input-status" => Ok(Operation::GoalInputStatus { id }),
                "audit" => Ok(Operation::GoalAudit { id }),
                "pause" => Ok(Operation::GoalPause { id }),
                "start" => Ok(Operation::GoalStart { id }),
                "status" => Ok(Operation::GoalStatus { id }),
                "close" => Ok(Operation::GoalClose { id }),
                _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
            }
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn event_query(raw_id: &str, values: &[String]) -> io::Result<Operation> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let id = GoalId::try_from(raw_id.to_owned())
        .map_err(|detail| io::Error::new(io::ErrorKind::InvalidInput, detail))?;
    let mut query = EventQuery::default();
    let mut after = None;
    let pairs = values.chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err(invalid());
    }
    for [flag, value] in pairs.map(|pair| [&pair[0], &pair[1]]) {
        match flag.as_str() {
            "--after" if after.is_none() => after = Some(value.parse().map_err(|_| invalid())?),
            "--limit" if query.limit.is_none() => {
                query.limit = Some(value.parse().map_err(|_| invalid())?)
            }
            "--category" if query.category.is_none() => {
                query.category = Some(
                    serde_json::from_value(serde_json::Value::String(value.clone()))
                        .map_err(|_| invalid())?,
                );
            }
            "--reason" if query.reason.is_none() => {
                query.reason = Some(
                    serde_json::from_value(serde_json::Value::String(value.clone()))
                        .map_err(|_| invalid())?,
                );
            }
            _ => return Err(invalid()),
        }
    }
    query.after = after.unwrap_or_default();
    Ok(Operation::GoalEvents { id, query })
}

fn goal_create(name: &str, options: &[String]) -> io::Result<Operation> {
    let bad_options = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mut timeout_ms = None;
    let mut cpu_ms = None;
    let mut workspace_bytes = None;
    let mut child_cpu_ms = None;
    let mut child_memory_mib = None;
    let mut child_deadline_ms = None;
    let mut child_limit = None;
    let mut parent = None;
    let mut parent_input = None;
    let mut model_tokens = None;
    let mut inference_requests = None;
    let mut model_cost_usd_micros = None;
    let mut tool_calls = None;
    let mut def_name = None;
    let mut def_pin = None;
    let mut egress = None;
    let mut sandbox_sha256 = None;
    let pairs = options.chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err(bad_options());
    }
    for [flag, value] in pairs.map(|pair| [&pair[0], &pair[1]]) {
        match flag.as_str() {
            "--timeout-ms" if timeout_ms.is_none() => {
                timeout_ms = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--cpu-ms" if cpu_ms.is_none() => {
                cpu_ms = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--workspace-bytes" if workspace_bytes.is_none() => {
                workspace_bytes = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--child-cpu-ms" if child_cpu_ms.is_none() => {
                child_cpu_ms = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--child-memory-mib" if child_memory_mib.is_none() => {
                child_memory_mib = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--child-deadline-ms" if child_deadline_ms.is_none() => {
                child_deadline_ms = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--child-limit" if child_limit.is_none() => {
                child_limit = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--parent" if parent.is_none() => {
                parent = Some(GoalId::try_from(value.clone()).map_err(|_| bad_options())?)
            }
            "--parent-input" if parent_input.is_none() => parent_input = Some(value.clone()),
            "--model-tokens" if model_tokens.is_none() => {
                model_tokens = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--inference-requests" if inference_requests.is_none() => {
                inference_requests = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--model-cost-usd-micros" if model_cost_usd_micros.is_none() => {
                model_cost_usd_micros = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--tool-calls" if tool_calls.is_none() => {
                tool_calls = Some(value.parse().map_err(|_| bad_options())?)
            }
            "--egress" if egress.is_none() && value == "offline" => {
                egress = Some(EgressPolicy::Offline)
            }
            "--classification" if egress.is_none() => {
                egress = Some(match value.as_str() {
                    "internal" => EgressPolicy::Internal,
                    "confidential" => EgressPolicy::Confidential,
                    "secret" => EgressPolicy::Secret,
                    _ => return Err(bad_options()),
                })
            }
            "--definition" if def_name.is_none() => def_name = Some(value.clone()),
            "--definition-sha256" if def_pin.is_none() => def_pin = Some(value.clone()),
            "--sandbox-sha256" if sandbox_sha256.is_none() => sandbox_sha256 = Some(value.clone()),
            _ => return Err(bad_options()),
        }
    }
    let definition = match (def_name, def_pin) {
        (None, None) => None,
        (Some(name), Some(sha256)) => Some(DefinitionPin { name, sha256 }),
        _ => return Err(bad_options()),
    };
    Ok(Operation::GoalCreate(CreateGoal {
        name: name.into(),
        timeout_ms,
        cpu_ms,
        workspace_bytes,
        child_cpu_ms,
        child_memory_mib,
        child_deadline_ms,
        child_limit,
        parent,
        parent_input,
        definition,
        model_tokens,
        inference_requests,
        model_cost_usd_micros,
        tool_calls,
        egress: egress.unwrap_or_default(),
        sandbox_sha256,
    }))
}

fn model_operation(args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let args = args
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    match args.as_slice() {
        [verb, goal, request_id, tokens] if verb == "reserve" => Ok(Operation::ModelReserve {
            id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
            request_id: request_id.clone(),
            tokens: tokens.parse().map_err(|_| invalid())?,
        }),
        [verb, goal] if verb == "budget" => Ok(Operation::ModelBudget {
            id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
        }),
        [verb, goal, request_id, option] if verb == "status" && option == "--show-protected" => {
            Ok(Operation::ModelStatus {
                id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
                request_id: request_id.clone(),
                show_protected: true,
            })
        }
        [verb, goal, request_id] if matches!(verb.as_str(), "status" | "cancel" | "dispatch") => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            let request_id = request_id.clone();
            Ok(match verb.as_str() {
                "status" => Operation::ModelStatus {
                    id,
                    request_id,
                    show_protected: false,
                },
                "cancel" => Operation::ModelCancel { id, request_id },
                "dispatch" => Operation::ModelDispatch { id, request_id },
                _ => unreachable!("checked model command"),
            })
        }
        _ => Err(invalid()),
    }
}

fn tool_operation(args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let args = args
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    match args.as_slice() {
        [verb, goal, request_id, plan_id] if verb == "reserve" => Ok(Operation::ToolReserve {
            id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
            request_id: request_id.clone(),
            plan_id: plan_id.clone(),
        }),
        [verb, goal] if verb == "budget" => Ok(Operation::ToolBudget {
            id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
        }),
        [verb, goal, request_id] => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            let request_id = request_id.clone();
            match verb.as_str() {
                "status" => Ok(Operation::ToolStatus { id, request_id }),
                "cancel" => Ok(Operation::ToolCancel { id, request_id }),
                "dispatch" => Ok(Operation::ToolDispatch { id, request_id }),
                _ => Err(invalid()),
            }
        }
        _ => Err(invalid()),
    }
}

fn publication_operation(args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let args = args
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    match args.as_slice() {
        [verb, goal, target, tool @ ..] if verb == "stage" => {
            let tool_request_id = match tool {
                [] => None,
                [flag, request] if flag == "--mcp-evidence" => Some(request.clone()),
                _ => return Err(invalid()),
            };
            Ok(Operation::PublicationStage {
                id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
                target: target.clone(),
                tool_request_id,
            })
        }
        [verb, goal, review] if matches!(verb.as_str(), "approve" | "commit") => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            let review_sha256 = review.clone();
            Ok(if verb == "approve" {
                Operation::PublicationApprove { id, review_sha256 }
            } else {
                Operation::PublicationCommit { id, review_sha256 }
            })
        }
        [verb, goal, options @ ..] if verb == "diff" => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            let base_archive_hex = match options {
                [] => None,
                [flag, path] if flag == "--base-archive" => {
                    let absolute = std::env::current_dir()?.join(path);
                    let bytes = sandbox::InputGrant::read_file(&absolute)?;
                    Some(protocol::encode_hex(&bytes))
                }
                _ => return Err(invalid()),
            };
            Ok(Operation::PublicationDiff {
                id,
                base_archive_hex,
            })
        }
        [verb, goal] => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            match verb.as_str() {
                "discard" => Ok(Operation::PublicationDiscard { id }),
                "status" => Ok(Operation::PublicationStatus { id }),
                _ => Err(invalid()),
            }
        }
        _ => Err(invalid()),
    }
}

fn reflex_operation(args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let args = args
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    match args.as_slice() {
        [verb, goal, category, reason, threshold, options @ ..] if verb == "arm" => {
            let mut mode = None;
            let mut timeout_ms = None;
            for option in options.chunks(2) {
                let [flag, value] = option else {
                    return Err(invalid());
                };
                match flag.as_str() {
                    "--mode" if mode.is_none() => {
                        mode = Some(
                            serde_json::from_value(serde_json::Value::String(value.clone()))
                                .map_err(|_| invalid())?,
                        );
                    }
                    "--timeout-ms" if timeout_ms.is_none() => {
                        timeout_ms = Some(value.parse().map_err(|_| invalid())?);
                    }
                    _ => return Err(invalid()),
                }
            }
            Ok(Operation::ReflexArm {
                id: GoalId::try_from(goal.clone()).map_err(|_| invalid())?,
                rule: reflex::Rule {
                    category: serde_json::from_value(serde_json::Value::String(category.clone()))
                        .map_err(|_| invalid())?,
                    reason: serde_json::from_value(serde_json::Value::String(reason.clone()))
                        .map_err(|_| invalid())?,
                    threshold: threshold.parse().map_err(|_| invalid())?,
                    mode: mode.unwrap_or_default(),
                    timeout_ms,
                },
            })
        }
        [verb, goal, generation] if matches!(verb.as_str(), "collect" | "disarm") => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            let generation = generation.parse().map_err(|_| invalid())?;
            Ok(if verb == "collect" {
                Operation::ReflexCollect { id, generation }
            } else {
                Operation::ReflexDisarm { id, generation }
            })
        }
        [verb, goal] if matches!(verb.as_str(), "status" | "metrics") => {
            let id = GoalId::try_from(goal.clone()).map_err(|_| invalid())?;
            Ok(if verb == "status" {
                Operation::ReflexStatus { id }
            } else {
                Operation::ReflexMetrics { id }
            })
        }
        _ => Err(invalid()),
    }
}

fn display(response: protocol::Response) -> io::Result<ExitCode> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &response)?;
    writeln!(output)?;
    Ok(if matches!(response.result, Reply::Error { .. }) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn read_audit(path: &std::path::Path) -> io::Result<audit::Packet> {
    let path = std::env::current_dir()?.join(path);
    let response: protocol::Response =
        serde_json::from_slice(&sandbox::read_regular(&path, 32 * 1024)?)?;
    let Reply::GoalAudit { packet } = response.result else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a Hosted goal audit",
        ));
    };
    if response.version != protocol::VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported audit protocol version",
        ));
    }
    Ok(packet)
}

fn verify_audit(path: PathBuf, options: impl Iterator<Item = OsString>) -> io::Result<ExitCode> {
    let options: Vec<_> = options.collect();
    let packet = read_audit(&path)?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mut output = io::stdout().lock();
    match options.as_slice() {
        [] => serde_json::to_writer(&mut output, &packet.verify(None)?)?,
        [flag, expected] if flag == "--sha256" => {
            let expected = expected.to_str().ok_or_else(invalid)?;
            serde_json::to_writer(&mut output, &packet.verify(Some(expected))?)?;
        }
        [
            flag,
            expected,
            source_flag,
            source,
            pin_flag,
            pin,
            tail @ ..,
        ] if flag == "--sha256"
            && source_flag == "--source-audit"
            && pin_flag == "--source-sha256" =>
        {
            let source = read_audit(std::path::Path::new(source))?;
            let proof = packet.verify_source(
                expected.to_str().ok_or_else(invalid)?,
                &source,
                pin.to_str().ok_or_else(invalid)?,
            )?;
            match tail {
                [] => {}
                [flag, directory] if flag == "--backup" => {
                    let location = std::env::current_dir()?.join(directory);
                    proof.verify_archive(&location, &source, None)?;
                }
                [flag, directory, pin_flag, hash]
                    if flag == "--backup" && pin_flag == "--backup-sha256" =>
                {
                    let location = std::env::current_dir()?.join(directory);
                    let sha = hash
                        .to_str()
                        .filter(|pin| protocol::valid_sha256(pin))
                        .ok_or_else(invalid)?;
                    proof.verify_archive(&location, &source, Some(sha))?;
                }
                _ => return Err(invalid()),
            }
            serde_json::to_writer(&mut output, &proof)?;
        }
        _ => return Err(invalid()),
    }
    writeln!(output)?;
    Ok(ExitCode::SUCCESS)
}

fn parse_snapshot_pin(mut args: impl Iterator<Item = OsString>) -> io::Result<String> {
    match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(value), None) if flag == "--sha256" => value.into_string().ok(),
        _ => None,
    }
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))
}

fn run() -> io::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some("--version".as_ref()) && args.next().is_none() {
        println!(
            "clavenard {} (protocol {})",
            env!("CARGO_PKG_VERSION"),
            protocol::VERSION
        );
        return Ok(ExitCode::SUCCESS);
    }
    if command.as_deref() == Some("--ledger-schema".as_ref()) && args.next().is_none() {
        println!("{}", store::SCHEMA_VERSION);
        return Ok(ExitCode::SUCCESS);
    }
    if command.as_deref() == Some("--help".as_ref()) && args.next().is_none() {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let runtime = args.next().map(PathBuf::from);
    let Some(runtime) = runtime else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    };
    let operation = match command.as_deref().and_then(|value| value.to_str()) {
        Some("mcp") => {
            let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            let id = args
                .next()
                .and_then(|id| id.into_string().ok())
                .and_then(|id| GoalId::try_from(id).ok())
                .ok_or_else(invalid)?;
            if args.next().as_deref() != Some("--audit-sha256".as_ref()) {
                return Err(invalid());
            }
            let expected = args
                .next()
                .and_then(|hash| hash.into_string().ok())
                .filter(|hash| protocol::valid_sha256(hash))
                .ok_or_else(invalid)?;
            if args.next().is_some() {
                return Err(invalid());
            }
            mcp::serve(runtime, id, expected)?;
            return Ok(ExitCode::SUCCESS);
        }
        Some("backup") => {
            let output = args
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))?;
            let current = std::env::current_dir()?;
            use backup::PublicationSelection;
            let source = args.next();
            let value = args.next();
            let published_root;
            let selection = match (source.as_deref(), value.as_deref(), args.next()) {
                (None, None, None) => PublicationSelection::Ledger,
                (Some(flag), Some(path), None) if flag == "--publish-dir" => {
                    published_root = current.join(path);
                    PublicationSelection::Live(&published_root)
                }
                (Some(flag), Some(pin), None) if flag == "--preserve-archive" => {
                    PublicationSelection::Recovered(
                        pin.to_str()
                            .filter(|pin| protocol::valid_sha256(pin))
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "expected the original backup SHA-256",
                                )
                            })?,
                    )
                }
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
            };
            let receipt =
                backup::capture(&current.join(runtime), &current.join(output), selection)?;
            println!("{}", serde_json::to_string(&receipt)?);
            return Ok(ExitCode::SUCCESS);
        }
        Some("restore") => {
            let current = std::env::current_dir()?;
            let destination = args
                .next()
                .map(|directory| current.join(directory))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))?;
            let expected = parse_snapshot_pin(args)?;
            let receipt = backup::restore(&current.join(runtime), &destination, &expected)?;
            println!("{}", serde_json::to_string(&receipt)?);
            return Ok(ExitCode::SUCCESS);
        }
        Some("extract-publication") => {
            let input = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
            let current = std::env::current_dir()?;
            let goal = args
                .next()
                .and_then(|id| id.into_string().ok())
                .and_then(|id| crate::goals::GoalId::try_from(id).ok())
                .ok_or_else(input)?;
            let target = current.join(args.next().ok_or_else(input)?);
            let (expected, review) = match (
                args.next(),
                args.next(),
                args.next(),
                args.next(),
                args.next(),
            ) {
                (Some(sha), Some(pin), Some(approval), Some(review), None)
                    if sha == "--sha256" && approval == "--review-sha256" =>
                {
                    (
                        pin.into_string().map_err(|_| input())?,
                        review.into_string().map_err(|_| input())?,
                    )
                }
                _ => return Err(input()),
            };
            let receipt =
                backup::extract(&current.join(runtime), &expected, &goal, &review, &target)?;
            println!("{}", serde_json::to_string(&receipt)?);
            return Ok(ExitCode::SUCCESS);
        }
        Some("verify-backup") => {
            let mut args = args.peekable();
            let check_migration = args.next_if(|flag| flag == "--check-migration").is_some();
            let expected = parse_snapshot_pin(args)?;
            let source = std::env::current_dir()?.join(runtime);
            let receipt = if check_migration {
                serde_json::to_string(&backup::verify_migration(&source, &expected)?)?
            } else {
                serde_json::to_string(&backup::verify(&source, &expected)?)?
            };
            println!("{receipt}");
            return Ok(ExitCode::SUCCESS);
        }
        Some("inspect-machine") if args.next().is_none() => {
            let path = std::env::current_dir()?.join(runtime);
            let info = machine::MachinePlan::inspect(&path)?;
            println!("{}", serde_json::to_string(&info)?);
            return Ok(ExitCode::SUCCESS);
        }
        Some("verify-audit") => return verify_audit(runtime, args),
        Some("serve") => {
            let mut settings = local::ServeSettings::default();
            let mut state = None;
            let mut config = None;
            while let Some(flag) = args.next() {
                let Some(path) = args.next().map(PathBuf::from) else {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
                };
                match flag.to_str() {
                    Some("--config") if config.is_none() => config = Some(path),
                    Some("--state") if state.is_none() => state = Some(path),
                    Some("--sandbox") if settings.sandbox.is_none() => {
                        settings.sandbox = Some(path)
                    }
                    Some("--machine") if settings.machine.is_none() => {
                        settings.machine = Some(path)
                    }
                    Some("--agents") if settings.agents.is_none() => settings.agents = Some(path),
                    Some("--broker") if settings.broker.is_none() => settings.broker = Some(path),
                    Some("--publish-dir") if settings.publish_dir.is_none() => {
                        settings.publish_dir = Some(path)
                    }
                    _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
                }
            }
            if let Some(config) = config {
                if [
                    &settings.sandbox,
                    &settings.machine,
                    &settings.agents,
                    &settings.broker,
                    &settings.publish_dir,
                ]
                .into_iter()
                .any(Option::is_some)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--config supplies all execution and provider settings",
                    ));
                }
                settings = local::ServeSettings::load(&config)?;
            }
            local::serve(&runtime, state.as_deref(), &settings)?;
            return Ok(ExitCode::SUCCESS);
        }
        Some("definitions") if args.next().is_none() => Operation::Definitions {},
        Some("features") if args.next().is_none() => Operation::Features {},
        Some("publication") => publication_operation(args)?,
        Some("tool") => tool_operation(args)?,
        Some("model") => model_operation(args)?,
        Some("reflex") => reflex_operation(args)?,
        Some("goal") => goal_operation(args)?,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    };
    display(local::call(&runtime, operation)?)
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("clavenard: {error}");
        ExitCode::FAILURE
    })
}
