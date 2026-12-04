//! Supervise the approved loopback provider worker separately from goal processes.

use crate::definitions::{ModelResult, OLLAMA_GENERATION_TOKENS, OLLAMA_PROMPT_TOKENS, Workflow};
use crate::goals::GoalId;
use crate::process::{Completion, Run, WorkerWait};
use crate::protocol::valid_id;
use crate::sandbox::read_regular;
use crate::tool_ledger::ToolResult;
use serde::Deserialize;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const PROVIDER_WALL_MS: u32 = 28_000;

pub struct Broker {
    script: PathBuf,
}

impl Broker {
    pub fn load(path: &Path) -> io::Result<Self> {
        read_regular(path, 64 * 1024)?;
        Ok(Self {
            script: path.to_owned(),
        })
    }

    pub fn plan(
        &self,
        goal: GoalId,
        request_id: String,
        workflow: Workflow,
        model: &str,
        port: u16,
    ) -> io::Result<ActiveEffect> {
        self.spawn(
            goal,
            request_id,
            EffectKind::Model,
            ["plan", workflow.name(), model, &port.to_string()],
        )
    }

    pub fn search(
        &self,
        goal: GoalId,
        request_id: String,
        workflow: Workflow,
        port: u16,
    ) -> io::Result<ActiveEffect> {
        let operation = format!("{}/{}", goal.as_str(), request_id);
        self.spawn(
            goal,
            request_id,
            EffectKind::Tool,
            ["search", workflow.name(), &operation, &port.to_string()],
        )
    }

    fn spawn(
        &self,
        goal: GoalId,
        request_id: String,
        kind: EffectKind,
        args: [&str; 4],
    ) -> io::Result<ActiveEffect> {
        let mut command = Command::new("/usr/bin/python3");
        command
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .args(["-I", "-B"])
            .arg(&self.script)
            .args(args);
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: The child applies the parent-death signal using Linux system calls.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::EPIPE));
                }
                Ok(())
            });
        }
        let run = Run::spawn(&mut command, None, PROVIDER_WALL_MS, None)?;
        Ok(ActiveEffect {
            goal,
            request_id,
            kind,
            progress: EffectProgress::Running(run),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum EffectKind {
    Model,
    Tool,
}

impl EffectKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Tool => "tool",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
enum WorkerOutcome<T> {
    Measured { result: T },
    Unknown {},
}

pub enum ProviderOutcome {
    Model(ModelResult),
    Tool(ToolResult),
    Unknown,
}

impl ProviderOutcome {
    fn valid_measurement(&self) -> bool {
        match self {
            Self::Model(result) => {
                result.prompt_tokens <= OLLAMA_PROMPT_TOKENS
                    && result.generation_tokens <= OLLAMA_GENERATION_TOKENS
                    && (result.action.is_none()
                        || result.prompt_tokens > 0 && result.generation_tokens > 0)
            }
            Self::Tool(result) => result.valid(),
            Self::Unknown => false,
        }
    }
}

enum EffectProgress {
    Running(Run),
    Settling {
        outcome: ProviderOutcome,
        retry_at: Instant,
    },
}

pub struct ActiveEffect {
    pub goal: GoalId,
    pub request_id: String,
    pub kind: EffectKind,
    progress: EffectProgress,
}

impl ActiveEffect {
    pub fn restore(
        goal: GoalId,
        request_id: String,
        kind: EffectKind,
        encoded: &str,
    ) -> io::Result<Self> {
        let outcome = match kind {
            EffectKind::Model => ProviderOutcome::Model(serde_json::from_str(encoded)?),
            EffectKind::Tool => ProviderOutcome::Tool(serde_json::from_str(encoded)?),
        };
        if !valid_id(&request_id) || !outcome.valid_measurement() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored provider outcome",
            ));
        }
        Ok(Self {
            goal,
            request_id,
            kind,
            progress: EffectProgress::Settling {
                outcome,
                retry_at: Instant::now(),
            },
        })
    }

    pub fn wait_targets(&self) -> Option<WorkerWait<'_>> {
        match &self.progress {
            EffectProgress::Running(run) => Some(run.wait_targets()),
            EffectProgress::Settling { .. } => None,
        }
    }

    pub fn collect(&mut self) -> bool {
        let EffectProgress::Running(run) = &mut self.progress else {
            return false;
        };
        let outcome = match Self::poll(self.kind, run) {
            Ok(None) => return false,
            Ok(Some(outcome)) => outcome,
            Err(error) => {
                eprintln!("clavenard provider reply: {error}");
                ProviderOutcome::Unknown
            }
        };
        self.progress = EffectProgress::Settling {
            outcome,
            retry_at: Instant::now(),
        };
        true
    }

    pub fn pending(&self) -> Option<(&ProviderOutcome, Instant)> {
        match &self.progress {
            EffectProgress::Running(_) => None,
            EffectProgress::Settling { outcome, retry_at } => Some((outcome, *retry_at)),
        }
    }

    pub fn retry_at(&mut self, deadline: Instant) {
        if let EffectProgress::Settling { retry_at, .. } = &mut self.progress {
            *retry_at = deadline;
        }
    }

    fn poll(kind: EffectKind, run: &mut Run) -> io::Result<Option<ProviderOutcome>> {
        let Some(completion) = run.poll()? else {
            return Ok(None);
        };
        let Completion::Exit {
            code: Some(0),
            stdout,
        } = completion
        else {
            return Ok(Some(ProviderOutcome::Unknown));
        };
        let outcome = match kind {
            EffectKind::Model => {
                match serde_json::from_slice::<WorkerOutcome<ModelResult>>(&stdout)? {
                    WorkerOutcome::Measured { result } => ProviderOutcome::Model(result),
                    WorkerOutcome::Unknown {} => ProviderOutcome::Unknown,
                }
            }
            EffectKind::Tool => match serde_json::from_slice::<WorkerOutcome<ToolResult>>(&stdout)?
            {
                WorkerOutcome::Measured { result } => ProviderOutcome::Tool(result),
                WorkerOutcome::Unknown {} => ProviderOutcome::Unknown,
            },
        };
        Ok(Some(if outcome.valid_measurement() {
            outcome
        } else {
            ProviderOutcome::Unknown
        }))
    }
}
