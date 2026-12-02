//! Supervise the approved loopback provider worker separately from goal processes.

use crate::definitions::{ModelResult, OLLAMA_GENERATION_TOKENS, OLLAMA_PROMPT_TOKENS, Workflow};
use crate::goals::GoalId;
use crate::sandbox::{Completion, Run, WorkerWait, read_regular};
use serde::Deserialize;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
    ) -> io::Result<ActiveModel> {
        let mut command = Command::new("/usr/bin/python3");
        command
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .args(["-I", "-B"])
            .arg(&self.script)
            .args(["plan", workflow.name(), model, &port.to_string()]);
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
        Ok(ActiveModel {
            goal,
            request_id,
            run,
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProviderOutcome {
    Measured { result: ModelResult },
    Unknown {},
}

pub struct ActiveModel {
    pub goal: GoalId,
    pub request_id: String,
    run: Run,
}

impl ActiveModel {
    pub fn wait_targets(&self) -> WorkerWait<'_> {
        self.run.wait_targets()
    }

    pub fn poll(&mut self) -> io::Result<Option<ProviderOutcome>> {
        let Some(completion) = self.run.poll()? else {
            return Ok(None);
        };
        let outcome = match completion {
            Completion::Exit {
                code: Some(0),
                stdout,
            } => serde_json::from_slice(&stdout)?,
            _ => ProviderOutcome::Unknown {},
        };
        match outcome {
            ProviderOutcome::Measured { result }
                if result.prompt_tokens > OLLAMA_PROMPT_TOKENS
                    || result.generation_tokens > OLLAMA_GENERATION_TOKENS
                    || result.action.is_some()
                        && (result.prompt_tokens == 0 || result.generation_tokens == 0) =>
            {
                Ok(Some(ProviderOutcome::Unknown {}))
            }
            outcome => Ok(Some(outcome)),
        }
    }
}
