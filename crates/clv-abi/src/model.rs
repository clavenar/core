//! A bounded planning decision and the provider's measured token usage.

use core::fmt::{self, Write};

pub const PROMPT_TOKEN_LIMIT: u16 = 2048;
pub const GENERATION_TOKEN_LIMIT: u16 = 32;
pub const PLAN_BYTES: usize = 5;
pub const OLLAMA_STATUS_PATH: &str = "/api/status";
pub const OLLAMA_CHAT_PATH: &str = "/api/chat";

pub fn valid_ollama_model_name(model: &str) -> bool {
    (1..=64).contains(&model.len())
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:/".contains(&byte))
}

/// Keep the request bytes shared by the runtime exchange and its checkpoint policy digest.
pub fn write_ollama_chat(request: &mut impl Write, model: &str) -> fmt::Result {
    if !valid_ollama_model_name(model) {
        return Err(fmt::Error);
    }
    write!(request, r#"{{"model":"{model}","#)?;
    request.write_str(concat!(
        r#""messages":[{"role":"system","content":"Choose an action and return only a JSON object."},"#,
        r#"{"role":"user","content":"Goal: check whether a granted file contains Hello. "#,
        "The search action checks the file. The skip action leaves it alone. ",
        r#"Choose the action that checks the file."}],"#,
        r#""format":{"type":"object","properties":{"action":{"type":"string","enum":["search","skip"]}},"#,
        r#""required":["action"],"additionalProperties":false},"stream":false,"think":false,"options":{"num_ctx":"#
    ))?;
    write!(
        request,
        r#"{PROMPT_TOKEN_LIMIT},"num_predict":{GENERATION_TOKEN_LIMIT},"temperature":0}}}}"#
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ModelAction {
    Search = 1,
    Skip = 3,
}

impl ModelAction {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Search => b"search",
            Self::Skip => b"skip",
        }
    }
}

#[derive(Clone, Copy)]
pub struct ModelPlan {
    pub action: ModelAction,
    pub prompt_tokens: u16,
    pub generated_tokens: u16,
}

#[derive(Clone, Copy)]
pub struct ModelUsage {
    pub prompt_tokens: u16,
    pub generated_tokens: u16,
}

impl ModelUsage {
    pub fn new(prompt_tokens: u16, generated_tokens: u16) -> Option<Self> {
        (prompt_tokens <= PROMPT_TOKEN_LIMIT && generated_tokens <= GENERATION_TOKEN_LIMIT)
            .then_some(Self {
                prompt_tokens,
                generated_tokens,
            })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (prompt, generated) = bytes.split_first_chunk::<2>()?;
        Self::new(
            u16::from_le_bytes(*prompt),
            u16::from_le_bytes(generated.try_into().ok()?),
        )
    }
}

impl ModelPlan {
    pub fn usage(self) -> ModelUsage {
        ModelUsage {
            prompt_tokens: self.prompt_tokens,
            generated_tokens: self.generated_tokens,
        }
    }

    pub fn encode(self) -> [u8; PLAN_BYTES] {
        let [prompt_low, prompt_high] = self.prompt_tokens.to_le_bytes();
        let [generated_low, generated_high] = self.generated_tokens.to_le_bytes();
        [
            self.action as u8,
            prompt_low,
            prompt_high,
            generated_low,
            generated_high,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&action, usage) = bytes.split_first()?;
        let action = match action {
            1 => ModelAction::Search,
            3 => ModelAction::Skip,
            _ => return None,
        };
        let ModelUsage {
            prompt_tokens,
            generated_tokens,
        } = ModelUsage::decode(usage)?;
        Some(Self {
            action,
            prompt_tokens,
            generated_tokens,
        })
    }
}
