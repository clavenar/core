//! A bounded planning decision and the provider's measured token usage.

pub const PROMPT_TOKEN_LIMIT: u16 = 2048;
pub const GENERATION_TOKEN_LIMIT: u16 = 32;
pub const PLAN_BYTES: usize = 5;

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

impl ModelPlan {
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
        let &[
            action,
            prompt_low,
            prompt_high,
            generated_low,
            generated_high,
        ] = bytes
        else {
            return None;
        };
        let action = match action {
            1 => ModelAction::Search,
            3 => ModelAction::Skip,
            _ => return None,
        };
        let prompt_tokens = u16::from_le_bytes([prompt_low, prompt_high]);
        let generated_tokens = u16::from_le_bytes([generated_low, generated_high]);
        (prompt_tokens <= PROMPT_TOKEN_LIMIT && generated_tokens <= GENERATION_TOKEN_LIMIT)
            .then_some(Self {
                action,
                prompt_tokens,
                generated_tokens,
            })
    }
}
