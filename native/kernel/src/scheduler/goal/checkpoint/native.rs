use clv_abi::MESSAGE_MAX_BYTES;
use clv_abi::agent::{NativeCheckpointStatus, SHA256_BYTES};
use clv_abi::net::{HttpsPeer, HttpsRequest, valid_mcp_result_text};

use super::super::https::peer_fingerprint;
use super::{CheckpointExecutable, EXECUTABLE_BYTES, Goal};

pub(super) const NATIVE_PENDING: u8 = 9;
pub(super) const NATIVE_COMPLETED: u8 = 10;
pub(super) const NATIVE_EXTERNAL_PENDING: u8 = 11;
pub(super) const NATIVE_EXTERNAL_COMPLETED: u8 = 12;
const HEADER_BYTES: usize = 2 + SHA256_BYTES;
const TRAFFIC_BYTES: usize = 2 * size_of::<u64>();
const RECORD_BYTES: usize = HEADER_BYTES + EXECUTABLE_BYTES + TRAFFIC_BYTES + MESSAGE_MAX_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::scheduler) struct NativeCheckpoint {
    peer: HttpsPeer,
    fingerprint: [u8; SHA256_BYTES],
    pub(super) executable: Option<CheckpointExecutable>,
}

#[derive(Clone, Copy)]
pub(in crate::scheduler::goal) struct NativeReceipt {
    bytes: [u8; MESSAGE_MAX_BYTES],
    length: u8,
    traffic: [u64; 2],
}

impl NativeReceipt {
    pub(in crate::scheduler::goal) fn capture(text: &[u8], tx: usize, rx: usize) -> Option<Self> {
        let mut bytes = [0; MESSAGE_MAX_BYTES];
        bytes.get_mut(..text.len())?.copy_from_slice(text);
        valid_mcp_result_text(text).then_some(Self {
            bytes,
            length: text.len() as u8,
            traffic: [tx as u64, rx as u64],
        })
    }

    pub(super) fn text(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (traffic, text) = bytes.split_first_chunk::<TRAFFIC_BYTES>()?;
        let [tx, rx] = traffic.as_chunks::<8>().0 else {
            return None;
        };
        Self::capture(
            text,
            u64::from_le_bytes(*tx) as usize,
            u64::from_le_bytes(*rx) as usize,
        )
    }
}

impl NativeCheckpoint {
    pub(super) fn prepare(
        goal: &Goal,
        reply_bytes: Option<usize>,
        executable: Option<CheckpointExecutable>,
    ) -> Option<Self> {
        let reply_limit = goal.options.reply_limit?;
        if goal.options.child_limit != 1
            || goal.https_grants != HttpsRequest::McpCall.grant_bit()
            || goal.file_grants.iter().any(Option::is_some)
            || !(MESSAGE_MAX_BYTES..=reply_limit).contains(&reply_bytes.unwrap_or(reply_limit))
        {
            return None;
        }
        Some(Self {
            peer: goal.https_peer,
            fingerprint: *peer_fingerprint(goal.https_peer)?,
            executable,
        })
    }

    pub(super) fn peer_matches(&self) -> bool {
        peer_fingerprint(self.peer) == Some(&self.fingerprint)
    }

    pub(super) fn status(
        &self,
        receipt: Option<&NativeReceipt>,
        generation: u64,
    ) -> NativeCheckpointStatus {
        NativeCheckpointStatus {
            peer: self.peer,
            fingerprint: self.fingerprint,
            peer_policy_matches: self.peer_matches(),
            traffic: receipt.map(|receipt| receipt.traffic),
            generation,
        }
    }

    pub(super) fn encode(self, receipt: Option<&NativeReceipt>) -> ([u8; RECORD_BYTES], usize) {
        let mut bytes = [0; RECORD_BYTES];
        let tag = match (self.executable.is_some(), receipt.is_some()) {
            (false, false) => NATIVE_PENDING,
            (false, true) => NATIVE_COMPLETED,
            (true, false) => NATIVE_EXTERNAL_PENDING,
            (true, true) => NATIVE_EXTERNAL_COMPLETED,
        };
        bytes[..2].copy_from_slice(&[tag, self.peer as u8]);
        bytes[2..HEADER_BYTES].copy_from_slice(&self.fingerprint);
        let mut length = HEADER_BYTES;
        if let Some(executable) = self.executable {
            bytes[length..length + EXECUTABLE_BYTES].copy_from_slice(&executable.encode());
            length += EXECUTABLE_BYTES;
        }
        if let Some(receipt) = receipt {
            let (traffic, text) = bytes[length..].split_at_mut(TRAFFIC_BYTES);
            traffic.copy_from_slice(receipt.traffic.map(u64::to_le_bytes).as_flattened());
            text[..receipt.text().len()].copy_from_slice(receipt.text());
            length += TRAFFIC_BYTES + receipt.text().len();
        }
        (bytes, length)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<(Self, Option<NativeReceipt>)> {
        let [tag, peer, fields @ ..] = bytes else {
            return None;
        };
        let (fingerprint, rest) = fields.split_first_chunk::<SHA256_BYTES>()?;
        let (executable, rest) =
            if matches!(*tag, NATIVE_EXTERNAL_PENDING | NATIVE_EXTERNAL_COMPLETED) {
                let (encoded, rest) = rest.split_first_chunk::<EXECUTABLE_BYTES>()?;
                (Some(CheckpointExecutable::decode(encoded)?), rest)
            } else {
                (None, rest)
            };
        let receipt = match *tag {
            NATIVE_PENDING | NATIVE_EXTERNAL_PENDING if rest.is_empty() => None,
            NATIVE_COMPLETED | NATIVE_EXTERNAL_COMPLETED => Some(NativeReceipt::decode(rest)?),
            _ => return None,
        };
        Some((
            Self {
                peer: HttpsPeer::from_selector((*peer).into())?,
                fingerprint: *fingerprint,
                executable,
            },
            receipt,
        ))
    }
}
