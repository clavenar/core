use clv_abi::MESSAGE_MAX_BYTES;
use clv_abi::agent::{NativeCheckpointStatus, SHA256_BYTES};
use clv_abi::net::{HttpsPeer, HttpsRequest, valid_mcp_result_text};

use super::super::https::peer_fingerprint;
use super::Goal;

pub(super) const NATIVE_PENDING: u8 = 9;
pub(super) const NATIVE_COMPLETED: u8 = 10;
const HEADER_BYTES: usize = 2 + SHA256_BYTES;
const TRAFFIC_BYTES: usize = 2 * size_of::<u64>();
const RECORD_BYTES: usize = HEADER_BYTES + TRAFFIC_BYTES + MESSAGE_MAX_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::scheduler) struct NativeCheckpoint {
    peer: HttpsPeer,
    fingerprint: [u8; SHA256_BYTES],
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
    pub(super) fn prepare(goal: &Goal, reply_bytes: Option<usize>) -> Option<Self> {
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
        })
    }

    pub(super) fn is_current(&self) -> bool {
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
            peer_policy_matches: self.is_current(),
            traffic: receipt.map(|receipt| receipt.traffic),
            generation,
        }
    }

    pub(super) fn encode(self, receipt: Option<&NativeReceipt>) -> ([u8; RECORD_BYTES], usize) {
        let mut bytes = [0; RECORD_BYTES];
        let tag = if receipt.is_some() {
            NATIVE_COMPLETED
        } else {
            NATIVE_PENDING
        };
        bytes[..2].copy_from_slice(&[tag, self.peer as u8]);
        bytes[2..HEADER_BYTES].copy_from_slice(&self.fingerprint);
        let Some(receipt) = receipt else {
            return (bytes, HEADER_BYTES);
        };
        let (traffic, text) = bytes[HEADER_BYTES..].split_at_mut(TRAFFIC_BYTES);
        let encoded_traffic = receipt.traffic.map(u64::to_le_bytes);
        traffic.copy_from_slice(encoded_traffic.as_flattened());
        text[..receipt.text().len()].copy_from_slice(receipt.text());
        (bytes, HEADER_BYTES + TRAFFIC_BYTES + receipt.text().len())
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<(Self, Option<NativeReceipt>)> {
        let [tag, peer, fields @ ..] = bytes else {
            return None;
        };
        let (fingerprint, rest) = fields.split_first_chunk::<SHA256_BYTES>()?;
        let receipt = match *tag {
            NATIVE_PENDING if rest.is_empty() => None,
            NATIVE_COMPLETED => Some(NativeReceipt::decode(rest)?),
            _ => return None,
        };
        Some((
            Self {
                peer: HttpsPeer::from_selector((*peer).into())?,
                fingerprint: *fingerprint,
            },
            receipt,
        ))
    }
}
