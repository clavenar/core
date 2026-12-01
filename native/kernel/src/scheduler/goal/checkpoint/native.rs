use clv_abi::MESSAGE_MAX_BYTES;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::net::{HttpsPeer, HttpsRequest};

use super::super::https::peer_fingerprint;
use super::Goal;

pub(super) const NATIVE_PENDING: u8 = 9;
const RECORD_BYTES: usize = 2 + SHA256_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::scheduler) struct NativeCheckpoint {
    peer: HttpsPeer,
    fingerprint: [u8; SHA256_BYTES],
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

    pub(super) fn encode(self) -> [u8; RECORD_BYTES] {
        let mut bytes = [0; RECORD_BYTES];
        bytes[..2].copy_from_slice(&[NATIVE_PENDING, self.peer as u8]);
        bytes[2..].copy_from_slice(&self.fingerprint);
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let (&peer, fingerprint) = bytes.split_first()?;
        Some(Self {
            peer: HttpsPeer::from_selector(peer.into())?,
            fingerprint: fingerprint.try_into().ok()?,
        })
    }
}
