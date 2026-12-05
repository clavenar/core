//! Ethernet frame I/O for the dedicated network service.
//!
//! At startup, the service receives its MAC in the low 48 bits of a1 in
//! little-endian order and a 64-bit transport seed in a2. The kernel
//! supplies zero as the prototype seed when it cannot read the entropy device.
//! Register a3 holds the signed offset in nanoseconds from guest monotonic
//! time to Unix time, or NO_UNIX_TIME_OFFSET.
//! When bit 48 of a1 is set, a4 through a7 hold the cryptographic seed
//! as four little-endian words in order.
//! Bit 49 of a1 marks a service restart so boot-time probes run once.
//! After initializing its interface and sockets, the service calls ACK_NETD_READY.

use crate::agent::SHA256_BYTES;
use crate::{ChildCancelReason, MESSAGE_MAX_BYTES};

pub const ETHERNET_HEADER_BYTES: usize = 14;
pub const MAX_FRAME_BYTES: usize = ETHERNET_HEADER_BYTES + 1500;
pub const NO_RECEIVE_DEADLINE: u64 = 0;
pub const NO_UNIX_TIME_OFFSET: i64 = i64::MIN;
pub const CRYPTO_SEED_PRESENT: u64 = 1 << 48;
pub const NETD_RESTARTED: u64 = 1 << 49;
pub const CRYPTO_SEED_BYTES: usize = 32;
/// Operation for reading current Unix seconds through SYS_NET_FRAME.
pub const READ_UNIX_TIME: usize = 2;

pub const SUBMIT_HTTPS_PROBE: usize = 3;
pub const POLL_HTTPS_PROBE: usize = 4;
/// Flag in a4 of POLL_HTTPS_PROBE to wait for the terminal result.
pub const HTTPS_RESULT_WAIT: usize = 1;
/// Flag in a4 of POLL_HTTPS_PROBE to collect GET or MCP discovery text.
pub const HTTPS_RESULT_BODY: usize = 2;
pub const TAKE_HTTPS_PROBE: usize = 5;
pub const COMPLETE_HTTPS_PROBE: usize = 6;
/// Acknowledge startup from the dedicated network service through SYS_NET_FRAME.
pub const ACK_NETD_READY: usize = 7;
pub const SET_MCP_TOKEN: usize = 8;
pub const MCP_TOKEN_BYTES: usize = 128;
pub const MAX_MCP_CATALOG_PAGES: usize = 3;
pub const MCP_ARGUMENT_VALUE_MAX_BYTES: usize = 64;
pub const MCP_RESOURCE_URI_MAX_BYTES: usize = 128;
/// Reserve one reply byte for the newline after a discovered tool name.
pub const MAX_MCP_TOOL_NAME_BYTES: usize = MESSAGE_MAX_BYTES - 1;
pub const HTTPS_PROBE_IPV4: [u8; 4] = [192, 0, 2, 3];
pub const HTTPS_PROBE_TIMEOUT_NS: u64 = 5_000_000_000;
pub const HTTPS_PROBE_BODY: &[u8] = b"Hello from native HTTPS\n";
pub const MCP_INIT_REPLY: &[u8] = b"MCP initialized\n";
pub const MCP_SEARCH_TOOL: &str = "text.search";
pub const MCP_LIST_REPLY: &[u8] = b"text.search\n";

pub struct McpToken([u8; MCP_TOKEN_BYTES]);

impl McpToken {
    pub const fn empty() -> Self {
        Self([0; MCP_TOKEN_BYTES])
    }

    pub fn buffer(&mut self) -> &mut [u8; MCP_TOKEN_BYTES] {
        &mut self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        let length = self
            .0
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(MCP_TOKEN_BYTES);
        &self.0[..length]
    }
}

impl Drop for McpToken {
    fn drop(&mut self) {
        erase_secret(&mut self.0);
    }
}

pub fn erase_secret(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: Each byte has a unique writable borrow for this store.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

pub fn valid_mcp_token(token: &[u8]) -> bool {
    let start = token
        .iter()
        .position(|&byte| byte == b'=')
        .unwrap_or(token.len());
    start != 0
        && token.len() <= MCP_TOKEN_BYTES
        && token[..start]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(byte))
        && token[start..].iter().all(|&byte| byte == b'=')
}

/// Peer selected by the goal owner from the image's HTTPS configuration.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum HttpsPeer {
    #[default]
    Primary = 0,
    Secondary = 1,
    Tertiary = 2,
    Quaternary = 3,
    Peer5 = 4,
    Peer6 = 5,
    Peer7 = 6,
    Peer8 = 7,
}

impl HttpsPeer {
    pub const ALL: [Self; 8] = [
        Self::Primary,
        Self::Secondary,
        Self::Tertiary,
        Self::Quaternary,
        Self::Peer5,
        Self::Peer6,
        Self::Peer7,
        Self::Peer8,
    ];
    pub const COUNT: usize = Self::ALL.len();

    pub const fn from_selector(selector: u64) -> Option<Self> {
        if selector < Self::COUNT as u64 {
            Some(Self::ALL[selector as usize])
        } else {
            None
        }
    }

    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|peer| peer.name() == name)
    }

    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Primary => b"primary",
            Self::Secondary => b"secondary",
            Self::Tertiary => b"tertiary",
            Self::Quaternary => b"quaternary",
            Self::Peer5 => b"peer5",
            Self::Peer6 => b"peer6",
            Self::Peer7 => b"peer7",
            Self::Peer8 => b"peer8",
        }
    }

    /// Pack the peer selector and its pinned address into the RV64 claim result.
    pub const fn address_register(self, ipv4: [u8; 4]) -> usize {
        ((self as u64) << 32 | u32::from_le_bytes(ipv4) as u64) as usize
    }

    pub const fn from_address_register(word: usize) -> Option<(Self, [u8; 4])> {
        let Some(peer) = Self::from_selector((word as u64) >> 32) else {
            return None;
        };
        Some((peer, (word as u32).to_le_bytes()))
    }
}

/// The fixed HTTPS operation authorized by the goal.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HttpsRequest {
    Probe = 0,
    McpInit = 1,
    McpList = 2,
    McpCall = 3,
    McpRead = 4,
    ModelPlan = 5,
}

impl HttpsRequest {
    pub const ALL: [Self; 6] = [
        Self::Probe,
        Self::McpInit,
        Self::McpList,
        Self::McpCall,
        Self::McpRead,
        Self::ModelPlan,
    ];

    pub const fn is_mcp(self) -> bool {
        matches!(
            self,
            Self::McpInit | Self::McpList | Self::McpCall | Self::McpRead
        )
    }

    pub const fn grant_bit(self) -> u8 {
        1 << self as u8
    }

    pub const fn audits_result(self) -> bool {
        matches!(
            self,
            Self::Probe | Self::McpCall | Self::McpRead | Self::ModelPlan
        )
    }

    pub const fn from_raw(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Probe),
            1 => Some(Self::McpInit),
            2 => Some(Self::McpList),
            3 => Some(Self::McpCall),
            4 => Some(Self::McpRead),
            5 => Some(Self::ModelPlan),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HttpsStatus {
    Complete = 1,
    Denied = 2,
    Unavailable = 3,
    TimedOut = 4,
    DnsFailed = 5,
    AddressDenied = 6,
    TlsFailed = 7,
    InvalidResponse = 8,
    TransmitBudgetExhausted = 9,
    EgressDenied = 10,
    McpSessionExpired = 11,
    AuthenticationRequired = 12,
    ReceiveBudgetExhausted = 13,
    RateLimited = 14,
    RedirectDenied = 15,
    McpToolFailed = 16,
    McpRpcError = 17,
    McpInputRequired = 18,
    McpCatalogLimit = 19,
    ForbiddenByPeer = 20,
    LocalSearchRequired = 21,
    FileGrantRevoked = 22,
    CheckpointUnconfirmed = 23,
    CheckpointReplyLimit = 24,
    Offline = 25,
    ModelTokenBudgetExhausted = 26,
    InternalEgressDenied = 27,
}

impl HttpsStatus {
    pub const fn from_raw(value: usize) -> Option<Self> {
        match value {
            1 => Some(Self::Complete),
            2 => Some(Self::Denied),
            3 => Some(Self::Unavailable),
            4 => Some(Self::TimedOut),
            5 => Some(Self::DnsFailed),
            6 => Some(Self::AddressDenied),
            7 => Some(Self::TlsFailed),
            8 => Some(Self::InvalidResponse),
            9 => Some(Self::TransmitBudgetExhausted),
            10 => Some(Self::EgressDenied),
            11 => Some(Self::McpSessionExpired),
            12 => Some(Self::AuthenticationRequired),
            13 => Some(Self::ReceiveBudgetExhausted),
            14 => Some(Self::RateLimited),
            15 => Some(Self::RedirectDenied),
            16 => Some(Self::McpToolFailed),
            17 => Some(Self::McpRpcError),
            18 => Some(Self::McpInputRequired),
            19 => Some(Self::McpCatalogLimit),
            20 => Some(Self::ForbiddenByPeer),
            21 => Some(Self::LocalSearchRequired),
            22 => Some(Self::FileGrantRevoked),
            23 => Some(Self::CheckpointUnconfirmed),
            24 => Some(Self::CheckpointReplyLimit),
            25 => Some(Self::Offline),
            26 => Some(Self::ModelTokenBudgetExhausted),
            27 => Some(Self::InternalEgressDenied),
            _ => None,
        }
    }
}

/// A native search reply contains one UTF-8 line and may end in a newline.
pub fn valid_mcp_result_text(bytes: &[u8]) -> bool {
    core::str::from_utf8(bytes).is_ok_and(|text| {
        !text
            .strip_suffix('\n')
            .unwrap_or(text)
            .chars()
            .any(|character| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}'))
    })
}

pub type EncodedHttpsDenial = [[u8; 8]; 4];

/// A live agent's request that ended before an HTTPS exchange was admitted.
#[derive(Clone, Copy)]
pub struct HttpsDenial {
    pub child: usize,
    pub operation: HttpsRequest,
    pub peer: HttpsPeer,
    pub status: HttpsStatus,
}

impl HttpsDenial {
    pub fn encode(self) -> EncodedHttpsDenial {
        [
            self.child as u64,
            self.operation as u64,
            self.peer as u64,
            self.status as u64,
        ]
        .map(u64::to_le_bytes)
    }

    pub fn decode(record: &EncodedHttpsDenial) -> Option<Self> {
        let [child, operation, peer, status] = record.map(u64::from_le_bytes);
        let status = HttpsStatus::from_raw(usize::try_from(status).ok()?)?;
        if child == 0 || status == HttpsStatus::Complete {
            return None;
        }
        Some(Self {
            child: usize::try_from(child).ok()?,
            operation: HttpsRequest::from_raw(usize::try_from(operation).ok()?)?,
            peer: HttpsPeer::from_selector(peer)?,
            status,
        })
    }
}

pub type EncodedHttpsAuditRecord = [[u8; 8]; 5];
pub type EncodedHttpsAuditWithTraffic = [[u8; 8]; 7];
pub type EncodedHttpsAuditWithTiming = [[u8; 8]; 8];
pub type EncodedHttpsAuditWithResult = [[u8; 8]; 13];
pub type EncodedHttpsAuditWithCollection = [[u8; 8]; 14];

const HTTPS_AUDIT_CANCELLED_BASE: u64 = 0x100;

#[derive(Clone, Copy)]
pub enum HttpsAuditOutcome {
    Status(HttpsStatus),
    Cancelled(ChildCancelReason),
}

impl HttpsAuditOutcome {
    fn encode(self) -> u64 {
        match self {
            Self::Status(status) => status as u64,
            Self::Cancelled(reason) => HTTPS_AUDIT_CANCELLED_BASE + reason as u64,
        }
    }

    fn decode(value: u64) -> Option<Self> {
        if let Some(reason) = value.checked_sub(HTTPS_AUDIT_CANCELLED_BASE) {
            ChildCancelReason::from_raw(usize::try_from(reason).ok()?).map(Self::Cancelled)
        } else {
            HttpsStatus::from_raw(usize::try_from(value).ok()?).map(Self::Status)
        }
    }
}

pub struct HttpsAuditRecord {
    pub request: usize,
    pub child: usize,
    pub operation: HttpsRequest,
    pub peer: HttpsPeer,
    pub outcome: HttpsAuditOutcome,
}

impl HttpsAuditRecord {
    pub fn encode(self) -> EncodedHttpsAuditRecord {
        [
            self.request as u64,
            self.child as u64,
            self.operation as u64,
            self.peer as u64,
            self.outcome.encode(),
        ]
        .map(u64::to_le_bytes)
    }

    pub fn decode(record: &EncodedHttpsAuditRecord) -> Option<Self> {
        let [request, child, operation, peer, outcome] = record.map(u64::from_le_bytes);
        if request == 0 || child == 0 {
            return None;
        }
        Some(Self {
            request: usize::try_from(request).ok()?,
            child: usize::try_from(child).ok()?,
            operation: HttpsRequest::from_raw(usize::try_from(operation).ok()?)?,
            peer: HttpsPeer::from_selector(peer)?,
            outcome: HttpsAuditOutcome::decode(outcome)?,
        })
    }
}

pub struct HttpsAuditWithTraffic {
    pub exchange: HttpsAuditRecord,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
}

impl HttpsAuditWithTraffic {
    pub fn encode(self) -> EncodedHttpsAuditWithTraffic {
        let mut words: EncodedHttpsAuditWithTraffic = Default::default();
        let [exchange @ .., sent, received] = &mut words;
        *exchange = self.exchange.encode();
        *sent = (self.tx_bytes as u64).to_le_bytes();
        *received = (self.rx_bytes as u64).to_le_bytes();
        words
    }

    pub fn decode(words: &EncodedHttpsAuditWithTraffic) -> Option<Self> {
        let [exchange @ .., sent, received] = words;
        Some(Self {
            exchange: HttpsAuditRecord::decode(exchange)?,
            tx_bytes: usize::try_from(u64::from_le_bytes(*sent)).ok()?,
            rx_bytes: usize::try_from(u64::from_le_bytes(*received)).ok()?,
        })
    }
}

pub struct HttpsAuditWithTiming {
    pub traffic: HttpsAuditWithTraffic,
    pub elapsed_ns: u64,
}

impl HttpsAuditWithTiming {
    pub fn encode(self) -> EncodedHttpsAuditWithTiming {
        let mut words: EncodedHttpsAuditWithTiming = Default::default();
        let [traffic @ .., elapsed] = &mut words;
        *traffic = self.traffic.encode();
        *elapsed = self.elapsed_ns.to_le_bytes();
        words
    }

    pub fn decode(words: &EncodedHttpsAuditWithTiming) -> Option<Self> {
        let [traffic @ .., elapsed] = words;
        Some(Self {
            traffic: HttpsAuditWithTraffic::decode(traffic)?,
            elapsed_ns: u64::from_le_bytes(*elapsed),
        })
    }
}

#[derive(Clone, Copy)]
pub struct HttpsResultDigest {
    pub length: usize,
    pub sha256: [u8; SHA256_BYTES],
}

pub struct HttpsAuditWithResult {
    pub timing: HttpsAuditWithTiming,
    pub result: Option<HttpsResultDigest>,
}

impl HttpsAuditWithResult {
    pub fn encode(self) -> EncodedHttpsAuditWithResult {
        let mut words = [[0; 8]; 13];
        let (timing, metadata) = words.split_first_chunk_mut::<8>().unwrap();
        let (length, digest) = metadata.split_first_mut().unwrap();
        *timing = self.timing.encode();
        *length = self
            .result
            .map_or(u64::MAX, |result| result.length as u64)
            .to_le_bytes();
        if let Some(result) = self.result {
            digest.as_flattened_mut().copy_from_slice(&result.sha256);
        }
        words
    }

    pub fn decode(words: &EncodedHttpsAuditWithResult) -> Option<Self> {
        let (timing, metadata) = words.split_first_chunk()?;
        let (length, digest) = metadata.split_first()?;
        let timing = HttpsAuditWithTiming::decode(timing)?;
        let sha256 = digest.as_flattened().try_into().ok()?;
        let result = match u64::from_le_bytes(*length) {
            u64::MAX if sha256 == [0; SHA256_BYTES] => None,
            length
                if length <= MESSAGE_MAX_BYTES as u64
                    && matches!(
                        timing.traffic.exchange.outcome,
                        HttpsAuditOutcome::Status(HttpsStatus::Complete)
                    )
                    && timing.traffic.exchange.operation.audits_result() =>
            {
                Some(HttpsResultDigest {
                    length: length as usize,
                    sha256,
                })
            }
            _ => return None,
        };
        Some(Self { timing, result })
    }
}

pub struct HttpsAuditWithCollection {
    pub exchange: HttpsAuditWithResult,
    pub collected: bool,
}

impl HttpsAuditWithCollection {
    pub fn encode(self) -> EncodedHttpsAuditWithCollection {
        let mut words = [[0; 8]; 14];
        let [exchange @ .., collected] = &mut words;
        *exchange = self.exchange.encode();
        *collected = u64::from(self.collected).to_le_bytes();
        words
    }

    pub fn decode(words: &EncodedHttpsAuditWithCollection) -> Option<Self> {
        let [exchange @ .., collected] = words;
        let exchange = HttpsAuditWithResult::decode(exchange)?;
        let collected = match u64::from_le_bytes(*collected) {
            0 => false,
            1 if matches!(
                exchange.timing.traffic.exchange.outcome,
                HttpsAuditOutcome::Status(_)
            ) =>
            {
                true
            }
            _ => return None,
        };
        Some(Self {
            exchange,
            collected,
        })
    }
}

pub fn crypto_seed(packed_mac: u64, words: [u64; 4]) -> Option<[u8; CRYPTO_SEED_BYTES]> {
    if packed_mac & CRYPTO_SEED_PRESENT == 0 {
        return None;
    }
    let mut seed = [0; CRYPTO_SEED_BYTES];
    for (chunk, word) in seed.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    Some(seed)
}

/// Applies the boot clock offset to a guest monotonic timestamp.
pub fn unix_nanos(monotonic_nanos: u64, offset: i64) -> Option<u64> {
    if offset == NO_UNIX_TIME_OFFSET {
        return None;
    }
    monotonic_nanos.checked_add_signed(offset)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum FrameOperation {
    /// Pass an absolute deadline in guest monotonic nanoseconds in a3, or
    /// NO_RECEIVE_DEADLINE to wait for a frame. A successful receive returns the
    /// length in a0 (zero for timeout or retry) and current monotonic nanoseconds in a1.
    Receive = 0,
    Transmit = 1,
}

impl FrameOperation {
    pub const fn from_register(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Receive),
            1 => Some(Self::Transmit),
            _ => None,
        }
    }
}
