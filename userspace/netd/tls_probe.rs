mod mcp;
mod model;
mod sse;

use clv::mcp::{FRAME_BYTES, Frame};
use clv::net::{self, HTTPS_PROBE_BODY, HttpsRequest, HttpsStatus, MESSAGE_MAX_BYTES};
use core::cell::Cell;
use core::fmt::Write as _;
use core::time::Duration;
use embedded_io::{ErrorKind, ErrorType, Read, Write};
use embedded_tls::blocking::{
    Aes128GcmSha256, Certificate, CertificateEntryRef, CertificateRef, CertificateVerifyRef,
    CryptoProvider, TlsClock, TlsConfig, TlsConnection, TlsContext, TlsError, TlsVerifier,
};
use embedded_tls::pki::CertVerifier;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use rand_chacha::{ChaCha20Rng, rand_core::RngCore};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, UnixTime, alg_id,
};
use sha2::{Digest, Sha256};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::{dns, tcp};
use smoltcp::time::{Duration as NetworkDuration, Instant};
use smoltcp::wire::{
    DnsQueryType, EthernetFrame, EthernetProtocol, IpAddress, IpEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, UdpPacket,
};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::http_response::{
    ExpectedResponse, RESPONSE_BYTES, Response, ResponseDecoder, ResponseError,
};
use super::{GUEST_ADDRESS, Network, UDP_ECHO_ENDPOINT};
use crate::profile::{GetResponse, HttpsEndpoint, RESOLVER, https_endpoint};

const CERTIFICATE_BYTES: usize = 3072;
const READ_RECORD_BYTES: usize = (1 << 14) + 256; // Maximum TLS 1.3 ciphertext payload.
const WRITE_RECORD_BYTES: usize = 2048;
const MAX_REPLY_SHUTDOWN: NetworkDuration = NetworkDuration::from_millis(250);

struct RecordBuffers<'a> {
    receive: &'a mut [u8],
    transmit: &'a mut [u8],
    clear_on_drop: bool,
}

impl Drop for RecordBuffers<'_> {
    fn drop(&mut self) {
        if self.clear_on_drop {
            net::erase_secret(self.receive);
            net::erase_secret(self.transmit);
        }
    }
}

enum Failure {
    PeerUnavailable,
    EntropyUnavailable,
    ClockUnavailable,
    DnsLookup,
    DnsTimeout,
    DnsAddress,
    Tls(TlsError),
    InvalidResponse,
    HttpNotFound,
    SessionExpired,
    AuthenticationRequired,
    ForbiddenByPeer,
    RateLimited,
    RedirectDenied,
    McpToolFailed,
    McpRpcError,
    McpInputRequired,
    McpCatalogLimit,
    TruncatedResponse,
    UnexpectedBody,
}

impl From<TlsError> for Failure {
    fn from(error: TlsError) -> Self {
        Self::Tls(error)
    }
}

pub(super) fn run(
    network: &mut Network<'_>,
    handle: SocketHandle,
    dns_handle: SocketHandle,
    probe: net::HttpsProbe,
    rng: Option<&mut ChaCha20Rng>,
    token: &net::McpToken,
) {
    network.https_request = probe.request;
    let mut output = [0; MESSAGE_MAX_BYTES];
    let result = match rng {
        None => Err(Failure::EntropyUnavailable),
        Some(_) if net::unix_time().is_none() => Err(Failure::ClockUnavailable),
        Some(rng) => exchange(network, handle, dns_handle, &probe, rng, &mut output, token),
    };
    let length = result.as_ref().copied().unwrap_or(0);
    let (status, message) = report(result, probe.kind, &output[..length]);
    network.https_request = 0;
    let message: &[u8] = match net::complete_https_probe(probe.request, status, &output[..length]) {
        Some(HttpsStatus::TransmitBudgetExhausted) => b"netd HTTPS transmit budget exhausted\r\n",
        Some(HttpsStatus::ReceiveBudgetExhausted) => b"netd HTTPS receive budget exhausted\r\n",
        Some(HttpsStatus::FileGrantRevoked) => b"netd HTTPS file grant revoked\r\n",
        Some(HttpsStatus::TimedOut) if status != HttpsStatus::TimedOut => {
            b"netd HTTPS probe timed out\r\n"
        }
        Some(_) => message,
        None => b"netd HTTPS probe cancelled\r\n",
    };
    if !token.as_bytes().is_empty() {
        net::erase_secret(&mut output);
    }
    clv::print(message);
}

fn report(
    result: Result<usize, Failure>,
    kind: HttpsRequest,
    output: &[u8],
) -> (HttpsStatus, &'static [u8]) {
    match result {
        Ok(_) => (
            HttpsStatus::Complete,
            match kind {
                HttpsRequest::Probe if output == HTTPS_PROBE_BODY => {
                    b"netd HTTPS probe received Hello from native HTTPS\r\n"
                }
                HttpsRequest::Probe => b"netd HTTPS probe complete\r\n",
                HttpsRequest::McpInit => b"netd MCP initialized\r\n",
                HttpsRequest::McpList => b"netd MCP discovery complete\r\n",
                HttpsRequest::McpCall => b"netd MCP call complete\r\n",
                HttpsRequest::McpRead => b"netd MCP resource read complete\r\n",
                HttpsRequest::ModelPlan => b"netd native model plan complete\r\n",
            },
        ),
        Err(Failure::EntropyUnavailable) => (
            HttpsStatus::Unavailable,
            b"netd TLS probe entropy unavailable\r\n",
        ),
        Err(Failure::ClockUnavailable) => (
            HttpsStatus::Unavailable,
            b"netd TLS probe clock unavailable\r\n",
        ),
        Err(Failure::PeerUnavailable) => {
            (HttpsStatus::Unavailable, b"netd HTTPS peer unavailable\r\n")
        }
        Err(Failure::DnsLookup) => (HttpsStatus::DnsFailed, b"netd DNS lookup failed\r\n"),
        Err(Failure::DnsTimeout) => (HttpsStatus::TimedOut, b"netd DNS lookup timed out\r\n"),
        Err(Failure::DnsAddress) => (HttpsStatus::AddressDenied, b"netd DNS address rejected\r\n"),
        Err(Failure::Tls(
            TlsError::InvalidCertificate
            | TlsError::InvalidCertificateEntry
            | TlsError::InvalidSignature,
        )) => (
            HttpsStatus::TlsFailed,
            b"netd TLS probe certificate rejected\r\n",
        ),
        Err(Failure::Tls(TlsError::Io(ErrorKind::TimedOut))) => {
            (HttpsStatus::TimedOut, b"netd HTTPS probe timed out\r\n")
        }
        Err(Failure::Tls(TlsError::Io(_) | TlsError::IoError | TlsError::ConnectionClosed)) => (
            HttpsStatus::TlsFailed,
            b"netd TLS probe transport failed\r\n",
        ),
        Err(Failure::Tls(_)) => (HttpsStatus::TlsFailed, b"netd TLS probe failed\r\n"),
        Err(Failure::InvalidResponse | Failure::HttpNotFound) => (
            HttpsStatus::InvalidResponse,
            b"netd HTTPS probe invalid response\r\n",
        ),
        Err(Failure::SessionExpired) => (
            HttpsStatus::McpSessionExpired,
            b"netd MCP session expired\r\n",
        ),
        Err(Failure::AuthenticationRequired) => (
            HttpsStatus::AuthenticationRequired,
            b"netd HTTPS authentication required\r\n",
        ),
        Err(Failure::ForbiddenByPeer) => (
            HttpsStatus::ForbiddenByPeer,
            b"netd HTTPS forbidden by peer\r\n",
        ),
        Err(Failure::RateLimited) => (HttpsStatus::RateLimited, b"netd HTTPS rate limited\r\n"),
        Err(Failure::RedirectDenied) => (
            HttpsStatus::RedirectDenied,
            b"netd HTTPS redirect denied\r\n",
        ),
        Err(Failure::McpToolFailed) => (HttpsStatus::McpToolFailed, b"netd MCP tool failed\r\n"),
        Err(Failure::McpRpcError) => (HttpsStatus::McpRpcError, b"netd MCP RPC error\r\n"),
        Err(Failure::McpInputRequired) => (
            HttpsStatus::McpInputRequired,
            b"netd MCP input required\r\n",
        ),
        Err(Failure::McpCatalogLimit) => (
            HttpsStatus::McpCatalogLimit,
            b"netd MCP catalog page limit reached\r\n",
        ),
        Err(Failure::TruncatedResponse) => (
            HttpsStatus::InvalidResponse,
            b"netd HTTPS probe truncated response\r\n",
        ),
        Err(Failure::UnexpectedBody) => (
            HttpsStatus::InvalidResponse,
            b"netd HTTPS probe unexpected body\r\n",
        ),
    }
}

fn exchange(
    network: &mut Network<'_>,
    handle: SocketHandle,
    dns_handle: SocketHandle,
    probe: &net::HttpsProbe,
    rng: &mut ChaCha20Rng,
    output: &mut [u8; MESSAGE_MAX_BYTES],
    token: &net::McpToken,
) -> Result<usize, Failure> {
    let endpoint = https_endpoint(probe.peer).ok_or(Failure::PeerUnavailable)?;
    let token = core::str::from_utf8(token.as_bytes()).map_err(|_| Failure::InvalidResponse)?;
    network
        .receive(Some(Instant::ZERO))
        .ok_or(TlsError::IoError)?;
    let deadline = Instant::from_micros((probe.deadline / 1_000) as i64);
    let allowed = IpAddress::Ipv4(Ipv4Address::from(probe.ipv4));
    network.resolving_dns = true;
    let peer = resolve_peer(network, dns_handle, endpoint, allowed, deadline);
    network.resolving_dns = false;
    let peer = peer?;
    print_peer("netd DNS resolved ", endpoint.hostname);

    let mut https = HttpsConnection {
        network,
        handle,
        peer,
        endpoint,
        token,
        deadline,
        rng,
        recent_ports: Default::default(),
    };
    let mut response = [0; RESPONSE_BYTES];
    let result = (|| match probe.kind {
        HttpsRequest::Probe => {
            let mut buffer = [0; FRAME_BYTES];
            let mut header = https.header(&mut buffer, "GET", endpoint.https_path)?;
            let expected = match endpoint.https_response {
                GetResponse::Exact(_) => ExpectedResponse::Ok,
                GetResponse::Text(limit) => {
                    header.write_str("Accept: text/plain\r\n")?;
                    ExpectedResponse::Text(limit)
                }
            };
            header.write_str("\r\n")?;
            let head = https.request(header.into_bytes(), b"", expected, &mut response)?;
            let body = &response[head.body];
            if matches!(expected, ExpectedResponse::Text(_))
                && (matches!(body, b"" | b"\n") || !net::valid_mcp_result_text(body))
            {
                return Err(Failure::InvalidResponse);
            }
            let destination = output
                .get_mut(..body.len())
                .ok_or(Failure::InvalidResponse)?;
            destination.copy_from_slice(body);
            Ok(body.len())
        }
        HttpsRequest::McpInit => mcp::initialize(&mut https, &mut response).map(|_| 0),
        HttpsRequest::McpList => mcp::discover(&mut https, &mut response, output),
        HttpsRequest::McpCall => mcp::call_search(&mut https, &mut response, output),
        HttpsRequest::McpRead => mcp::read_resource(&mut https, &mut response, output),
        HttpsRequest::ModelPlan => model::plan(&mut https, &mut response, output),
    })();
    if !token.is_empty() {
        // A peer may echo a credential before a response can be validated.
        net::erase_secret(&mut response);
    }
    result
}

fn print_peer(prefix: &str, hostname: &str) {
    let mut buffer = [0; FRAME_BYTES];
    let mut line = Frame::new(&mut buffer);
    if write!(line, "{prefix}{hostname}\r\n").is_ok() {
        clv::print(line.into_bytes());
    }
}

struct HttpsConnection<'a, 's> {
    network: &'a mut Network<'s>,
    handle: SocketHandle,
    peer: IpEndpoint,
    endpoint: &'static HttpsEndpoint,
    token: &'a str,
    deadline: Instant,
    rng: &'a mut ChaCha20Rng,
    recent_ports: [u16; mcp::MAX_HTTPS_REQUESTS - 1],
}

impl HttpsConnection<'_, '_> {
    fn header<'a>(
        &self,
        buffer: &'a mut [u8],
        method: &str,
        path: &str,
    ) -> Result<Frame<'a>, Failure> {
        let mut header = Frame::new(buffer);
        write!(
            header,
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\
             Accept-Encoding: identity\r\n",
            self.endpoint.hostname, self.endpoint.port
        )?;
        Ok(header)
    }

    fn request(
        &mut self,
        header: &[u8],
        body: &[u8],
        expected: ExpectedResponse,
        response: &mut [u8; RESPONSE_BYTES],
    ) -> Result<Response, Failure> {
        let result = self.round_trip(header, body, expected, response);
        let socket = self.network.sockets.get_mut::<tcp::Socket>(self.handle);
        // Discard the old tuple and queued traffic before reusing the buffers.
        socket.abort();
        socket.listen(self.peer.port).unwrap();
        socket.close();
        result
    }

    fn round_trip(
        &mut self,
        header: &[u8],
        body: &[u8],
        expected: ExpectedResponse,
        response: &mut [u8; RESPONSE_BYTES],
    ) -> Result<Response, Failure> {
        // Keep a distinct TCP tuple for each HTTPS request in the operation.
        let port = loop {
            let port = 0xe000 | (self.rng.next_u32() as u16 & 0x1fff);
            if !self.recent_ports.contains(&port) {
                break port;
            }
        };
        self.recent_ports.rotate_right(1);
        self.recent_ports[0] = port;
        self.network
            .sockets
            .get_mut::<tcp::Socket>(self.handle)
            .connect(self.network.interface.context(), self.peer, port)
            .map_err(|_| TlsError::ConnectionClosed)?;

        let bound_shutdown = Cell::new(false);
        let mut stream = TcpStream {
            network: self.network,
            handle: self.handle,
            deadline: self.deadline,
            bound_shutdown: &bound_shutdown,
        };
        while stream.socket().state() == tcp::State::SynSent {
            stream.wait().map_err(TlsError::Io)?;
        }
        if stream.socket().state() != tcp::State::Established {
            return Err(TlsError::ConnectionClosed.into());
        }

        let mut read_buffer = [0; READ_RECORD_BYTES];
        let mut write_buffer = [0; WRITE_RECORD_BYTES];
        let buffers = RecordBuffers {
            receive: &mut read_buffer,
            transmit: &mut write_buffer,
            clear_on_drop: !self.token.is_empty(),
        };
        let mut tls = TlsConnection::new(stream, &mut *buffers.receive, &mut *buffers.transmit);
        let config = TlsConfig::new()
            .with_server_name(self.endpoint.hostname)
            .with_alpn(&[b"http/1.1"]);
        let mut provider = Provider {
            rng: self.rng,
            peer: PeerVerifier {
                inner: CertVerifier::new(Certificate::X509(self.endpoint.trust_anchor)),
                endpoint: self.endpoint,
                state: Verification::Certificate,
            },
        };
        tls.open(TlsContext::new(&config, &mut provider))?;
        if provider.peer.state != Verification::Complete {
            return Err(TlsError::InvalidCertificate.into());
        }
        print_peer("netd TLS probe authenticated ", self.endpoint.hostname);
        tls.write_all(header)?;
        tls.write_all(body)?;
        tls.flush()?;
        let result = read_response(&mut tls, expected, response);
        if result.as_ref().is_err_and(|error| {
            !matches!(
                error,
                Failure::HttpNotFound | Failure::AuthenticationRequired
            )
        }) {
            return result;
        }
        if let Ok(head) = &result
            && expected == ExpectedResponse::Ok
            && let GetResponse::Exact(body) = self.endpoint.https_response
            && &response[head.body.clone()] != body
        {
            #[cfg(feature = "qemu-netd-restart-test")]
            match &response[head.body.clone()] {
                b"Clavenar netd restart test\n" => {
                    // The service supervisor observes a synchronous user exception.
                    #[cfg(target_arch = "riscv64")]
                    unsafe {
                        core::arch::asm!("ebreak", options(nomem, nostack))
                    };
                    #[cfg(target_arch = "x86_64")]
                    unsafe {
                        core::arch::asm!("ud2", options(nomem, nostack, noreturn))
                    };
                }
                b"Clavenar netd exit 0 test\n" => clv::exit(0),
                b"Clavenar netd exit 1 test\n" => clv::exit(1),
                b"Clavenar netd hang test\n" => {
                    clv::print(b"netd HTTPS test stalled\r\n");
                    loop {
                        core::hint::spin_loop();
                    }
                }
                _ => {}
            }
            return Err(Failure::UnexpectedBody);
        }

        bound_shutdown.set(result.is_ok());
        let shutdown = finish_connection(tls);
        // Framing and authentication settle a complete response before the
        // peer closes TCP. A lost close notification cannot truncate it.
        if result.is_ok() {
            result
        } else {
            shutdown.and(result)
        }
    }
}

fn finish_connection(
    tls: TlsConnection<'_, TcpStream<'_, '_>, Aes128GcmSha256>,
) -> Result<(), Failure> {
    let mut stream = tls.close().map_err(|(_, error)| error)?;
    stream.socket().close();
    while !matches!(
        stream.socket().state(),
        tcp::State::Closed | tcp::State::TimeWait
    ) {
        stream.wait().map_err(TlsError::Io)?;
    }
    Ok(())
}

fn resolve_peer(
    network: &mut Network<'_>,
    handle: SocketHandle,
    endpoint: &HttpsEndpoint,
    allowed: IpAddress,
    deadline: Instant,
) -> Result<IpEndpoint, Failure> {
    let query = network
        .sockets
        .get_mut::<dns::Socket>(handle)
        .start_query(
            network.interface.context(),
            endpoint.hostname,
            DnsQueryType::A,
        )
        .map_err(|_| Failure::DnsLookup)?;
    let failure = loop {
        network.flush();
        match network
            .sockets
            .get_mut::<dns::Socket>(handle)
            .get_query_result(query)
        {
            Ok(addresses) => {
                return addresses
                    .contains(&allowed)
                    .then_some(IpEndpoint::new(allowed, endpoint.port))
                    .ok_or(Failure::DnsAddress);
            }
            Err(dns::GetQueryResultError::Pending) => {}
            Err(dns::GetQueryResultError::Failed) => return Err(Failure::DnsLookup),
        }
        if network.receive(Some(deadline)).is_none() {
            break Failure::DnsLookup;
        }
        if network.timestamp() >= deadline {
            break Failure::DnsTimeout;
        }
    };
    network
        .sockets
        .get_mut::<dns::Socket>(handle)
        .cancel_query(query);
    Err(failure)
}

pub(super) fn reply_uses_echo_port(frame: &[u8]) -> bool {
    let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
        return false;
    };
    ip.next_header() == IpProtocol::Udp
        && IpAddress::Ipv4(ip.src_addr()) == RESOLVER
        && IpAddress::Ipv4(ip.dst_addr()) == GUEST_ADDRESS
        && UdpPacket::new_checked(ip.payload())
            .is_ok_and(|udp| udp.src_port() == 53 && udp.dst_port() == UDP_ECHO_ENDPOINT.port)
}

fn read_response(
    tls: &mut TlsConnection<'_, TcpStream<'_, '_>, Aes128GcmSha256>,
    expected: ExpectedResponse,
    bytes: &mut [u8; RESPONSE_BYTES],
) -> Result<Response, Failure> {
    let mut received = 0;
    let mut decoder = ResponseDecoder::new(expected);
    loop {
        let mut plaintext = match tls.read_buffered() {
            Ok(plaintext) => plaintext,
            // The TLS reader maps close_notify to ConnectionClosed and TCP EOF to IoError.
            Err(TlsError::ConnectionClosed | TlsError::IoError) => {
                return Err(Failure::TruncatedResponse);
            }
            Err(error) => return Err(error.into()),
        };
        let chunk = plaintext.pop_all();
        let end = received + chunk.len();
        bytes
            .get_mut(received..end)
            .ok_or(Failure::InvalidResponse)?
            .copy_from_slice(chunk);
        received = end;
        if let Some(response) =
            decoder
                .advance(&mut bytes[..received])
                .map_err(|error| match error {
                    ResponseError::InvalidResponse => Failure::InvalidResponse,
                    ResponseError::NotFound => Failure::HttpNotFound,
                    ResponseError::AuthenticationRequired => Failure::AuthenticationRequired,
                    ResponseError::Forbidden => Failure::ForbiddenByPeer,
                    ResponseError::RateLimited => Failure::RateLimited,
                    ResponseError::RedirectDenied => Failure::RedirectDenied,
                })?
        {
            return Ok(response);
        }
    }
}

struct Clock;

impl TlsClock for Clock {
    fn now() -> Option<u64> {
        // The library treats None as a request to skip the date check. An
        // unavailable clock must instead make the certificate expire.
        Some(net::unix_time().unwrap_or(u64::MAX))
    }
}

struct Provider<'a> {
    rng: &'a mut ChaCha20Rng,
    peer: PeerVerifier,
}

impl CryptoProvider for Provider<'_> {
    type CipherSuite = Aes128GcmSha256;
    type Signature = [u8; 0];

    fn rng(&mut self) -> impl embedded_tls::CryptoRngCore {
        &mut *self.rng
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Self::CipherSuite>, TlsError> {
        Ok(&mut self.peer)
    }
}

#[derive(PartialEq, Eq)]
enum Verification {
    Certificate,
    Signature,
    Complete,
}

#[derive(Debug)]
struct P256Sha256;

impl SignatureVerificationAlgorithm for P256Sha256 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let signature = Signature::from_der(signature).map_err(|_| InvalidSignature)?;
        key.verify(message, &signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

struct PeerVerifier {
    inner: CertVerifier<'static, Aes128GcmSha256, Clock, CERTIFICATE_BYTES>,
    endpoint: &'static HttpsEndpoint,
    state: Verification,
}

impl TlsVerifier<Aes128GcmSha256> for PeerVerifier {
    fn set_hostname_verification(&mut self, hostname: &str) -> Result<(), TlsError> {
        self.inner.set_hostname_verification(hostname)
    }

    fn verify_certificate(
        &mut self,
        transcript: &Sha256,
        mut certificate: CertificateRef<'_>,
    ) -> Result<(), TlsError> {
        if self.state != Verification::Certificate {
            return Err(TlsError::InvalidCertificate);
        }
        // A server can send the configured trust anchor after its intermediates.
        if certificate.entries.len() > 1
            && matches!(
                certificate.entries.last(),
                Some(CertificateEntryRef::X509(last)) if *last == self.endpoint.trust_anchor
            )
        {
            certificate.entries.pop();
        }
        let Some((CertificateEntryRef::X509(leaf), intermediates)) =
            certificate.entries.split_first()
        else {
            return Err(TlsError::InvalidCertificate);
        };
        let mut issuers = [
            CertificateDer::from_slice(&[]),
            CertificateDer::from_slice(&[]),
        ];
        let path = issuers
            .get_mut(..intermediates.len())
            .ok_or(TlsError::InvalidCertificate)?;
        for (slot, entry) in path.iter_mut().zip(intermediates) {
            let CertificateEntryRef::X509(issuer) = entry else {
                return Err(TlsError::InvalidCertificate);
            };
            *slot = CertificateDer::from(*issuer);
        }
        let leaf_der = CertificateDer::from(*leaf);
        let leaf = EndEntityCert::try_from(&leaf_der).map_err(|_| TlsError::InvalidCertificate)?;
        let ca = CertificateDer::from(self.endpoint.trust_anchor);
        let anchor = anchor_from_trusted_cert(&ca).map_err(|_| TlsError::InvalidCertificate)?;
        let now = net::unix_time().ok_or(TlsError::InvalidCertificate)?;
        let now = UnixTime::since_unix_epoch(Duration::from_secs(now));
        leaf.verify_for_usage(
            &[&P256Sha256],
            &[anchor],
            path,
            now,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| TlsError::InvalidCertificate)?;

        // Require the configured DNS name in a subject alternative name.
        let name = ServerName::try_from(self.endpoint.hostname)
            .map_err(|_| TlsError::InvalidCertificate)?;
        leaf.verify_is_valid_for_subject_name(&name)
            .map_err(|_| TlsError::InvalidCertificate)?;
        let pins = self.endpoint.leaf_sha256;
        if !pins.is_empty() {
            let actual: [u8; 32] = Sha256::digest(leaf_der.as_ref()).into();
            if !pins.contains(&actual) {
                return Err(TlsError::InvalidCertificate);
            }
        }
        self.inner.verify_certificate(transcript, certificate)?;
        self.state = Verification::Signature;
        Ok(())
    }

    fn verify_signature(&mut self, signature: CertificateVerifyRef<'_>) -> Result<(), TlsError> {
        if self.state != Verification::Signature {
            return Err(TlsError::InvalidCertificate);
        }
        self.inner.verify_signature(signature)?;
        self.state = Verification::Complete;
        Ok(())
    }
}

struct TcpStream<'a, 's> {
    network: &'a mut Network<'s>,
    handle: SocketHandle,
    deadline: Instant,
    bound_shutdown: &'a Cell<bool>,
}

impl<'s> TcpStream<'_, 's> {
    fn socket(&mut self) -> &mut tcp::Socket<'s> {
        self.network.sockets.get_mut::<tcp::Socket>(self.handle)
    }

    fn wait(&mut self) -> Result<(), ErrorKind> {
        if self.bound_shutdown.replace(false) {
            // Leave time to return the authenticated reply even if the peer stalls at close.
            let now = self.network.timestamp();
            if now < self.deadline {
                self.deadline = now + ((self.deadline - now) / 2).min(MAX_REPLY_SHUTDOWN);
            }
        }
        self.network.flush();
        self.network
            .receive(Some(self.deadline))
            .ok_or(ErrorKind::Other)?;
        if self.network.timestamp() >= self.deadline {
            return Err(ErrorKind::TimedOut);
        }
        self.network.flush();
        Ok(())
    }
}

impl ErrorType for TcpStream<'_, '_> {
    type Error = ErrorKind;
}

impl Read for TcpStream<'_, '_> {
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, Self::Error> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            let socket = self.socket();
            if socket.can_recv() {
                return socket
                    .recv_slice(bytes)
                    .map_err(|_| ErrorKind::ConnectionAborted);
            }
            if !socket.may_recv() {
                return Ok(0);
            }
            self.wait()?;
        }
    }
}

impl Write for TcpStream<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            let socket = self.socket();
            if socket.can_send() {
                let count = socket
                    .send_slice(bytes)
                    .map_err(|_| ErrorKind::ConnectionAborted)?;
                self.network.flush();
                return Ok(count);
            }
            if !socket.may_send() {
                return Err(ErrorKind::ConnectionAborted);
            }
            self.wait()?;
        }
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        while self.socket().send_queue() != 0 {
            if self.socket().state() == tcp::State::Closed {
                return Err(ErrorKind::ConnectionAborted);
            }
            self.wait()?;
        }
        Ok(())
    }
}
