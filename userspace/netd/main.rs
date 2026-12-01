#![no_std]
#![no_main]

#[cfg(feature = "http-probe")]
mod http_probe;
#[cfg(any(feature = "http-probe", feature = "tls-probe"))]
mod http_response;
mod profile;
#[cfg(feature = "tls-probe")]
mod tls_probe;

use clv::net;
use core::panic::PanicInfo;
#[cfg(any(feature = "http-probe", feature = "tls-probe"))]
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
#[cfg(feature = "tls-probe")]
use smoltcp::socket::dns;
use smoltcp::socket::{Socket, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ETHERNET_HEADER_LEN, EthernetAddress, HardwareAddress, IPV4_HEADER_LEN, IpAddress, IpCidr,
    IpEndpoint, Ipv4Address, UDP_HEADER_LEN,
};

use profile::{GATEWAY, GUEST_SUBNET};

// Relink the service when the boot user linker script changes.
const _: &str = include_str!("../user.ld");

const GUEST_ADDRESS: IpAddress = IpAddress::Ipv4(GUEST_SUBNET.address());
const UDP_ECHO_ENDPOINT: IpEndpoint = IpEndpoint::new(GUEST_ADDRESS, 49152);
const TCP_ECHO_ENDPOINT: IpEndpoint = IpEndpoint::new(GUEST_ADDRESS, 49153);
const TCP_BUFFER_BYTES: usize = 1024;
const MAX_UDP_PAYLOAD_BYTES: usize =
    net::MAX_FRAME_BYTES - ETHERNET_HEADER_LEN - IPV4_HEADER_LEN - UDP_HEADER_LEN;
const NANOS_PER_MICROSECOND: u64 = 1_000;
const MIN_FRAME_BYTES: usize = 60;
const PROBE_ETHERTYPE: [u8; 2] = 0x88b5_u16.to_be_bytes();
const PROBE_PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const PROBE_REQUEST: &[u8; 8] = b"CLVNET01";
const PROBE_REPLY: &[u8; 8] = b"CLVNET02";

// SAFETY: The kernel enters this unique symbol with an aligned user stack.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(
    _task: usize,
    packed_mac: usize,
    seed: u64,
    _unix_time_offset: i64,
    _crypto_word0: u64,
    _crypto_word1: u64,
    _crypto_word2: u64,
    _crypto_word3: u64,
) -> ! {
    let [a, b, c, d, e, f, _, _] = (packed_mac as u64).to_le_bytes();
    let mac = [a, b, c, d, e, f];
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    config.random_seed = seed;
    let mut interface = Interface::new(config, &mut EthernetDevice(None, 0), Instant::ZERO);
    interface.update_ip_addrs(|addrs| addrs.push(IpCidr::Ipv4(GUEST_SUBNET)).unwrap());
    if let Some(gateway) = GATEWAY {
        interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from(gateway))
            .unwrap();
    }

    let mut rx_packets = [udp::PacketMetadata::EMPTY];
    let mut rx_payload = [0; MAX_UDP_PAYLOAD_BYTES];
    let mut tx_packets = [udp::PacketMetadata::EMPTY];
    let mut tx_payload = [0; MAX_UDP_PAYLOAD_BYTES];
    let mut udp_socket = udp::Socket::new(
        udp::PacketBuffer::new(&mut rx_packets[..], &mut rx_payload[..]),
        udp::PacketBuffer::new(&mut tx_packets[..], &mut tx_payload[..]),
    );
    udp_socket.bind(UDP_ECHO_ENDPOINT).unwrap();

    let mut tcp_rx = [0; TCP_BUFFER_BYTES];
    let mut tcp_tx = [0; TCP_BUFFER_BYTES];
    let mut tcp_socket = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut tcp_rx[..]),
        tcp::SocketBuffer::new(&mut tcp_tx[..]),
    );
    tcp_socket.listen(TCP_ECHO_ENDPOINT).unwrap();

    // The HTTPS probe needs a TCP socket and one temporary DNS socket.
    let mut storage = [SocketStorage::EMPTY;
        2 + cfg!(feature = "http-probe") as usize + 2 * cfg!(feature = "tls-probe") as usize];
    let mut sockets = SocketSet::new(&mut storage[..]);
    let udp_handle = sockets.add(udp_socket);
    let tcp_handle = sockets.add(tcp_socket);

    #[cfg(any(feature = "http-probe", feature = "tls-probe"))]
    let mut probe_rng = net::crypto_seed(
        packed_mac as u64,
        [_crypto_word0, _crypto_word1, _crypto_word2, _crypto_word3],
    )
    .map(ChaCha20Rng::from_seed);

    #[cfg(feature = "http-probe")]
    let (mut probe_rx, mut probe_tx) =
        ([0; http_probe::SOCKET_BYTES], [0; http_probe::SOCKET_BYTES]);
    #[cfg(feature = "http-probe")]
    let mut response = [0; http_response::RESPONSE_BYTES];
    #[cfg(feature = "http-probe")]
    let mut probe = (packed_mac as u64 & net::NETD_RESTARTED == 0).then(|| {
        let socket = tcp::Socket::new(
            tcp::SocketBuffer::new(&mut probe_rx[..]),
            tcp::SocketBuffer::new(&mut probe_tx[..]),
        );
        http_probe::Probe::new(sockets.add(socket), &mut response, probe_rng.as_mut())
    });

    #[cfg(feature = "tls-probe")]
    let (mut tls_rx, mut tls_tx) = ([0; TCP_BUFFER_BYTES], [0; TCP_BUFFER_BYTES]);
    #[cfg(feature = "tls-probe")]
    let mut dns_queries = [None];
    #[cfg(feature = "tls-probe")]
    let dns_handle = sockets.add(dns::Socket::new(&[profile::RESOLVER], &mut dns_queries[..]));
    #[cfg(feature = "tls-probe")]
    let tls_handle = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(&mut tls_rx[..]),
        tcp::SocketBuffer::new(&mut tls_tx[..]),
    ));

    let mut network = Network {
        interface,
        sockets,
        udp_handle,
        tcp_handle,
        https_request: 0,
        now: 0,
        buffer: [0; net::MAX_FRAME_BYTES],
        request: probe_frame(mac, PROBE_PEER, PROBE_REQUEST),
        reply: probe_frame(PROBE_PEER, mac, PROBE_REPLY),
        #[cfg(feature = "tls-probe")]
        resolving_dns: false,
    };
    #[cfg(feature = "qemu-netd-restart-test")]
    wait_for_fixture_readiness(
        mac,
        packed_mac as u64 & net::NETD_RESTARTED != 0,
        &mut network.buffer,
    );
    if !net::acknowledge_ready() {
        clv::exit(1);
    }
    clv::print(b"netd ready\r\n");
    #[cfg(feature = "qemu-netd-restart-test")]
    if option_env!("CLV_QEMU_NETD_TEST") == Some("claim-timeout")
        && packed_mac as u64 & net::NETD_RESTARTED == 0
    {
        clv::print(b"netd test stalled before claim\r\n");
        loop {
            core::hint::spin_loop();
        }
    }
    // An expired deadline supplies the probe's initial clock on a silent link.
    #[cfg(feature = "http-probe")]
    let mut deadline = probe.as_ref().map(|_| Instant::ZERO);
    #[cfg(not(feature = "http-probe"))]
    let deadline = None;
    #[cfg(feature = "tls-probe")]
    let mut mcp_token = net::McpToken::empty();
    loop {
        #[cfg(feature = "tls-probe")]
        if let Some(probe) = net::take_https_probe(&mut mcp_token) {
            tls_probe::run(
                &mut network,
                tls_handle,
                dns_handle,
                probe,
                probe_rng.as_mut(),
                &mcp_token,
            );
            net::erase_secret(mcp_token.buffer());
        }
        if network.receive(deadline).is_none() {
            clv::exit(1);
        }
        #[cfg(feature = "http-probe")]
        if let Some(probe) = &mut probe {
            probe.poll(
                network.timestamp(),
                net::unix_nanos(network.now, _unix_time_offset),
                &mut network.interface,
                &mut network.sockets,
            );
            deadline = probe.deadline();
        }
        network.flush();
    }
}

#[cfg(feature = "qemu-netd-restart-test")]
fn wait_for_fixture_readiness(
    mac: [u8; 6],
    restarted: bool,
    buffer: &mut [u8; net::MAX_FRAME_BYTES],
) {
    let hold = match option_env!("CLV_QEMU_NETD_TEST") {
        Some("startup-delay") => restarted,
        Some("startup-timeout") => true,
        _ => false,
    };
    if !hold {
        return;
    }
    let release = probe_frame(mac, PROBE_PEER, b"CLVREADY");
    clv::print(b"netd test awaiting readiness\r\n");
    loop {
        let Some((frame, _)) = net::receive(buffer, None, 0) else {
            clv::exit(1);
        };
        if frame == release {
            return;
        }
    }
}

struct Network<'a> {
    interface: Interface,
    sockets: SocketSet<'a>,
    udp_handle: SocketHandle,
    tcp_handle: SocketHandle,
    https_request: usize,
    now: u64,
    buffer: [u8; net::MAX_FRAME_BYTES],
    request: [u8; MIN_FRAME_BYTES],
    reply: [u8; MIN_FRAME_BYTES],
    #[cfg(feature = "tls-probe")]
    resolving_dns: bool,
}

impl Network<'_> {
    fn timestamp(&self) -> Instant {
        Instant::from_micros((self.now / NANOS_PER_MICROSECOND) as i64)
    }

    fn receive(&mut self, deadline: Option<Instant>) -> Option<()> {
        let now = self.timestamp();
        let poll_at = self.interface.poll_at(now, &self.sockets);
        let deadline = poll_at.into_iter().chain(deadline).min().map(|at| {
            // smoltcp uses zero for work due now. The ABI reserves zero for an indefinite wait.
            (at.total_micros().max(0) as u64)
                .saturating_mul(NANOS_PER_MICROSECOND)
                .max(1)
        });
        let (frame, now) = net::receive(&mut self.buffer, deadline, self.https_request)?;
        self.now = now;
        let timestamp = Instant::from_micros((now / NANOS_PER_MICROSECOND) as i64);
        self.interface.poll_maintenance(timestamp);
        if frame == self.request {
            send_frame(&self.reply, self.https_request);
        } else if !frame.is_empty() {
            // smoltcp dispatches UDP sockets before DNS sockets. Give the resolver's
            // reply to DNS if its randomly chosen port matches the echo port.
            #[cfg(feature = "tls-probe")]
            let echo_socket = (self.resolving_dns && tls_probe::reply_uses_echo_port(frame))
                .then(|| self.sockets.remove(self.udp_handle));
            self.interface.poll_ingress_single(
                timestamp,
                &mut EthernetDevice(Some(frame), self.https_request),
                &mut self.sockets,
            );
            #[cfg(feature = "tls-probe")]
            if let Some(socket) = echo_socket {
                self.udp_handle = self.sockets.add(socket);
            }
            // Ingress has copied the datagram into the socket queue, freeing the frame buffer.
            self.udp_handle = queue_udp_echo(
                &mut self.sockets,
                self.udp_handle,
                &mut self.buffer[..MAX_UDP_PAYLOAD_BYTES],
            );
        }
        queue_tcp_echo(
            self.sockets.get_mut::<tcp::Socket>(self.tcp_handle),
            &mut self.buffer,
        );
        Some(())
    }

    fn flush(&mut self) {
        let timestamp = self.timestamp();
        self.interface.poll_egress(
            timestamp,
            &mut EthernetDevice(None, self.https_request),
            &mut self.sockets,
        );
        let socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        if socket.state() == tcp::State::Closed {
            socket.listen(TCP_ECHO_ENDPOINT).unwrap();
        }
    }
}

fn queue_udp_echo(
    sockets: &mut SocketSet<'_>,
    echo: SocketHandle,
    buffer: &mut [u8],
) -> SocketHandle {
    let socket = sockets.get_mut::<udp::Socket>(echo);
    let Ok((length, sender)) = socket.recv_slice(buffer) else {
        return echo;
    };
    if sender.local_address != Some(GUEST_ADDRESS)
        || !sender.endpoint.addr.is_unicast()
        || sender.endpoint.port == 0
    {
        return echo;
    }
    let echo = if socket.can_send() {
        echo
    } else {
        // Discard a reply still waiting for ARP and reset the socket's neighbor wait.
        let Socket::Udp(mut socket) = sockets.remove(echo) else {
            unreachable!();
        };
        socket.close();
        socket.bind(UDP_ECHO_ENDPOINT).unwrap();
        sockets.add(socket)
    };
    let socket = sockets.get_mut::<udp::Socket>(echo);
    let _ = socket.send_slice(&buffer[..length], sender.endpoint);
    echo
}

fn queue_tcp_echo(socket: &mut tcp::Socket<'_>, buffer: &mut [u8]) {
    if socket.can_recv() && socket.can_send() {
        let available = socket.send_capacity() - socket.send_queue();
        let capacity = available.min(buffer.len());
        let length = socket.recv_slice(&mut buffer[..capacity]).unwrap();
        let queued = socket.send_slice(&buffer[..length]).unwrap();
        debug_assert_eq!(queued, length);
    }
    if socket.state() == tcp::State::CloseWait && !socket.can_recv() {
        socket.close();
    }
}

struct EthernetDevice<'a>(Option<&'a [u8]>, usize);

impl Device for EthernetDevice<'_> {
    type RxToken<'a>
        = ReceiveToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = TransmitToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.0
            .take()
            .map(|frame| (ReceiveToken(frame), TransmitToken(self.1)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TransmitToken(self.1))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = net::MAX_FRAME_BYTES;
        capabilities.max_burst_size = Some(1);
        capabilities
    }
}

struct ReceiveToken<'a>(&'a [u8]);

impl RxToken for ReceiveToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(self.0)
    }
}

struct TransmitToken(usize);

impl TxToken for TransmitToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut buffer = [0; net::MAX_FRAME_BYTES];
        let result = write(&mut buffer[..length]);
        send_frame(&buffer[..length.max(MIN_FRAME_BYTES)], self.0);
        result
    }
}

fn send_frame(frame: &[u8], request: usize) {
    loop {
        match net::transmit(frame, request) {
            Some(0) => core::hint::spin_loop(),
            Some(_) => return,
            // Scoped frame I/O can end while its sender is parked.
            None if request == 0 => clv::exit(1),
            None => return,
        }
    }
}

fn probe_frame(destination: [u8; 6], source: [u8; 6], marker: &[u8; 8]) -> [u8; MIN_FRAME_BYTES] {
    let mut frame = [0; MIN_FRAME_BYTES];
    frame[..6].copy_from_slice(&destination);
    frame[6..12].copy_from_slice(&source);
    frame[12..14].copy_from_slice(&PROBE_ETHERTYPE);
    frame[14..22].copy_from_slice(marker);
    frame
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1)
}
