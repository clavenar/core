#[cfg(feature = "tls-probe")]
use smoltcp::wire::IpAddress;
use smoltcp::wire::{Ipv4Address, Ipv4Cidr};

macro_rules! network_profile {
    (
        guest_ipv4: $guest:expr,
        prefix: $prefix:expr,
        gateway: $gateway:expr,
        resolver: $dns:expr,
        hostname: $hostname:literal,
        port: $port:literal,
    ) => {
        pub(crate) const GUEST_SUBNET: Ipv4Cidr =
            Ipv4Cidr::new(Ipv4Address::from_bits(u32::from_be_bytes($guest)), $prefix);
        pub(crate) const GATEWAY: Option<[u8; 4]> = $gateway;

        #[cfg(feature = "tls-probe")]
        pub(crate) const RESOLVER: IpAddress =
            IpAddress::Ipv4(Ipv4Address::from_bits(u32::from_be_bytes($dns)));
        #[cfg(feature = "tls-probe")]
        pub(crate) const SERVER_NAME: &str = $hostname;
        #[cfg(feature = "tls-probe")]
        pub(crate) const HTTPS_PORT: u16 = $port;
        #[cfg(feature = "tls-probe")]
        pub(crate) const PROBE_REQUEST: &[u8] = concat!(
            "GET /probe HTTP/1.1\r\nHost: ",
            $hostname,
            ":",
            stringify!($port),
            "\r\nConnection: close\r\n\r\n"
        )
        .as_bytes();
        #[cfg(feature = "tls-probe")]
        pub(crate) const MCP_HEADERS: &str = concat!(
            "POST /mcp HTTP/1.1\r\nHost: ",
            $hostname,
            ":",
            stringify!($port),
            "\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n",
            "Connection: close\r\n"
        );
        #[cfg(feature = "tls-probe")]
        pub(crate) const DNS_RESOLVED: &[u8] =
            concat!("netd DNS resolved ", $hostname, "\r\n").as_bytes();
        #[cfg(feature = "tls-probe")]
        pub(crate) const TLS_AUTHENTICATED: &[u8] =
            concat!("netd TLS probe authenticated ", $hostname, "\r\n").as_bytes();
    };
}

include!(concat!(env!("OUT_DIR"), "/network-profile.rs"));
