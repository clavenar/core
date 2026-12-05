#[cfg(feature = "tls-probe")]
use clv::mcp::ToolArgument;
#[cfg(feature = "tls-probe")]
use clv::net::HttpsPeer;
#[cfg(feature = "tls-probe")]
use smoltcp::wire::IpAddress;
use smoltcp::wire::{Ipv4Address, Ipv4Cidr};

#[cfg(feature = "tls-probe")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpVersion {
    Handshake,
    PerRequest,
}

#[cfg(feature = "tls-probe")]
#[derive(Clone, Copy)]
pub(crate) enum GetResponse {
    Exact(&'static [u8]),
    Text(usize),
}

#[cfg(feature = "tls-probe")]
#[derive(Clone, Copy)]
pub(crate) struct McpResource {
    pub uri: &'static str,
    pub max_bytes: usize,
}

#[cfg(feature = "tls-probe")]
#[derive(Clone, Copy)]
pub(crate) struct HttpsEndpoint {
    pub hostname: &'static str,
    pub port: u16,
    pub trust_anchor: &'static [u8],
    pub leaf_sha256: &'static [[u8; 32]],
    pub https_path: &'static str,
    pub https_response: GetResponse,
    pub mcp_path: &'static str,
    pub mcp_tool: &'static str,
    pub mcp_arguments: &'static [(&'static str, ToolArgument<'static>)],
    pub mcp_resource: Option<McpResource>,
    pub ollama_model: Option<&'static str>,
    pub mcp_catalog_pages: usize,
    pub mcp_version: McpVersion,
    pub mcp_result_max_bytes: usize,
}

#[cfg(feature = "tls-probe")]
macro_rules! get_response {
    (text($limit:literal)) => {
        GetResponse::Text($limit)
    };
    ($body:expr) => {
        GetResponse::Exact($body)
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! mcp_result_bytes {
    () => {
        clv::net::MESSAGE_MAX_BYTES
    };
    ($limit:literal) => {
        $limit
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! mcp_tool_and_argument {
    () => {
        (clv::mcp::SEARCH_TOOL, "pattern")
    };
    ($name:literal) => {
        ($name, "pattern")
    };
    ($name:literal, $argument:literal) => {
        ($name, $argument)
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! mcp_argument_value {
    ($text:expr) => {
        ToolArgument::Text(match $text {
            Some(value) => value,
            None => "Hello",
        })
    };
    ($text:expr, $kind:ident, $value:expr) => {
        ToolArgument::$kind($value)
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! mcp_arguments {
    ($name:expr, $value:expr) => {
        &[($name, $value)]
    };
    ($name:expr, $value:expr, $pair:expr) => {
        &$pair
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! mcp_resource {
    () => {
        None
    };
    ($uri:literal, $limit:literal) => {
        Some(McpResource {
            uri: $uri,
            max_bytes: $limit,
        })
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! ollama_model {
    () => {
        None
    };
    ($model:literal) => {
        Some($model)
    };
}

#[cfg(feature = "tls-probe")]
macro_rules! https_endpoint {
    ($hostname:literal, $port:literal, $ca:expr, ($https_path:literal, $($https_response:tt)+),
     $mcp_path:literal, $argument_value:expr, $pages:expr, $mcp_version:ident, $pins:expr
     $(, $result_bytes:literal)? $(; tool($tool:literal $(, $argument:literal)?))?
     $(=> resource($uri:literal, $resource_limit:literal))?
     $(; scalar($kind:ident($value:expr)))?
     $(; arguments($pair:expr))?
     $(; ollama($model:literal))?) => {{
        const TOOL: (&str, &str) = mcp_tool_and_argument!($($tool $(, $argument)?)?);
        const ARGUMENTS: &[(&str, ToolArgument<'static>)] = mcp_arguments!(
            TOOL.1, mcp_argument_value!($argument_value $(, $kind, $value)?) $(, $pair)?
        );
        HttpsEndpoint {
            hostname: $hostname,
            port: $port,
            trust_anchor: include_bytes!($ca),
            leaf_sha256: $pins,
            https_path: $https_path,
            https_response: get_response!($($https_response)+),
            mcp_path: $mcp_path,
            mcp_tool: TOOL.0,
            mcp_arguments: ARGUMENTS,
            mcp_resource: mcp_resource!($($uri, $resource_limit)?),
            ollama_model: ollama_model!($($model)?),
            mcp_catalog_pages: $pages,
            mcp_version: McpVersion::$mcp_version,
            mcp_result_max_bytes: mcp_result_bytes!($($result_bytes)?),
        }
    }};
}

macro_rules! network_profile {
    (
        guest_ipv4: $guest:expr,
        prefix: $prefix:expr,
        gateway: $gateway:expr,
        resolver: $dns:expr,
        peers: $peers:expr,
    ) => {
        pub(crate) const GUEST_SUBNET: Ipv4Cidr =
            Ipv4Cidr::new(Ipv4Address::from_bits(u32::from_be_bytes($guest)), $prefix);
        pub(crate) const GATEWAY: Option<[u8; 4]> = $gateway;

        #[cfg(feature = "tls-probe")]
        pub(crate) const RESOLVER: IpAddress =
            IpAddress::Ipv4(Ipv4Address::from_bits(u32::from_be_bytes($dns)));
        #[cfg(feature = "tls-probe")]
        static HTTPS_ENDPOINTS: [Option<HttpsEndpoint>; HttpsPeer::COUNT] = {
            let configured = $peers;
            let mut endpoints = [None; HttpsPeer::COUNT];
            let mut index = 0;
            while index < configured.len() {
                endpoints[index] = configured[index];
                index += 1;
            }
            endpoints
        };
    };
}

include!(concat!(env!("OUT_DIR"), "/network-profile.rs"));

#[cfg(feature = "tls-probe")]
pub(crate) fn https_endpoint(peer: HttpsPeer) -> Option<&'static HttpsEndpoint> {
    HTTPS_ENDPOINTS[peer as usize].as_ref()
}
