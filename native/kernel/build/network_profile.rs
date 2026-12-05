use clv_abi::MESSAGE_MAX_BYTES;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::model::{
    OLLAMA_CHAT_PATH, OLLAMA_STATUS_PATH, valid_ollama_model_name, write_ollama_chat,
};
use clv_abi::net::{
    HTTPS_PROBE_BODY, HTTPS_PROBE_IPV4, HTTPS_PROBE_TIMEOUT_NS, HttpsPeer, MAX_MCP_CATALOG_PAGES,
    MAX_MCP_TOOL_NAME_BYTES, MCP_ARGUMENT_VALUE_MAX_BYTES, MCP_RESOURCE_URI_MAX_BYTES,
    MCP_SEARCH_TOOL,
};
use rustls_pki_types::{CertificateDer, DnsName};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::Split;

// embedded-tls's rustpki verifier stores the hostname in a fixed-size buffer.
const TLS_HOSTNAME_MAX_BYTES: usize = 64;
const HTTPS_PATH_MAX_BYTES: usize = 128;
const HTTPS_TIMEOUT_MAX_MS: u64 = HTTPS_PROBE_TIMEOUT_NS / 1_000_000;
const MCP_ARGUMENT_NAME_MAX_BYTES: usize = 32;
const LEGACY_PEER_SLOTS: usize = 4;

struct PeerSection {
    name: &'static str,
    ca_env: &'static str,
}

const PEER_SECTIONS: [PeerSection; HttpsPeer::COUNT] = [
    PeerSection {
        name: "https",
        ca_env: "CLV_TLS_CA_DER",
    },
    PeerSection {
        name: "https_secondary",
        ca_env: "CLV_TLS_SECONDARY_CA_DER",
    },
    PeerSection {
        name: "https_tertiary",
        ca_env: "CLV_TLS_TERTIARY_CA_DER",
    },
    PeerSection {
        name: "https_quaternary",
        ca_env: "CLV_TLS_QUATERNARY_CA_DER",
    },
    PeerSection {
        name: "https_peer5",
        ca_env: "CLV_TLS_PEER5_CA_DER",
    },
    PeerSection {
        name: "https_peer6",
        ca_env: "CLV_TLS_PEER6_CA_DER",
    },
    PeerSection {
        name: "https_peer7",
        ca_env: "CLV_TLS_PEER7_CA_DER",
    },
    PeerSection {
        name: "https_peer8",
        ca_env: "CLV_TLS_PEER8_CA_DER",
    },
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    guest_ipv4: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    resolver: Ipv4Addr,
    https: Peer,
    https_secondary: Option<Peer>,
    https_tertiary: Option<Peer>,
    https_quaternary: Option<Peer>,
    https_peer5: Option<Peer>,
    https_peer6: Option<Peer>,
    https_peer7: Option<Peer>,
    https_peer8: Option<Peer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    hostname: String,
    ipv4: Ipv4Addr,
    port: u16,
    ca_der: PathBuf,
    leaf_sha256: Option<LeafFingerprints>,
    https_path: Option<String>,
    https_timeout_ms: Option<u64>,
    https_body: Option<String>,
    https_response_max_bytes: Option<usize>,
    mcp_path: Option<String>,
    mcp_tool: Option<String>,
    mcp_pattern: Option<String>,
    mcp_argument: Option<McpArgument>,
    mcp_arguments: Option<BTreeMap<String, McpArgumentValue>>,
    mcp_resource: Option<McpResource>,
    ollama_model: Option<String>,
    mcp_catalog_pages: Option<usize>,
    mcp_result_max_bytes: Option<usize>,
    #[serde(default)]
    mcp_version: McpVersion,
    #[serde(default)]
    mcp_bearer_required: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpArgument {
    name: String,
    value: McpArgumentValue,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum McpArgumentValue {
    Text(String),
    Integer(i32),
    Boolean(bool),
}

impl McpArgumentValue {
    fn source(&self) -> String {
        match self {
            Self::Text(value) => format!("ToolArgument::Text({value:?})"),
            Self::Integer(value) => format!("ToolArgument::Integer({value})"),
            Self::Boolean(value) => format!("ToolArgument::Boolean({value})"),
        }
    }
}

fn valid_mcp_argument_name(name: &str) -> bool {
    (1..=MCP_ARGUMENT_NAME_MAX_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_mcp_argument_text(value: &str) -> bool {
    (1..=MCP_ARGUMENT_VALUE_MAX_BYTES).contains(&value.len())
        && !value
            .chars()
            .any(|character| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}'))
        && value.trim() == value
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpResource {
    uri: String,
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LeafFingerprints {
    Single(String),
    Rotation(Vec<String>),
}

#[derive(Debug, Default, Deserialize)]
enum McpVersion {
    #[default]
    #[serde(rename = "2025-11-25")]
    Handshake,
    #[serde(rename = "2026-07-28")]
    PerRequest,
}

impl Profile {
    fn peers(&self) -> [Option<&Peer>; HttpsPeer::COUNT] {
        [
            Some(&self.https),
            self.https_secondary.as_ref(),
            self.https_tertiary.as_ref(),
            self.https_quaternary.as_ref(),
            self.https_peer5.as_ref(),
            self.https_peer6.as_ref(),
            self.https_peer7.as_ref(),
            self.https_peer8.as_ref(),
        ]
    }

    fn validate(&self) {
        assert!(
            self.prefix <= 32,
            "network profile prefix must be between 0 and 32"
        );
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix))
            .unwrap_or(0);
        let network = self.guest_ipv4.to_bits() & mask;
        let broadcast = network | !mask;
        let on_link = |address: Ipv4Addr| address.to_bits() & mask == network;

        let validate_address = |field: &str, address: Ipv4Addr| {
            let first = address.octets()[0];
            assert!(
                (1..224).contains(&first) && !address.is_loopback(),
                "network profile {field} must be a usable unicast address"
            );
            let bits = address.to_bits();
            assert!(
                self.prefix >= 31 || (bits != network && bits != broadcast),
                "network profile {field} is the subnet address or broadcast address"
            );
            assert!(
                field == "guest_ipv4" || address != self.guest_ipv4,
                "network profile {field} must differ from guest_ipv4"
            );
        };
        validate_address("guest_ipv4", self.guest_ipv4);
        if let Some(gateway) = self.gateway {
            validate_address("gateway", gateway);
        }
        validate_address("resolver", self.resolver);
        let peers = self.peers();
        for (section, peer) in PEER_SECTIONS.iter().zip(peers) {
            if let Some(peer) = peer {
                validate_address(&format!("{}.ipv4", section.name), peer.ipv4);
            }
        }
        if let Some(gateway) = self.gateway {
            assert!(
                on_link(gateway),
                "network profile gateway must be on the guest subnet"
            );
        } else {
            assert!(
                on_link(self.resolver)
                    && peers.into_iter().flatten().all(|peer| on_link(peer.ipv4)),
                "network profile needs a gateway for off-subnet destinations"
            );
        }
        for (section, peer) in PEER_SECTIONS.iter().zip(peers) {
            if let Some(peer) = peer {
                peer.validate(section.name);
            }
        }
    }
}

impl Peer {
    fn validate(&self, field: &str) {
        assert!(
            !self.hostname.ends_with('.') && DnsName::try_from(self.hostname.as_str()).is_ok(),
            "network profile {field}.hostname must be a DNS hostname without a trailing dot"
        );
        assert!(
            self.hostname.len() <= TLS_HOSTNAME_MAX_BYTES,
            "network profile {field}.hostname exceeds the TLS verifier's {TLS_HOSTNAME_MAX_BYTES}-byte limit"
        );
        assert!(
            self.port != 0,
            "network profile {field}.port must be nonzero"
        );
        for (name, path) in [
            ("https_path", self.https_path.as_deref()),
            ("mcp_path", self.mcp_path.as_deref()),
        ] {
            assert!(
                path.is_none_or(|path| path.len() <= HTTPS_PATH_MAX_BYTES
                    && path.starts_with('/')
                    && !path.starts_with("//")
                    && path
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte))
                    && !path.split('/').any(|segment| matches!(segment, "." | ".."))),
                "network profile {field}.{name} must be an absolute path of up to {HTTPS_PATH_MAX_BYTES} bytes using letters, digits, /, -, ., _ or ~, with no dot segments"
            );
        }
        assert!(
            self.https_timeout_ms
                .is_none_or(|timeout| (1..=HTTPS_TIMEOUT_MAX_MS).contains(&timeout)),
            "network profile {field}.https_timeout_ms must be between 1 and {HTTPS_TIMEOUT_MAX_MS}"
        );
        if let Some(body) = &self.https_body {
            let line = body.strip_suffix('\n').unwrap_or(body);
            assert!(
                !line.is_empty()
                    && body.len() <= MESSAGE_MAX_BYTES
                    && !line.chars().any(|character| {
                        character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
                    }),
                "network profile {field}.https_body must be one nonempty UTF-8 line within {MESSAGE_MAX_BYTES} bytes, including any final newline"
            );
        }
        if let Some(limit) = self.https_response_max_bytes {
            assert!(
                self.https_body.is_none() && (1..=MESSAGE_MAX_BYTES).contains(&limit),
                "network profile {field} needs a GET response limit of 1–{MESSAGE_MAX_BYTES} bytes and an unset https_body"
            );
        }
        if let Some(name) = &self.mcp_tool {
            assert!(
                (1..=MAX_MCP_TOOL_NAME_BYTES).contains(&name.len())
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
                "network profile {field}.mcp_tool must be 1–{MAX_MCP_TOOL_NAME_BYTES} ASCII letters, digits, periods, underscores or hyphens"
            );
        }
        if let Some(argument) = &self.mcp_argument {
            assert!(
                self.mcp_pattern.is_none(),
                "network profile {field} cannot set both mcp_argument and mcp_pattern"
            );
            assert!(
                valid_mcp_argument_name(&argument.name),
                "network profile {field}.mcp_argument.name must be 1–{MCP_ARGUMENT_NAME_MAX_BYTES} ASCII letters, digits, periods, underscores or hyphens"
            );
        }
        if let Some(value) = self.mcp_argument_text() {
            assert!(
                valid_mcp_argument_text(value),
                "network profile {field} MCP argument must be one UTF-8 line within {MCP_ARGUMENT_VALUE_MAX_BYTES} bytes with no leading or trailing whitespace"
            );
        }
        if let Some(arguments) = &self.mcp_arguments {
            assert!(
                arguments.len() == 2 && self.mcp_argument.is_none() && self.mcp_pattern.is_none(),
                "network profile {field}.mcp_arguments requires two entries and no mcp_argument or mcp_pattern"
            );
            for (name, value) in arguments {
                assert!(
                    valid_mcp_argument_name(name),
                    "network profile {field}.mcp_arguments contains an invalid argument name"
                );
                assert!(
                    !matches!(value, McpArgumentValue::Text(text) if !valid_mcp_argument_text(text)),
                    "network profile {field}.mcp_arguments strings must be one UTF-8 line within {MCP_ARGUMENT_VALUE_MAX_BYTES} bytes with no leading or trailing whitespace"
                );
            }
        }
        if let Some(resource) = &self.mcp_resource {
            let uri = &resource.uri;
            assert!(
                uri.len() <= MCP_RESOURCE_URI_MAX_BYTES
                    && uri.split_once(':').is_some_and(|(scheme, rest)| {
                        !rest.is_empty()
                            && scheme
                                .as_bytes()
                                .first()
                                .is_some_and(u8::is_ascii_alphabetic)
                            && scheme
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte))
                    })
                    && uri.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte)
                    }),
                "network profile {field}.mcp_resource.uri must be an absolute ASCII URI within {MCP_RESOURCE_URI_MAX_BYTES} bytes"
            );
            assert!(
                resource
                    .max_bytes
                    .is_none_or(|limit| (1..=MESSAGE_MAX_BYTES).contains(&limit)),
                "network profile {field}.mcp_resource.max_bytes must be between 1 and {MESSAGE_MAX_BYTES}"
            );
        }
        if let Some(model) = &self.ollama_model {
            assert!(
                valid_ollama_model_name(model),
                "network profile {field}.ollama_model must be a model name of 1–64 ASCII bytes"
            );
        }
        assert!(
            self.mcp_catalog_pages
                .is_none_or(|pages| (1..=MAX_MCP_CATALOG_PAGES).contains(&pages)),
            "network profile {field}.mcp_catalog_pages must be between 1 and {MAX_MCP_CATALOG_PAGES}"
        );
        assert!(
            self.mcp_result_max_bytes
                .is_none_or(|limit| (1..=MESSAGE_MAX_BYTES).contains(&limit)),
            "network profile {field}.mcp_result_max_bytes must be between 1 and {MESSAGE_MAX_BYTES}"
        );
    }

    fn mcp_argument_text(&self) -> Option<&str> {
        self.mcp_argument
            .as_ref()
            .and_then(|argument| match &argument.value {
                McpArgumentValue::Text(value) => Some(value.as_str()),
                _ => None,
            })
            .or(self.mcp_pattern.as_deref())
    }

    fn source(&self, field: &str, ca_env: &str) -> String {
        let https_path = self.https_path.as_deref().unwrap_or("/probe");
        // Keep the compiled spelling of existing exact policies for checkpoint recovery.
        let https_response = self.https_response_max_bytes.map_or_else(
            || {
                self.https_body.as_deref().map_or_else(
                    || String::from("clv::net::HTTPS_PROBE_BODY"),
                    |body| format!("{body:?}.as_bytes()"),
                )
            },
            |limit| format!("text({limit})"),
        );
        let mcp_path = self.mcp_path.as_deref().unwrap_or("/mcp");
        let tool = self.mcp_tool.as_deref().unwrap_or(MCP_SEARCH_TOOL);
        let argument_name = self
            .mcp_argument
            .as_ref()
            .map(|argument| argument.name.as_str());
        let mcp_tool = match argument_name {
            Some(name) if name != "pattern" => format!("; tool({tool:?}, {name:?})"),
            _ if tool != MCP_SEARCH_TOOL => format!("; tool({tool:?})"),
            _ => String::new(),
        };
        let argument_value = self.mcp_argument_text();
        let argument_type = match self.mcp_argument.as_ref().map(|argument| &argument.value) {
            Some(McpArgumentValue::Integer(value)) => format!("; scalar(Integer({value}))"),
            Some(McpArgumentValue::Boolean(value)) => format!("; scalar(Boolean({value}))"),
            _ => String::new(),
        };
        let argument_pair = self
            .mcp_arguments
            .as_ref()
            .map_or_else(String::new, |arguments| {
                let arguments = arguments
                    .iter()
                    .map(|(name, value)| format!("({name:?}, {})", value.source()))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("; arguments([{arguments}])")
            });
        let mcp_resource = self
            .mcp_resource
            .as_ref()
            .map_or_else(String::new, |resource| {
                format!(
                    " => resource({:?}, {})",
                    resource.uri,
                    resource.max_bytes.unwrap_or(MESSAGE_MAX_BYTES)
                )
            });
        let ollama_model = self
            .ollama_model
            .as_ref()
            .map_or_else(String::new, |model| format!("; ollama({model:?})"));
        let pages = self.mcp_catalog_pages.unwrap_or(MAX_MCP_CATALOG_PAGES);
        let mcp_result = self
            .mcp_result_max_bytes
            .map_or_else(String::new, |limit| format!(", {limit}"));
        let fingerprints = match &self.leaf_sha256 {
            None => &[],
            Some(LeafFingerprints::Single(text)) => std::slice::from_ref(text),
            Some(LeafFingerprints::Rotation(pair)) => {
                assert!(
                    pair.len() == 2,
                    "network profile {field}.leaf_sha256 array must contain two fingerprints"
                );
                pair.as_slice()
            }
        };
        let pins: Vec<[u8; 32]> = fingerprints
            .iter()
            .map(|text| {
                assert!(
                    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "network profile {field}.leaf_sha256 must contain exactly 64 hexadecimal digits"
                );
                core::array::from_fn(|index| {
                    u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("validated hex")
                })
            })
            .collect();
        assert!(
            !matches!(pins.as_slice(), [first, second] if first == second),
            "network profile {field}.leaf_sha256 fingerprints must differ"
        );
        format!(
            "https_endpoint!({:?}, {}, env!({ca_env:?}), ({https_path:?}, {https_response}), {mcp_path:?}, {argument_value:?}, {pages}, {:?}, &{pins:?}{mcp_result}{mcp_tool}{mcp_resource}{argument_type}{argument_pair}{ollama_model})",
            self.hostname, self.port, self.mcp_version,
        )
    }

    fn kernel_settings(&self) -> ([u8; 4], bool, u64, bool, bool) {
        (
            self.ipv4.octets(),
            self.mcp_bearer_required,
            self.https_timeout_ms.unwrap_or(HTTPS_TIMEOUT_MAX_MS) * 1_000_000,
            self.mcp_resource.is_some(),
            self.ollama_model.is_some(),
        )
    }
}

pub(super) struct BuildProfile {
    pub source: PathBuf,
    pub trust_anchors: Vec<(&'static str, PathBuf)>,
}

pub(super) fn build(default_source: PathBuf, output: &Path) -> BuildProfile {
    println!("cargo:rerun-if-env-changed=CLV_NET_PROFILE");
    println!("cargo:rerun-if-env-changed=CLV_RELEASE_NET_INPUTS");
    let release_inputs = env::var("CLV_RELEASE_NET_INPUTS").ok();
    let mut expected = release_inputs.as_deref().map(|packed| packed.split(':'));
    let (source, settings, ca_paths) = if let Some(path) = env::var_os("CLV_NET_PROFILE") {
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let contents = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read network profile {}: {error}", path.display()));
        verify_release_input(expected.as_mut(), contents.as_bytes(), &path);
        let profile: Profile = toml::from_str(&contents)
            .unwrap_or_else(|error| panic!("parse network profile {}: {error}", path.display()));
        profile.validate();
        let source = output.join("network-profile.rs");
        let peers = profile.peers();
        // Existing checkpoints pin the profile compiled with four slots.
        let slots = peers
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |index| index + 1)
            .max(LEGACY_PEER_SLOTS);
        let endpoints = PEER_SECTIONS
            .iter()
            .zip(peers)
            .take(slots)
            .map(|(section, peer)| match peer {
                Some(peer) => format!("Some({})", peer.source(section.name, section.ca_env)),
                None => String::from("None"),
            })
            .collect::<Vec<_>>()
            .join(",\n        ");
        fs::write(
            &source,
            format!(
                "network_profile! {{\n    guest_ipv4: {:?},\n    prefix: {},\n    gateway: {:?},\n    \
                 resolver: {:?},\n    peers: [\n        {endpoints},\n    ],\n}}\n",
                profile.guest_ipv4.octets(),
                profile.prefix,
                profile.gateway.map(|address| address.octets()),
                profile.resolver.octets(),
            ),
        )
        .expect("write compiled network profile");
        let directory = path.parent().unwrap();
        (
            source,
            peers.map(|peer| peer.map(Peer::kernel_settings)),
            peers.map(|peer| peer.map(|peer| directory.join(&peer.ca_der))),
        )
    } else {
        println!("cargo:rerun-if-env-changed=CLV_TLS_CA_DER");
        let mut settings = [None; HttpsPeer::COUNT];
        let mut roots = [const { None }; HttpsPeer::COUNT];
        settings[HttpsPeer::Primary as usize] = Some((
            HTTPS_PROBE_IPV4,
            false,
            HTTPS_PROBE_TIMEOUT_NS,
            false,
            false,
        ));
        roots[HttpsPeer::Primary as usize] = env::var_os("CLV_TLS_CA_DER").map(PathBuf::from);
        (default_source, settings, roots)
    };

    fs::write(
        output.join("https-peer-settings.rs"),
        format!("{settings:?}\n"),
    )
    .expect("write approved HTTPS peer settings");
    let mut fingerprints: [Option<[u8; SHA256_BYTES]>; HttpsPeer::COUNT] = [None; HttpsPeer::COUNT];
    let mut model_fingerprints = fingerprints;
    let trust_anchors = if cfg!(feature = "tls-probe") {
        assert!(
            ca_paths[HttpsPeer::Primary as usize].is_some(),
            "set CLV_NET_PROFILE or CLV_TLS_CA_DER for tls-probe"
        );
        let compiled_profile = fs::read(&source).expect("read compiled network profile");
        let profile_digest = Sha256::digest(&compiled_profile);
        // The peer digest includes the configured model name. Pin the rest of the
        // exchange separately so existing MCP checkpoint identities stay valid.
        let mut model_request = String::new();
        write_ollama_chat(&mut model_request, "model").expect("fixed model request");
        let model_contract = Sha256::new()
            .chain_update(b"clavenar-ollama-model-checkpoint-v1\0GET\0")
            .chain_update(OLLAMA_STATUS_PATH)
            .chain_update(b"\0POST\0")
            .chain_update(OLLAMA_CHAT_PATH)
            .chain_update(b"\0")
            .chain_update(&model_request)
            .finalize();
        PEER_SECTIONS
            .iter()
            .zip(ca_paths)
            .enumerate()
            .filter_map(|(index, (section, path))| {
                let path = path?;
                let staged = output.join(format!("{}-ca.der", section.name));
                let anchor_digest = stage_ca(&path, &staged, expected.as_mut());
                let (ipv4, bearer_required, timeout_ns, _, model_configured) =
                    settings[index].expect("peer settings");
                let mut digest = Sha256::new();
                digest.update(b"clavenar-https-peer-policy-v1\0");
                digest.update(profile_digest);
                digest.update([index as u8]);
                digest.update(ipv4);
                digest.update([u8::from(bearer_required)]);
                digest.update(timeout_ns.to_le_bytes());
                digest.update(Sha256::digest(HTTPS_PROBE_BODY));
                digest.update(anchor_digest);
                let fingerprint = digest.finalize();
                fingerprints[index] = Some(fingerprint.into());
                if model_configured {
                    model_fingerprints[index] = Some(
                        Sha256::new()
                            .chain_update(model_contract)
                            .chain_update(fingerprint)
                            .finalize()
                            .into(),
                    );
                }
                Some((section.ca_env, staged))
            })
            .collect()
    } else {
        Vec::new()
    };
    assert!(
        expected.is_none_or(|mut remaining| remaining.next().is_none()),
        "unused release network input fingerprints"
    );
    fs::write(
        output.join("https-peer-fingerprints.rs"),
        format!("{fingerprints:?}\n"),
    )
    .expect("write HTTPS peer policy fingerprints");
    fs::write(
        output.join("https-model-fingerprints.rs"),
        format!("{model_fingerprints:?}\n"),
    )
    .expect("write HTTPS model checkpoint fingerprints");
    BuildProfile {
        source,
        trust_anchors,
    }
}

fn verify_release_input(expected: Option<&mut Split<'_, char>>, bytes: &[u8], path: &Path) {
    if let Some(expected) = expected {
        let actual = format!("{:x}", Sha256::digest(bytes));
        assert_eq!(
            expected.next(),
            Some(actual.as_str()),
            "release network input changed: {}",
            path.display()
        );
    }
}

fn stage_ca(
    path: &Path,
    staged: &Path,
    expected: Option<&mut Split<'_, char>>,
) -> [u8; SHA256_BYTES] {
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = fs::read(path)
        .unwrap_or_else(|error| panic!("read DER trust anchor {}: {error}", path.display()));
    verify_release_input(expected, &bytes, path);
    assert!(
        !bytes.is_empty(),
        "DER trust anchor is empty: {}",
        path.display()
    );
    webpki::anchor_from_trusted_cert(&CertificateDer::from(bytes.as_slice()))
        .unwrap_or_else(|error| panic!("invalid DER trust anchor {}: {error}", path.display()));
    fs::write(staged, &bytes).expect("stage the DER trust anchor");
    Sha256::digest(bytes).into()
}
