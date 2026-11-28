use clv_abi::net::HTTPS_PROBE_IPV4;
use rustls_pki_types::DnsName;
use serde::Deserialize;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    guest_ipv4: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    resolver: Ipv4Addr,
    https: Peer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    hostname: String,
    ipv4: Ipv4Addr,
    port: u16,
    ca_der: PathBuf,
}

impl Profile {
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

        let addresses = [
            ("guest_ipv4", Some(self.guest_ipv4)),
            ("gateway", self.gateway),
            ("resolver", Some(self.resolver)),
            ("https.ipv4", Some(self.https.ipv4)),
        ];
        for (field, address) in addresses {
            let Some(address) = address else { continue };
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
        }
        if let Some(gateway) = self.gateway {
            assert!(
                on_link(gateway),
                "network profile gateway must be on the guest subnet"
            );
        } else {
            assert!(
                on_link(self.resolver) && on_link(self.https.ipv4),
                "network profile needs a gateway for off-subnet destinations"
            );
        }
        assert!(
            !self.https.hostname.ends_with('.')
                && DnsName::try_from(self.https.hostname.as_str()).is_ok(),
            "network profile https.hostname must be a DNS hostname without a trailing dot"
        );
        assert!(
            self.https.port != 0,
            "network profile https.port must be nonzero"
        );
    }
}

pub(super) struct BuildProfile {
    pub source: PathBuf,
    pub ca_der: Option<PathBuf>,
}

pub(super) fn build(default_source: PathBuf, output: &Path) -> BuildProfile {
    println!("cargo:rerun-if-env-changed=CLV_NET_PROFILE");
    let (source, ipv4, ca_der) = if let Some(path) = env::var_os("CLV_NET_PROFILE") {
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let contents = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read network profile {}: {error}", path.display()));
        let profile: Profile = toml::from_str(&contents)
            .unwrap_or_else(|error| panic!("parse network profile {}: {error}", path.display()));
        profile.validate();
        let source = output.join("network-profile.rs");
        fs::write(
            &source,
            format!(
                "network_profile! {{\n    guest_ipv4: {:?},\n    prefix: {},\n    gateway: {:?},\n    \
                 resolver: {:?},\n    hostname: {:?},\n    port: {},\n}}\n",
                profile.guest_ipv4.octets(),
                profile.prefix,
                profile.gateway.map(|address| address.octets()),
                profile.resolver.octets(),
                profile.https.hostname,
                profile.https.port,
            ),
        )
        .expect("write compiled network profile");
        let ca_der = path.parent().unwrap().join(&profile.https.ca_der);
        (source, profile.https.ipv4.octets(), Some(ca_der))
    } else {
        println!("cargo:rerun-if-env-changed=CLV_TLS_CA_DER");
        (
            default_source,
            HTTPS_PROBE_IPV4,
            env::var_os("CLV_TLS_CA_DER").map(PathBuf::from),
        )
    };

    fs::write(output.join("https-peer-ipv4.bin"), ipv4).expect("write approved IPv4 address");
    let ca_der = cfg!(feature = "tls-probe").then(|| {
        let path = ca_der.expect("set CLV_NET_PROFILE or CLV_TLS_CA_DER for tls-probe");
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(&path)
            .unwrap_or_else(|error| panic!("read DER trust anchor {}: {error}", path.display()));
        assert!(
            !bytes.is_empty(),
            "DER trust anchor is empty: {}",
            path.display()
        );
        let staged = output.join("tls-ca.der");
        fs::write(&staged, bytes).expect("stage the DER trust anchor");
        staged
    });
    BuildProfile { source, ca_der }
}
