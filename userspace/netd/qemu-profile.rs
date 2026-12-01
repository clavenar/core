network_profile! {
    guest_ipv4: [192, 0, 2, 2],
    prefix: 24,
    gateway: None,
    resolver: [192, 0, 2, 1],
    peers: [
        Some(https_endpoint!(
            "probe.clavenar.test", 8443, env!("CLV_TLS_CA_DER"),
            ("/probe", clv::net::HTTPS_PROBE_BODY), "/mcp", None,
            clv::net::MAX_MCP_CATALOG_PAGES, Handshake, &[]
        )),
        None,
        None,
        None,
    ],
}
