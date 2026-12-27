use super::*;
use serde_json::json;

fn load(yaml: &str) -> Config {
    parse(yaml).unwrap()
}

fn error(yaml: &str) -> String {
    format!("{:#}", parse(yaml).unwrap_err())
}

fn outbound<'a>(config: &'a Config, tag: &str) -> &'a crate::config::Outbound {
    config
        .outbounds
        .iter()
        .find(|o| o.tag == tag)
        .unwrap_or_else(|| panic!("no outbound [{}]", tag))
}

const TEMPLATE: &str = r#"
mixed-port: 7890
allow-lan: true
mode: rule
log-level: warning
ipv6: false
external-controller: 127.0.0.1:9090
x-tls: &tls
  skip-cert-verify: false
proxies:
  - name: hk-ss
    type: ss
    server: hk.example.com
    port: "8388"
    cipher: aes-128-gcm
    password: secret
    udp: true
    plugin: obfs
    plugin-opts: { mode: tls, host: bing.com }
  - name: jp-vless
    type: vless
    server: jp.example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    flow: xtls-rprx-vision
    tls: true
    servername: jp.example.com
    client-fingerprint: chrome
    reality-opts: { public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0, short-id: "0a" }
    network: tcp
  - name: us-trojan
    type: trojan
    server: us.example.com
    port: 443
    password: pw
    <<: *tls
    network: ws
    ws-opts: { path: /ws, headers: { Host: cdn.example.com }, max-early-data: 2048 }
  - name: sg-hy2
    type: hysteria2
    server: sg.example.com
    ports: 20000-30000,443
    hop-interval: 30
    password: pw
    up: "50 Mbps"
    down: 200
    obfs: salamander
    obfs-password: ob
    sni: sg.example.com
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, hk-ss, jp-vless, us-trojan, sg-hy2, DIRECT]
    icon: https://example.com/p.png
  - name: Auto
    type: url-test
    proxies: [hk-ss, jp-vless]
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
  - name: Balance
    type: load-balance
    proxies: [hk-ss, sg-hy2]
    strategy: round-robin
    tolerance: 50
rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - DOMAIN-KEYWORD,ads,REJECT
  - DST-PORT,6881-6889/51413,REJECT-DROP
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,8.8.8.8/32,Proxy
  - IN-TYPE,MIXED,Balance
  - MATCH,Proxy
  - DOMAIN,never.example,DIRECT
"#;

#[test]
fn a_template_loads() {
    let config = load(TEMPLATE);
    // The mixed port, on every address.
    assert_eq!(config.inbounds.len(), 1);
    let mixed = &config.inbounds[0];
    assert_eq!(
        (
            mixed.protocol.as_str(),
            mixed.tag.as_str(),
            mixed.listen.as_deref(),
            mixed.listen_port
        ),
        ("mixed", "DEFAULT-MIXED", Some("::"), Some(7890))
    );
    assert_eq!(
        config.dns.strategy,
        crate::config::model::DnsStrategy::Ipv4Only
    );

    let ss = &outbound(&config, "hk-ss").options;
    assert_eq!(outbound(&config, "hk-ss").protocol, "shadowsocks");
    assert_eq!(ss["server_port"], 8388);
    assert_eq!(ss["plugin"], "obfs-local");
    assert_eq!(ss["plugin_opts"], "obfs=tls;obfs-host=bing.com");

    let vless = &outbound(&config, "jp-vless").options;
    assert_eq!(vless["flow"], "xtls-rprx-vision");
    assert_eq!(
        vless["tls"]["reality"]["public_key"],
        "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
    );
    assert_eq!(vless["tls"]["utls"]["fingerprint"], "chrome");

    let trojan = &outbound(&config, "us-trojan").options;
    assert_eq!(trojan["tls"]["enabled"], true);
    assert_eq!(trojan["transport"]["type"], "ws");
    assert_eq!(trojan["transport"]["headers"]["Host"], "cdn.example.com");
    assert_eq!(trojan["transport"]["max_early_data"], 2048);

    let hy2 = &outbound(&config, "sg-hy2").options;
    assert_eq!(
        hy2["server_ports"],
        serde_json::json!(["20000:30000", "443:443"])
    );
    assert_eq!(hy2["hop_interval"], "30s");
    assert_eq!(
        (hy2["up_mbps"].clone(), hy2["down_mbps"].clone()),
        (50.into(), 200.into())
    );
    assert_eq!(hy2["obfs"]["type"], "salamander");

    assert_eq!(outbound(&config, "Proxy").protocol, "selector");
    assert_eq!(outbound(&config, "Auto").options["tolerance"], 50);
    assert_eq!(
        outbound(&config, "Balance").options["strategy"],
        "round-robin"
    );
    assert_eq!(outbound(&config, "GLOBAL").protocol, "selector");

    assert_eq!(config.route.final_outbound.as_deref(), Some("Proxy"));
    let actions: Vec<String> = config
        .route
        .rules
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect();
    // The mode rules, then each rule, a resolve before the first IP rule
    // that resolves.
    assert_eq!(actions.len(), 2 + 6 + 1, "{:#?}", actions);
    assert!(actions[6].contains("resolve"), "{}", actions[6]);
    assert_eq!(
        config.warnings,
        ["rules[7]: after MATCH, where no connection gets; ignored"]
    );
}

#[test]
fn the_controller_is_the_clash_api() {
    let config = load(
        "mode: global\n\
         external-controller: 127.0.0.1:9090\n\
         external-controller-tls: 127.0.0.1:9443\n\
         secret: s3cret\n\
         external-ui: ui\n\
         external-ui-name: xd\n\
         external-ui-url: https://example.com/ui.zip\n\
         external-controller-cors: { allow-origins: [https://a.example], allow-private-network: false }\n",
    );
    let api = serde_json::to_value(config.clash_api.as_ref().unwrap()).unwrap();
    assert_eq!(
        api,
        serde_json::json!({
            "external_controller": "127.0.0.1:9090",
            "secret": "s3cret",
            "external_ui": "ui/xd",
            "external_ui_download_url": "https://example.com/ui.zip",
            "access_control_allow_origin": ["https://a.example"],
            "default_mode": "Global",
        })
    );
    assert_eq!(
        config.warnings,
        ["external-controller-tls: sail does not implement this field; ignored"]
    );

    // Mihomo's CORS defaults: any origin, and private networks.
    let config =
        load("external-controller: ':9090'\nexternal-controller-cors: { allow-origins: ['*'] }\n");
    let api = config.clash_api.unwrap();
    assert_eq!(api.external_controller.as_deref(), Some(":9090"));
    assert!(api.access_control_allow_origin.is_empty());
    assert!(api.access_control_allow_private_network);
    assert_eq!(api.default_mode.as_deref(), Some("Rule"));

    let err = error("external-ui: ui\nexternal-ui-name: ../x\n");
    assert!(err.contains("external-ui-name"), "{}", err);

    // The dashboard's directory, which a download replaces, stays in the
    // data directory as a provider's path does.
    for ui in ["../ui", "/etc", "ui/../.."] {
        let err = error(&format!("external-ui: {ui}\n"));
        assert!(
            err.contains("external-ui: ") && err.contains("is not in the data directory"),
            "{ui}: {err}"
        );
    }
    #[cfg(unix)]
    {
        let home = Some(std::path::Path::new("/srv/sail/data"));
        assert!(super::parse_in("external-ui: /srv/sail/data/ui\n", home).is_ok());
        assert!(super::parse_in("external-ui: /srv/sail/other/ui\n", home).is_err());
    }
}

#[test]
fn keys_holding_anchors_are_passed_over_and_others_warned_of() {
    let config = load("mixed-port: 1\nx-filter: &f \"(?i)hk\"\ncfw-latency-url: http://x\nrules: [\"MATCH,DIRECT\"]\n");
    assert_eq!(
        config.warnings,
        ["cfw-latency-url: not a field Mihomo takes; ignored"]
    );
}

#[test]
fn mistakes_name_the_field() {
    for (yaml, message) in [
        ("proxies: [{ name: a, type: ss, server: s, port: 1, password: p }]", "proxies[0].cipher: missing"),
        ("proxies: [{ name: a, type: ssr, server: s, port: 1 }]", "proxies[0].type: sail does not implement \"ssr\" yet"),
        ("proxies: [{ name: DIRECT, type: direct }]", "proxies[0].name: DIRECT is Mihomo's own policy"),
        (
            "proxies: [{ name: a, type: vmess, server: s, port: 1, uuid: u, network: h2 }]",
            "proxies[0].network: h2 (HTTP/2) is not supported, by design; grpc and ws (with or without v2ray-http-upgrade) are",
        ),
        (
            "proxies: [{ name: a, type: trojan, server: s, port: 1, password: p, name-cert-verify: b }]",
            "proxies[0].name-cert-verify: sail does not implement this field yet",
        ),
        (
            "proxy-groups: [{ name: G, type: select, proxies: [nowhere] }]",
            "proxy-groups[0].proxies[0]: no proxy or group is named \"nowhere\"",
        ),
        (
            "proxy-groups: [{ name: G, type: select, use: [p], proxies: [DIRECT] }]",
            "proxy-groups[0].use[0]: no proxy-provider is named \"p\"",
        ),
        ("rules: [\"DOMAIN,a.example,Nowhere\"]", "rules[0]: no proxy or group is named \"Nowhere\""),
        ("rules: [\"DSCP,4,DIRECT\"]", "rules[0]: sail does not implement DSCP rules yet"),
        (
            "dns: { enable: true, nameserver: ['dhcp://en0'] }",
            "dns.nameserver[0]: sail does not implement dhcp:// servers yet",
        ),
        ("mode: script", "mode: \"script\" is none of rule, global and direct"),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

#[test]
fn how_groups_test_their_members_is_lowered() {
    let config = load(
        "proxies: [{ name: a, type: direct }, { name: b, type: direct }]\n\
         proxy-groups:\n\
         \x20 - { name: F, type: fallback, proxies: [a, b], timeout: 2000, max-failed-times: 3, expected-status: '200/204', lazy: false }\n\
         \x20 - { name: U, type: url-test, proxies: [a, b], timeout: 0, max-failed-times: 0, expected-status: '*', lazy: true }\n\
         \x20 - { name: S, type: select, proxies: [F, U, E], timeout: 2000 }\n\
         \x20 - { name: E, type: url-test, proxies: [a], interval: 60, lazy: false }\n",
    );
    let f = &outbound(&config, "F").options;
    assert_eq!(f["timeout"], "2000ms");
    assert_eq!(f["max_failed_times"], 3);
    assert_eq!(f["expected_status"], "200/204");
    assert_eq!(f["lazy"], false);
    // Mihomo's defaults are sail's.
    let u = &outbound(&config, "U").options;
    for key in ["timeout", "max_failed_times", "expected_status", "lazy"] {
        assert!(u.get(key).is_none(), "{}: {:?}", key, u);
    }
    // Lazy, it pauses after an interval unused, as Mihomo's; not lazy,
    // never.
    assert_eq!(u["idle_timeout"], "300s");
    assert!(f.get("idle_timeout").is_none());
    let e = &outbound(&config, "E").options;
    assert_eq!(e["lazy"], false);
    assert!(e.get("idle_timeout").is_none());
    // Only a select group's are passed over.
    assert_eq!(config.warnings.len(), 1, "{:?}", config.warnings);
    assert!(config.warnings[0].contains("proxy-groups[2].timeout"));
}

/// A Clash group that leaves `timeout` and `max-failed-times` unset gets
/// sail's defaults, which must stay Mihomo's: 5000 ms and 5 failures
/// (adapter/outboundgroup/groupbase.go, `NewGroupBase`).
#[cfg(all(feature = "outbound-urltest", feature = "outbound-fallback"))]
#[test]
fn unset_test_fields_are_mihomo_s_defaults_in_sail() {
    use crate::protocol::group::health;
    let config = load(
        "proxies: [{ name: a, type: direct }]\n\
         proxy-groups:\n\
         \x20 - { name: F, type: fallback, proxies: [a] }\n\
         \x20 - { name: U, type: url-test, proxies: [a] }\n",
    );
    for tag in ["F", "U"] {
        let o = &outbound(&config, tag).options;
        assert!(o.get("timeout").is_none() && o.get("max_failed_times").is_none());
    }
    assert_eq!(
        health::DEFAULT_TIMEOUT,
        std::time::Duration::from_millis(5000)
    );
    assert_eq!(health::DEFAULT_MAX_FAILED_TIMES, 5);
}

#[test]
fn a_reject_proxy_is_a_block() {
    let config = load("proxies: [{ name: 拒绝, type: reject }, { name: 直连, type: direct }]\nrules: [\"MATCH,拒绝\"]\n");
    assert_eq!(outbound(&config, "拒绝").protocol, "block");
    assert_eq!(outbound(&config, "直连").protocol, "direct");
}

#[test]
fn mihomo_s_tcp_keepalive_is_every_dial_s_and_listener_s() {
    let config = load(
        r#"
mixed-port: 7890
keep-alive-idle: 600
keep-alive-interval: 30
tcp-concurrent: true
proxies:
  - { name: ss, type: ss, server: s.example.com, port: 1, cipher: aes-128-gcm, password: p }
  - { name: d, type: direct }
proxy-groups:
  - { name: G, type: select, proxies: [ss, d] }
rules: ["MATCH,G"]
"#,
    );
    for tag in ["ss", "d"] {
        let o = serde_json::to_value(outbound(&config, tag)).unwrap();
        assert_eq!(o["tcp_keep_alive"], "600s", "{}", tag);
        assert_eq!(o["tcp_keep_alive_interval"], "30s", "{}", tag);
        assert_eq!(o["tcp_concurrent"], true, "{}", tag);
    }
    let g = serde_json::to_value(outbound(&config, "G")).unwrap();
    assert!(g.get("tcp_keep_alive").is_none());
    assert!(g.get("tcp_concurrent").is_none());
    assert_eq!(
        config.inbounds[0].tcp_keep_alive,
        Some(std::time::Duration::from_secs(600))
    );
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);

    let config = load(
        "disable-keep-alive: true\nkeep-alive-idle: 600\n\
         proxies: [{ name: d, type: direct }]\nrules: [\"MATCH,d\"]\n",
    );
    let d = serde_json::to_value(outbound(&config, "d")).unwrap();
    assert_eq!(d["disable_tcp_keep_alive"], true);
    assert!(d.get("tcp_keep_alive").is_none());
}

/// `ntp` is sing-box's, with Mihomo's defaults; `write-to-system` is
/// passed over.
#[test]
fn ntp_is_sing_box_s_with_mihomo_s_defaults() {
    let config = load(
        "ntp: { enable: true, server: time.example, port: 1123, interval: 60, \
         dialer-proxy: d, write-to-system: true }\n\
         proxies: [{ name: d, type: direct }]\nrules: [\"MATCH,d\"]\n",
    );
    let ntp = config.ntp.as_ref().expect("ntp");
    assert!(ntp.enabled);
    assert_eq!(ntp.server.as_deref(), Some("time.example"));
    assert_eq!(ntp.server_port, Some(1123));
    assert_eq!(ntp.interval, Some(std::time::Duration::from_secs(3600)));
    assert_eq!(ntp.dial.detour.as_deref(), Some("d"));
    assert!(!ntp.write_to_system);
    assert_eq!(
        config.warnings,
        ["ntp.write-to-system: sail never sets the system's clock; ignored"]
    );
    let config = load("ntp: { enable: true }\nrules: [\"MATCH,DIRECT\"]\n");
    let ntp = config.ntp.as_ref().expect("ntp");
    assert_eq!(ntp.server.as_deref(), Some("time.apple.com"));
    assert_eq!(ntp.server_port, Some(123));
    assert_eq!(ntp.interval, Some(std::time::Duration::from_secs(1800)));
    let config = load("ntp: { enable: false, server: time.example }\nrules: [\"MATCH,DIRECT\"]\n");
    assert!(config.ntp.is_none());
}

/// A proxy's `tfo` is its Fast Open where sail dials with it, and
/// `inbound-tfo` every listener's.
#[test]
fn tfo_is_a_proxy_s_fast_open_and_inbound_tfo_every_listener_s() {
    let config = load(
        r#"
mixed-port: 7890
inbound-tfo: true
proxies:
  - { name: ss, type: ss, server: s.example.com, port: 1, cipher: aes-128-gcm, password: p, tfo: true }
  - { name: plain, type: ss, server: s.example.com, port: 2, cipher: aes-128-gcm, password: p }
proxy-groups:
  - { name: G, type: select, proxies: [ss, plain] }
rules: ["MATCH,G"]
"#,
    );
    let dials = crate::net::dial::sockopt::supports_tcp_fast_open().is_ok();
    let ss = serde_json::to_value(outbound(&config, "ss")).unwrap();
    assert_eq!(ss.get("tcp_fast_open").is_some(), dials);
    // inbound-tfo is passed over on Windows, as tfo where sail does not
    // dial with Fast Open.
    let listens = !cfg!(windows);
    assert_eq!(
        config.warnings.len(),
        usize::from(!dials) + usize::from(!listens),
        "{:?}",
        config.warnings
    );
    let plain = serde_json::to_value(outbound(&config, "plain")).unwrap();
    assert!(plain.get("tcp_fast_open").is_none());
    assert!(config.inbounds.iter().all(|i| i.tcp_fast_open == listens));
}

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

#[test]
fn a_load_balance_group_tests_as_url_test_does_and_any_group_may_drop_udp() {
    let config = load(
        r#"
proxies:
  - { name: a, type: direct }
  - { name: b, type: direct }
proxy-groups:
  - { name: LB, type: load-balance, proxies: [a, b], lazy: false, timeout: 3000,
      max-failed-times: 3, expected-status: "204", disable-udp: true }
  - { name: S, type: select, proxies: [LB, a], disable-udp: true }
rules: ["MATCH,S"]
"#,
    );
    let lb = serde_json::to_value(outbound(&config, "LB")).unwrap();
    assert_eq!(lb["lazy"], false);
    assert_eq!(lb["timeout"], "3000ms");
    assert_eq!(lb["max_failed_times"], 3);
    assert_eq!(lb["expected_status"], "204");
    assert_eq!(lb["disable_udp"], true);
    let s = serde_json::to_value(outbound(&config, "S")).unwrap();
    assert_eq!(s["disable_udp"], true);
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

/// Mihomo's `hash-key: in-user` keys a load-balance group on the inbound's
/// user; another value, or round-robin's, is refused as Mihomo does.
#[test]
fn a_load_balance_group_s_hash_key_in_user_is_sail_s_user() {
    let group = |fields: &str| {
        parse(&format!(
            r#"
proxies:
  - {{ name: a, type: direct }}
proxy-groups:
  - {{ name: LB, type: load-balance, proxies: [a]{} }}
rules: ["MATCH,LB"]
"#,
            fields
        ))
        .map(|config| {
            assert!(config.warnings.is_empty(), "{:?}", config.warnings);
            serde_json::to_value(outbound(&config, "LB")).unwrap()["hash_key"].clone()
        })
        .map_err(|e| format!("{:#}", e))
    };
    assert_eq!(group(""), Ok(serde_json::Value::Null));
    assert_eq!(group(", hash-key: \"\""), Ok(serde_json::Value::Null));
    assert_eq!(group(", hash-key: in-user"), Ok(json!("user")));
    assert_eq!(
        group(", strategy: sticky-sessions, hash-key: in-user"),
        Ok(json!("user"))
    );
    assert!(group(", strategy: round-robin, hash-key: in-user")
        .unwrap_err()
        .contains("proxy-groups[0].hash-key: round-robin hashes nothing"));
    assert!(group(", hash-key: src-ip")
        .unwrap_err()
        .contains("\"src-ip\" is not in-user"));
}

#[test]
fn a_wireguard_proxy_is_an_endpoint() {
    let yaml = format!(
        r#"
proxies:
  - name: wg
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 172.16.0.2
    ipv6: fd01::2/64
    private-key: {KEY}
    public-key: {KEY}
    pre-shared-key: {KEY}
    reserved: [1, 2, 3]
    mtu: 1280
    persistent-keepalive: 25
    udp: true
    dialer-proxy: other
  - {{ name: other, type: ss, server: s.example.com, port: 1, cipher: aes-128-gcm, password: p }}
rules: ["MATCH,wg"]
"#
    );
    let config = load(&yaml);
    assert!(config.outbounds.iter().all(|o| o.tag != "wg"));
    let endpoint = serde_json::to_value(&config.endpoints[0]).unwrap();
    assert_eq!(endpoint["type"], "wireguard");
    assert_eq!(endpoint["tag"], "wg");
    assert_eq!(endpoint["address"], json!(["172.16.0.2/32", "fd01::2/64"]));
    assert_eq!(endpoint["private_key"], KEY);
    assert_eq!(endpoint["mtu"], 1280);
    assert_eq!(endpoint["detour"], "other");
    assert_eq!(
        endpoint["peers"],
        json!([{
            "address": "wg.example.com",
            "port": 51820,
            "public_key": KEY,
            "pre_shared_key": KEY,
            "reserved": [1, 2, 3],
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive_interval": 25,
        }])
    );
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

#[test]
fn a_wireguard_proxy_s_peers_list_its_peers() {
    let yaml = format!(
        r#"
proxies:
  - name: wg
    type: wireguard
    ip: 172.16.0.2
    private-key: {KEY}
    server: ignored.example.com
    reserved: AQID
    peers:
      - {{ server: a.example.com, port: 1, public-key: {KEY}, allowed-ips: [10.0.0.0/8] }}
      - {{ server: b.example.com, port: 2, public-key: {KEY}, reserved: AQID }}
rules: ["MATCH,wg"]
"#
    );
    let config = load(&yaml);
    let endpoint = serde_json::to_value(&config.endpoints[0]).unwrap();
    let peers = endpoint["peers"].as_array().unwrap();
    assert_eq!(peers[0]["address"], "a.example.com");
    assert_eq!(peers[0]["allowed_ips"], json!(["10.0.0.0/8"]));
    assert_eq!(peers[1]["allowed_ips"], json!(["0.0.0.0/0"]));
    assert_eq!(peers[1]["reserved"], json!([1, 2, 3]));
    let warnings = config.warnings.join("\n");
    assert!(
        warnings.contains("proxies[0].server: peers lists the peers"),
        "{}",
        warnings
    );
    assert!(
        warnings.contains("proxies[0].reserved: peers lists the peers"),
        "{}",
        warnings
    );
}

#[test]
fn wireguard_mistakes_name_the_field() {
    let wg = |extra: &str| {
        format!(
            "proxies:\n  - {{ name: wg, type: wireguard, server: s.example, port: 1, \
             public-key: {KEY}, {extra} }}\nrules: [\"MATCH,wg\"]\n"
        )
    };
    for (extra, expected) in [
        (
            format!("private-key: {KEY}"),
            "proxies[0].ip: missing, and so is ipv6",
        ),
        ("ip: 1.2.3.4".to_string(), "proxies[0].private-key: missing"),
        (
            format!("ip: x, private-key: {KEY}"),
            "proxies[0].ip: \"x\" is not an IP address",
        ),
        (
            "ip: 1.2.3.4, private-key: AQID".to_string(),
            "proxies[0].private-key: 3 bytes",
        ),
        (
            format!("ip: 1.2.3.4, private-key: {KEY}, reserved: [1, 2]"),
            "proxies[0].reserved: 2 bytes",
        ),
        (
            format!("ip: 1.2.3.4, private-key: {KEY}, amnezia-wg-option: {{ jc: 1 }}"),
            "proxies[0].amnezia-wg-option: sail does not implement",
        ),
    ] {
        let e = error(&wg(&extra));
        assert!(e.contains(expected), "{}: {}", extra, e);
    }
}

#[test]
fn a_shadow_tls_plugin_is_an_outbound_the_proxy_goes_through() {
    let config = load(
        r#"
proxies:
  - name: st
    type: ss
    server: st.example.com
    port: 443
    cipher: aes-128-gcm
    password: pw
    client-fingerprint: firefox
    dialer-proxy: hop
    interface-name: en0
    smux: { enabled: true }
    plugin: shadow-tls
    plugin-opts: { host: www.example.com, password: stpw, version: 3, skip-cert-verify: true }
  - { name: hop, type: socks5, server: 127.0.0.1, port: 1080 }
proxy-groups:
  - { name: all, type: select, include-all: true }
rules: ["MATCH,all"]
"#,
    );
    let ss = &outbound(&config, "st").options;
    assert_eq!(ss["detour"], "st (shadow-tls)");
    assert!(ss.get("bind_interface").is_none());
    assert_eq!(ss["multiplex"]["enabled"], true);
    let shadow_tls = outbound(&config, "st (shadow-tls)");
    assert_eq!(shadow_tls.protocol, "shadowtls");
    assert_eq!(
        serde_json::Value::Object(shadow_tls.options.clone().into_iter().collect()),
        serde_json::json!({
            "server": "st.example.com",
            "server_port": 443,
            "version": 3,
            "password": "stpw",
            "detour": "hop",
            "bind_interface": "en0",
            "tls": {
                "enabled": true,
                "server_name": "www.example.com",
                "insecure": true,
                "alpn": ["h2", "http/1.1"],
                "utls": { "enabled": true, "fingerprint": "firefox" }
            }
        })
    );
    // Groups take the proxies Mihomo has, not what sail makes for them.
    let all = &outbound(&config, "all").options;
    assert_eq!(all["outbounds"], serde_json::json!(["hop", "st"]));
}

#[test]
fn shadow_tls_plugin_mistakes_name_the_field() {
    let proxy = |opts: &str| {
        format!(
            "proxies: [{{ name: st, type: ss, server: s, port: 443, cipher: aes-128-gcm, \
             password: pw, plugin: shadow-tls, plugin-opts: {{ {} }} }}]\nrules: [\"MATCH,st\"]\n",
            opts
        )
    };
    assert_eq!(
        error(&proxy("host: a.example, password: p")),
        "proxies[0].plugin-opts.version: ShadowTLS v1/v2 are not supported; use version 3"
    );
    assert_eq!(
        error(&proxy("password: p, version: 3")),
        "proxies[0].plugin-opts.host: missing"
    );
    // The handshake server's certificate, pinned.
    let config = load(&proxy(
        "host: a.example, password: p, version: 3, fingerprint: 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89'",
    ));
    let shadow_tls = config
        .outbounds
        .iter()
        .find(|o| o.protocol == "shadowtls")
        .expect("the shadowtls outbound");
    assert_eq!(
        shadow_tls.options["tls"]["certificate_sha256"],
        serde_json::json!(["abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"])
    );
    assert!(error(&proxy(
        "host: a.example, password: p, version: 3, fingerprint: chrome"
    ))
    .contains("plugin-opts.fingerprint: `fingerprint` is used for TLS certificate pinning"));
}

#[test]
fn off_sections_and_the_system_resolver() {
    let config = load("dns: { enable: false, nameserver: [1.1.1.1] }\ntun: { enable: false }\nrules: [\"MATCH,DIRECT\"]\n");
    assert_eq!(config.dns.servers[0].kind, "local");
    assert_eq!(config.route.final_outbound.as_deref(), Some("DIRECT"));
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

fn rules(config: &Config) -> Vec<serde_json::Value> {
    config
        .route
        .rules
        .iter()
        .skip(2)
        .map(|r| serde_json::to_value(r).unwrap())
        .collect()
}

#[test]
fn no_resolve_reaches_the_resolve_on_demand() {
    let config = load(
        "rules:\n\
         - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\
         - AND,((IP-CIDR,172.16.0.0/12,no-resolve),(NETWORK,TCP)),REJECT\n\
         - IP-CIDR,192.168.0.0/16,DIRECT\n",
    );
    let rules = rules(&config);
    assert_eq!(rules[0]["no_resolve"], true);
    assert_eq!(rules[1]["rules"][0]["no_resolve"], true);
    // Only a rule that would resolve arms it.
    assert_eq!(
        rules[2],
        serde_json::json!({ "action": "resolve", "on_demand": true, "ignore_failure": true })
    );
    assert!(rules[3].get("no_resolve").is_none());
}

#[test]
fn logical_rules_are_sail_s() {
    let config = load(
        "rules:\n\
         - AND,((DOMAIN-SUFFIX,example.com),(NETWORK,UDP)),REJECT\n\
         - OR,((DST-PORT,443),(AND,((DOMAIN,a.example),(NOT,((NETWORK,tcp)))))),DIRECT\n\
         - NOT,((IP-CIDR,10.0.0.0/8)),DIRECT\n\
         - DOMAIN-WILDCARD,*.a?.example,REJECT\n",
    );
    let rules = rules(&config);
    assert_eq!(rules[0]["type"], "logical");
    assert_eq!(rules[0]["mode"], "and");
    assert_eq!(rules[0]["rules"][1]["network"], serde_json::json!(["udp"]));
    assert_eq!(rules[1]["mode"], "or");
    assert_eq!(rules[1]["rules"][1]["rules"][1]["invert"], true);
    // The NOT of an IP rule resolves first, once it has an address to
    // match.
    assert_eq!(rules[2]["action"], "resolve");
    assert_eq!(rules[2]["on_demand"], true);
    assert_eq!(rules[3]["invert"], true);
    assert_eq!(
        rules[4]["domain_regex"],
        serde_json::json!(["^.*\\.a.\\.example$"])
    );
}

#[test]
fn sub_rules_stand_where_they_are_named() {
    let config = load(
        "sub-rules:\n\
         \x20 outer:\n\
         \x20   - DOMAIN,a.example,DIRECT\n\
         \x20   - SUB-RULE,(NETWORK,udp),inner\n\
         \x20   - DOMAIN,b.example,REJECT\n\
         \x20 inner:\n\
         \x20   - DST-PORT,53,DIRECT\n\
         rules:\n\
         - SUB-RULE,(DOMAIN-SUFFIX,example),outer\n\
         - MATCH,REJECT\n",
    );
    let rules = rules(&config);
    // example AND a.example; example AND udp AND 53; example AND NOT udp
    // AND b.example; and MATCH's reject.
    assert_eq!(rules.len(), 4, "{:#?}", rules);
    assert_eq!(
        rules[0]["rules"][1]["domain"],
        serde_json::json!(["a.example"])
    );
    assert_eq!(rules[1]["rules"][2]["port"], serde_json::json!([53]));
    assert_eq!(rules[2]["rules"][1]["invert"], true);
    assert_eq!(rules[2]["action"], "reject");

    let err = error(
        "sub-rules:\n  a:\n    - SUB-RULE,(NETWORK,tcp),a\nrules:\n  - SUB-RULE,(NETWORK,tcp),a\n",
    );
    assert!(err.contains("a leads back to itself"), "{}", err);
    let err = error("rules:\n  - AND,(DOMAIN,a),DIRECT\n");
    assert!(err.contains("rules[0]: AND:"), "{}", err);
    let err = error("rules:\n  - OR,((MATCH)),DIRECT\n");
    assert!(err.contains("a MATCH rule cannot be within"), "{}", err);
}

#[test]
fn rule_providers_are_rule_sets() {
    let config = load(
        "proxy-groups: [{ name: P, type: select, proxies: [DIRECT] }]\n\
         rule-providers:\n\
         \x20 cn: { type: http, behavior: domain, format: mrs, url: 'https://example.com/cn.mrs', interval: 86400 }\n\
         \x20 ips: { type: http, behavior: ipcidr, format: text, url: 'https://example.com/ip.txt', proxy: P,\n\
         \x20        header: { Authorization: [Bearer t] }, size-limit: 1000 }\n\
         \x20 local: { type: file, behavior: classical, path: ./rules/local.yaml }\n\
         \x20 mine: { type: inline, behavior: domain, payload: ['+.a.example', '.b.example', '*.c.example', d.example] }\n\
         rules:\n\
         - RULE-SET,cn,DIRECT\n\
         - RULE-SET,ips,P,no-resolve\n\
         - RULE-SET,local,P\n\
         - RULE-SET,mine,REJECT\n\
         - GEOSITE,geolocation-!cn,P\n\
         - GEOIP,LAN,DIRECT\n\
         - MATCH,P\n",
    );
    let sets: Vec<serde_json::Value> = config
        .route
        .rule_set
        .iter()
        .map(|s| serde_json::to_value(s).unwrap())
        .collect();
    let set = |tag: &str| {
        sets.iter()
            .find(|s| s["tag"] == serde_json::json!([tag]) || s["tag"] == tag)
            .unwrap_or_else(|| panic!("{} in {:#?}", tag, sets))
            .clone()
    };
    let cn = set("cn");
    assert_eq!(
        (
            cn["type"].as_str(),
            cn["format"].as_str(),
            cn["behavior"].as_str()
        ),
        (Some("remote"), Some("mrs"), Some("domain"))
    );
    assert_eq!(
        config.route.rule_set[0].update_interval,
        Some(std::time::Duration::from_secs(86400))
    );
    assert_eq!(cn["download_detour"], "DIRECT");
    let ips = set("ips");
    assert_eq!(ips["http_client"]["detour"], "P");
    assert_eq!(
        ips["http_client"]["headers"]["Authorization"],
        serde_json::json!(["Bearer t"])
    );
    assert_eq!(set("local")["type"], "local");
    let mine = set("mine");
    assert_eq!(
        mine["rules"][0]["domain_suffix"],
        serde_json::json!(["a.example", ".b.example"])
    );
    assert_eq!(mine["rules"][0]["domain"], serde_json::json!(["d.example"]));
    let geosite = set("geosite:geolocation-!cn");
    assert_eq!(
        geosite["url"],
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-%21cn.mrs"
    );
    assert_eq!(set("geoip:private")["behavior"], "ipcidr");

    // A set of addresses resolves first, unless no-resolve: the classical
    // one does, and the GEOIP one.
    let rules = rules(&config);
    let resolve = rules.iter().position(|r| r["action"] == "resolve").unwrap();
    assert_eq!(rules[resolve + 1]["rule_set"], serde_json::json!(["local"]));
    // A resolve armed from there still skips a no-resolve set.
    assert_eq!(rules[resolve - 1]["no_resolve"], true);
    assert!(rules[resolve + 1].get("no_resolve").is_none());
    let geoip = rules
        .iter()
        .find(|r| r["rule_set"] == serde_json::json!(["geoip:private"]));
    assert!(geoip.unwrap().get("no_resolve").is_none());
    // Mihomo's size-limit is the rule-set's own.
    assert_eq!(set("ips")["size_limit"], 1000);
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

/// The GEO rule-sets are downloaded again as `geo-update-interval` says,
/// with `geo-auto-update`; as any rule-set is without it.
#[test]
fn the_geo_sets_update_as_geo_update_interval_says() {
    let interval = |general: &str| {
        let config = load(&format!("{}\nrules: [\"GEOSITE,cn,DIRECT\"]", general));
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
        let set = config
            .route
            .rule_set
            .iter()
            .find(|s| s.tag.iter().any(|t| t == "geosite:cn"))
            .expect("the GEOSITE set");
        set.update_interval
    };
    let hours = |h: u64| Some(std::time::Duration::from_secs(h * 3600));
    assert_eq!(
        interval("geo-auto-update: true\ngeo-update-interval: 168"),
        hours(168)
    );
    assert_eq!(interval("geo-auto-update: true"), hours(24));
    assert_eq!(
        interval("geo-auto-update: false\ngeo-update-interval: 168"),
        None
    );
    assert_eq!(interval("geo-update-interval: 168"), None);
    let e = parse("geo-auto-update: true\ngeo-update-interval: 0\nrules: [\"MATCH,DIRECT\"]")
        .unwrap_err();
    assert!(
        format!("{:#}", e).contains("geo-update-interval: must be more than 0"),
        "{:#}",
        e
    );
}

/// `global-ua` is every download's User-Agent, but where a provider's
/// `header` names its own.
#[test]
fn global_ua_is_every_download_s_user_agent() {
    let config = load(
        "global-ua: clash.meta/test\n\
         rule-providers:\n\
         \x20 plain: { type: http, behavior: domain, format: mrs, url: 'https://example.com/a.mrs' }\n\
         \x20 own: { type: http, behavior: domain, format: mrs, url: 'https://example.com/b.mrs',\n\
         \x20        header: { user-agent: [mine] } }\n\
         \x20 here: { type: file, behavior: domain, path: ./rules/here.yaml }\n\
         proxy-providers:\n\
         \x20 sub: { type: http, url: 'https://sub.example.com/clash', header: { Authorization: [Bearer t] } }\n\
         rules: [\"RULE-SET,plain,DIRECT\", \"RULE-SET,own,DIRECT\", \"RULE-SET,here,DIRECT\", \"GEOSITE,cn,DIRECT\", \"MATCH,DIRECT\"]\n",
    );
    let sets: Vec<serde_json::Value> = config
        .route
        .rule_set
        .iter()
        .map(|s| serde_json::to_value(s).unwrap())
        .collect();
    let set = |tag: &str| {
        sets.iter()
            .find(|s| s["tag"] == serde_json::json!([tag]) || s["tag"] == tag)
            .unwrap_or_else(|| panic!("{} in {:#?}", tag, sets))
            .clone()
    };
    let ua = serde_json::json!(["clash.meta/test"]);
    let plain = set("plain");
    assert!(plain.get("download_detour").is_none());
    assert_eq!(plain["http_client"]["detour"], "DIRECT");
    assert_eq!(plain["http_client"]["headers"]["User-Agent"], ua);
    let own = set("own");
    assert_eq!(
        own["http_client"]["headers"]["user-agent"],
        serde_json::json!(["mine"])
    );
    assert!(own["http_client"]["headers"].get("User-Agent").is_none());
    assert_eq!(
        set("geosite:cn")["http_client"]["headers"]["User-Agent"],
        ua
    );
    // Not downloaded, and so as it was.
    let here = set("here");
    assert!(here.get("http_client").is_none() && here.get("download_detour").is_none());
    let sub = provider(&config, "sub");
    assert_eq!(sub["http_client"]["headers"]["User-Agent"], ua);
    assert_eq!(
        sub["http_client"]["headers"]["Authorization"],
        serde_json::json!(["Bearer t"])
    );
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

#[test]
fn rule_provider_mistakes_name_the_field() {
    for (yaml, message) in [
        (
            "rule-providers: { a: { type: http, behavior: classical, format: mrs, url: 'https://x/a.mrs' } }",
            "rule-providers.a.format: an mrs rule-provider is of domains or IP prefixes",
        ),
        ("rule-providers: { a: { type: http, format: text, url: 'https://x/a' } }", "rule-providers.a.behavior: missing"),
        (
            "rule-providers: { a: { type: http, behavior: domain, url: 'https://x/a', proxy: nowhere } }",
            "rule-providers.a.proxy: no proxy or group is named \"nowhere\"",
        ),
        ("rules: [\"RULE-SET,nowhere,DIRECT\"]", "rules[0]: no rule-provider is named \"nowhere\""),
        ("rules: [\"GEOSITE,../x,DIRECT\"]", "is no geosite list"),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

const PROVIDERS: &str = r#"
proxies:
  - { name: hk-1, type: socks5, server: 127.0.0.1, port: 1080 }
  - { name: jp-1, type: socks5, server: 127.0.0.1, port: 1081 }
  - { name: dns-out, type: dns }
proxy-providers:
  sub:
    type: http
    url: https://sub.example.com/clash
    path: ./providers/sub.yaml
    interval: 3600
    proxy: G
    filter: "HK|JP`US"
    exclude-type: "vmess|ssr"
    dialer-proxy: jp-1
    override: { skip-cert-verify: true, additional-prefix: "[sub] " }
    health-check: { enable: true, url: https://cp.example.com/generate_204, interval: 300 }
  local:
    type: file
    path: ./local.yaml
  held:
    type: inline
    exclude-filter: drop
    override: { additional-suffix: " (held)" }
    payload:
      - { name: kept, type: socks5, server: 127.0.0.1, port: 1082 }
      - { name: drop-me, type: socks5, server: 127.0.0.1, port: 1083 }
proxy-groups:
  - { name: G, type: select, proxies: [DIRECT] }
  - { name: Sub, type: url-test, use: [sub], filter: HK }
  - { name: All, type: select, include-all: true, filter: "hk", exclude-type: Direct }
  - { name: Some, type: fallback, include-all-proxies: true, filter: "^jp", empty-fallback: hk-1 }
rules:
  - MATCH,G
"#;

fn provider(config: &Config, tag: &str) -> serde_json::Value {
    let p = config
        .outbound_providers
        .iter()
        .find(|p| p.tag == tag)
        .unwrap_or_else(|| panic!("no provider [{}]", tag));
    serde_json::to_value(p).unwrap()
}

#[test]
fn proxy_providers_are_outbound_providers() {
    let config = load(PROVIDERS);
    let sub = provider(&config, "sub");
    assert_eq!(sub["type"], "remote");
    assert_eq!(sub["url"], "https://sub.example.com/clash");
    assert_eq!(
        config.outbound_providers[0].update_interval,
        Some(std::time::Duration::from_secs(3600))
    );
    assert_eq!(sub["download_detour"], "G");
    assert_eq!(sub["filter"], serde_json::json!(["HK|JP", "US"]));
    assert_eq!(sub["exclude_type"], serde_json::json!(["vmess", "ssr"]));
    assert_eq!(sub["detour"], "jp-1");
    assert_eq!(sub["override"]["skip-cert-verify"], true);
    assert!(sub.get("path").is_none());
    let passed_over = load(
        "proxy-providers: { p: { type: file, path: a, override: { client-fingerprint: chrome } } }",
    );
    assert!(
        passed_over
            .warnings
            .iter()
            .any(|w| w.contains("proxy-providers.p.override.client-fingerprint")),
        "{:?}",
        passed_over.warnings
    );
    assert!(config
        .warnings
        .iter()
        .any(|w| w.contains("proxy-providers.sub.health-check")));

    let local = provider(&config, "local");
    assert_eq!(local["type"], "local");
    assert_eq!(local["path"], "./local.yaml");

    // Picked and changed here, as Mihomo does once it has read them.
    let held = provider(&config, "held");
    assert_eq!(held["type"], "inline");
    let tags: Vec<&str> = held["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, ["kept (held)"]);
}

#[test]
fn groups_take_the_providers_members() {
    let config = load(PROVIDERS);
    let options = |tag: &str| serde_json::Value::Object(outbound(&config, tag).options.clone());

    let sub = options("Sub");
    assert_eq!(sub["providers"], serde_json::json!(["sub"]));
    assert_eq!(sub["filter"], serde_json::json!(["HK"]));
    assert_eq!(sub["outbounds"], serde_json::json!([]));
    assert_eq!(sub["empty_fallback"], "COMPATIBLE");
    // The provider's health check's URL, the group naming none.
    assert_eq!(sub["url"], "https://cp.example.com/generate_204");

    // Every provider, sorted, and every proxy the filter picks; the filter
    // then goes on to the providers' proxies.
    let all = options("All");
    assert_eq!(
        all["providers"],
        serde_json::json!(["held", "local", "sub"])
    );
    assert_eq!(all["outbounds"], serde_json::json!(["hk-1"]));
    assert_eq!(all["filter"], serde_json::json!(["hk"]));
    assert_eq!(all["exclude_type"], serde_json::json!(["Direct"]));

    let some = options("Some");
    assert_eq!(some["outbounds"], serde_json::json!(["jp-1"]));
    assert!(some.get("providers").is_none());
    assert!(some.get("filter").is_none());
    assert!(some.get("empty_fallback").is_none());

    // A group with nothing to take falls back as Mihomo's does.
    let config = load(
        "proxies: [{ name: a, type: socks5, server: 127.0.0.1, port: 1 }]\n\
         proxy-groups: [{ name: G, type: select, include-all-proxies: true, filter: nothing }]",
    );
    let g = serde_json::Value::Object(outbound(&config, "G").options.clone());
    assert_eq!(g["outbounds"], serde_json::json!(["COMPATIBLE"]));
    assert_eq!(outbound(&config, "COMPATIBLE").protocol, "direct");
}

#[test]
fn proxy_provider_mistakes_name_the_field() {
    for (yaml, message) in [
        ("proxy-providers: { p: { type: ftp } }", "proxy-providers.p.type: \"ftp\" is none of http, file and inline"),
        ("proxy-providers: { p: { type: http } }", "proxy-providers.p.url: missing"),
        (
            "proxy-providers: { p: { type: http, url: 'https://x/', age-secret-key: k } }",
            "proxy-providers.p.age-secret-key: sail does not implement this field yet",
        ),
        (
            "proxy-providers: { p: { type: http, url: 'https://x/', proxy: nowhere } }",
            "download_detour: outbound [nowhere] does not exist",
        ),
        (
            "proxy-providers: { p: { type: file, path: a } }\n\
             proxy-groups: [{ name: G, type: select, use: [p], empty-fallback: H }, { name: H, type: select, proxies: [DIRECT] }]",
            "proxy-groups[0].empty-fallback: no proxy, not a group, is named \"H\"",
        ),
        (
            "proxy-groups: [{ name: G, type: select }]",
            "proxy-groups[0].proxies: a group of no proxies and no providers",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

fn dns_json(config: &Config) -> serde_json::Value {
    serde_json::to_value(&config.dns).unwrap()
}

/// A config as the published templates write them: fake IPs, a policy,
/// and a fallback abroad.
const DNS_TEMPLATE: &str = r#"
proxies:
  - { name: hk, type: socks5, server: hk.example.com, port: 1080 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [hk, DIRECT] }
rule-providers:
  cn: { type: inline, behavior: domain, payload: [+.cn] }
dns:
  enable: true
  # The system's hosts, as the hosts tests have them.
  use-system-hosts: false
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ['*.lan', '+.local', 'geosite:private', 'rule-set:cn']
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query']
  proxy-server-nameserver: ['https://dns.alidns.com/dns-query']
  nameserver-policy:
    'geosite:cn,apple': ['223.5.5.5']
    '+.google.com': 'https://dns.google/dns-query#Proxy'
    'www.google.com': 'tls://8.8.8.8#h3=false&disable-qtype-65=true'
    'rule-set:cn': rcode://name_error
  fallback: ['tls://1.1.1.1#Proxy']
  fallback-filter: { geoip: true, geoip-code: CN, ipcidr: [240.0.0.0/4], domain: ['+.twitter.com'] }
rules:
  - MATCH,Proxy
"#;

#[test]
fn a_fake_ip_policy_and_fallback_config_lowers_to_rules() {
    let config = load(DNS_TEMPLATE);
    assert_eq!(config.warnings, Vec::<String>::new());
    let dns = dns_json(&config);
    let types = serde_json::json!({ "query_type": ["A", "AAAA", "CNAME"] });
    let fallback = "tls://1.1.1.1#Proxy";
    assert_eq!(
        dns["rules"],
        serde_json::json!([
            // 1. Fake IPs, but for what the filter keeps out.
            { "type": "logical", "mode": "and", "rules": [
                { "query_type": ["A", "AAAA", "HTTPS", "SVCB"] },
                { "type": "logical", "mode": "and", "invert": true, "rules": [
                    { "type": "logical", "mode": "or", "rules": [
                        { "domain_regex": ["^[^.]+\\.lan$"], "domain_suffix": ["local"] },
                        { "rule_set": ["geosite:private", "cn"] }
                    ] }
                ] }
              ], "server": "fake-ip", "rewrite_ttl": 1 },
            // 2. The policy, the most specific domain first.
            { "rule_set": ["geosite:cn", "geosite:apple"], "server": "223.5.5.5" },
            { "type": "logical", "mode": "and", "rules": [
                { "domain": ["www.google.com"] }, { "query_type": [65] }
              ], "action": "predefined" },
            { "domain": ["www.google.com"],
              "server": "tls://8.8.8.8#h3=false&disable-qtype-65=true" },
            { "domain_suffix": ["google.com"], "server": "https://dns.google/dns-query#Proxy" },
            { "rule_set": ["cn"], "action": "predefined", "rcode": "NXDOMAIN" },
            // 3. The fallback's domains, then the fallback filter.
            { "type": "logical", "mode": "and", "rules": [
                types, { "domain_suffix": ["twitter.com"] }
              ], "server": fallback },
            { "query_type": ["A", "AAAA", "CNAME"], "action": "evaluate",
              "server": "dns.nameserver" },
            { "match_response": true, "ip_cidr": ["240.0.0.0/4"], "server": fallback },
            { "match_response": true, "ip_match_all": true, "ip_is_private": true,
              "rule_set": ["geoip:cn"], "action": "respond" },
            { "query_type": ["A", "AAAA", "CNAME"], "server": fallback }
        ])
    );
    // 4. The rest.
    assert_eq!(dns["final"], "dns.nameserver");
    assert_eq!(dns["strategy"], "prefer_ipv4");
    assert_eq!(dns["reverse_mapping"], true);
    let server = |tag: &str| {
        dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == tag)
            .cloned()
            .unwrap_or_else(|| panic!("no server [{}]", tag))
    };
    assert_eq!(
        server("dns.nameserver"),
        serde_json::json!({ "type": "race", "tag": "dns.nameserver",
            "servers": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"] })
    );
    assert_eq!(
        server("https://dns.google/dns-query#Proxy"),
        serde_json::json!({ "type": "https", "tag": "https://dns.google/dns-query#Proxy",
            "server": "dns.google", "server_port": 443, "path": "/dns-query",
            "detour": "Proxy", "domain_resolver": "dns.default-nameserver" })
    );
    assert_eq!(
        server("dns.default-nameserver")["servers"],
        serde_json::json!(["223.5.5.5", "119.29.29.29"])
    );
    assert_eq!(
        server("fake-ip"),
        serde_json::json!({ "type": "fakeip", "tag": "fake-ip", "inet4_range": "198.18.0.0/16" })
    );
    // The proxies' servers resolve through proxy-server-nameserver, and
    // DIRECT as a query goes.
    assert_eq!(
        config
            .route
            .default_domain_resolver
            .as_ref()
            .unwrap()
            .server,
        "https://dns.alidns.com/dns-query"
    );
    assert_eq!(
        outbound(&config, "DIRECT").options["skip_default_domain_resolver"],
        true
    );
}

/// What the lowered DNS is checked for when it is built.
#[cfg(all(feature = "rule-set", feature = "dns-doh"))]
#[test]
fn a_lowered_dns_builds_and_has_no_loop() {
    let config = load(DNS_TEMPLATE);
    let env = crate::runtime::RuntimeEnv::default();
    let rule_sets = crate::app::router::rule_set::RuleSets::load(
        &config.route.rule_set,
        &Default::default(),
        &env,
        None,
    )
    .unwrap();
    let client = crate::app::dns::DnsClient::with_rule_sets(
        &config.dns,
        Default::default(),
        &env,
        &rule_sets,
    )
    .unwrap();
    client.check_loops(&config).unwrap();
}

fn dns_of(fields: &str) -> Config {
    load(&format!(
        "proxies:\n  - {{ name: hk, type: socks5, server: 192.0.2.1, port: 1080 }}\n\
         rule-providers:\n  ips: {{ type: inline, behavior: ipcidr, payload: [10.0.0.0/8] }}\n\
         dns:\n  enable: true\n  use-system-hosts: false\n{}",
        fields
    ))
}

fn dns_error(fields: &str) -> String {
    error(&format!(
        "proxies:\n  - {{ name: hk, type: socks5, server: 192.0.2.1, port: 1080 }}\n\
         rule-providers:\n  ips: {{ type: inline, behavior: ipcidr, payload: [10.0.0.0/8] }}\n\
         dns:\n  enable: true\n{}",
        fields
    ))
}

#[test]
fn servers_are_read_as_mihomo_reads_them() {
    let config = dns_of(
        "  nameserver:\n\
         \x20   - 1.1.1.1\n\
         \x20   - '2001:db8::1'\n\
         \x20   - 'udp://9.9.9.9:5353'\n\
         \x20   - 'tcp://[2001:db8::2]'\n\
         \x20   - 'tls://dns.example:8853#hk'\n\
         \x20   - 'https://1.0.0.1/q?x=1#h3=true&skip-cert-verify=true'\n\
         \x20   - 'quic://94.140.14.14#en0'\n\
         \x20   - 'https://8.8.8.8/dns-query#ecs=1.2.3.4/24&ecs-override=true'\n\
         \x20   - system\n\
         \x20   - 'dhcp://system'\n\
         \x20   - '8.8.4.4#DIRECT'\n\
         \x20   - '8.8.4.4#%E4%BB%A3%E7%90%86'\n",
    );
    let dns = dns_json(&config);
    let servers: Vec<serde_json::Value> = dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["type"] != "race" && s["tag"] != "114.114.114.114")
        .cloned()
        .collect();
    assert_eq!(
        serde_json::Value::Array(servers),
        serde_json::json!([
            { "type": "udp", "tag": "1.1.1.1", "server": "1.1.1.1", "server_port": 53 },
            { "type": "udp", "tag": "2001:db8::1", "server": "2001:db8::1", "server_port": 53 },
            { "type": "udp", "tag": "udp://9.9.9.9:5353", "server": "9.9.9.9",
              "server_port": 5353 },
            { "type": "tcp", "tag": "tcp://[2001:db8::2]", "server": "2001:db8::2",
              "server_port": 53 },
            // Mihomo's default resolvers, for the domain.
            { "type": "udp", "tag": "223.5.5.5", "server": "223.5.5.5", "server_port": 53 },
            { "type": "udp", "tag": "8.8.8.8", "server": "8.8.8.8", "server_port": 53 },
            { "type": "udp", "tag": "1.0.0.1", "server": "1.0.0.1", "server_port": 53 },
            { "type": "tls", "tag": "tls://dns.example:8853#hk", "server": "dns.example",
              "server_port": 8853, "detour": "hk",
              "domain_resolver": "dns.default-nameserver" },
            { "type": "h3", "tag": "https://1.0.0.1/q?x=1#h3=true&skip-cert-verify=true",
              "server": "1.0.0.1", "server_port": 443, "path": "/q",
              "tls": { "insecure": true } },
            // A name no proxy has is an interface's.
            { "type": "quic", "tag": "quic://94.140.14.14#en0", "server": "94.140.14.14",
              "server_port": 853, "bind_interface": "en0" },
            { "type": "https", "tag": "https://8.8.8.8/dns-query#ecs=1.2.3.4/24&ecs-override=true",
              "server": "8.8.8.8", "server_port": 443, "path": "/dns-query",
              "client_subnet": "1.2.3.4/24" },
            { "type": "local", "tag": "system" },
            { "type": "udp", "tag": "8.8.4.4#DIRECT", "server": "8.8.4.4", "server_port": 53 },
            { "type": "udp", "tag": "8.8.4.4#%E4%BB%A3%E7%90%86", "server": "8.8.4.4",
              "server_port": 53, "bind_interface": "代理" }
        ])
    );
    assert_eq!(dns["final"], "dns.nameserver");
    // The instance resolves IPv6 too, with the top-level `ipv6` on by
    // default; its clients get IPv4 alone without `dns.ipv6: true`.
    assert_eq!(dns["strategy"], "prefer_ipv4");
    assert_eq!(dns["client_strategy"], "ipv4_only");
    let both = dns_json(&dns_of(
        "  ipv6: true
  nameserver: [1.1.1.1]
",
    ));
    assert!(both.get("client_strategy").is_none());
    let config = dns_of("  enhanced-mode: normal\n  nameserver: [1.1.1.1]\n");
    let dns = dns_json(&config);
    assert_eq!(dns["reverse_mapping"], serde_json::Value::Null);
    assert_eq!(dns["final"], "1.1.1.1");
}

#[test]
fn dns_mistakes_name_the_field() {
    for (fields, message) in [
        (
            "  nameserver: []\n",
            "dns.nameserver: no server, which Mihomo requires",
        ),
        (
            "  nameserver: ['rcode://nope']\n",
            "dns.nameserver[0]: rcode://nope: not a code",
        ),
        (
            "  nameserver: ['rcode://refused']\n",
            "dns.nameserver: an rcode:// server",
        ),
        (
            "  nameserver: ['http://1.1.1.1/dns-query']\n",
            "dns.nameserver[0]: sail does not implement DNS over plain HTTP",
        ),
        (
            "  nameserver: ['ts://node']\n",
            "dns.nameserver[0]: sail does not implement ts:// servers",
        ),
        (
            "  nameserver: ['doq://1.1.1.1']\n",
            "dns.nameserver[0]: \"doq\" is not a scheme",
        ),
        (
            "  nameserver: ['tls://1.1.1.1#name-cert-verify=a.example']\n",
            "dns.nameserver[0]: name-cert-verify: sail does not implement",
        ),
        (
            "  nameserver: ['1.1.1.1:0']\n",
            "dns.nameserver[0]: \"1.1.1.1:0\": \"0\" is not a port",
        ),
        (
            "  default-nameserver: ['tls://dns.example']\n  nameserver: ['tls://dns.google']\n",
            "dns.default-nameserver[0]: \"tls://dns.example\" is not an address",
        ),
        (
            "  respect-rules: true\n  nameserver: [1.1.1.1]\n",
            "dns.proxy-server-nameserver: missing, which Mihomo requires with respect-rules",
        ),
        (
            "  nameserver: [1.1.1.1]\n  proxy-server-nameserver: [1.1.1.1]\n\
             \x20 proxy-server-nameserver-policy: { '+.example': 8.8.8.8 }\n",
            "dns.proxy-server-nameserver-policy.\"+.example\": sail does not implement this field \
             yet",
        ),
        (
            "  nameserver: [1.1.1.1]\n  nameserver-policy: { 'rule-set:ips': 8.8.8.8 }\n",
            "dns.nameserver-policy.\"rule-set:ips\": \"ips\" is a rule-set of IP prefixes",
        ),
        (
            "  nameserver: [1.1.1.1]\n  nameserver-policy: { 'rule-set:nowhere': 8.8.8.8 }\n",
            "dns.nameserver-policy.\"rule-set:nowhere\": no rule-provider is named \"nowhere\"",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: mapping\n",
            "dns.enhanced-mode: \"mapping\" is none of normal, fake-ip and redir-host",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: grey\n",
            "dns.fake-ip-filter-mode: \"grey\" is none of blacklist, whitelist and rule",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-range: ''\n",
            "dns.fake-ip-range: missing, and so is fake-ip-range6",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-range: 'fc00::/18'\n",
            "dns.fake-ip-range: \"fc00::/18\" is not an IPv4 prefix",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n\
             \x20 fake-ip-filter: ['DOMAIN,a.example,proxy']\n",
            "dns.fake-ip-filter[0]: \"proxy\" is neither fake-ip nor real-ip",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: rule\n\
             \x20 fake-ip-filter: ['IP-CIDR,10.0.0.0/8,real-ip']\n",
            "dns.fake-ip-filter[0]: IP-CIDR rules match no domain",
        ),
        (
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n\
             \x20 fake-ip-filter: ['rule-set:ips']\n",
            "dns.fake-ip-filter[0]: \"ips\" is a rule-set of IP prefixes",
        ),
    ] {
        let err = dns_error(fields);
        assert!(err.contains(message), "{}\n  => {}", fields, err);
    }
}

#[test]
fn what_sail_does_not_implement_of_dns_is_warned_of() {
    let config = dns_of(
        "  nameserver: ['tls://1.1.1.1#disable-reuse=true&x=1', 'https://1.1.1.1/q#ecs=nope']\n\
         \x20 prefer-h3: true\n  use-hosts: true\n\
         \x20 listen: 0.0.0.0:53\n  ipv6-timeout: 100\n  cache-algorithm: arc\n\
         \x20 fallback-lazy-query: false\n  cache-max-size: 1000\n  cache: true\n",
    );
    // prefer-h3 where the build has HTTP/3, on each https server.
    let h3 = cfg!(all(feature = "dns-doh", feature = "dns-h3"));
    let mut warnings = config.warnings.clone();
    if !h3 {
        assert_eq!(
            warnings.remove(0),
            "dns.prefer-h3: sail does not implement this field; ignored"
        );
    }
    let servers = dns_json(&config)["servers"].clone();
    for server in servers.as_array().unwrap() {
        let https = server["type"] == "https";
        assert_eq!(server.get("prefer_h3").is_some(), h3 && https, "{}", server);
    }
    assert_eq!(
        warnings,
        [
            "dns.cache-algorithm: sail does not implement this field; ignored",
            "tls://1.1.1.1#disable-reuse=true&x=1: disable-reuse: sail does not implement this \
             parameter; ignored",
            "tls://1.1.1.1#disable-reuse=true&x=1: x: not a parameter Mihomo takes; ignored",
            "https://1.1.1.1/q#ecs=nope: ecs=\"nope\" is no address or prefix; ignored, as by \
             Mihomo",
            "dns.ipv6-timeout: sail does not implement this field; ignored",
            "dns.cache: not a field Mihomo takes; ignored",
        ]
    );
    // cache-max-size, but sail keeps 1024 answers at least.
    assert_eq!(config.dns.cache_capacity, Some(1024));
    // Unset, Mihomo's 4096.
    assert_eq!(dns_of("").dns.cache_capacity, Some(4096));
}

#[test]
fn fake_ip_filter_modes() {
    let fake = |fields: &str| {
        let config = dns_of(&format!(
            "  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-ttl: 30\n{}",
            fields
        ));
        let dns = dns_json(&config);
        let rules: Vec<serde_json::Value> = dns["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["server"] == "fake-ip")
            .cloned()
            .collect();
        (rules, dns)
    };
    let types = serde_json::json!({ "query_type": ["A", "AAAA", "HTTPS", "SVCB"] });
    // Mihomo's default filter.
    let (rules, dns) = fake("");
    assert_eq!(
        rules[0]["rules"][1]["rules"][0]["domain"],
        serde_json::json!([
            "dns.msftnsci.com",
            "www.msftnsci.com",
            "www.msftconnecttest.com"
        ])
    );
    assert_eq!(rules[0]["rewrite_ttl"], 30);
    // No IPv6 range unless set.
    let fake_ip = dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == "fakeip")
        .unwrap();
    assert_eq!(fake_ip["inet6_range"], serde_json::Value::Null);
    // An empty filter keeps nothing out.
    let (rules, _) = fake("  fake-ip-filter: []\n  fake-ip-range6: 'fdfe:dcba:9876::1/64'\n");
    let mut all = types.clone();
    all["server"] = "fake-ip".into();
    all["rewrite_ttl"] = 30.into();
    assert_eq!(rules, [all.clone()]);
    // Whitelist: only the filter's.
    let (rules, _) = fake("  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['+.example']\n");
    assert_eq!(
        rules[0]["rules"],
        serde_json::json!([types, { "domain_suffix": ["example"] }])
    );
    let (rules, _) = fake("  fake-ip-filter-mode: whitelist\n  fake-ip-filter: []\n");
    assert!(rules.is_empty());
    // Rules, in order: a real-ip rule holds off the fake-ip ones after it.
    let (rules, _) = fake(
        "  fake-ip-filter-mode: rule\n  fake-ip-filter:\n\
         \x20   - DOMAIN-SUFFIX,lan,real-ip\n\
         \x20   - DOMAIN,a.lan.example,fake-ip\n\
         \x20   - GEOSITE,cn,real-ip\n",
    );
    let not_lan = serde_json::json!({ "type": "logical", "mode": "and", "invert": true,
        "rules": [{ "domain_suffix": ["lan"] }] });
    assert_eq!(
        rules,
        [
            serde_json::json!({ "type": "logical", "mode": "and", "rules": [
                types, { "domain": ["a.lan.example"] }, not_lan
            ], "server": "fake-ip", "rewrite_ttl": 30 }),
            serde_json::json!({ "type": "logical", "mode": "and", "rules": [
                types,
                { "type": "logical", "mode": "and", "invert": true, "rules": [
                    { "type": "logical", "mode": "or", "rules": [
                        { "domain_suffix": ["lan"] }, { "rule_set": ["geosite:cn"] }
                    ] }
                ] }
            ], "server": "fake-ip", "rewrite_ttl": 30 }),
        ]
    );
    let (rules, _) = fake("  fake-ip-filter-mode: rule\n  fake-ip-filter: ['MATCH,fake-ip']\n");
    assert_eq!(rules, [all]);
    let (rules, _) = fake("  fake-ip-filter-mode: rule\n  fake-ip-filter: ['MATCH,real-ip']\n");
    assert!(rules.is_empty());
}

#[test]
fn respect_rules_and_where_outbounds_resolve() {
    // The servers of queries that name no proxy go where the rules say;
    // those that resolve outbounds' names do not.
    let config = dns_of(
        "  respect-rules: true\n  nameserver: [1.1.1.1, '8.8.8.8#hk']\n\
         \x20 proxy-server-nameserver: [1.1.1.1]\n\
         \x20 direct-nameserver: [223.5.5.5]\n",
    );
    let dns = dns_json(&config);
    let tags: Vec<&str> = dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["tag"].as_str().unwrap())
        .collect();
    assert_eq!(
        tags,
        [
            "1.1.1.1#RULES",
            "8.8.8.8#hk",
            "dns.nameserver",
            "1.1.1.1",
            "223.5.5.5"
        ]
    );
    assert_eq!(dns["servers"][0]["respect_rules"], true);
    assert_eq!(dns["servers"][3]["respect_rules"], serde_json::Value::Null);
    assert_eq!(dns["rules"], serde_json::Value::Null);
    // DIRECT resolves through direct-nameserver alone.
    assert_eq!(
        outbound(&config, "DIRECT").options["domain_resolver"],
        "223.5.5.5"
    );
    assert_eq!(
        outbound(&config, "COMPATIBLE").options["domain_resolver"],
        "223.5.5.5"
    );

    // Following the policy: the policy first, then direct-nameserver.
    let config = dns_of(
        "  nameserver: [1.1.1.1]\n  proxy-server-nameserver: [1.1.1.1]\n\
         \x20 direct-nameserver: [223.5.5.5]\n  direct-nameserver-follow-policy: true\n\
         \x20 nameserver-policy: { '+.example': '9.9.9.9' }\n",
    );
    let dns = dns_json(&config);
    assert_eq!(
        dns["rules"],
        serde_json::json!([
            { "domain_suffix": ["example"], "server": "9.9.9.9" },
            { "outbound": ["DIRECT", "COMPATIBLE"], "server": "223.5.5.5" }
        ])
    );
    assert_eq!(
        outbound(&config, "DIRECT").options["skip_default_domain_resolver"],
        true
    );
    // Without proxy-server-nameserver, everything resolves as a query goes.
    let config = dns_of("  nameserver: [1.1.1.1]\n");
    assert!(config.route.default_domain_resolver.is_none());
    assert!(outbound(&config, "DIRECT").options.is_empty());
}

#[test]
fn off_and_ipv6() {
    let config = load("ipv6: false\ndns: { enable: false, nameserver: [1.1.1.1] }\n");
    assert_eq!(dns_json(&config)["strategy"], "ipv4_only");
    let config = load("dns: { enable: true, ipv6: true, nameserver: [1.1.1.1] }\n");
    assert_eq!(dns_json(&config)["strategy"], "prefer_ipv4");
    let config = load("ipv6: false\ndns: { enable: true, ipv6: true, nameserver: [1.1.1.1] }\n");
    assert_eq!(dns_json(&config)["strategy"], "ipv4_only");
}

const SNIFFER: &str = r#"
rule-providers:
  lan: { type: inline, behavior: ipcidr, payload: [192.168.0.0/16] }
sniffer:
  enable: true
  sniff:
    HTTP: { ports: [80, 8080-8880], override-destination: true }
    QUIC: { ports: [443] }
    TLS: { ports: [443, 8443] }
  override-destination: false
  force-domain: [+.v2ex.com]
  skip-domain: [Mijia Cloud, +.push.apple.com]
  skip-src-address: [rule-set:lan]
  skip-dst-address: [10.0.0.0/8]
rules:
  - MATCH,DIRECT
"#;

/// Every rule, Clash's modes' among them.
fn all_rules(config: &Config) -> Vec<serde_json::Value> {
    config
        .route
        .rules
        .iter()
        .map(|r| serde_json::to_value(r).unwrap())
        .collect()
}

#[test]
fn the_sniffer_is_sniff_rules_before_every_other() {
    let config = load(SNIFFER);
    let rules = all_rules(&config);
    // TLS, HTTP and QUIC, as Mihomo tries them, before Clash's modes.
    let sniffers: Vec<&serde_json::Value> = rules.iter().take(3).map(|r| &r["sniffer"]).collect();
    assert_eq!(
        sniffers,
        [
            &serde_json::json!(["tls"]),
            &serde_json::json!(["http"]),
            &serde_json::json!(["quic"])
        ]
    );
    let http = &rules[1];
    assert_eq!(http["action"], "sniff");
    assert_eq!(http["override_destination"], "at_sniff");
    assert!(rules[0].get("override_destination").is_none());
    assert_eq!(
        http["skip_rule_set"],
        serde_json::json!(["sniffer:skip-domain"])
    );
    let conditions = http["rules"].as_array().unwrap();
    // An address, or a name force-domain matches.
    assert_eq!(conditions[0]["mode"], "or");
    assert_eq!(
        conditions[0]["rules"][0]["ip_cidr"],
        serde_json::json!(["0.0.0.0/0", "::/0"])
    );
    assert_eq!(
        conditions[0]["rules"][1]["domain_suffix"],
        serde_json::json!(["v2ex.com"])
    );
    // From and to none of the addresses skipped.
    assert_eq!(conditions[1]["rule_set"], serde_json::json!(["lan"]));
    assert_eq!(conditions[1]["rule_set_ip_cidr_match_source"], true);
    assert_eq!(conditions[1]["invert"], true);
    assert_eq!(conditions[2]["ip_cidr"], serde_json::json!(["10.0.0.0/8"]));
    assert_eq!(conditions[2]["invert"], true);
    assert_eq!(conditions[3]["network"], serde_json::json!(["tcp"]));
    assert_eq!(conditions[3]["port"], serde_json::json!([80]));
    assert_eq!(
        conditions[3]["port_range"],
        serde_json::json!(["8080:8880"])
    );
    assert_eq!(rules[2]["rules"][3]["network"], serde_json::json!(["udp"]));
    assert!(config
        .route
        .rule_set
        .iter()
        .any(|s| s.tag.contains(&"sniffer:skip-domain".to_string())));

    // A router takes them, skip_rule_set and all.
    #[cfg(feature = "rule-set")]
    router_takes(&config);
}

#[cfg(feature = "rule-set")]
fn router_takes(config: &Config) {
    let env = crate::runtime::RuntimeEnv::default();
    let sets = crate::app::router::rule_set::RuleSets::load(
        &config.route.rule_set,
        &Default::default(),
        &env,
        None,
    )
    .unwrap();
    let dns = crate::app::dns_client::DnsClient::new(&config.dns, Default::default(), &env)
        .unwrap()
        .into_shared();
    crate::app::router::Router::with_rule_sets(
        &config.route,
        config.route.rules.clone(),
        dns,
        &env,
        &sets,
        &Default::default(),
    )
    .unwrap();
}

#[test]
fn a_sniffer_off_or_unset_is_no_rule() {
    for yaml in [
        "sniffer: { enable: false, sniff: { NOPE: {} } }\nrules: [\"MATCH,DIRECT\"]",
        "rules: [\"MATCH,DIRECT\"]",
    ] {
        let config = load(yaml);
        assert!(
            all_rules(&config).iter().all(|r| r["action"] != "sniff"),
            "{}",
            yaml
        );
    }
    // Deprecated, and still read.
    let config = load("sniffer: { enable: true, sniffing: [tls], port-whitelist: [443] }\nrules: [\"MATCH,DIRECT\"]");
    assert_eq!(all_rules(&config)[0]["sniffer"], serde_json::json!(["tls"]));
    // parse-pure-ip and force-dns-mapping off, and no force-domain: nothing is sniffed.
    let config = load(
        "sniffer: { enable: true, parse-pure-ip: false, force-dns-mapping: false, sniff: { TLS: {} } }\nrules: [\"MATCH,DIRECT\"]",
    );
    assert!(all_rules(&config).iter().all(|r| r["action"] != "sniff"));
}

#[test]
fn sniffer_mistakes_name_the_field() {
    for (yaml, message) in [
        (
            "sniffer: { enable: true, sniff: { SSH: {} } }",
            "sniffer.sniff.SSH: \"SSH\" is none of TLS, HTTP and QUIC",
        ),
        (
            "sniffer: { enable: true, sniff: { TLS: { ports: [x] } } }",
            "\"x\" is not a port",
        ),
        (
            "sniffer: { enable: true, sniff: { TLS: {} }, skip-dst-address: [10.0.0.1] }",
            "sniffer.skip-dst-address[0]: \"10.0.0.1\" is not an IP prefix",
        ),
        (
            "sniffer: { enable: true, sniff: { TLS: {} }, force-domain: [rule-set:nope] }",
            "sniffer.force-domain[0]: no rule-provider is named \"nope\"",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

const TUN: &str = r#"
dns: { enable: false, fake-ip-range: 28.0.0.1/8 }
rule-providers:
  lan: { type: inline, behavior: ipcidr, payload: [192.168.0.0/16] }
sniffer: { enable: true, sniff: { TLS: {} } }
tun:
  enable: true
  stack: mixed
  device: utun9
  auto-route: true
  auto-redirect: true
  strict-route: true
  auto-detect-interface: true
  mtu: 1500
  gso: true
  endpoint-independent-nat: true
  inet6-address: [fdfe:dcba:9876::1/126]
  dns-hijack: [any:53, tcp://any:53, udp://8.8.8.8:5353]
  route-exclude-address: [10.0.0.0/8]
  route-exclude-address-set: [lan]
  exclude-interface: [lo]
  include-uid: [1000]
rules:
  - IN-TYPE,TUN,DIRECT
  - MATCH,DIRECT
"#;

#[test]
fn tun_is_a_tun_inbound_and_its_dns_hijack_a_rule_before_every_other() {
    let config = load(TUN);
    let tun = config
        .inbounds
        .iter()
        .find(|i| i.tag == "DEFAULT-TUN")
        .expect("the TUN inbound");
    assert_eq!(tun.protocol, "tun");
    let o = serde_json::Value::Object(tun.options.clone());
    assert_eq!(o["interface_name"], "utun9");
    // fake-ip-range's first address, as a /30.
    assert_eq!(
        o["address"],
        serde_json::json!(["28.0.0.1/30", "fdfe:dcba:9876::1/126"])
    );
    assert_eq!(o["mtu"], 1500);
    assert_eq!(o["auto_route"], true);
    assert_eq!(o.get("auto_redirect").is_some(), cfg!(target_os = "linux"));
    assert_eq!(o["strict_route"], true);
    assert_eq!(o["udp_filtering"], "endpoint_independent");
    assert_eq!(
        o["route_exclude_address"],
        serde_json::json!(["10.0.0.0/8"])
    );
    // With auto-redirect alone, as Mihomo takes it.
    assert_eq!(
        o.get("route_exclude_address_set"),
        cfg!(target_os = "linux")
            .then(|| serde_json::json!(["lan"]))
            .as_ref()
    );
    assert_eq!(o["exclude_interface"], serde_json::json!(["lo"]));
    assert_eq!(o["include_uid"], serde_json::json!([1000]));
    assert!(config.route.auto_detect_interface);
    assert!(config.warnings.iter().any(|w| w.contains("tun.stack")));
    // As sail's TUN inbound takes it: on Linux, where auto_redirect takes
    // the routes left out; elsewhere that is route management, not
    // implemented yet.
    #[cfg(all(feature = "inbound-tun", target_os = "linux"))]
    {
        let settings = crate::protocol::tun::inbound::options(tun, &Default::default()).unwrap();
        assert_eq!(settings.mtu, 1500);
        assert!(settings.auto_route);
        assert!(settings.endpoint_independent_nat);
    }

    let rules = all_rules(&config);
    let hijack = &rules[0];
    assert_eq!(hijack["action"], "hijack-dns");
    assert_eq!(
        hijack["rules"][0]["inbound"],
        serde_json::json!(["DEFAULT-TUN"])
    );
    let to = &hijack["rules"][1]["rules"];
    // Port 53 anywhere; the addresses after the device's; the one listed.
    assert_eq!(to[0], serde_json::json!({ "port": [53] }));
    assert_eq!(to[1]["ip_cidr"], serde_json::json!(["28.0.0.2/32"]));
    assert_eq!(
        to[2]["ip_cidr"],
        serde_json::json!(["fdfe:dcba:9876::2/128"])
    );
    assert_eq!(
        to[3],
        serde_json::json!({ "ip_cidr": ["8.8.8.8/32"], "port": [5353] })
    );
    // Then the sniffer's, then Clash's modes'.
    assert_eq!(rules[1]["action"], "sniff");
    assert!(rules
        .iter()
        .any(|r| r["inbound"] == serde_json::json!(["DEFAULT-TUN"]) && r["outbound"] == "DIRECT"));
}

#[test]
fn a_tun_off_is_no_inbound() {
    let config = load(
        "tun: { enable: false, stack: gvisor, exclude-src-port: [1] }\nrules: [\"MATCH,DIRECT\"]",
    );
    assert!(config.inbounds.iter().all(|i| i.protocol != "tun"));
    // Mihomo's default device address, without fake-ip-range.
    let config = load("tun: { enable: true }\nrules: [\"MATCH,DIRECT\"]");
    let tun = config
        .inbounds
        .iter()
        .find(|i| i.protocol == "tun")
        .unwrap();
    assert_eq!(tun.options["address"], serde_json::json!(["198.18.0.1/30"]));
    assert_eq!(tun.options["mtu"], 9000);
}

#[test]
fn tun_mistakes_name_the_field() {
    for (yaml, message) in [
        (
            "tun: { enable: true, exclude-src-port: [1] }",
            "tun.exclude-src-port: sail does not implement this field yet",
        ),
        (
            "tun: { enable: true, dns-hijack: [8.8.8.8] }",
            "tun.dns-hijack[0]: \"8.8.8.8\" names no port",
        ),
        (
            "tun: { enable: true, file-descriptor: 5 }",
            "tun.file-descriptor: 5: sail does not take a device opened elsewhere yet",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
    // Taken, and so checked, with auto-redirect alone, on Linux.
    let yaml = "tun: { enable: true, auto-redirect: true, route-address-set: [nope] }";
    if cfg!(target_os = "linux") {
        assert!(
            error(yaml).contains("tun.route-address-set[0]: no rule-provider is named \"nope\"")
        );
    } else {
        load(yaml);
    }
}

#[test]
fn hosts_answer_before_every_server() {
    let config = load(
        "hosts:\n\
         \x20 dns.google: [8.8.8.8, 8.8.4.4]\n\
         \x20 '+.mcdn.bilivideo.com': 0.0.0.0\n\
         \x20 services.googleapis.cn: services.googleapis.com\n\
         dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n",
    );
    let dns = dns_json(&config);
    let rules = dns["rules"].as_array().unwrap();
    // Hosts, then the system's, then the fake IPs.
    assert_eq!(rules[0]["server"], "hosts");
    assert_eq!(rules[0]["query_type"], serde_json::json!(["A", "AAAA"]));
    assert_eq!(rules[0]["rewrite_ttl"], 10);
    assert_eq!(
        rules[0]["domain"],
        serde_json::json!(["dns.google", "services.googleapis.cn"])
    );
    assert_eq!(
        rules[0]["domain_suffix"],
        serde_json::json!(["mcdn.bilivideo.com"])
    );
    assert_eq!(rules[1]["action"], "evaluate");
    assert_eq!(rules[1]["server"], "system-hosts");
    assert_eq!(rules[2]["action"], "respond");
    assert_eq!(rules[2]["ip_accept_any"], true);
    assert_eq!(rules[3]["server"], "fake-ip");
    let hosts = dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "hosts")
        .unwrap();
    assert_eq!(
        hosts["predefined"]["services.googleapis.cn"],
        "services.googleapis.com"
    );
    assert_eq!(hosts["predefined"]["+.mcdn.bilivideo.com"], "0.0.0.0");
    // The first server stays the final one.
    assert_eq!(dns["final"], "223.5.5.5");

    // Off, the system resolver reads the system's hosts itself.
    let config = load("hosts: { a.example: 10.0.0.1 }\ndns: { enable: false }");
    let dns = dns_json(&config);
    assert_eq!(dns["rules"].as_array().unwrap().len(), 1);
    assert!(dns["servers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["tag"] != "system-hosts"));
    // And as the DNS client builds it.
    crate::app::dns::DnsClient::new(&config.dns, Default::default(), &Default::default()).unwrap();
}

#[test]
fn hosts_mistakes_name_the_field() {
    for (yaml, message) in [
        (
            "hosts: { a.example: { x: 1 } }",
            "hosts.a.example: an address, addresses or a name, not a map",
        ),
        (
            "hosts: { a.example: [1.2.3.4, [x]] }",
            "hosts.a.example: addresses, not a list",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
    let config = load("dns: { enable: true, use-hosts: false }");
    assert!(config
        .warnings
        .iter()
        .any(|w| w.contains("dns.use-hosts: false")));
}

#[test]
fn dns_listen_is_a_direct_inbound_hijacked() {
    for (listen, address) in [
        ("0.0.0.0:1053", Some(("0.0.0.0", 1053))),
        (":53", Some(("::", 53))),
        ("'[::1]:5353'", Some(("::1", 5353))),
        ("127.0.0.1:0", None),
    ] {
        let config = load(&format!(
            "dns: {{ enable: true, listen: {}, nameserver: [223.5.5.5] }}\nrules: [\"MATCH,DIRECT\"]",
            listen
        ));
        let inbound = config.inbounds.iter().find(|i| i.tag == "DEFAULT-DNS");
        match address {
            None => assert!(inbound.is_none(), "{}", listen),
            Some((host, port)) => {
                let inbound = inbound.unwrap_or_else(|| panic!("{}", listen));
                assert_eq!(inbound.protocol, "direct");
                assert_eq!(inbound.listen.as_deref(), Some(host), "{}", listen);
                assert_eq!(inbound.listen_port, Some(port), "{}", listen);
                let rules = all_rules(&config);
                assert_eq!(rules[0]["inbound"], serde_json::json!(["DEFAULT-DNS"]));
                assert_eq!(rules[0]["action"], "hijack-dns");
            }
        }
    }
    let err = error("dns: { enable: true, listen: 'nowhere' }");
    assert!(
        err.contains("dns.listen: \"nowhere\" names no port"),
        "{}",
        err
    );
}

/// `skip-auth-prefixes` lets its clients into the listeners that take
/// `authentication`, Mihomo's own and those naming no users of their own.
#[test]
fn skip_auth_prefixes_go_where_authentication_goes() {
    let config = load(
        r#"
mixed-port: 7890
authentication: ["alice:secret"]
skip-auth-prefixes: [127.0.0.1/8, "::1/128"]
listeners:
  - { name: TAKES, type: socks, port: 50000, udp: true }
  - { name: OWN, type: http, port: 50001, users: [{ username: bob, password: b }] }
rules: ["MATCH,DIRECT"]
"#,
    );
    let skip = |tag: &str| {
        let inbound = config.inbounds.iter().find(|i| i.tag == tag).unwrap();
        inbound.options.get("skip_auth_prefixes").cloned()
    };
    let prefixes = serde_json::json!(["127.0.0.1/8", "::1/128"]);
    assert_eq!(skip("DEFAULT-MIXED"), Some(prefixes.clone()));
    assert_eq!(skip("TAKES"), Some(prefixes));
    assert_eq!(skip("OWN"), None);
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    // No users, nothing to skip.
    let open =
        load("mixed-port: 7890\nskip-auth-prefixes: [10.0.0.0/8]\nrules: [\"MATCH,DIRECT\"]\n");
    assert!(open.inbounds[0].options.get("skip_auth_prefixes").is_none());
}

/// An http listener's TLS, as Mihomo's: a certificate and its key, PEM or
/// paths in the data directory; with one alone, no TLS, as in Mihomo.
#[test]
fn an_http_listener_s_certificate_is_its_tls() {
    let tls = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: H, type: http, port: 50000{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "H").unwrap();
            (inbound.options.get("tls").cloned(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    assert_eq!(tls(""), Ok((None, vec![])));
    let pem = ", certificate: \"-----BEGIN CERTIFICATE-----\\nAA\\n-----END CERTIFICATE-----\", \
               private-key: \"-----BEGIN PRIVATE KEY-----\\nAA\\n-----END PRIVATE KEY-----\"";
    assert_eq!(
        tls(pem),
        Ok((
            Some(json!({ "enabled": true,
                "certificate": "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----",
                "key": "-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----" })),
            vec![]
        ))
    );
    assert_eq!(
        tls(", certificate: tls/cert.pem, private-key: tls/key.pem"),
        Ok((
            Some(json!({ "enabled": true,
                "certificate_path": "tls/cert.pem", "key_path": "tls/key.pem" })),
            vec![]
        ))
    );
    assert_eq!(
        tls(", certificate: cert.pem"),
        Ok((
            None,
            vec![
                "listeners[0].certificate: without private-key Mihomo listens without TLS, \
                  and so does sail; ignored"
                    .to_string()
            ]
        ))
    );
    assert_eq!(
        tls(", certificate: cert.pem, private-key: ../key.pem"),
        Err(
            "listeners[0].private-key: \"../key.pem\" is not in the data directory, which a \
             listener's certificate stays in, as in Mihomo"
                .to_string()
        )
    );
}

/// A trojan listener: its users, TLS, a websocket or gRPC, and sing-mux,
/// which Mihomo's serve whatever they say; without TLS only by leave.
#[test]
fn a_trojan_listener_is_a_trojan_inbound() {
    let inbound = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: T, type: trojan, port: 443{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "T").unwrap();
            (serde_json::to_value(inbound).unwrap(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    let tls = ", certificate: c.pem, private-key: k.pem";
    let (t, warnings) = inbound(&format!(
        "{}, users: [{{ username: alice, password: a }}, {{ password: b }}], \
         ws-path: /t, mux-option: {{ padding: true, brutal: {{ enabled: true, up: 100, down: 1 Gbps }} }}",
        tls
    ))
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(t["type"], "trojan");
    assert_eq!(
        t["users"],
        json!([{ "name": "alice", "password": "a" }, { "password": "b" }])
    );
    assert_eq!(
        t["tls"],
        json!({ "enabled": true, "certificate_path": "c.pem", "key_path": "k.pem" })
    );
    assert_eq!(
        t["transport"],
        json!({ "type": "ws", "path": "/t", "early_data_header_name": "Sec-WebSocket-Protocol",
            "max_early_data": 2048 })
    );
    assert_eq!(
        t["multiplex"],
        json!({ "enabled": true, "padding": true,
            "brutal": { "enabled": true, "up_mbps": 100, "down_mbps": 1000 } })
    );

    // gRPC; sing-mux on with no mux-option; a brutal not enabled is no brutal.
    let (t, warnings) = inbound(&format!(
        "{}, users: [{{ password: a }}], grpc-service-name: g, \
         mux-option: {{ brutal: {{ up: 10, down: 10 }} }}",
        tls
    ))
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(
        t["transport"],
        json!({ "type": "grpc", "service_name": "g" })
    );
    assert_eq!(t["multiplex"], json!({ "enabled": true }));

    // Of two users with one password, the last, as Mihomo keys them.
    let (t, warnings) = inbound(&format!(
        "{}, users: [{{ username: a, password: p }}, {{ username: b, password: p }}]",
        tls
    ))
    .unwrap();
    assert_eq!(t["users"], json!([{ "name": "b", "password": "p" }]));
    assert_eq!(
        warnings,
        [
            "listeners[0].users[1].password: the password of a user before it: Mihomo takes \
          this one alone, and so does sail"
        ]
    );

    // A brutal rate missing or unread is 0 to Mihomo: brutal does nothing,
    // and is left off.
    for (brutal, warning) in [
        (
            "up: 10",
            "listeners[0].mux-option.brutal.down: missing: 0 to Mihomo, so brutal does \
             nothing; left off",
        ),
        (
            "up: 10, down: fast",
            "listeners[0].mux-option.brutal.down: \"fast\" is not a rate: 0 to Mihomo, so \
             brutal does nothing; left off",
        ),
    ] {
        let (t, warnings) = inbound(&format!(
            "{}, users: [], mux-option: {{ brutal: {{ enabled: true, {} }} }}",
            tls, brutal
        ))
        .unwrap();
        assert_eq!(t["multiplex"], json!({ "enabled": true }));
        assert_eq!(warnings, [warning]);
    }

    // Without TLS only with allow-insecure, as in Mihomo.
    let (t, _) = inbound(", users: [{ password: a }], allow-insecure: true").unwrap();
    assert!(t.get("tls").is_none());
    for (fields, error) in [
        (
            ", users: [{ password: a }]".to_string(),
            "listeners[0].certificate: no certificate or REALITY, and not allow-insecure",
        ),
        (
            format!("{}, users: [{{ username: a }}]", tls),
            "listeners[0].users[0].password: missing",
        ),
        (
            format!("{}, users: [], ws-path: /t, grpc-service-name: g", tls),
            "listeners[0].grpc-service-name: with ws-path: sail does not serve two transports",
        ),
    ] {
        let e = inbound(&fields).unwrap_err();
        assert!(e.contains(error), "{}: {}", fields, e);
    }
}

/// A vless listener: its users with their flow, and REALITY, which a
/// trojan or http listener takes too, in place of a certificate.
#[test]
fn a_vless_listener_is_a_vless_inbound_and_reality_its_tls() {
    let inbound = |kind: &str, fields: &str| {
        parse(&format!(
            "listeners: [{{ name: V, type: {}, port: 443{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            kind, fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "V").unwrap();
            (serde_json::to_value(inbound).unwrap(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let reality = |extra: &str| {
        format!(
            ", reality-config: {{ dest: \"www.example.com:443\", \
             private-key: \"aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI\", \
             short-id: [\"\", 0123abcd], server-names: [www.example.com]{} }}",
            extra
        )
    };
    let (v, warnings) = inbound(
        "vless",
        &format!(
            ", users: [{{ username: alice, uuid: {}, flow: xtls-rprx-vision }}], \
             decryption: none{}",
            UUID,
            reality(", max-time-difference: 60000000")
        ),
    )
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(v["type"], "vless");
    assert_eq!(
        v["users"],
        json!([{ "name": "alice", "uuid": UUID, "flow": "xtls-rprx-vision" }])
    );
    assert_eq!(
        v["tls"],
        json!({ "enabled": true, "server_name": "www.example.com", "reality": {
            "enabled": true,
            "handshake": { "server": "www.example.com", "server_port": 443 },
            "private_key": "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI",
            "short_id": ["", "0123abcd"],
            "max_time_difference": "60000000us" } })
    );
    assert_eq!(v["multiplex"], json!({ "enabled": true }));

    // A trojan listener takes REALITY as well; no private key, no REALITY,
    // and then a certificate or leave is wanted.
    let (t, _) = inbound(
        "trojan",
        &format!(", users: [{{ password: p }}]{}", reality("")),
    )
    .unwrap();
    assert_eq!(t["tls"]["reality"]["enabled"], true);
    // More than one name: the first is the inbound's, the rest sail's
    // `server_names`.
    let (t, _) = inbound(
        "trojan",
        &format!(
            ", users: [{{ password: p }}]{}",
            reality("").replace("server-names: [www.example.com]", "server-names: [a, b, c]")
        ),
    )
    .unwrap();
    assert_eq!(t["tls"]["server_name"], "a");
    assert_eq!(t["tls"]["reality"]["server_names"], json!(["b", "c"]));
    let e = inbound(
        "vless",
        &format!(
            ", users: [{{ uuid: {} }}], reality-config: {{ dest: \"a:443\", private-key: \"\", \
             short-id: [], server-names: [] }}",
            UUID
        ),
    )
    .unwrap_err();
    assert!(
        e.contains("no certificate or REALITY, and not allow-insecure"),
        "{}",
        e
    );

    // The fallback limits are not kept, with a warning.
    let (_, warnings) = inbound(
        "vless",
        &format!(
            ", users: [{{ uuid: {} }}]{}",
            UUID,
            reality(", limit-fallback-upload: { after-bytes: 1024, bytes-per-sec: 0 }")
        ),
    )
    .unwrap();
    assert_eq!(
        warnings,
        [
            "listeners[0].reality-config.limit-fallback-upload: sail does not limit what \
          REALITY relays to the site it imitates; ignored"
        ]
    );

    for (kind, fields, error) in [
        (
            "vless",
            format!(
                ", users: [{{ uuid: {} }}], decryption: mlkem768x25519plus.native.0rtt.x",
                UUID
            ),
            "listeners[0].decryption: \"mlkem768x25519plus.native.0rtt.x\": sail does not \
             implement VLESS encryption",
        ),
        (
            "vless",
            format!(
                ", users: [{{ uuid: {} }}], allow-insecure: true, xhttp-config: {{ path: /x }}",
                UUID
            ),
            "listeners[0].xhttp-config: sail does not implement this field yet",
        ),
        (
            "vless",
            ", users: [{ username: a }], allow-insecure: true".to_string(),
            "listeners[0].users[0].uuid: missing",
        ),
        (
            "vless",
            format!(
                ", users: [{{ uuid: {} }}], certificate: c.pem, private-key: k.pem{}",
                UUID,
                reality("")
            ),
            "listeners[0].reality-config: with a certificate: Mihomo takes one of the two",
        ),
        (
            "http",
            reality(", proxy: DIRECT"),
            "listeners[0].reality-config.proxy: sail does not dial the site REALITY imitates \
             through a proxy yet",
        ),
        (
            "http",
            ", reality-config: { private-key: k, short-id: [], server-names: [a] }".to_string(),
            "listeners[0].reality-config.dest: missing",
        ),
    ] {
        let e = inbound(kind, &fields).unwrap_err();
        assert!(e.contains(error), "{}: {}", fields, e);
    }

    // Of two users with one UUID, the last, as Mihomo keys them.
    let (v, warnings) = inbound(
        "vless",
        &format!(
            ", allow-insecure: true, users: [{{ username: a, uuid: {} }}, {{ username: b, uuid: {} }}]",
            UUID, UUID
        ),
    )
    .unwrap();
    assert_eq!(v["users"], json!([{ "name": "b", "uuid": UUID }]));
    assert_eq!(
        warnings,
        [
            "listeners[0].users[1].uuid: the uuid of a user before it: Mihomo takes this one \
          alone, and so does sail"
        ]
    );
}

/// A hysteria2 listener is a hysteria2 inbound: users by name, its own
/// certificate, salamander, rates as Mihomo reads them and a site behind.
#[test]
fn a_hysteria2_listener_is_a_hysteria2_inbound() {
    let inbound = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: H, type: hysteria2, port: 443{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "H").unwrap();
            (serde_json::to_value(inbound).unwrap(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    let tls = ", certificate: c.pem, private-key: k.pem";
    let (v, warnings) = inbound(&format!(
        "{}, users: {{ alice: a, bob: b }}, alpn: [h3, h3-29], obfs: salamander, \
         obfs-password: o, up: 100 Mbps, down: 10 MBps, ignore-client-bandwidth: true, \
         masquerade: \"https://www.example.com\", max-idle-time: 15000",
        tls
    ))
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(v["type"], "hysteria2");
    assert_eq!(
        v["users"],
        json!([{ "name": "alice", "password": "a" }, { "name": "bob", "password": "b" }])
    );
    assert_eq!(
        v["tls"],
        json!({ "enabled": true, "certificate_path": "c.pem", "key_path": "k.pem",
            "alpn": ["h3", "h3-29"] })
    );
    assert_eq!(v["obfs"], json!({ "type": "salamander", "password": "o" }));
    assert_eq!(v["up_mbps"], 100);
    assert_eq!(v["down_mbps"], 80);
    assert_eq!(v["ignore_client_bandwidth"], true);
    assert_eq!(v["masquerade"], "https://www.example.com");

    // Without a certificate, one made at start, as Mihomo makes one up.
    let (v, _) = inbound(", users: { alice: a }").unwrap();
    assert_eq!(v["tls"], json!({ "enabled": true, "self_signed": true }));

    // A bare number is Mbps, one Mihomo cannot read none; two users with
    // one password are one, the last; what sail does not tune by, and
    // sing-mux, are warned of.
    let (v, warnings) = inbound(&format!(
        "{}, users: {{ alice: p, bob: p }}, up: 30, down: fast, cwnd: 32, \
         mux-option: {{ padding: true }}",
        tls
    ))
    .unwrap();
    assert_eq!(v["users"], json!([{ "name": "bob", "password": "p" }]));
    assert_eq!(v["up_mbps"], 30);
    assert!(v.get("down_mbps").is_none());
    assert_eq!(warnings.len(), 4, "{:?}", warnings);
    assert!(warnings[0].starts_with("listeners[0].users.bob: the password of \"alice\""));
    assert!(warnings[1].starts_with("listeners[0].down: \"fast\": 0 to Mihomo"));
    assert!(warnings[2].starts_with("listeners[0].cwnd: sail does not tune"));
    assert!(warnings[3].starts_with("listeners[0].mux-option: sail serves no sing-mux"));

    for (fields, error) in [
        (
            ", certificate: c.pem".to_string(),
            "listeners[0].certificate: without private-key: Mihomo refuses",
        ),
        (
            format!("{}, obfs: salamander", tls),
            "listeners[0].obfs-password: missing",
        ),
        (
            format!("{}, obfs: gecko, obfs-password: o", tls),
            "listeners[0].obfs: \"gecko\": sail does not implement it",
        ),
        (
            format!("{}, masquerade: \"file:///srv/www\"", tls),
            "listeners[0].masquerade: sail does not serve a directory",
        ),
        (
            format!("{}, realm-opts: {{ enable: true }}", tls),
            "listeners[0].realm-opts: sail does not implement Hysteria realms",
        ),
    ] {
        let e = inbound(&fields).unwrap_err();
        assert!(e.contains(error), "{}: {}", fields, e);
    }
}

/// A tuic listener is a TUIC v5 inbound: users by UUID, its own
/// certificate, and Mihomo's congestion control, time to authenticate and
/// 0-RTT.
#[test]
fn a_tuic_listener_is_a_tuic_inbound() {
    let inbound = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: T, type: tuic, port: 443{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "T").unwrap();
            (serde_json::to_value(inbound).unwrap(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let tls = ", certificate: c.pem, private-key: k.pem";
    let (v, warnings) = inbound(&format!(
        "{}, users: {{ {}: p }}, congestion-controller: bbr, authentication-timeout: 2000",
        tls, UUID
    ))
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(v["type"], "tuic");
    assert_eq!(
        v["users"],
        json!([{ "name": UUID, "uuid": UUID, "password": "p" }])
    );
    assert_eq!(
        v["tls"],
        json!({ "enabled": true, "certificate_path": "c.pem", "key_path": "k.pem" })
    );
    assert_eq!(v["congestion_control"], "bbr");
    assert_eq!(v["auth_timeout"], "2000ms");
    assert_eq!(v["zero_rtt_handshake"], true);

    // Without a certificate, one made at start, as Mihomo makes one up.
    let (v, _) = inbound(&format!(", users: {{ {}: p }}", UUID)).unwrap();
    assert_eq!(v["tls"], json!({ "enabled": true, "self_signed": true }));

    // Mihomo's defaults; a key that is no UUID is the nil one; tuning
    // and sing-mux are warned of.
    let (v, warnings) = inbound(&format!(
        "{}, users: {{ nope: p }}, congestion-controller: vegas, max-idle-time: 30000, \
         mux-option: {{ padding: true }}",
        tls
    ))
    .unwrap();
    assert_eq!(
        v["users"][0]["uuid"],
        "00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(v["congestion_control"], "cubic");
    assert_eq!(v["auth_timeout"], "1000ms");
    assert_eq!(warnings.len(), 4, "{:?}", warnings);
    assert!(warnings[0].starts_with("listeners[0].users.nope: not a UUID"));
    assert!(warnings[1].starts_with("listeners[0].congestion-controller: \"vegas\""));
    assert!(warnings[2].starts_with("listeners[0].max-idle-time: sail does not tune"));
    assert!(warnings[3].starts_with("listeners[0].mux-option: sail serves no sing-mux"));

    // Two of them are one, the last.
    let (v, warnings) = inbound(&format!("{}, users: {{ a: p, b: q }}", tls)).unwrap();
    assert_eq!(
        v["users"],
        json!([{ "name": "00000000-0000-0000-0000-000000000000",
            "uuid": "00000000-0000-0000-0000-000000000000", "password": "q" }])
    );
    assert_eq!(warnings.len(), 3, "{:?}", warnings);
    assert!(
        warnings[2].starts_with("listeners[0].users.b: 00000000-0000-0000-0000-000000000000 again")
    );

    let e = inbound(&format!("{}, token: [t]", tls)).unwrap_err();
    assert!(e.contains("listeners[0].token: TUIC v4's"), "{}", e);
}

/// An anytls listener is an anytls inbound: users by name, its TLS or
/// leave to go without, and its padding scheme.
#[test]
fn an_anytls_listener_is_an_anytls_inbound() {
    let inbound = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: A, type: anytls, port: 443{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "A").unwrap();
            (serde_json::to_value(inbound).unwrap(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    let (v, warnings) = inbound(
        ", certificate: c.pem, private-key: k.pem, users: { alice: a, bob: b }, \
         padding-scheme: \"stop=8\\n0=30-30\\n1=100-400\\n\"",
    )
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(v["type"], "anytls");
    assert_eq!(
        v["users"],
        json!([{ "name": "alice", "password": "a" }, { "name": "bob", "password": "b" }])
    );
    assert_eq!(
        v["tls"],
        json!({ "enabled": true, "certificate_path": "c.pem", "key_path": "k.pem" })
    );
    assert_eq!(
        v["padding_scheme"],
        json!(["stop=8", "0=30-30", "1=100-400"])
    );

    // Without TLS by leave alone, as Mihomo.
    let (v, _) = inbound(", users: { alice: a }, allow-insecure: true").unwrap();
    assert!(v.get("tls").is_none());
    let e = inbound(", users: { alice: a }").unwrap_err();
    assert!(
        e.contains("listeners[0].certificate: no certificate, and not allow-insecure"),
        "{}",
        e
    );
}

/// A vmess listener is a vmess inbound: users by UUID, AEAD alone, TLS
/// optional as Mihomo's, and the carriers and sing-mux of the others.
#[test]
fn a_vmess_listener_is_a_vmess_inbound() {
    let inbound = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: V, type: vmess, port: 443{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "V").unwrap();
            (serde_json::to_value(inbound).unwrap(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    // No TLS and no leave asked for, as Mihomo's vmess takes it.
    let (v, warnings) = inbound(&format!(
        ", users: [{{ username: alice, uuid: {}, alterId: 0 }}], ws-path: /v",
        UUID
    ))
    .unwrap();
    assert!(warnings.is_empty(), "{:?}", warnings);
    assert_eq!(v["type"], "vmess");
    assert_eq!(v["users"], json!([{ "name": "alice", "uuid": UUID }]));
    assert!(v.get("tls").is_none());
    assert_eq!(v["transport"]["type"], "ws");
    assert_eq!(v["transport"]["path"], "/v");
    assert_eq!(v["multiplex"], json!({ "enabled": true }));

    // An alterId: AEAD alone, warned of; a certificate is its TLS.
    let (v, warnings) = inbound(&format!(
        ", users: [{{ uuid: {}, alterId: 64 }}], certificate: c.pem, private-key: k.pem",
        UUID
    ))
    .unwrap();
    assert_eq!(v["users"], json!([{ "uuid": UUID }]));
    assert_eq!(v["tls"]["certificate_path"], "c.pem");
    assert_eq!(warnings.len(), 1, "{:?}", warnings);
    assert!(warnings[0].starts_with(
        "listeners[0].users[0].alterId: a client with an alterId above 0 cannot connect"
    ));
}

/// A listener's client authentication, as Mihomo's: `client-auth-type`
/// and the CAs of `client-auth-cert`, CAs alone requiring and verifying.
#[test]
fn a_listener_checks_clients_certificates_as_mihomo_does() {
    let tls = |fields: &str| {
        parse(&format!(
            "listeners: [{{ name: H, type: http, port: 50000{} }}]\nrules: [\"MATCH,DIRECT\"]\n",
            fields
        ))
        .map(|config| {
            let inbound = config.inbounds.iter().find(|i| i.tag == "H").unwrap();
            (inbound.options.get("tls").cloned(), config.warnings)
        })
        .map_err(|e| format!("{:#}", e))
    };
    let cert = ", certificate: c.pem, private-key: k.pem";
    let with = |auth: serde_json::Value| {
        let mut tls = json!({ "enabled": true, "certificate_path": "c.pem", "key_path": "k.pem" });
        tls.as_object_mut()
            .unwrap()
            .extend(auth.as_object().unwrap().clone());
        Some(tls)
    };
    let ca = "-----BEGIN CERTIFICATE-----\\nAA\\n-----END CERTIFICATE-----";
    assert_eq!(
        tls(&format!(
            "{}, client-auth-type: verify-if-given, client-auth-cert: \"{}\"",
            cert, ca
        )),
        Ok((
            with(json!({ "client_authentication": "verify-if-given",
                "client_certificate": "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----" })),
            vec![]
        ))
    );
    // CAs alone: require-and-verify, as Mihomo.
    assert_eq!(
        tls(&format!("{}, client-auth-cert: ca/clients.pem", cert)),
        Ok((
            with(json!({ "client_authentication": "require-and-verify",
                "client_certificate_path": "ca/clients.pem" })),
            vec![]
        ))
    );
    // A mode that verifies nothing reads no CAs.
    assert_eq!(
        tls(&format!(
            "{}, client-auth-type: request, client-auth-cert: ca.pem",
            cert
        )),
        Ok((
            with(json!({ "client_authentication": "request" })),
            vec![
                "listeners[0].client-auth-cert: Mihomo reads no CAs with request, which \
                  verifies nothing; ignored"
                    .to_string()
            ]
        ))
    );
    // A mode Mihomo does not know is none.
    assert_eq!(
        tls(&format!("{}, client-auth-type: strict", cert)),
        Ok((
            with(json!({})),
            vec![
                "listeners[0].client-auth-type: \"strict\" is none of Mihomo's, which takes \
                  it as no authentication; ignored"
                    .to_string()
            ]
        ))
    );
    assert_eq!(
        tls(&format!("{}, client-auth-type: \"\"", cert)),
        Ok((with(json!({})), vec![]))
    );
    for (fields, error) in [
        (
            format!("{}, client-auth-type: require-and-verify", cert),
            "listeners[0].client-auth-cert: missing: Mihomo verifies clients' certificates by \
             it with require-and-verify",
        ),
        (
            ", client-auth-type: require-any".to_string(),
            "listeners[0].client-auth-type: Mihomo checks clients' certificates only with a \
             certificate of its own",
        ),
        (
            ", client-auth-cert: ca.pem".to_string(),
            "listeners[0].client-auth-cert: Mihomo checks clients' certificates only with a \
             certificate of its own",
        ),
        (
            format!("{}, client-auth-cert: /etc/ca.pem", cert),
            "listeners[0].client-auth-cert: \"/etc/ca.pem\" is not in the data directory",
        ),
    ] {
        let e = tls(&fields).unwrap_err();
        assert!(e.contains(error), "{}: {}", fields, e);
    }
}

const LISTENERS_CONFIG: &str = r#"
authentication: ["alice:secret"]
proxies:
  - { name: hk, type: socks5, server: 127.0.0.1, port: 1080 }
proxy-groups:
  - { name: HK, type: select, proxies: [hk] }
sniffer: { enable: true, sniff: { TLS: {} } }
listeners:
  - { name: MIXED-HK, type: mixed, port: 50000, proxy: HK }
  - { name: SOCKS-OPEN, type: socks, port: "50001", listen: 127.0.0.1, users: [], udp: true }
  - { name: HTTP-IN, type: http, port: 50002 }
  - { name: SS-IN, type: shadowsocks, listen: "::", port: 10000, udp: true, password: pw, cipher: aes-256-gcm }
  - { name: BLOCKED, type: redir, port: 50003, proxy: REJECT }
rules:
  - IN-TYPE,MIXED,DIRECT
  - MATCH,HK
"#;

#[test]
fn listeners_are_inbounds_and_their_proxy_a_rule() {
    let config = load(LISTENERS_CONFIG);
    let inbound = |tag: &str| {
        config
            .inbounds
            .iter()
            .find(|i| i.tag == tag)
            .unwrap_or_else(|| panic!("no inbound [{}]", tag))
    };
    let mixed = inbound("MIXED-HK");
    assert_eq!(mixed.protocol, "mixed");
    assert_eq!(mixed.listen.as_deref(), Some("0.0.0.0"));
    assert_eq!(mixed.listen_port, Some(50000));
    // authentication's users, where it names none of its own.
    assert_eq!(
        mixed.options["users"],
        serde_json::json!([{ "username": "alice", "password": "secret" }])
    );
    // An empty list: anyone.
    let socks = inbound("SOCKS-OPEN");
    assert_eq!(socks.listen.as_deref(), Some("127.0.0.1"));
    assert!(socks.options.get("users").is_none());
    let ss = inbound("SS-IN");
    assert_eq!(ss.protocol, "shadowsocks");
    assert_eq!(ss.options["method"], "aes-256-gcm");
    assert_eq!(ss.options["password"], "pw");
    assert_eq!(inbound("BLOCKED").protocol, "redirect");

    let rules = all_rules(&config);
    // The sniffer's, then the listeners' proxies, then Clash's modes'.
    assert_eq!(rules[0]["action"], "sniff");
    assert_eq!(rules[1]["inbound"], serde_json::json!(["MIXED-HK"]));
    assert_eq!(rules[1]["outbound"], "HK");
    assert_eq!(rules[2]["inbound"], serde_json::json!(["BLOCKED"]));
    assert_eq!(rules[2]["action"], "reject");
    assert_eq!(rules[3]["clash_mode"], "Global");
    // IN-TYPE names Mihomo's own listeners and those of its type.
    assert!(rules.iter().any(
        |r| r["inbound"] == serde_json::json!(["DEFAULT-MIXED", "MIXED-HK"])
            && r["outbound"] == "DIRECT"
    ));
    // Mihomo's are TCP alone without udp: true.
    assert!(config
        .warnings
        .iter()
        .any(|w| w.contains("listeners[0].udp: not true")));
    assert!(!config
        .warnings
        .iter()
        .any(|w| w.contains("listeners[1].udp")));
}

#[test]
fn listener_mistakes_name_the_field() {
    for (yaml, message) in [
        (
            "listeners: [{ name: A, type: sudoku, port: 1 }]",
            "listeners[0].type: sail does not implement \"sudoku\" listeners yet",
        ),
        (
            "listeners: [{ type: mixed, port: 1 }]",
            "listeners[0].name: missing",
        ),
        (
            "listeners: [{ name: A, type: mixed, port: 1 }, { name: A, type: socks, port: 2 }]",
            "listeners[1].name: another listener is named \"A\"",
        ),
        (
            "listeners: [{ name: DEFAULT-MIXED, type: mixed, port: 1 }]",
            "another listener is named \"DEFAULT-MIXED\"",
        ),
        (
            "listeners: [{ name: A, type: mixed, port: 100-200 }]",
            "listeners[0].port: \"100-200\": sail takes one port, not ranges, yet",
        ),
        (
            "listeners: [{ name: A, type: mixed, port: 1, proxy: nowhere }]",
            "listeners[0].proxy: no proxy or group is named \"nowhere\"",
        ),
        (
            "listeners: [{ name: A, type: mixed, port: 1, rule: sub }]",
            "listeners[0].rule: sail does not implement this field yet",
        ),
        (
            "listeners: [{ name: A, type: shadowsocks, port: 1, password: p }]",
            "listeners[0].cipher: missing",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

/// A tunnel listener forwards to its target as a `tunnels` entry; a tun
/// listener is a TUN inbound with Mihomo's listener defaults; IN-TYPE
/// names them, and the proxy listeners, by their type.
#[test]
fn tunnel_and_tun_listeners_are_inbounds_of_their_own() {
    let config = load(
        "proxy-groups: [{ name: G, type: select, proxies: [DIRECT] }]\n\
         listeners:\n\
         \x20 - { name: T, type: tunnel, port: 7788, listen: 127.0.0.1, network: [udp], \
         target: \"1.1.1.1:53\", proxy: G }\n\
         \x20 - { name: N, type: tun, device: utun7, inet4-address: [172.19.0.1/30], \
         stack: system }\n\
         \x20 - { name: V, type: vless, port: 443, allow-insecure: true, \
         users: [{ uuid: b831381d-6324-4d53-ad4f-8cda48b30811 }] }\n\
         rules: [\"IN-TYPE,TUNNEL,DIRECT\", \"IN-TYPE,TUN,DIRECT\", \"IN-TYPE,VLESS,DIRECT\", \
         \"MATCH,REJECT\"]",
    );
    let inbound = |tag: &str| {
        config
            .inbounds
            .iter()
            .find(|i| i.tag == tag)
            .unwrap_or_else(|| {
                let tags: Vec<&str> = config.inbounds.iter().map(|i| i.tag.as_str()).collect();
                panic!("no inbound {}: {:?}; {:?}", tag, tags, config.warnings)
            })
    };
    let t = inbound("T");
    assert_eq!(t.protocol, "direct");
    assert_eq!(t.listen.as_deref(), Some("127.0.0.1"));
    assert_eq!(t.listen_port, Some(7788));
    assert_eq!(t.options["override_address"], "1.1.1.1");
    assert_eq!(t.options["override_port"], 53);
    assert_eq!(t.options["network"], "udp");
    let n = serde_json::Value::Object(inbound("N").options.clone());
    assert_eq!(inbound("N").protocol, "tun");
    assert_eq!(n["interface_name"], "utun7");
    assert_eq!(n["address"], serde_json::json!(["172.19.0.1/30"]));
    // No routes, nor interface detection, unless asked: Mihomo's listener
    // has no defaults.
    assert!(n.get("auto_route").is_none());
    assert!(!config.route.auto_detect_interface);
    assert!(
        config
            .warnings
            .iter()
            .any(|w| w.contains("listeners[1].stack")),
        "{:?}",
        config.warnings
    );

    let rules = all_rules(&config);
    // Its own addresses' DNS alone, before every other rule.
    assert_eq!(rules[0]["action"], "hijack-dns");
    assert_eq!(rules[0]["rules"][0]["inbound"], serde_json::json!(["N"]));
    assert_eq!(
        rules[0]["rules"][1]["rules"],
        serde_json::json!([{ "ip_cidr": ["172.19.0.2/32"], "port": [53] }])
    );
    assert!(rules
        .iter()
        .any(|r| r["inbound"] == serde_json::json!(["T"]) && r["outbound"] == "G"));
    for tags in [
        serde_json::json!(["T"]),
        serde_json::json!(["DEFAULT-TUN", "N"]),
        serde_json::json!(["V"]),
    ] {
        assert!(
            rules
                .iter()
                .any(|r| r["inbound"] == tags && r["outbound"] == "DIRECT"),
            "{}: {:?}",
            tags,
            rules
        );
    }

    // A tunnel on no network listens on nothing, in Mihomo too.
    let config = load(
        "listeners: [{ name: T, type: tunnel, port: 7788, target: \"a:1\" }]\n\
         rules: [\"MATCH,DIRECT\"]",
    );
    assert!(config.inbounds.iter().all(|i| i.tag != "T"));
    assert!(config.warnings[0].starts_with("listeners[0].network: none"));
    for (yaml, message) in [
        (
            "listeners: [{ name: T, type: tunnel, port: 1, network: [tcp] }]",
            "listeners[0].target: missing",
        ),
        (
            "listeners: [{ name: N, type: tun }]",
            "listeners[0].inet4-address: missing, as inet6-address",
        ),
        (
            "listeners: [{ name: N, type: tun, inet4-address: [1.0.0.1/30], rule: sub }]",
            "listeners[0].rule: sail does not implement this field",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

/// YAML 1.1's other booleans are strings, as in Mihomo's YAML 1.2: a group
/// named `N` or `on` keeps its name; where a boolean is wanted they are
/// one, as Mihomo's reader takes them.
#[test]
fn yes_no_on_off_are_strings_but_booleans_where_one_is_wanted() {
    let config = load(
        "ipv6: yes\n\
         proxy-groups:\n\
         \x20 - { name: N, type: select, proxies: [DIRECT] }\n\
         \x20 - { name: on, type: select, proxies: [N] }\n\
         rules: [\"MATCH,on\"]",
    );
    assert_eq!(config.route.final_outbound.as_deref(), Some("on"));
    let group = |tag: &str| config.outbounds.iter().find(|o| o.tag == tag);
    assert!(group("N").is_some());
    assert!(group("false").is_none());
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

#[test]
fn tunnels_forward_to_their_targets() {
    let config = load(
        "proxy-groups: [{ name: G, type: select, proxies: [DIRECT] }]\n\
         tunnels:\n\
         \x20 - { network: [tcp, udp], address: 127.0.0.1:7788, target: jp1.example.com:443, proxy: G }\n\
         \x20 - tcp,127.0.0.1:6553,114.114.114.114:53\n\
         rules: [\"IN-TYPE,TUNNEL,DIRECT\", \"MATCH,REJECT\"]",
    );
    let inbound = |tag: &str| config.inbounds.iter().find(|i| i.tag == tag).unwrap();
    let first = inbound("tunnel:127.0.0.1:7788");
    assert_eq!(first.protocol, "direct");
    assert_eq!(first.listen.as_deref(), Some("127.0.0.1"));
    assert_eq!(first.listen_port, Some(7788));
    assert_eq!(first.options["override_address"], "jp1.example.com");
    assert_eq!(first.options["override_port"], 443);
    assert!(first.options.get("network").is_none());
    let second = inbound("tunnel:127.0.0.1:6553");
    assert_eq!(second.options["network"], "tcp");
    let rules = all_rules(&config);
    // Its proxy's rule before Clash's modes'; the other follows the rules.
    assert_eq!(
        rules[0]["inbound"],
        serde_json::json!(["tunnel:127.0.0.1:7788"])
    );
    assert_eq!(rules[0]["outbound"], "G");
    assert_eq!(rules[1]["clash_mode"], "Global");
    assert!(rules
        .iter()
        .any(|r| r["inbound"]
            == serde_json::json!(["tunnel:127.0.0.1:7788", "tunnel:127.0.0.1:6553"])));
    for (yaml, message) in [
        (
            "tunnels: [\"tcp,127.0.0.1:1\"]",
            "tunnels[0]: \"tcp,127.0.0.1:1\" is not network,address,target and a proxy",
        ),
        (
            "tunnels: [\"sctp,127.0.0.1:1,a:1\"]",
            "tunnels[0]: \"sctp\" is neither tcp nor udp",
        ),
        (
            "tunnels: [{ network: [tcp], address: 127.0.0.1, target: a:1 }]",
            "tunnels[0]: \"127.0.0.1\" names no port",
        ),
        (
            "tunnels: [\"tcp,127.0.0.1:1,a:1,nowhere\"]",
            "tunnels[0].proxy: no proxy or group is named \"nowhere\"",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}\n  => {}", yaml, err);
    }
}

#[test]
fn lan_ips_keep_the_listeners_that_authenticate_as_mihomo_s() {
    let config = load(
        "mixed-port: 7890\nport: 7891\nredir-port: 7892\n\
         lan-allowed-ips: [192.168.0.0/16, 127.0.0.1/32]\n\
         lan-disallowed-ips: [192.168.1.1/32]\n\
         listeners:\n\
         \x20 - { name: OWN, type: mixed, port: 50000, users: [] }\n\
         \x20 - { name: INHERITS, type: socks, port: 50001 }\n\
         sniffer: { enable: true, sniff: { TLS: {} } }\n\
         rules: [\"MATCH,DIRECT\"]",
    );
    let rules = all_rules(&config);
    let lan = &rules[0];
    assert_eq!(lan["action"], "reject");
    // Mihomo's own that authenticate, and listeners taking authentication's
    // users; not those with users of their own, nor redir.
    assert_eq!(
        lan["rules"][0]["inbound"],
        serde_json::json!(["DEFAULT-HTTP", "DEFAULT-MIXED", "INHERITS"])
    );
    let out_of = &lan["rules"][1]["rules"];
    assert_eq!(
        out_of[0]["source_ip_cidr"],
        serde_json::json!(["192.168.0.0/16", "127.0.0.1/32"])
    );
    assert_eq!(out_of[0]["invert"], true);
    assert_eq!(
        out_of[1]["source_ip_cidr"],
        serde_json::json!(["192.168.1.1/32"])
    );
    // Before the sniffer's.
    assert_eq!(rules[1]["action"], "sniff");

    // Everyone allowed, no one kept out: no rule.
    let config =
        load("mixed-port: 7890\nlan-allowed-ips: [0.0.0.0/0, ::/0]\nrules: [\"MATCH,DIRECT\"]");
    assert!(all_rules(&config).iter().all(|r| r["action"] != "reject"));
    let err = error("mixed-port: 7890\nlan-disallowed-ips: [nope]");
    assert!(
        err.contains("lan-disallowed-ips[0]: \"nope\" is not an IP prefix"),
        "{}",
        err
    );
}

#[test]
fn process_name_regex_and_path_in_bundle() {
    let config = load(
        "rule-providers:\n\
         \x20 cn: { type: http, behavior: domain, format: mrs, url: 'https://x/cn.mrs', path-in-bundle: geo/geosite/cn.mrs }\n\
         rules: [\"PROCESS-NAME-REGEX,.*telegram.*,DIRECT\", \"MATCH,REJECT\"]",
    );
    let rules = rules(&config);
    assert_eq!(
        rules[0]["process_name_regex"],
        serde_json::json!([".*telegram.*"])
    );
    assert!(config
        .warnings
        .iter()
        .any(|w| w.contains("rule-providers.cn.path-in-bundle")));
}

#[test]
fn the_profile_is_sing_box_s_cache_file() {
    let cache = |yaml: &str| {
        let config = load(yaml);
        serde_json::to_value(&config.experimental).unwrap()["cache_file"].clone()
    };
    // Selections kept, as Mihomo keeps them by default.
    assert_eq!(
        cache("rules: [\"MATCH,DIRECT\"]"),
        serde_json::json!({ "enabled": true })
    );
    assert_eq!(
        cache("profile: { store-fake-ip: true }\nrules: [\"MATCH,DIRECT\"]"),
        serde_json::json!({ "enabled": true, "store_fakeip": true })
    );
    assert!(cache("profile: { store-selected: false }\nrules: [\"MATCH,DIRECT\"]").is_null());
    let config =
        load("profile: { store-selected: true, tracing: true }\nrules: [\"MATCH,DIRECT\"]");
    assert!(config
        .warnings
        .iter()
        .any(|w| w.contains("profile.tracing: not a field Mihomo takes")));
}

#[test]
fn the_forks_smart_groups_are_sail_s() {
    let config = load(
        "lgbm-auto-update: true\n\
         lgbm-update-interval: 72\n\
         lgbm-url: https://example.com/Model.bin\n\
         profile:\n\
         \x20 smart-collector-size: 100\n\
         proxies:\n\
         \x20 - { name: hk, type: socks5, server: 127.0.0.1, port: 1080 }\n\
         \x20 - { name: us, type: socks5, server: 127.0.0.1, port: 1081 }\n\
         proxy-groups:\n\
         \x20 - name: Auto\n\
         \x20   type: smart\n\
         \x20   proxies: [hk, us]\n\
         \x20   policy-priority: 'hk:2;us:0.5;bad;zero:0;(?!x)y:4;a\\:b:1'\n\
         \x20   tolerance: 60\n\
         \x20   timeout: 3000\n\
         \x20   prefer-asn: true\n\
         \x20   uselightgbm: true\n\
         rules: [\"MATCH,Auto\"]",
    );
    let auto = outbound(&config, "Auto");
    assert_eq!(auto.protocol, "smart");
    let o = serde_json::Value::Object(auto.options.clone());
    assert_eq!(o["tolerance"], 60);
    assert_eq!(o["timeout"], "3000ms");
    assert_eq!(o["prefer_asn"], true);
    // The fork's factor, how much more a member is wanted, inverted; its
    // regular expressions as they are; an escaped colon kept.
    assert_eq!(
        o["policy_priority"],
        serde_json::json!([
            { "regex": "hk", "factor": 0.5 },
            { "regex": "us", "factor": 2.0 },
            { "regex": "(?!x)y", "factor": 0.25 },
            { "regex": "a:b", "factor": 1.0 },
        ])
    );
    for field in ["policy-priority", "uselightgbm"] {
        assert!(
            config
                .warnings
                .iter()
                .any(|w| w.contains(&format!("proxy-groups[0].{}", field))),
            "{}: {:?}",
            field,
            config.warnings
        );
    }
    for field in [
        "lgbm-auto-update",
        "lgbm-update-interval",
        "lgbm-url",
        "profile.smart-collector-size",
    ] {
        assert!(
            config.warnings.iter().any(|w| {
                w.contains(field) && w.contains("sail's smart group has no model; ignored")
            }),
            "{}: {:?}",
            field,
            config.warnings
        );
    }
}

#[test]
fn a_client_certificate_is_pem_or_a_path() {
    let config = load(
        "proxies:\n\
         \x20 - { name: a, type: trojan, server: s, port: 443, password: p,\n\
         \x20     certificate: certs/client.crt, private-key: /etc/client.key }\n\
         \x20 - { name: b, type: hysteria2, server: s, port: 443, password: p,\n\
         \x20     certificate: \"-----BEGIN CERTIFICATE-----\\nAA\\n-----END CERTIFICATE-----\",\n\
         \x20     private-key: \"-----BEGIN PRIVATE KEY-----\\nAA\\n-----END PRIVATE KEY-----\" }\n",
    );
    let tls = |tag: &str| serde_json::to_value(outbound(&config, tag)).unwrap()["tls"].clone();
    let a = tls("a");
    assert_eq!(a["client_certificate_path"], "certs/client.crt");
    assert_eq!(a["client_key_path"], "/etc/client.key");
    let b = tls("b");
    assert!(b["client_certificate"]
        .as_str()
        .unwrap()
        .starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(b["client_key"]
        .as_str()
        .unwrap()
        .starts_with("-----BEGIN PRIVATE KEY-----"));

    let e = error(
        "proxies: [{ name: a, type: trojan, server: s, port: 443, password: p, \
         private-key: \"-----BEGIN PRIVATE KEY-----\" }]",
    );
    assert!(
        e.contains("proxies[0].certificate: needed with private-key"),
        "{}",
        e
    );
    assert!(!e.contains("BEGIN"), "{}", e);
    let e = error(
        "proxies: [{ name: a, type: http, server: s, port: 443, tls: true, certificate: c.crt }]",
    );
    assert!(
        e.contains("proxies[0].private-key: needed with certificate"),
        "{}",
        e
    );
}

#[test]
fn a_null_item_is_none_where_mihomo_drops_it() {
    // Mihomo reads these into lists of strings, and its YAML decoder
    // drops a null item.
    let config = load(
        "mixed-port: 7890\n\
         allow-lan: true\n\
         lan-allowed-ips: [192.168.0.0/16, ~]\n\
         lan-disallowed-ips:\n  -\n\
         dns: { enable: true, nameserver: [1.1.1.1, ~], fake-ip-filter: [~] }\n\
         sub-rules: { s: [~, 'MATCH,DIRECT'] }\n\
         rules:\n  -\n  - SUB-RULE,(NETWORK,tcp),s\n  - MATCH,DIRECT\n",
    );
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    // A proxy's, a group's or a provider's are read as maps of anything,
    // and keep it, which Mihomo refuses.
    assert_eq!(
        error(
            "proxies: [{ name: a, type: socks5, server: 192.0.2.1, port: 1080 }]\n\
             proxy-groups: [{ name: g, type: select, proxies: [a, ~] }]\n\
             rules: ['MATCH,g']\n"
        ),
        "proxy-groups[0].proxies[1]: a string, not nothing"
    );
}

#[test]
fn interface_name_wins_over_auto_detection() {
    // Mihomo's dialer looks the interface up only without interface-name.
    let config = load(
        "interface-name: en0\n\
         tun: { enable: true, auto-detect-interface: true }\n",
    );
    assert_eq!(config.route.default_interface.as_deref(), Some("en0"));
    assert!(!config.route.auto_detect_interface);
    assert!(config.warnings.is_empty(), "{:?}", config.warnings);
}

#[test]
fn network_none_is_tcp() {
    let config = load(
        "proxies: [{ name: a, type: vmess, server: 192.0.2.1, port: 443, cipher: auto,\n\
         \x20 uuid: 1b0e0a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b, alterId: 0, network: none }]\n",
    );
    assert!(outbound(&config, "a").options.get("transport").is_none());
    assert_eq!(
        error(
            "proxies: [{ name: a, type: vmess, server: 192.0.2.1, port: 443, cipher: auto,\n\
             \x20 uuid: 1b0e0a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b, network: carrier-pigeon }]\n"
        ),
        "proxies[0].network: \"carrier-pigeon\" is not a network Mihomo takes"
    );
}

#[test]
fn the_global_client_fingerprint_is_mihomo_s_no_more() {
    // Mihomo 1.19 logs an error for it and reads on, fingerprinting no
    // proxy by it.
    let config = load(
        "global-client-fingerprint: chrome\n\
         proxies: [{ name: t, type: trojan, server: 192.0.2.1, port: 443, password: p }]\n",
    );
    assert_eq!(
        config.warnings,
        [
            "global-client-fingerprint: removed from Mihomo; set client-fingerprint directly \
          on the proxy instead; ignored"
        ]
    );
    assert!(outbound(&config, "t").options["tls"].get("utls").is_none());
}

#[test]
fn a_tun_takes_mihomo_s_defaults() {
    let tun = |yaml: &str| {
        let config = load(yaml);
        let tun = config
            .inbounds
            .iter()
            .find(|i| i.tag == "DEFAULT-TUN")
            .expect("the TUN inbound");
        let hijack = all_rules(&config)
            .into_iter()
            .find(|r| r["action"] == "hijack-dns")
            .expect("the hijack rule");
        (
            serde_json::Value::Object(tun.options.clone()),
            config.route.auto_detect_interface,
            hijack,
        )
    };
    // Unset: routes taken, the interface followed, every query to port 53
    // answered.
    let (o, detect, hijack) = tun("tun: { enable: true }\n");
    assert_eq!(o["auto_route"], true);
    // Endpoint-dependent, as Mihomo's.
    assert!(o.get("udp_filtering").is_none());
    assert!(detect);
    assert_eq!(
        hijack["rules"][1]["rules"][0],
        serde_json::json!({ "port": [53] })
    );
    // Set, as set.
    let (o, detect, hijack) = tun(
        "tun: { enable: true, auto-route: false, auto-detect-interface: false, dns-hijack: [] }\n",
    );
    assert_eq!(o["auto_route"], false);
    assert!(!detect);
    assert!(!hijack["rules"][1]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == &serde_json::json!({ "port": [53] })));
}

#[test]
fn a_wildcard_is_a_whole_label() {
    let err = error(
        "dns: { enable: true, enhanced-mode: fake-ip, fake-ip-filter: ['+.a.example', 'time*.b.example'] }\n",
    );
    assert!(
        err.contains("dns.fake-ip-filter[1]: \"time*.b.example\": \"*\" must be a whole label"),
        "{}",
        err
    );
    load("dns: { enable: true, enhanced-mode: fake-ip, fake-ip-filter: ['*.a.example', 'b.*.example'] }\n");
}

#[test]
fn pass_leaves_a_rule_for_the_next() {
    let config = load(
        "proxies: [{ name: A, type: socks5, server: a, port: 1 }]\n\
         proxy-groups:\n\
         - { name: G, type: select, proxies: [PASS, A] }\n\
         - { name: H, type: select, proxies: [G, DIRECT] }\n\
         rules:\n\
         - DOMAIN,a.example,H\n\
         - DOMAIN,b.example,PASS\n\
         - MATCH,PASS\n",
    );
    assert_eq!(outbound(&config, "PASS").protocol, "pass");
    // A rule to PASS itself is none; MATCH,PASS is Mihomo's DIRECT.
    assert!(rules(&config)
        .iter()
        .all(|r| r.get("domain") != Some(&serde_json::json!(["b.example"]))));
    assert_eq!(config.route.final_outbound.as_deref(), Some("DIRECT"));
    // Without a group taking it, there is none.
    let config = load("rules: [\"MATCH,PASS\"]\n");
    assert!(config.outbounds.iter().all(|o| o.tag != "PASS"));

    for (target, message) in [
        ("PASS", "PASS: PASS inside SUB-RULE"),
        ("H", "H: PASS inside SUB-RULE"),
    ] {
        let err = error(&format!(
            "proxy-groups:\n\
             - {{ name: G, type: select, proxies: [PASS, DIRECT] }}\n\
             - {{ name: H, type: select, proxies: [G] }}\n\
             sub-rules:\n\
             \x20 s: [\"DOMAIN,a.example,{}\"]\n\
             rules: [\"SUB-RULE,(NETWORK,tcp),s\", \"MATCH,DIRECT\"]\n",
            target
        ));
        assert!(
            err.contains(&format!("sub-rules.s[0]: {}", message)),
            "{}",
            err
        );
    }
}

#[test]
fn a_select_group_starts_on_its_default_selected() {
    let config = load(
        "proxies: [{ name: A, type: socks5, server: a, port: 1 }]\n\
         proxy-groups:\n\
         - { name: G, type: select, proxies: [DIRECT, A], default-selected: A }\n\
         - { name: H, type: select, proxies: [DIRECT, A], default-selected: B }\n",
    );
    assert_eq!(outbound(&config, "G").options["default"], "A");
    assert!(outbound(&config, "H").options.get("default").is_none());
    assert!(
        config
            .warnings
            .iter()
            .any(|w| w.contains("default-selected: \"B\" is no member")),
        "{:?}",
        config.warnings
    );
}

#[test]
fn a_proxy_s_fingerprint_is_certificate_sha256() {
    let config = load(
        "proxies:\n\
         - { name: T, type: trojan, server: a.example, port: 443, password: p,\n\
         \x20   fingerprint: 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89' }\n",
    );
    assert_eq!(
        outbound(&config, "T").options["tls"]["certificate_sha256"],
        serde_json::json!(["abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"])
    );
    // A browser's name belongs in client-fingerprint, as Mihomo says.
    let err = error(
        "proxies: [{ name: T, type: trojan, server: a.example, port: 443, password: p, fingerprint: chrome }]\n",
    );
    assert!(
        err.contains("proxies[0].fingerprint: `fingerprint` is used for TLS certificate pinning")
            && err.contains("use `client-fingerprint`"),
        "{}",
        err
    );
    // Hex alone, as Mihomo takes it: the base64 sing-box's field takes,
    // lowered to lower case, would be another hash.
    let err = error(
        "proxies: [{ name: T, type: trojan, server: a.example, port: 443, password: p, \
         fingerprint: 'q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=' }]\n",
    );
    assert!(
        err.contains("proxies[0].fingerprint: not the hex of a SHA-256 hash"),
        "{}",
        err
    );
}

/// SOCKS5 over TLS is refused where it is read: the socks outbound has no
/// TLS, and dropping it would send in the clear what was to be encrypted.
#[test]
fn socks5_over_tls_is_refused() {
    let err =
        error("proxies: [{ name: S, type: socks5, server: a.example, port: 1080, tls: true }]\n");
    assert!(
        err.contains("proxies[0].tls: sail does not implement SOCKS5 over TLS yet"),
        "{}",
        err
    );
    load("proxies: [{ name: S, type: socks5, server: a.example, port: 1080, tls: false }]\n");
}

/// Mihomo's `size-limit` bounds a download, none at 0 as in Mihomo; a
/// provider's `path` stays in the data directory, as Mihomo's IsSafePath
/// keeps it in its home.
#[test]
fn a_provider_s_size_limit_and_path() {
    let config = load(
        "proxy-providers:\n\
         \x20 a: { type: http, url: https://p.example/a.yaml, path: ./a.yaml, size-limit: 1000 }\n\
         \x20 b: { type: http, url: https://p.example/b.yaml, size-limit: 0 }\n\
         \x20 c: { type: file, path: ./sub/c.yaml, size-limit: 1000 }\n\
         rule-providers:\n\
         \x20 r: { type: http, behavior: domain, url: https://p.example/r.yaml, size-limit: 2000 }\n\
         proxy-groups: [{ name: G, type: select, use: [a, b, c] }]\n\
         rules:\n  - RULE-SET,r,DIRECT\n  - MATCH,G\n",
    );
    let providers = serde_json::to_value(&config.outbound_providers).unwrap();
    assert_eq!(providers[0]["size_limit"], 1000);
    assert!(providers[1].get("size_limit").is_none(), "{}", providers[1]);
    assert!(providers[2].get("size_limit").is_none(), "{}", providers[2]);
    assert_eq!(providers[2]["path"], "./sub/c.yaml");
    let sets = serde_json::to_value(&config.route.rule_set).unwrap();
    assert_eq!(sets[0]["size_limit"], 2000);
    assert!(
        config.warnings.iter().all(|w| !w.contains("size-limit")),
        "{:?}",
        config.warnings
    );

    for (yaml, message) in [
        (
            "proxy-providers: { a: { type: file, path: ../../etc/passwd } }\n",
            "proxy-providers.a.path: \"../../etc/passwd\" is not in the data directory",
        ),
        (
            "proxy-providers: { a: { type: file, path: /etc/passwd } }\n",
            "proxy-providers.a.path: \"/etc/passwd\" is not in the data directory",
        ),
        (
            "rule-providers: { r: { type: http, behavior: domain, url: https://p.example/r, path: x/../../y } }\n",
            "rule-providers.r.path: \"x/../../y\" is not in the data directory",
        ),
    ] {
        let err = error(yaml);
        assert!(err.contains(message), "{}", err);
    }
    // An absolute path in the data directory is taken, as Mihomo takes one
    // in its home. (A Unix one: on Windows it has a root and no drive, and
    // is refused; common::path has the Windows forms.)
    #[cfg(unix)]
    {
        let yaml = "proxy-providers: { a: { type: file, path: /srv/sail/data/a.yaml } }\n\
                    proxy-groups: [{ name: G, type: select, use: [a] }]\n";
        let config = super::parse_in(yaml, Some(std::path::Path::new("/srv/sail/data"))).unwrap();
        assert_eq!(
            config.outbound_providers[0].path.as_deref(),
            Some("/srv/sail/data/a.yaml")
        );
        assert!(super::parse_in(yaml, Some(std::path::Path::new("/srv/sail/other"))).is_err());
    }
}

/// A converted profile's inline lines, adjacent with one target, become one
/// rule, each line numbered as it was in the lowered `route.rules`.
#[test]
fn adjacent_inline_lines_with_one_target_merge() {
    let config = load(
        "proxies: [{ name: P, type: socks5, server: 127.0.0.1, port: 1 }]\n\
         rules:\n  - DOMAIN-SUFFIX,a.test,P\n  - DOMAIN,b.test,P\n  - DOMAIN-KEYWORD,c,P\n  \
         - IP-CIDR,10.0.0.0/8,P,no-resolve\n  - DOMAIN-SUFFIX,d.test,DIRECT\n  - MATCH,P\n",
    );
    let rules = &config.route.rules;
    // The two clash_mode rules the lowering puts first, the merged run,
    // IP-CIDR, d.test.
    assert_eq!(rules.len(), 5, "{:#?}", rules);
    let merged: Vec<u32> = rules[2].lines.iter().map(|l| l.index).collect();
    assert_eq!(merged, [2, 3, 4]);
    assert_eq!(rules[3].index, Some(5));
    assert_eq!((rules[4].index, rules[4].lines.len()), (Some(6), 0));
}

/// The lowered parts go into the document as they are, not copied: the
/// rules of a long profile are not held twice while it is read.
#[test]
fn the_lowered_document_moves_its_parts_in() {
    let domain = String::from("a.test");
    let held = domain.as_ptr();
    // Built by hand: `json!` would copy it.
    let mut rule = Map::new();
    rule.insert(
        "domain_suffix".into(),
        Value::Array(vec![Value::String(domain)]),
    );
    let mut out = Lowered::default();
    out.rules.push(Value::Object(rule));
    let (config, _) = out.into_json();
    let moved = config["route"]["rules"][0]["domain_suffix"][0]
        .as_str()
        .unwrap();
    assert_eq!(moved, "a.test");
    assert_eq!(moved.as_ptr(), held);
}
