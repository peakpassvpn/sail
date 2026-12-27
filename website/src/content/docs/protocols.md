---
title: Protocols
description: Protocol, transport, security and traffic-control support in the default Sail build.
---

Sail separates endpoint protocols from the layers that carry them. A VLESS, Trojan or VMess outbound can, for example, be wrapped in TLS and WebSocket without creating a separate protocol type for every combination.

The tables below describe the default build. Protocols are feature-gated, so a custom build may contain a smaller set.

## Clash, sing-box and Surge ecosystems

Sail reads all three formats directly, through one loader, into one runtime. sing-box's JSON is Sail's own format; Clash / Mihomo YAML and Surge profiles are read as they are, not converted by hand.

| Format | How it is recognised | Read as |
| --- | --- | --- |
| sing-box JSON (1.14) | A `.json` file, or text that is a JSON object | Native, with Sail's extensions |
| Clash / Mihomo YAML | A `.yaml` or `.yml` file, or any other text | Lowered into the same model |
| Surge profile | A `.conf` file, or text with a `[General]`, `[Proxy]` or `[Rule]` section | Lowered into the same model; included files are read too |

A field Sail does not implement is never guessed at. One whose absence changes no routing or security is dropped with a warning; one that would change where or how traffic goes is an error. Surge settings that mean nothing where Sail runs, such as its interface options, are passed over silently. The per-field support tables for each format are on the [compatibility](/sail/reference/compatibility/) page. See [Configuration](/sail/configuration/) for the native model.

## Proxy protocols

| Protocol | Inbound | Outbound | Notes |
| --- | :---: | :---: | --- |
| HTTP | Yes | Yes | Basic authentication supported |
| SOCKS | Yes | Yes | Inbound: SOCKS4, 4a and 5, TCP and UDP. Outbound: version 5 only; 4 and 4a are errors |
| Mixed | Yes | No | HTTP and SOCKS on one listener |
| Shadowsocks | Yes | Yes | Classic AEAD and 2022 methods; outbound `obfs-local` plugin |
| Trojan | Yes | Yes | TCP and UDP relay |
| VMess | Yes | Yes | AEAD only (`alter_id` 0); XUDP available |
| VLESS | Yes | Yes | Plain UDP or XUDP; Vision flow |
| AnyTLS | Yes | Yes | Shared authenticated TLS sessions |
| ShadowTLS | Yes | Yes | Version 3 only; carries another protocol, see below |
| Hysteria2 | Yes | Yes | QUIC, UDP, Salamander obfuscation, port hopping on the outbound, masquerade on the inbound |
| TUIC | Yes | Yes | QUIC streams and datagrams |
| MPTP | Yes | Yes | Multiple paths as one logical tunnel; a Sail protocol, see [MPTP](/sail/mptp/) |
| WireGuard | Endpoint | Endpoint | An endpoint is set up only at a start: a reload keeps it running, refuses a change to it, and, where it changes `route.default_*` or `dns.strategy`, leaves the endpoint on the defaults it was built with and says so. sing-box's `endpoints` entry: inbound and outbound under one tag, over Sail's userspace TCP/IP stack |

Other outbounds are `direct`, `block`, `pass` (Mihomo's PASS, see [Routing](/sail/routing/#pass-a-rule-on-pass)) and `redirect`, which sends every connection to one fixed address. Other inbounds include `direct`, `tun` and the transparent ones below.

sing-box's `hysteria`, `naive`, `snell`, `ssh`, `tor`, `cloudflared` and `tailscale` types, and the OpenVPN and OpenConnect endpoints, are configuration errors.

### UDP over TCP

Shadowsocks and SOCKS outbounds can carry UDP inside their TCP stream with `udp_over_tcp`, as sing-box and Mihomo do: version 2 by default, or version 1. AnyTLS always carries UDP this way. Every inbound serves a stream to either version's magic address as UDP.

### ShadowTLS

ShadowTLS v3 relays a real TLS handshake with a site the server imitates, and carries another protocol, usually Shadowsocks, after it. As in sing-box, the protocol's outbound names the ShadowTLS outbound as its `detour`, and may leave out `server` and `server_port`, which ShadowTLS dials in its place (a `server` given is not dialled); and the ShadowTLS inbound hands its connections to the inbound its `detour` names. Versions 1 and 2 are configuration errors.

```json
{
  "outbounds": [
    { "type": "shadowsocks", "tag": "ss",
      "method": "2022-blake3-aes-128-gcm", "password": "<psk>", "detour": "shadowtls" },
    { "type": "shadowtls", "tag": "shadowtls", "server": "203.0.113.1", "server_port": 443,
      "version": 3, "password": "<password>",
      "tls": { "enabled": true, "server_name": "www.example.com" } }
  ]
}
```

```json
{
  "inbounds": [
    { "type": "shadowtls", "listen": "::", "listen_port": 443, "version": 3,
      "users": [{ "name": "alice", "password": "<password>" }],
      "handshake": { "server": "www.example.com", "server_port": 443 },
      "strict_mode": true, "detour": "ss-in" },
    { "type": "shadowsocks", "tag": "ss-in",
      "method": "2022-blake3-aes-128-gcm", "password": "<psk>" }
  ]
}
```

The ClientHello carries a browser fingerprint (`tls.utls`, Chrome's by default) and the client's authentication in its session ID. The handshake server is dialled with its own dial fields over the instance's defaults; its `detour` is not implemented yet and is a configuration error. Clash's `ss` proxies with `plugin: shadow-tls` and Surge's `shadow-tls-password`, `shadow-tls-sni` and `shadow-tls-version` become such a pair, the ShadowTLS outbound named `<name> (shadow-tls)`.

### Streams on Hysteria2 and TUIC servers

sing-box's Hysteria2 and TUIC servers let a client open as many streams at once on its QUIC connection as it likes (1<<60). sail's QUIC library, quinn, sets aside room for every stream it allows, so a sail server lets a client hold 100 streams of each kind at once until it authenticates, then twice as many each time three quarters are open, up to 65536. A client multiplexing many connections onto one QUIC connection gets them as it opens them; one past the limit waits for a stream to close rather than failing. `user_limits.max_connections` bounds a user's streams. Making quinn allocate a stream's room only when the stream opens, as quic-go does, would remove the limit; sail does not do that yet.

### Congestion control on QUIC

TUIC and the `quic` transport take `congestion_control` (`cubic` by default, `new_reno` or `bbr`); a Hysteria2 connection uses Brutal at the rate both ends' bandwidth settings agree on, and BBR when none is set. sail's BBR is quinn's port of BBRv1: on lossy or deeply buffered paths it estimates the bandwidth lower than sing-box's (quic-go's) BBR does, and so sends more slowly there. Until sail moves to BBRv3, prefer `cubic` for TUIC, and give Hysteria2 clients `up_mbps` and `down_mbps` so that they use Brutal.

### Hysteria2 masquerade

A Hysteria2 inbound serves anyone without a password, such as an active prober, what `masquerade` names: an `http://` or `https://` site behind it, or a fixed response. As in sing-box, the request goes to the site with the site's own name as SNI and Host (the client's Host with `rewrite_host: false` in the object form), over HTTP/2 where the site offers it and HTTP/1.1 otherwise, without the hop-by-hop and forwarding headers. Unlike sing-box, an `https://` site is trusted by the instance's certificate store (the system's unless `certificate` is set) and dialled with the instance's dial defaults.

Known gaps: request and response bodies are buffered (up to 1 MB and 8 MB) rather than streamed, `file://` and `type: file` sites are not supported, and chunked responses are not passed through as chunked.

### Probing and connections that never authenticate

How an inbound answers a client that is not one of its own, and what such clients may cost it. Where sail departs from sing-box, it says so.

- **Shadowsocks** (2022 and AEAD): a request that fails is read on, and what comes discarded, until the client closes, 64 KiB came, or the handshake deadline; then it is closed. sing-box resets the connection at the failure, which tells a prober that varies how much it sends the length of the header, the way Shadowsocks servers are found (Frolov, Wampler and Wustrow, "How China Detects and Blocks Shadowsocks", IMC 2020). Outline's ss-server and Xray read on as sail does.
- **Trojan, VLESS, AnyTLS**: with `fallback` (or `fallback_for_alpn`), what fails to authenticate goes to the fallback server with the bytes read of it, so a prober meets that server. Without one, a wrong first byte closes the connection, as in sing-box; a server says so at start.
- **REALITY, ShadowTLS**: what is not a client's goes to the handshake server, as in sing-box. **Hysteria2**: `masquerade` answers it, 404 by default. **TUIC**: closed after `auth_timeout`, 3 s.
- **Handshake deadline**: a server (`--profile server`) gives a TCP inbound's whole handshake 15 s (`inbound.handshake_timeout`), sing-box's for TLS and REALITY; the slowest setup measured over a 300 ms path with 5% loss took 4.7 s. A QUIC handshake has 5 s (`quic.server_handshake_timeout`), as in quic-go: a client that sends an Initial and falls silent is dropped then.
- **Handshakes at once**, a sail extension (sing-box has no limit): an inbound has at most `inbound.max_handshakes` connections in their handshake, those being read on included: 4096 on a server, 256 on a router, 1024 otherwise; 0, no limit. One more is closed at once. One that never authenticates takes 25 to 37 KiB until the deadline in the musl builds with mimalloc (not the router builds), and 9 to 20 KiB in a glibc build (measured): a server's 4096 at once take about 150 MB at worst, so a host with less than about 1 GB of memory should lower it. `inbound.max_handshakes_per_source` limits one source address; off (0) by default, since behind a carrier's NAT many clients share an address. A connection counts here until it has its place under `inbound.max_connections`, never under both.
- **Admission under memory pressure**, a sail extension, on the server and router profiles: the fixed counts above bound a flood by number, and a small host can run out of memory before them. With less memory free than `inbound.memory_reserve` (20% of what the system or the process's cgroup gives; 0 turns it off), or more connections in their handshake across the inbounds than an eighth of the open-file limit (`inbound.handshake_descriptor_share`), what has not authenticated is held back as connections are accepted: handshakes in flight longer than `inbound.handshake_stall` (3 s) are closed, oldest first, so that what a slow client holds goes to those that handshake promptly; on a server, a source address four of whose handshakes failed in the last minute, none succeeding since, is refused (`inbound.score_sources`; off on a router, whose LAN clients a few mistyped passwords would shut out); and with less than half the reserve free every new connection is refused. Hysteria2 and TUIC refuse a new connection before its handshake under any pressure, since a QUIC handshake under way cannot be closed. Whatever the memory, an inbound whose handshake places are all taken closes its handshakes stalled past `inbound.handshake_stall` the same way, so that a slow-loris cannot hold every place. Sessions that authenticated are never touched. Free memory is read on Linux and Android only: elsewhere no memory pressure is seen, and a full inbound still closes its stalled handshakes. The memory is read as connections are accepted, four times a second at most, never while idle. The management API's `GET /admission` and `GET /events?kinds=admission` tell what it did and when its level changes; the log says so too. The values are those of a sing-box based server in production whose admission this follows.

These are runtime options: `--set inbound.max_handshakes=8192`.

## Transports and security

| Layer | Inbound | Outbound | Purpose |
| --- | :---: | :---: | --- |
| TLS | Yes | Yes | BoringSSL-based stream security; browser ClientHellos with `tls.utls` |
| REALITY | Yes | Yes | REALITY handshake over the TLS layer |
| ECH | No | Yes | Encrypted ClientHello; TLS 1.3 only |
| WebSocket | Yes | Yes | `transport` type `ws`, with early data |
| HTTP Upgrade | Yes | Yes | `transport` type `httpupgrade` |
| gRPC | Yes | Yes | `transport` type `grpc` |
| QUIC | Yes | Yes | `transport` type `quic` |
| sing-mux | Yes | Yes | `multiplex` with smux, yamux or h2mux (the default); padding and TCP Brutal |
| AMux | Yes | Yes | `multiplex` with `protocol: amux`, Sail's own; to be removed |
| Obfs | No | Yes | Shadowsocks `obfs-local` plugin: HTTP or TLS-shaped obfuscation |

A `multiplex` client spreads its streams over connections as sing-mux does, `max_connections`, `min_streams` and `max_streams` taken as given, with one difference: with none of them set, sing-mux opens a new connection for every stream that finds the others busy, without bound, while sail opens at most 4 and puts a new stream on the least busy one once it carries 4 (bounded memory on the router and mobile profiles). Set `max_connections` alone for sing-mux's behaviour up to that many connections, or `max_streams: 1` for one connection per stream.

sing-box's HTTP/2 transport (`transport` type `http`) is refused by design: use `grpc`, `ws` or `httpupgrade`. With `tls.ech`, a `min_version` or `max_version` below TLS 1.3 is a configuration error, because sing-box fails every such handshake. Browser fingerprints are `chrome` (the default), `firefox`, `edge`, `safari`, `ios`, `android` and `random`; see [TLS and fingerprints](/sail/tls-fingerprints/).

Not every endpoint accepts every layer. Sail validates shared fields against the protocol factory, so unsupported combinations fail with the tagged inbound or outbound in the error.

## Traffic-control outbounds

| Type | Selection behavior |
| --- | --- |
| `selector` | Manual member selection; kept across restarts with `experimental.cache_file` |
| `urltest` | Periodically selects the fastest member, switching only past `tolerance` |
| `fallback` | Uses the first member, in declared order, that passed its last URL test |
| `load-balance` | Consistent hashing, round-robin or sticky sessions |
| `smart` | Scores members by how real connections through them did, and keeps a site on one; the sites kept across restarts with `experimental.cache_file` (their names hashed) |
| `network` | Picks a member by the network the host is on (Wi-Fi name, network type and so on) |
| `tryall` | Races its members, starting each `delay_base` milliseconds after the last, and keeps the first that connects |

`selector` and `urltest` are sing-box's; the others are Sail extensions. These are regular outbounds with tags. Route rules can target them without knowing which concrete member ultimately carries the connection. Groups can also take members from [outbound providers](/sail/routing/#groups-and-providers).

Sail's `smart` group uses online measurements rather than an offline machine-learning model: it ranks members by a moving average of live connect times and TLS/QUIC handshake-to-first-byte round trips, exponential failure penalties, `policy_priority` multipliers, `prefer_asn`, `tolerance` and low-weight recovery probes, while pinning each site to a working member (stored under salted hashes in `experimental.cache_file`, with no raw domain logs or CSV exports). When reading Clash YAML from `vernesong/mihomo` (OpenClash / ShellCrash), `type: smart`, `policy-priority`, `prefer-asn`, `tolerance`, `url`, `interval` and `timeout` lower to Sail's `smart` group; the fork's LightGBM and training-data fields (`uselightgbm`, `collectdata`, `sample-rate`, `strategy`, `lgbm-auto-update`, `lgbm-update-interval`, `lgbm-url` and `profile.smart-collector-size`) are ignored with a warning, and `Model.bin` inference, `smart_weight_data.csv` data collection and the `/group/{name}/weights`, `/group/weights`, `/cache/smart/flush`, `/connections/smart/{id}` and `/upgrade/lgbm` Clash API endpoints are not implemented.

To dial one outbound's server through another, set `detour` on it. There is no separate chain type; Clash's `relay` group is not implemented.

## Transparent and virtual networking

| Mechanism | Platform | Role |
| --- | --- | --- |
| TUN | Linux, macOS, Windows, iOS, Android | User-space IP data plane through `sail-netstack` |
| Redirect | Linux | Recover destinations redirected by iptables or nftables `REDIRECT` |
| TPROXY | Linux | Transparent listener with original destination |
| NF | Windows | NetFilter SDK integration; not in the default build (`inbound-nf` feature) |

TUN deployments need an egress interface policy to prevent routing loops. See [TUN loop prevention](/sail/routing/#tun-loop-prevention).

## Shared protocol fields

Protocol-specific options sit beside reusable blocks:

```json
{
  "type": "vless",
  "tag": "secure",
  "server": "edge.example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "flow": "xtls-rprx-vision",
  "tls": {
    "enabled": true,
    "server_name": "edge.example.com",
    "utls": {
      "fingerprint": "chrome"
    }
  }
}
```

For the shape and validation of those shared blocks, see [Configuration](/sail/configuration/#outbound-fields-and-blocks). For browser ClientHello behavior, see [TLS and fingerprints](/sail/tls-fingerprints/).
