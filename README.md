# SNI Config Collector

Automatically collects only **TLS VLESS and Trojan** share links discovered from files and subscription URLs referenced by [NiREvil/vless](https://github.com/NiREvil/vless). It does not use a separate list of unrelated repositories or hard-coded third-party sources.

## Raw subscriptions

- [all.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/all.txt) — combined list, maximum 100 links.
- [sni-only.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sni-only.txt) — links using public IPv4 endpoints, suitable for the app's SNI-only TCP engine when used with an active Fake SNI profile.
- [full-proxy.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/full-proxy.txt) — TLS VLESS/Trojan links for Xray Full proxy; domain endpoints and resolved-IP variants may be included.
- [sources.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sources.txt) — source subscription URLs discovered in NiREvil/vless.

All subscription files contain raw share links only. Supported protocols are VLESS and Trojan; supported transports are WS, TCP, RAW (normalized by SNI-GUI to TCP), and gRPC. Reality, non-TLS, VMess, Shadowsocks, Hysteria, TUIC, and other protocols are excluded.

## Filtering and update policy

- Requires explicit `security=tls`, a valid endpoint, authentication field, supported transport, and a domain-style SNI.
- Resolves public IPv4 addresses for domain endpoints without testing TCP connectivity.
- Keeps the domain form for Full proxy and emits IP-host variants for SNI-only compatibility.
- Selects up to 100 links per file using configuration completeness first, with randomization among equal-quality candidates. Domain/IP variants both count toward the limit.
- `all.txt` is retained if fewer than 3 candidates are available. The category files are updated independently when at least 1 suitable link exists.
- Duplicate links are removed. Collection runs every 15 minutes and can also be started manually in GitHub Actions.

## Important compatibility note

SNI-GUI's current importer uses the active profile IP when a share link's host is a domain; numeric IP hosts are copied directly into the profile. Therefore, use the IP-form links in `sni-only.txt`. The domain form in `full-proxy.txt` is intended for Full proxy clients; the IP variants are also included when DNS returns public IPv4 addresses. This collector performs structural checks only, not connection tests. It cannot guarantee that a public server or CDN IP is reachable or suitable in practice.

Public third-party configurations may be untrusted, unstable, or unsafe. Do not use them for sensitive accounts.
