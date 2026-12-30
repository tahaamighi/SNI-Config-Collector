# SNI Config Collector

Automatically discovers complete **TLS VLESS and Trojan** share links from GitHub repositories directly linked in [NiREvil/vless — sub/ProxyIP.md](https://github.com/NiREvil/vless/blob/main/sub/ProxyIP.md).

The collector does not perform an independent GitHub search and does not add unrelated repositories. A linked repository is scanned only when it contains a ProxyIP reference. Unavailable or deleted repositories and branches are skipped without stopping the remaining collection.

## Subscription

- **[all.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/all.txt)** — the single combined subscription intended for SNI-GUI.
- [sources.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sources.txt) — scanned repository/branch/file and release-asset references for diagnostics.

SNI-GUI should import only `all.txt`. The legacy `sni-only.txt` and `full-proxy.txt` files are not used by the collector's subscription workflow.

## Collection rules

- Only VLESS and Trojan links with explicit `security=tls` are included.
- Supported transports are WS, TCP, RAW, and gRPC.
- Complete share links are retained; credentials, ports, transport settings, paths, host headers, fingerprints, fragments, and other query parameters are not intentionally rewritten.
- Configurations are not connection-tested. DNS resolution and IP reachability are not requirements for inclusion.
- All countries are accepted.
- Duplicate complete links are removed.
- The collector does not impose a fixed 100-link output limit.
- A source that cannot be read is skipped; other sources continue.
- If a run finds no eligible links, the existing `all.txt` is preserved.

## SNI handling

A valid existing SNI is preserved. If the SNI is missing or invalid, one domain is selected independently at random from this fixed list and added/replaced as the SNI parameter:

```text
hcaptcha.com
www.sciencedirect.com
auth.vercel.com
chess.com
unpkg.com
static.cloudflareinsights.com
www.speedtest.net
```

No other configuration parameter is deliberately changed.

## Source discovery depth

Starting from `sub/ProxyIP.md`, the collector extracts only directly linked GitHub repositories. For qualifying repositories it checks all accessible branches, recursively examines repository files, and inspects text-based release assets. Repositories without ProxyIP evidence are skipped.

The GitHub Actions workflow runs once every 24 hours and can also be started manually. A push to the collector script or workflow also triggers a run.

## Safety and limitations

Structural validation confirms URI shape, protocol, TLS, endpoint, and supported transport; it does not prove that a server works or that a selected SNI is accepted by the remote service. Public third-party configurations are untrusted and may be unstable. Do not use them for sensitive accounts.
