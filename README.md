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
- Credentials, source ports, transport settings, paths, host headers, fingerprints, fragments, and other query parameters are retained.
- The server address in each output link is replaced with an independently random IPv4 selected from Cloudflare's official IPv4 CIDR ranges. Those ranges are fetched once per collection run from `https://api.cloudflare.com/client/v4/ips`; the script does not enumerate the ranges or make one API request per configuration.
- The original port is retained in `all.txt`, but SNI-GUI is expected to apply the port selected by the user when it imports/uses a configuration.
- The original SNI is preserved in `all.txt`; SNI-GUI is expected to apply the SNI selected by the user. The collector does not generate or randomize SNI.
- If Cloudflare's official IPv4 range API is unavailable, the run fails safely and preserves the previous `all.txt`.
- Configurations are not connection-tested. DNS resolution and IP reachability are not requirements for inclusion.
- All countries are accepted.
- Duplicate complete links are removed.
- The collector does not impose a fixed 100-link output limit.
- A source that cannot be read is skipped; other sources continue.
- If a run finds no eligible links, the existing `all.txt` is preserved.

## Values supplied by SNI-GUI

The collector preserves the SNI value found in the original share link, including leaving it empty when absent. It does not generate an SNI. SNI-GUI supplies the SNI and port selected by the user.

The collector replaces only the server address with a randomly selected IPv4 from Cloudflare's official published IPv4 ranges. All credentials and other URI parameters are retained.

## Source discovery depth

Starting from `sub/ProxyIP.md`, the collector extracts only directly linked GitHub repositories. For qualifying repositories it checks all accessible branches, recursively examines repository files, and inspects text-based release assets. Repositories without ProxyIP evidence are skipped.

The GitHub Actions workflow runs once every 24 hours and can also be started manually. A push to the collector script or workflow also triggers a run.

## Safety and limitations

Structural validation confirms URI shape, protocol, TLS, endpoint, and supported transport; it does not prove that a server works or that a selected SNI is accepted by the remote service. Public third-party configurations are untrusted and may be unstable. Do not use them for sensitive accounts.
