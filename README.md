# SNI Config Collector

Automatically collects complete **TLS VLESS and Trojan** share links only from the source URLs listed in the [XRAY section of NiREvil/vless](https://github.com/NiREvil/vless#xray).

The collector reads that section and checks only the URLs listed there, including non-GitHub sources. It does not crawl `ProxyIP.md`, scan linked repositories, or search for additional sources. Unavailable sources are skipped while the remaining sources continue.

## Subscription

- **[all.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/all.txt)** — the single combined subscription intended for SNI-GUI.
- [sources.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sources.txt) — source URLs from the NiREvil XRAY section that returned eligible configurations.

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

Source discovery is limited to the HTTP(S) URLs present in the NiREvil/vless README's `## XRAY` section. The collector downloads those listed sources concurrently, decodes Base64 subscriptions when applicable, and extracts eligible TLS VLESS/Trojan links. No other section, repository, branch, release, or external source is discovered independently.

The GitHub Actions workflow runs once every 24 hours and can also be started manually. A push to the collector script or workflow also triggers a run.

## Safety and limitations

Structural validation confirms URI shape, protocol, TLS, endpoint, and supported transport; it does not prove that a server works or that a selected SNI is accepted by the remote service. Public third-party configurations are untrusted and may be unstable. Do not use them for sensitive accounts.
