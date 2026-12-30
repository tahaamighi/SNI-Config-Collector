# SNI Config Collector

Collects VLESS TLS WebSocket share links from the source URLs listed in the [XRAY section of NiREvil/vless](https://github.com/NiREvil/vless#xray), then keeps only configurations that contain a native Cloudflare Workers hostname in the SNI or WebSocket Host field.

## Subscription

- **[all.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/all.txt)** — combined output containing configurations that match the acceptance rules.
- [sources.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sources.txt) — source URLs that supplied matching configurations.

## Acceptance rules

A configuration is included only when all of the following hold:

- It is a VLESS URI.
- It uses explicit `security=tls`.
- It uses WebSocket transport: `type=ws`.
- Its port is `443`.
- It includes non-empty `sni`, `host`, and `path` parameters.
- Its TLS fingerprint is `fp=chrome`.
- At least one of the `sni` or `host` values is a native `*.workers.dev` hostname.
- Its connection address is a valid IP address or hostname. The address does not need to belong to Cloudflare; the original address is preserved.
- It passes a real HTTPS request through Xray-core to Cloudflare's trace endpoint from the GitHub Actions runner.

## Important limitations

- Only native `workers.dev` hostnames are recognized as Worker domains. Custom domains are not accepted because their association with a Cloudflare Worker cannot be established reliably from the URI alone.
- A Worker hostname in SNI or Host is a structural match; it does not prove that the Worker is active, implements a particular proxy behavior, or that a connection will succeed.
- Only configurations that pass the live HTTPS test are published. The test reflects connectivity from the GitHub Actions runner and does not guarantee availability from every network or device.
- If no candidates pass the filters, the run fails safely and preserves the previous `all.txt`.
- Duplicate links are removed. Output is capped at 100 live-tested entries.
- Unavailable source URLs are skipped while other sources continue.
- Public third-party configurations are untrusted and may be unstable. Do not use them for sensitive accounts.

## Source discovery

Discovery is limited to HTTP(S) URLs in the NiREvil/vless README's `## XRAY` section. Those sources are downloaded concurrently; Base64 subscriptions are decoded when applicable. No other repository, branch, release, or external source is independently discovered.

The GitHub Actions workflow runs daily and can also be started manually. A push to the collector script, workflow, or README triggers a run.
