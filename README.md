# SNI Config Collector

Collects VLESS TLS WebSocket share links from the source URLs listed in the [XRAY section of NiREvil/vless](https://github.com/NiREvil/vless#xray), then keeps only configurations that contain a native Cloudflare Workers hostname in the SNI or WebSocket Host field.

## Subscription

- **[all.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/all.txt)** — combined output containing configurations that match the acceptance rules.
- [sources.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sources.txt) — source URLs that supplied matching configurations.

## Acceptance rules

A configuration is included only when all of the following hold. These rules follow the shape of the working example supplied for this project:

- It is a VLESS URI (other protocols are ignored).
- The connection address is an IP address, not a hostname.
- The port is `8443`.
- It uses `encryption=none`, `security=tls`, and `type=ws`.
- Its TLS fingerprint is `fp=unsafe`.
- Both `sni` and WebSocket `host` are present, identical, and use a native `*.workers.dev` hostname.
- The WebSocket `path` is non-empty and is not just `/`.
- Original accepted URI parameters are preserved; the collector does not rewrite UUIDs, addresses, SNI, Host, or paths.
## Important limitations

- Only native `workers.dev` hostnames are recognized as Worker domains. Custom domains are not accepted because their association with a Cloudflare Worker cannot be established reliably from the URI alone.
- A Worker hostname in SNI or Host is only a structural match; it does not prove that the Worker is active, implements a particular proxy behavior, or that a connection will succeed.
- Configurations are not tested for live connectivity. Some or all entries may be offline or unusable.
- If no candidates pass the structural filters, the run fails safely and preserves the previous `all.txt`.
- Duplicate links are removed. Output is capped at 100 entries.
- Unavailable source URLs are skipped while other sources continue.
- Public third-party configurations are untrusted and may be unstable. Do not use them for sensitive accounts.

## Source discovery

Discovery is limited to HTTP(S) URLs in the NiREvil/vless README's `## XRAY` section. Those sources are downloaded concurrently; Base64 subscriptions are decoded when applicable. No other repository, branch, release, or external source is independently discovered.

The GitHub Actions workflow runs daily and can also be started manually. A push to the collector script, workflow, or README triggers a run.
