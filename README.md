# SNI Config Collector

Collects structurally valid TLS VLESS and Trojan share links from the source URLs listed in the [XRAY section of NiREvil/vless](https://github.com/NiREvil/vless#xray), then filters them to native Cloudflare Workers hostnames.

## Subscription

- **[all.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/all.txt)** — combined output containing only accepted Worker-domain candidates.
- [sources.txt](https://raw.githubusercontent.com/tahaamighi/SNI-Config-Collector/main/sources.txt) — source URLs that supplied structurally valid TLS VLESS/Trojan candidates before Worker-domain and DNS filtering.

## Acceptance rules

A configuration is included only when all of the following hold:

- It is a VLESS or Trojan URI with explicit `security=tls`.
- Its transport is TCP, RAW, WS, or gRPC.
- Its address is a native `*.workers.dev` hostname.
- DNS resolution returns at least one IPv4 address, and every returned IPv4 address belongs to a network in Cloudflare's official IPv4 CIDR list fetched from `https://api.cloudflare.com/client/v4/ips`.
- Its URI is structurally valid and its endpoint/port are valid.

The original Worker hostname is preserved as the connection address. The collector does not replace it with a Cloudflare IP. Credentials, port, SNI, transport settings, paths, host headers, fingerprints, fragments, and other URI parameters are retained.

## Important limitations

- Native `workers.dev` hostnames are accepted. Custom domains are excluded because DNS records alone cannot prove that a custom domain is attached to a Cloudflare Worker.
- DNS membership in Cloudflare's published IP ranges is only a network-level check. It does not prove that the hostname is a working Worker, that the Worker implements a particular proxy behavior, or that a connection will succeed.
- DNS answers can change. Validation reflects the answers observed during that collection run.
- Configurations are not connection-tested.
- If Cloudflare's official IP-range API is unavailable, or no candidates pass the filters, the run fails safely and preserves the previous `all.txt`.
- Duplicate links are removed. Output is capped at 1,000 entries.
- Unavailable source URLs are skipped while other sources continue.
- Public third-party configurations are untrusted and may be unstable. Do not use them for sensitive accounts.

## Source discovery

Discovery is limited to HTTP(S) URLs in the NiREvil/vless README's `## XRAY` section. Those sources are downloaded concurrently; Base64 subscriptions are decoded when applicable. No other repository, branch, release, or external source is independently discovered.

The GitHub Actions workflow runs daily and can also be started manually. A push to the collector script, workflow, or README triggers a run.
