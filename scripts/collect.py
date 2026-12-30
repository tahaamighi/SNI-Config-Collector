#!/usr/bin/env python3
"""Collect TLS VLESS/Trojan links from GitHub repositories linked by NiREvil/vless."""
from __future__ import annotations
import base64, ipaddress, os, random, re, socket, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
import requests

ROOT_REPO = "NiREvil/vless"
INDEX_PATH = "sub/ProxyIP.md"
API = "https://api.github.com"
MAX_FILE_BYTES = 100 * 1024 * 1024
TIMEOUT = (10, 25)
WORKERS = 12
MAX_CONFIGS = 1000
RNG = random.SystemRandom()
GITHUB_REPO_RE = re.compile(
    r"https?://(?:www\\.)?github\\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
CONFIG_RE = re.compile(r"""(?i)(?:vless|trojan)://[^\\s<>"']+""")
DOMAIN_RE = re.compile(
    r"(?i)(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}\\.?$"
)
SUPPORTED_TRANSPORTS = {"tcp", "raw", "ws", "grpc"}
TOKEN = os.environ.get("GITHUB_TOKEN", "")
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "SNI-Config-Collector/3.0"}
if TOKEN:
    HEADERS["Authorization"] = "Bearer " + TOKEN

def request(url: str, api: bool = False):
    response = requests.get(url, headers=HEADERS if api else {"User-Agent": "SNI-Config-Collector/3.0"}, timeout=TIMEOUT)
    response.raise_for_status()
    return response

def api_json(url: str):
    return request(url, True).json()

def text_response(url: str, limit: int = MAX_FILE_BYTES) -> str:
    data = request(url).content
    if len(data) > limit or b"\\x00" in data[:4096]:
        return ""
    content = data.decode("utf-8-sig", errors="ignore")
    compact = re.sub(r"\\s+", "", content)
    if len(compact) >= 24 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        try:
            decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_", validate=False)
            decoded_text = decoded.decode("utf-8", errors="ignore")
            if re.search(r"(?i)(?:vless|trojan)://", decoded_text):
                return decoded_text
        except Exception:
            pass
    return content

def github_repositories(markdown: str) -> list[str]:
    found = {ROOT_REPO}
    for owner, name in GITHUB_REPO_RE.findall(markdown):
        name = name.removesuffix(".git")
        if owner.lower() != "user-attachments":
            found.add(owner + "/" + name)
    return sorted(found, key=str.casefold)

def list_branches(repo: str) -> list[str]:
    result, page = [], 1
    while True:
        items = api_json(API + "/repos/" + repo + "/branches?per_page=100&page=" + str(page))
        if not isinstance(items, list) or not items:
            break
        result.extend(x["name"] for x in items if x.get("name"))
        if len(items) < 100:
            break
        page += 1
    return list(dict.fromkeys(result))

def tree_entries(repo: str, branch: str) -> list[dict]:
    from urllib.parse import quote as urlquote
    ref = urlquote(branch, safe="")
    data = api_json(API + "/repos/" + repo + "/git/trees/" + ref + "?recursive=1")
    entries = data.get("tree", [])
    if not data.get("truncated"):
        return [x for x in entries if x.get("type") == "blob"]
    output = []
    def walk(path: str):
        suffix = "/" + quote(path, safe="/") if path else ""
        items = api_json(API + "/repos/" + repo + "/contents" + suffix + "?ref=" + ref)
        if not isinstance(items, list):
            return
        for item in items:
            if item.get("type") == "dir":
                walk(item["path"])
            elif item.get("type") == "file":
                output.append({"path": item["path"], "type": "blob", "size": item.get("size", 0)})
    walk("")
    return output

def branch_file_url(repo: str, branch: str, path: str) -> str:
    encoded = "/".join(quote(part, safe="") for part in path.split("/"))
    return "https://raw.githubusercontent.com/" + repo + "/" + quote(branch, safe="") + "/" + encoded

def release_assets(repo: str) -> list[tuple[str, str]]:
    assets, page = [], 1
    while True:
        releases = api_json(API + "/repos/" + repo + "/releases?per_page=100&page=" + str(page))
        if not isinstance(releases, list) or not releases:
            break
        for release in releases:
            tag = release.get("tag_name", "release")
            for asset in release.get("assets", []):
                url, size, name = asset.get("browser_download_url", ""), asset.get("size", 0), asset.get("name", "")
                if url.startswith("https://github.com/") and 0 < size <= MAX_FILE_BYTES:
                    assets.append((repo + "/release/" + tag + "/" + name, url))
        if len(releases) < 100:
            break
        page += 1
    return assets

def endpoint_valid(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(DOMAIN_RE.fullmatch(host))

def normalize_config(raw: str) -> str | None:
    raw = raw.strip().rstrip("),;]}").replace("&amp;", "&")
    try:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in {"vless", "trojan"} or not parsed.hostname or not parsed.username:
            return None
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return None
        if not endpoint_valid(parsed.hostname.lower()):
            return None
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        query = {}
        for key, value in pairs:
            query.setdefault(key.lower(), []).append(value)
        if (query.get("security") or [""])[0].lower() != "tls":
            return None
        if (query.get("type") or ["tcp"])[0].lower() not in SUPPORTED_TRANSPORTS:
            return None
        return raw
    except (ValueError, UnicodeError):
        return None


def fetch_cloudflare_ipv4_networks() -> list[ipaddress.IPv4Network]:
    """Fetch Cloudflare's official IPv4 ranges once per collection run."""
    data = request("https://api.cloudflare.com/client/v4/ips").json()
    if not data.get("success") or not data.get("result", {}).get("ipv4_cidrs"):
        raise RuntimeError("Cloudflare IPv4 range API returned no usable ranges")
    networks = [
        ipaddress.ip_network(cidr, strict=True)
        for cidr in data["result"]["ipv4_cidrs"]
    ]
    networks = [net for net in networks if isinstance(net, ipaddress.IPv4Network)]
    if not networks:
        raise RuntimeError("Cloudflare API returned no IPv4 networks")
    return networks


def is_worker_domain(host: str) -> bool:
    """Accept only native Cloudflare Workers hostnames, not unverified custom domains."""
    host = host.rstrip(".").lower()
    return host.endswith(".workers.dev") and host != "workers.dev" and bool(DOMAIN_RE.fullmatch(host))


def resolves_to_cloudflare_ipv4(
    host: str,
    networks: list[ipaddress.IPv4Network],
    cache: dict[str, bool],
) -> bool:
    """Require every resolved IPv4 address to belong to Cloudflare's published ranges."""
    host = host.rstrip(".").lower()
    if host in cache:
        return cache[host]
    try:
        addresses = {
            ipaddress.IPv4Address(item[4][0])
            for item in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        }
    except (OSError, ValueError):
        cache[host] = False
        return False
    result = bool(addresses) and all(
        any(address in network for network in networks)
        for address in addresses
    )
    cache[host] = result
    return result


def extract_configs(content: str) -> list[str]:
    found = []
    for match in CONFIG_RE.finditer(content):
        link = normalize_config(match.group(0))
        if link and link not in found:
            found.append(link)
    return found

def collect_repo(repo: str):
    try:
        branches = list_branches(repo)
        if not branches:
            print("SKIP " + repo + ": no accessible branches", file=sys.stderr)
            return [], []
    except Exception as exc:
        print("SKIP " + repo + ": " + str(exc), file=sys.stderr)
        return [], []
    branch_files = []
    for branch in branches:
        try:
            for entry in tree_entries(repo, branch):
                size, path = entry.get("size", 0) or 0, entry.get("path", "")
                if path and size <= MAX_FILE_BYTES:
                    branch_files.append((branch, path, size))
        except Exception as exc:
            print("SKIP branch " + repo + "@" + branch + ": " + str(exc), file=sys.stderr)
    if not branch_files:
        print("SKIP " + repo + ": no accessible files", flush=True)
        return [], []
    print("SCAN " + repo + ": " + str(len(branches)) + " branches, " + str(len(branch_files)) + " files", flush=True)
    source_names, config_links, jobs = [], set(), []
    proxyip_evidence = any("proxyip" in path.lower() for _, path, _ in branch_files)
    scanned = 0
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        future_map = {
            pool.submit(text_response, branch_file_url(repo, branch, path)): (branch, path)
            for branch, path, _ in branch_files
        }
        for future in as_completed(future_map):
            branch, path = future_map[future]
            label = repo + "@" + branch + "/" + path
            try:
                content = future.result()
                scanned += 1
                if content:
                    if re.search(r"proxy[\\s_-]?ip", content, re.IGNORECASE):
                        proxyip_evidence = True
                    found = extract_configs(content)
                    if found:
                        config_links.update(found)
                        source_names.append(label)
                if scanned % 25 == 0 or scanned == len(branch_files):
                    print("  " + repo + ": " + str(scanned) + "/" + str(len(branch_files)) + " files checked", flush=True)
            except Exception as exc:
                print("FILE SKIP " + label + ": " + str(exc), file=sys.stderr, flush=True)
    if not proxyip_evidence:
        print("SKIP " + repo + ": no ProxyIP evidence", flush=True)
        return [], []
    try:
        assets = release_assets(repo)
    except Exception as exc:
        assets = []
        print("RELEASE LIST SKIP " + repo + ": " + str(exc), file=sys.stderr)
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        jobs = [(label, pool.submit(text_response, url)) for label, url in assets]
        for label, future in jobs:
            try:
                content = future.result()
                if content:
                    source_names.append(label)
                    config_links.update(extract_configs(content))
            except Exception as exc:
                print("RELEASE ASSET SKIP " + label + ": " + str(exc), file=sys.stderr)
    return sorted(config_links), sorted(source_names)

def xray_source_urls(markdown: str) -> list[str]:
    """Return only HTTP(S) links inside NiREvil/vless README's XRAY section."""
    lines = markdown.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"^##\\s+XRAY\\s*$", line, re.IGNORECASE)), None)
    if start is None:
        raise RuntimeError("NiREvil README has no XRAY section")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^##\\s+", lines[i])), len(lines))
    section = "\\n".join(lines[start + 1:end])
    urls = set()
    for match in re.findall(r"https?://[^\\s<>\\\"')\\]]+", section, flags=re.IGNORECASE):
        url = match.rstrip(".,;:")
        if url:
            urls.add(url)
    if not urls:
        raise RuntimeError("NiREvil XRAY section contains no source URLs")
    return sorted(urls, key=str.casefold)


def main() -> int:
    readme_url = "https://raw.githubusercontent.com/" + ROOT_REPO + "/main/README.md"
    try:
        readme = text_response(readme_url, 4 * 1024 * 1024)
        sources = xray_source_urls(readme)
    except Exception as exc:
        print("Cannot read NiREvil XRAY source list; existing all.txt is preserved: " + str(exc), file=sys.stderr)
        return 2

    print("NiREvil XRAY section: " + str(len(sources)) + " listed source URLs", flush=True)
    all_links, successful_sources = set(), set()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        future_map = {pool.submit(text_response, url): url for url in sources}
        completed = 0
        for future in as_completed(future_map):
            url = future_map[future]
            completed += 1
            try:
                content = future.result()
                if content:
                    found = extract_configs(content)
                    if found:
                        all_links.update(found)
                        successful_sources.add(url)
            except Exception as exc:
                print("SOURCE SKIP " + url + ": " + str(exc), file=sys.stderr, flush=True)
            if completed % 10 == 0 or completed == len(sources):
                print("  Sources checked: " + str(completed) + "/" + str(len(sources)), flush=True)

    candidates = sorted(all_links, key=str.casefold)
    if not candidates:
        print("No eligible TLS VLESS/Trojan links found; existing all.txt is preserved.")
        return 2

    try:
        cloudflare_networks = fetch_cloudflare_ipv4_networks()
    except Exception as exc:
        print("Cannot fetch official Cloudflare IPv4 ranges; existing all.txt is preserved: " + str(exc), file=sys.stderr)
        return 2

    # Keep the Worker hostname as the connection address. Do not replace it with an IP.
    # Only native workers.dev hostnames are accepted because custom-domain ownership
    # cannot be established from DNS records alone.
    dns_cache: dict[str, bool] = {}
    ordered = []
    for link in candidates:
        host = urlsplit(link).hostname or ""
        if not is_worker_domain(host):
            continue
        if resolves_to_cloudflare_ipv4(host, cloudflare_networks, dns_cache):
            ordered.append(link)

    ordered = sorted(set(ordered), key=str.casefold)
    if not ordered:
        print("No verified workers.dev TLS VLESS/Trojan links resolved exclusively to Cloudflare IPv4 addresses; existing all.txt is preserved.")
        return 2
    if len(ordered) > MAX_CONFIGS:
        ordered = ordered[:MAX_CONFIGS]
        print("Limited output to the first " + str(MAX_CONFIGS) + " verified Worker configs", flush=True)
    with open("all.txt.tmp", "w", encoding="utf-8", newline="\\n") as output:
        output.write("\\n".join(ordered) + "\\n")
    os.replace("all.txt.tmp", "all.txt")
    with open("sources.txt.tmp", "w", encoding="utf-8", newline="\\n") as output:
        output.write("\\n".join(sorted(successful_sources, key=str.casefold)) + ("\\n" if successful_sources else ""))
    os.replace("sources.txt.tmp", "sources.txt")
    print("Completed: " + str(len(ordered)) + " verified workers.dev TLS VLESS/Trojan links from " + str(len(successful_sources)) + " sources", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
