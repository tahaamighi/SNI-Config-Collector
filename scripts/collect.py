#!/usr/bin/env python3
"""Collect public proxy subscription links referenced by NiREvil/vless."""
from __future__ import annotations
import base64, ipaddress, re, socket, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin
import requests

REPO = "NiREvil/vless"
BRANCHES = ("main", "master")
MAX_REPO_FILES, MAX_FILE_BYTES, MAX_SOURCE_BYTES = 400, 1_000_000, 2_000_000
TIMEOUT, MAX_REDIRECTS = (8, 18), 4
CONFIG_RE = re.compile(r"(?im)^[ \\t]*(?:vless|vmess|trojan|ss|ssr|socks|socks5|hysteria2?|hy2|tuic|wireguard)://[^\\s<>\\\"']+")
URL_RE = re.compile(r"https?://[^\\s<>\\\"'\`()\\[\\]{}]+", re.I)
SCHEME_RE = re.compile(r"(?i)(?:vless|vmess|trojan|ss|ssr|socks5?|hysteria2?|hy2|tuic|wireguard)://")
SEEDS = [
"https://raw.githubusercontent.com/EEvanescence/4Diana/main/By-protocol/hy2.txt",
"https://raw.githubusercontent.com/teknovpnhub/v2ray-subscription/refs/heads/main/servers.txt",
"https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
"https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/refs/heads/main/Reality",
"https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/shadowsocks.txt",
"https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/iran_top100_checked.txt",
"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt",
"https://raw.githubusercontent.com/iampedii/whitedns-sub/refs/heads/main/base64.txt",
"https://raw.githubusercontent.com/SeyedNG/proxy/refs/heads/main/configs/proxy_configs_tested.txt",
]
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "SNI-Config-Collector/1.0"})

def safe_url(url):
    try:
        p = urlparse(url)
        if p.scheme.lower() != "https" or not p.hostname or p.username or p.password or p.port not in (None, 443):
            return False
        host = p.hostname.lower()
        if host in {"localhost", "metadata.google.internal"} or host.endswith(".local"):
            return False
        try:
            if not ipaddress.ip_address(host).is_global:
                return False
        except ValueError:
            pass
        for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            if not ipaddress.ip_address(item[4][0]).is_global:
                return False
        return True
    except (ValueError, OSError):
        return False

def get_bytes(url, limit):
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        if not safe_url(current):
            raise ValueError("blocked URL or redirect")
        response = SESSION.get(current, timeout=TIMEOUT, stream=True, allow_redirects=False)
        if response.is_redirect:
            target = response.headers.get("Location")
            response.close()
            if not target:
                raise ValueError("redirect without location")
            current = urljoin(current, target)
            continue
        response.raise_for_status()
        chunks, total = [], 0
        for chunk in response.iter_content(65536):
            total += len(chunk)
            if total > limit:
                response.close()
                raise ValueError("response too large")
            chunks.append(chunk)
        response.close()
        return b"".join(chunks)
    raise ValueError("too many redirects")

def decode_text(data):
    text = data.decode("utf-8-sig", errors="ignore")
    compact = re.sub(r"\\s+", "", text)
    if compact and len(compact) >= 24 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        try:
            decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_", validate=False)
            candidate = decoded.decode("utf-8", errors="ignore")
            if SCHEME_RE.search(candidate):
                return candidate
        except Exception:
            pass
    return text

def extract_configs(text):
    found = []
    for line in text.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";", "//")):
            continue
        match = CONFIG_RE.match(line)
        if match:
            value = match.group(0).rstrip("),;]")
            if value not in found:
                found.append(value)
    if not found and SCHEME_RE.search(text):
        for match in CONFIG_RE.finditer(text):
            value = match.group(0).strip().rstrip("),;]")
            if value and value not in found:
                found.append(value)
    return found

def source_files():
    import json
    for branch in BRANCHES:
        api = f"https://api.github.com/repos/{REPO}/git/trees/{branch}?recursive=1"
        try:
            tree = json.loads(get_bytes(api, 8_000_000))
            if tree.get("truncated"):
                print("Warning: source tree is truncated", file=sys.stderr)
            allowed = (".md", ".txt", ".json", ".yaml", ".yml", ".js", ".ts", ".html", ".conf", ".list", ".toml")
            paths = [x["path"] for x in tree.get("tree", []) if x.get("type") == "blob" and x.get("size", 0) <= MAX_FILE_BYTES and x["path"].lower().endswith(allowed)]
            return [(branch, p) for p in paths[:MAX_REPO_FILES]]
        except Exception as exc:
            print(f"Tree lookup {branch} failed: {exc}", file=sys.stderr)
    raise RuntimeError("Could not read the source repository tree")

def discover_urls():
    urls = set(SEEDS)
    for branch, path in source_files():
        raw = f"https://raw.githubusercontent.com/{REPO}/{branch}/{path}"
        try:
            content = decode_text(get_bytes(raw, MAX_FILE_BYTES))
            for match in URL_RE.findall(content):
                candidate = match.rstrip(".,;:!?")
                candidate = re.sub(r"^https://github\\.com/([^/]+/[^/]+)/blob/", r"https://raw.githubusercontent.com/\\1/", candidate)
                if safe_url(candidate):
                    urls.add(candidate)
        except Exception as exc:
            print(f"Skipping source file {path}: {exc}", file=sys.stderr)
    return urls

def fetch_source(url):
    try:
        return url, extract_configs(decode_text(get_bytes(url, MAX_SOURCE_BYTES)))
    except Exception as exc:
        print(f"Source failed: {url} ({exc})", file=sys.stderr)
        return url, []

def main():
    urls = sorted(discover_urls())
    print(f"Discovered {len(urls)} candidate URLs")
    good_sources, all_configs = [], set()
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(fetch_source, url) for url in urls]
        for future in as_completed(futures):
            url, configs = future.result()
            if configs:
                good_sources.append(url)
                all_configs.update(configs)
    ordered = sorted(all_configs)
    if len(ordered) < 3:
        print("Too few valid configs; keeping the previous output.", file=sys.stderr)
        return 2
    with open("all.txt", "w", encoding="utf-8", newline="\\n") as f:
        f.write("\\n".join(ordered) + "\\n")
    with open("sources.txt", "w", encoding="utf-8", newline="\\n") as f:
        f.write("\\n".join(sorted(good_sources)) + "\\n")
    print(f"Saved {len(ordered)} unique configs from {len(good_sources)} working sources")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
