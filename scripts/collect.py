#!/usr/bin/env python3
"""Collect TLS VLESS/Trojan links referenced only by NiREvil/vless."""
from __future__ import annotations

import base64
import ipaddress
import json
import random
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, urlsplit, urlunsplit

import requests

REPO = "NiREvil/vless"
BRANCHES = ("main", "master")
MAX_REPO_FILES = 500
MAX_FILE_BYTES = 1_000_000
MAX_SOURCE_BYTES = 2_000_000
MAX_REDIRECTS = 4
TIMEOUT = (7, 12)
MAX_PER_FILE = 100
MIN_ALL = 3
WORKERS = 16
RNG = random.SystemRandom()

URL_RE = re.compile(r'https?://[^\s<>"\']+', re.I)
SCHEME_RE = re.compile(r"(?i)(?:vless|trojan)://")
CONFIG_RE = re.compile(r"(?im)^[ \t]*(?:vless|trojan)://\S+")
ALLOWED_EXT = (".md", ".txt", ".json", ".yaml", ".yml", ".js", ".ts",
               ".html", ".conf", ".list", ".toml")
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "SNI-Config-Collector/2.0"})


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def safe_url(url: str) -> bool:
    try:
        p = urlsplit(url)
        if p.scheme.lower() != "https" or not p.hostname or p.username or p.password:
            return False
        host = p.hostname.lower()
        if host in {"localhost", "metadata.google.internal"} or host.endswith(".local"):
            return False
        try:
            ipaddress.ip_address(host)
            return is_public_ip(host)
        except ValueError:
            infos = socket.getaddrinfo(host, p.port or 443, type=socket.SOCK_STREAM)
            return bool(infos) and all(is_public_ip(x[4][0]) for x in infos)
    except (ValueError, OSError):
        return False


def get_bytes(url: str, limit: int) -> bytes:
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
            from urllib.parse import urljoin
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


def decode_text(data: bytes) -> str:
    text = data.decode("utf-8-sig", errors="ignore")
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 24 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        try:
            raw = base64.b64decode(compact + "=" * (-len(compact) % 4),
                                   altchars=b"-_", validate=False)
            decoded = raw.decode("utf-8", errors="ignore")
            if SCHEME_RE.search(decoded):
                return decoded
        except Exception:
            pass
    return text


def source_files():
    for branch in BRANCHES:
        api = f"https://api.github.com/repos/{REPO}/git/trees/{branch}?recursive=1"
        try:
            tree = json.loads(get_bytes(api, 8_000_000))
            paths = [x["path"] for x in tree.get("tree", [])
                     if x.get("type") == "blob"
                     and x.get("size", 0) <= MAX_FILE_BYTES
                     and x["path"].lower().endswith(ALLOWED_EXT)]
            return [(branch, p) for p in paths[:MAX_REPO_FILES]]
        except Exception as exc:
            print(f"Tree lookup {branch} failed: {exc}", file=sys.stderr)
    raise RuntimeError("Could not read NiREvil/vless repository tree")


def discover_urls():
    """
    Read only the explicit subscription source list from NiREvil/vless.
    Do not crawl arbitrary HTTPS links across documentation and DNS lists.
    """
    for branch in BRANCHES:
        source_file = (
            f"https://raw.githubusercontent.com/{REPO}/{branch}/edge/all-in-one.js"
        )
        try:
            content = get_bytes(source_file, MAX_FILE_BYTES).decode(
                "utf-8-sig", errors="ignore"
            )
            match = re.search(
                r"DEFAULT_SUBSCRIPTION_URLS\s*=\s*\[(.*?)\];",
                content,
                flags=re.S,
            )
            if not match:
                raise RuntimeError("DEFAULT_SUBSCRIPTION_URLS list not found")
            urls = []
            for value in re.findall(r"['\"](https://[^'\"]+)['\"]", match.group(1)):
                value = value.strip()
                parsed = urlsplit(value)
                if parsed.hostname == "raw.githubusercontent.com" and safe_url(value):
                    urls.append(value)
            if not urls:
                raise RuntimeError("No approved raw GitHub subscription URLs found")
            print(f"Loaded {len(urls)} subscription URLs from edge/all-in-one.js")
            return set(urls)
        except Exception as exc:
            print(f"Source-list lookup {branch} failed: {exc}", file=sys.stderr)
    raise RuntimeError("Could not load subscription URLs from NiREvil/vless")


def extract_lines(text: str):
    found = []
    for line in text.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";", "//")):
            continue
        match = CONFIG_RE.match(line)
        if match:
            item = match.group(0).rstrip("),;]")
            if item not in found:
                found.append(item)
    if not found and SCHEME_RE.search(text):
        for match in CONFIG_RE.finditer(text):
            item = match.group(0).strip().rstrip("),;]")
            if item and item not in found:
                found.append(item)
    return found


def valid_sni(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    return bool(re.fullmatch(
        r"(?i)(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        value.rstrip(".")))


def parse_config(link: str):
    try:
        u = urlsplit(link.strip())
        proto = u.scheme.lower()
        if proto not in ("vless", "trojan") or not u.hostname or not u.username:
            return None
        port = u.port or 443
        if not 1 <= port <= 65535:
            return None
        q = parse_qs(u.query, keep_blank_values=True)
        get = lambda key, default="": (q.get(key) or [default])[0]
        if get("security").lower() != "tls":
            return None
        transport = get("type", "tcp").lower()
        if transport not in ("ws", "tcp", "raw", "grpc"):
            return None
        host = u.hostname.lower()
        sni = (get("sni") or get("servername") or get("host") or
               (host if not re.fullmatch(r"\d+(?:\.\d+){3}", host) else ""))
        if not valid_sni(sni):
            return None
        if proto == "vless" and not re.fullmatch(
            r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            u.username
        ):
            return None
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return None
        except ValueError:
            if not re.fullmatch(
                r"(?i)(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                host
            ):
                return None
        return {"link": link.strip(), "host": host, "port": port,
                "proto": proto, "sni": sni, "transport": transport}
    except (ValueError, UnicodeError):
        return None


def resolve_ipv4(host: str):
    try:
        ip = ipaddress.ip_address(host)
        return [host] if ip.version == 4 and ip.is_global else []
    except ValueError:
        pass
    try:
        values = sorted({x[4][0] for x in socket.getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
            if is_public_ip(x[4][0])})
        return values[:3]
    except OSError:
        return []


def replace_host(link: str, new_host: str) -> str:
    u = urlsplit(link)
    userinfo = u.netloc.rsplit("@", 1)[0] + "@"
    netloc = userinfo + (f"[{new_host}]" if ":" in new_host else new_host)
    if u.port:
        netloc += f":{u.port}"
    return urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment))


def canonical(link: str):
    u = urlsplit(link)
    q = parse_qs(u.query, keep_blank_values=True)
    query = tuple(sorted((k.lower(), tuple(v)) for k, v in q.items()))
    return (u.scheme.lower(), u.username, u.hostname.lower() if u.hostname else "",
            u.port or 443, query, u.fragment)


def make_variants(item):
    original = item["link"]
    links = [original]
    ips = resolve_ipv4(item["host"])
    for ip in ips:
        if ip != item["host"]:
            links.append(replace_host(original, ip))
    return list(dict.fromkeys(links)), ips


def fetch_source(url):
    try:
        return url, extract_lines(decode_text(get_bytes(url, MAX_SOURCE_BYTES)))
    except Exception as exc:
        print(f"Source failed: {url} ({exc})", file=sys.stderr)
        return url, []


def quality(item, has_ip):
    return (4 if item["sni"] else 0) + \
           (2 if item["transport"] in ("ws", "grpc") else 1) + \
           (2 if has_ip else 0) + (1 if item["host"] != item["sni"] else 0)


def select_diverse(items, limit):
    tiers = {}
    for entry in items:
        tiers.setdefault(entry[0], []).append(entry)
    selected = []
    for score in sorted(tiers, reverse=True):
        tier = tiers[score]
        RNG.shuffle(tier)
        selected.extend(tier)
        if len(selected) >= limit:
            break
    return selected[:limit]


def number_configs(links):
    """Replace display names (URI fragments) with simple sequential numbers."""
    numbered = []
    for index, link in enumerate(dict.fromkeys(links), start=1):
        u = urlsplit(link)
        numbered.append(urlunsplit((u.scheme, u.netloc, u.path, u.query, str(index))))
    return numbered


def write_if_any(path, links, minimum=1):
    unique = list(dict.fromkeys(links))
    if len(unique) < minimum:
        print(f"{path}: only {len(unique)} candidate(s); keeping previous file.")
        return False
    numbered = number_configs(unique)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(numbered) + ("\n" if numbered else ""))
    print(f"{path}: saved {len(numbered)} links")
    return True


def main():
    urls = sorted(discover_urls())
    print(f"Discovered {len(urls)} URLs from {REPO}")
    all_raw, good_sources = set(), []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(fetch_source, url) for url in urls]
        for future in as_completed(futures):
            url, links = future.result()
            if links:
                good_sources.append(url)
                all_raw.update(links)

    parsed = {}
    for link in all_raw:
        item = parse_config(link)
        if item:
            parsed.setdefault(canonical(link), item)
    print(f"Found {len(parsed)} unique TLS VLESS/Trojan candidates")

    full_entries, sni_entries = [], []
    for item in parsed.values():
        variants, ips = make_variants(item)
        score = quality(item, bool(ips))
        for link in variants:
            full_entries.append((score, link))
        for ip in ips:
            sni_entries.append((score, replace_host(item["link"], ip)))

    full_selected = select_diverse(full_entries, MAX_PER_FILE)
    sni_selected = select_diverse(sni_entries, MAX_PER_FILE)
    full_links = list(dict.fromkeys(x[1] for x in full_selected))
    sni_links = list(dict.fromkeys(x[1] for x in sni_selected))

    combined_unique = {}
    for score, link in full_selected + sni_selected:
        combined_unique.setdefault(link, score)
    combined = select_diverse(
        [(score, link) for link, score in combined_unique.items()], MAX_PER_FILE)
    all_links = list(dict.fromkeys(x[1] for x in combined))

    write_if_any("all.txt", all_links, MIN_ALL)
    write_if_any("sni-only.txt", sni_links, 1)
    write_if_any("full-proxy.txt", full_links, 1)
    with open("sources.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sorted(good_sources)) + ("\n" if good_sources else ""))
    print(f"Done: all={len(all_links)}, sni-only={len(sni_links)}, full-proxy={len(full_links)}")
    return 0 if all_links or sni_links or full_links else 2


if __name__ == "__main__":
    raise SystemExit(main())
