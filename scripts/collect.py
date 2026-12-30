#!/usr/bin/env python3
"""Collect TLS VLESS/Trojan links from GitHub repositories linked by NiREvil/vless."""
from __future__ import annotations
import base64, ipaddress, os, random, re, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
import requests

ROOT_REPO = "NiREvil/vless"
INDEX_PATH = "sub/ProxyIP.md"
API = "https://api.github.com"
MAX_FILE_BYTES = 100 * 1024 * 1024
TIMEOUT = (10, 25)
WORKERS = 12
RNG = random.SystemRandom()
GITHUB_REPO_RE = re.compile(
    r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
CONFIG_RE = re.compile(r"""(?i)(?:vless|trojan)://[^\s<>"']+""")
DOMAIN_RE = re.compile(
    r"(?i)(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$"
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
    if len(data) > limit or b"\x00" in data[:4096]:
        return ""
    content = data.decode("utf-8-sig", errors="ignore")
    compact = re.sub(r"\s+", "", content)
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


def random_cloudflare_ipv4(networks: list[ipaddress.IPv4Network]) -> str:
    """Choose an address uniformly from Cloudflare's published IPv4 ranges."""
    counts = [max(1, net.num_addresses - (2 if net.num_addresses > 2 else 0)) for net in networks]
    offset = RNG.randrange(sum(counts))
    for net, count in zip(networks, counts):
        if offset < count:
            first = int(net.network_address) + (1 if net.num_addresses > 2 else 0)
            return str(ipaddress.IPv4Address(first + offset))
        offset -= count
    raise RuntimeError("Could not select a Cloudflare IPv4 address")


def replace_server_with_cloudflare_ipv4(link: str, networks: list[ipaddress.IPv4Network]) -> str:
    parsed = urlsplit(link)
    userinfo, separator, _old_host = parsed.netloc.rpartition("@")
    prefix = userinfo + separator if separator else ""
    port = parsed.port
    host = random_cloudflare_ipv4(networks)
    netloc = prefix + host + (":" + str(port) if port is not None else "")
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))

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
                    if re.search(r"proxy[\s_-]?ip", content, re.IGNORECASE):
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

def main() -> int:
    index_url = "https://raw.githubusercontent.com/" + ROOT_REPO + "/main/" + INDEX_PATH
    try:
        index = text_response(index_url, 2 * 1024 * 1024)
    except Exception as exc:
        print("Cannot read NiREvil ProxyIP index: " + str(exc), file=sys.stderr)
        return 2
    # Crawl the complete ProxyIP.md section and every Markdown page in the
    # NiREvil/vless repository. This includes linked daily lists, country
    # indexes, tool pages, and GitHub repositories referenced anywhere in them.
    repositories = set(github_repositories(index))
    try:
        root_branches = list_branches(ROOT_REPO)
        markdown_jobs = []
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for branch in root_branches:
                for entry in tree_entries(ROOT_REPO, branch):
                    path = entry.get("path", "")
                    size = entry.get("size", 0) or 0
                    if path.lower().endswith((".md", ".markdown")) and 0 < size <= MAX_FILE_BYTES:
                        markdown_jobs.append(pool.submit(
                            text_response, branch_file_url(ROOT_REPO, branch, path)
                        ))
            for future in as_completed(markdown_jobs):
                try:
                    repositories.update(github_repositories(future.result()))
                except Exception:
                    continue
    except Exception as exc:
        print("Linked-page discovery warning: " + str(exc), file=sys.stderr)
    repositories = sorted(repositories, key=str.casefold)
    print("GitHub repositories linked throughout NiREvil/vless ProxyIP section: " + str(len(repositories)), flush=True)
    all_links, all_sources = set(), set()
    for repo in repositories:
        links, sources = collect_repo(repo)
        all_links.update(links)
        all_sources.update(sources)
    ordered = sorted(all_links, key=str.casefold)
    if not ordered:
        print("No eligible TLS VLESS/Trojan links found; existing all.txt is preserved.")
        return 2
    try:
        cloudflare_networks = fetch_cloudflare_ipv4_networks()
    except Exception as exc:
        print("Cannot fetch official Cloudflare IPv4 ranges; existing all.txt is preserved: " + str(exc), file=sys.stderr)
        return 2
    # SNI and port are intentionally left for SNI-GUI to set. Each unique
    # configuration receives an independently selected Cloudflare IPv4;
    # every other URI component, including credentials and query parameters,
    # is retained exactly.
    ordered = [
        replace_server_with_cloudflare_ipv4(link, cloudflare_networks)
        for link in ordered
    ]
    with open("all.txt.tmp", "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(ordered) + "\n")
    os.replace("all.txt.tmp", "all.txt")
    with open("sources.txt.tmp", "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(sorted(all_sources)) + ("\n" if all_sources else ""))
    os.replace("sources.txt.tmp", "sources.txt")
    print("Completed: " + str(len(ordered)) + " unique TLS VLESS/Trojan links", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
