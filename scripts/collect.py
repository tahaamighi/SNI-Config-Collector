#!/usr/bin/env python3
"""Collect TLS VLESS/Trojan links from GitHub repositories linked by NiREvil/vless."""
from __future__ import annotations
import base64, ipaddress, json, os, re, shutil, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
import requests

ROOT_REPO = "NiREvil/vless"
INDEX_PATH = "sub/ProxyIP.md"
API = "https://api.github.com"
MAX_FILE_BYTES = 100 * 1024 * 1024
TIMEOUT = (10, 25)
WORKERS = 12
MAX_CONFIGS = 100
TEST_WORKERS = 8
TEST_URL = "https://www.cloudflare.com/cdn-cgi/trace"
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
        if parsed.scheme.lower() != "vless" or not parsed.hostname or not parsed.username:
            return None
        if parsed.port != 443 or not endpoint_valid(parsed.hostname.lower()):
            return None
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        query = {}
        for key, value in pairs:
            query.setdefault(key.lower(), []).append(value)
        if (query.get("security") or [""])[0].lower() != "tls":
            return None
        if (query.get("type") or [""])[0].lower() != "ws":
            return None
        if (query.get("fp") or [""])[0].lower() != "chrome":
            return None
        sni = (query.get("sni") or [""])[0].strip().lower().rstrip(".")
        host_header = (query.get("host") or [""])[0].strip().lower().rstrip(".")
        path = (query.get("path") or [""])[0]
        if not path or not sni or not host_header:
            return None
        if not (is_worker_domain(sni) or is_worker_domain(host_header)):
            return None
        return raw
    except (ValueError, UnicodeError):
        return None


def is_worker_domain(host: str) -> bool:
    """Accept native Cloudflare Workers hostnames in Host or SNI."""
    host = host.rstrip(".").lower()
    return host.endswith(".workers.dev") and host != "workers.dev" and bool(DOMAIN_RE.fullmatch(host))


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

def xray_config(raw: str, socks_port: int) -> dict:
    """Build a minimal Xray outbound from a validated VLESS/TLS/WS URI."""
    parsed = urlsplit(raw)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    host_header = query.get("host", "").strip()
    server_name = query.get("sni", "").strip() or host_header
    path = query.get("path", "").strip() or "/"
    if not path.startswith("/"):
        path = "/" + path
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False}
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": parsed.hostname,
                    "port": parsed.port or 443,
                    "users": [{"id": parsed.username, "encryption": "none"}]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {
                    "serverName": server_name,
                    "fingerprint": query.get("fp", "chrome"),
                    "alpn": ["http/1.1"]
                },
                "wsSettings": {
                    "path": path,
                    "headers": {"Host": host_header}
                }
            }
        }]
    }


def is_connectable(raw: str) -> bool:
    """Return true only if Xray can fetch the HTTPS test endpoint through this config."""
    xray = shutil.which("xray")
    if not xray:
        raise RuntimeError("Xray-core executable was not found on PATH")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            socks_port = sock.getsockname()[1]
        config = xray_config(raw, socks_port)
        with tempfile.TemporaryDirectory(prefix="sni-check-") as temp_dir:
            config_path = os.path.join(temp_dir, "config.json")
            with open(config_path, "w", encoding="utf-8") as file:
                json.dump(config, file)
            process = subprocess.Popen(
                [xray, "run", "-c", config_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            try:
                time.sleep(0.7)
                result = subprocess.run(
                    [
                        "curl", "--silent", "--show-error", "--fail",
                        "--connect-timeout", "5", "--max-time", "10",
                        "--proxy", "socks5h://127.0.0.1:" + str(socks_port),
                        "--write-out", "\n%{http_code}", TEST_URL
                    ],
                    capture_output=True, text=True, timeout=13
                )
                if result.returncode != 0:
                    return False
                lines = result.stdout.strip().splitlines()
                return bool(lines and lines[-1] == "200" and any(line.startswith("ip=") for line in lines[:-1]))
            finally:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def verify_candidates(candidates: list[str]) -> list[str]:
    """Test candidates in small parallel batches and stop after 100 successes."""
    if not shutil.which("xray"):
        raise RuntimeError("Xray-core executable was not found on PATH")
    verified = []
    with ThreadPoolExecutor(max_workers=TEST_WORKERS) as pool:
        for start in range(0, len(candidates), TEST_WORKERS):
            batch = candidates[start:start + TEST_WORKERS]
            results = list(pool.map(is_connectable, batch))
            for raw, ok in zip(batch, results):
                if ok:
                    verified.append(raw)
                    print("  Live configs: " + str(len(verified)) + "/" + str(MAX_CONFIGS), flush=True)
                    if len(verified) >= MAX_CONFIGS:
                        return verified
            print("  Connection tests: " + str(min(start + len(batch), len(candidates))) + "/" + str(len(candidates)), flush=True)
    return verified


def xray_source_urls(markdown: str) -> list[str]:
    """Return only HTTP(S) links inside NiREvil/vless README's XRAY section."""
    lines = markdown.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"^##\s+XRAY\s*$", line, re.IGNORECASE)), None)
    if start is None:
        raise RuntimeError("NiREvil README has no XRAY section")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^##\s+", lines[i])), len(lines))
    section = "\n".join(lines[start + 1:end])
    urls = set()
    for match in re.findall(r"https?://[^\s<>)]+", section, flags=re.IGNORECASE):
        url = match.rstrip(".,;:)]")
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

    # Structural matches are only candidates; publish only configs that pass a real HTTPS request through Xray.
    ordered = sorted(set(candidates), key=str.casefold)
    print("Structurally valid candidates: " + str(len(ordered)), flush=True)
    try:
        ordered = verify_candidates(ordered)
    except RuntimeError as exc:
        print("Connection test unavailable; existing all.txt is preserved: " + str(exc), file=sys.stderr)
        return 2
    if not ordered:
        print("No candidate passed the live HTTPS connection test; existing all.txt is preserved.")
        return 2
    print("Publishing " + str(len(ordered)) + " live-tested configs (maximum " + str(MAX_CONFIGS) + ").", flush=True)
    with open("all.txt.tmp", "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(ordered) + "\n")
    os.replace("all.txt.tmp", "all.txt")
    with open("sources.txt.tmp", "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(sorted(successful_sources, key=str.casefold)) + ("\n" if successful_sources else ""))
    os.replace("sources.txt.tmp", "sources.txt")
    print("Completed: " + str(len(ordered)) + " matching VLESS TLS WebSocket Worker links from " + str(len(successful_sources)) + " sources", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
