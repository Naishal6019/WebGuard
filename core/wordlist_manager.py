# WebGuard Modular Wordlist Manager & GitHub SecLists Synchronizer
import os
import requests
import re
import tempfile

WORDLISTS_BASE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wordlists")

# Reputable open-source SecLists and Assetnote raw GitHub sources
GITHUB_WORDLIST_SOURCES = {
    "fuzzdb_jsp_login": {
        "url": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/discovery/predictable-filepaths/login-file-locations/jsp.txt",
        "relative_path": os.path.join("discovery", "fuzzdb_jsp_login.txt"),
        "description": "FuzzDB Java login paths"
    },
    "onelistforall_micro": {
        "url": "https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallmicro.txt",
        "relative_path": os.path.join("discovery", "onelistforall_micro.txt"),
        "description": "OneListForAll curated web paths"
    },
    "bitquark_subdomains": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/bitquark-subdomains-top100000.txt",
        "relative_path": os.path.join("subdomains", "bitquark_top100000.txt"),
        "description": "Bitquark subdomain prefixes from SecLists"
    },
    "subdomains_seclists_top5000": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt",
        "relative_path": os.path.join("subdomains", "seclists_top5000.txt"),
        "description": "Top 5,000 subdomains mined from Alexa/Cisco Umbrella (SecLists)"
    },
    "web_common_seclists": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
        "relative_path": os.path.join("discovery", "seclists_common.txt"),
        "description": "Common web content, backups, and administrative routes (SecLists)"
    },
    "api_endpoints": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt",
        "relative_path": os.path.join("discovery", "api_endpoints.txt"),
        "description": "REST and GraphQL API route paths (SecLists)"
    },
    "web_raft_small": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-words.txt",
        "relative_path": os.path.join("discovery", "seclists_raft_small_words.txt"),
        "description": "SecLists RAFT small web path and file names",
        "kind": "discovery",
        "label": "SecLists · RAFT small web paths"
    },
    "web_quickhits": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/quickhits.txt",
        "relative_path": os.path.join("discovery", "seclists_quickhits.txt"),
        "description": "SecLists high-value web paths and files",
        "kind": "discovery",
        "label": "SecLists · Quick hits"
    },
    "dns_deepmagic_top500": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/deepmagic.com-prefixes-top500.txt",
        "relative_path": os.path.join("subdomains", "seclists_deepmagic_top500.txt"),
        "description": "SecLists Deepmagic top 500 DNS prefixes",
        "kind": "subdomains",
        "label": "SecLists · Deepmagic DNS top 500"
    }
}

WORDLIST_CHOICES = {
    "web_common_seclists": {"kind": "discovery", "label": "SecLists · Common web content", "description": "Common paths and files"},
    "web_raft_small": {"kind": "discovery", "label": "SecLists · RAFT small web paths", "description": "Curated web paths and filenames"},
    "web_quickhits": {"kind": "discovery", "label": "SecLists · Quick hits", "description": "High-value paths and files"},
    "api_endpoints": {"kind": "discovery", "label": "SecLists · API endpoints", "description": "REST/API route discovery"},
    "subdomains_seclists_top5000": {"kind": "subdomains", "label": "SecLists · DNS top 5,000", "description": "Common subdomain prefixes"},
    "bitquark_subdomains": {"kind": "subdomains", "label": "SecLists · Bitquark top 100,000", "description": "Large DNS prefix list, still bounded by profile"},
    "dns_deepmagic_top500": {"kind": "subdomains", "label": "SecLists · Deepmagic DNS top 500", "description": "Compact DNS prefix list"}
}

# High-yield offline fallback defaults (available immediately without internet)
DEFAULT_SUBDOMAINS = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "ns3", "ns4", "smtp", "pop", "imap",
    "secure", "vpn", "m", "mobile", "portal", "admin", "administrator", "support", "beta", "alpha", "cloud",
    "status", "git", "gitlab", "github", "jenkins", "jira", "confluence", "auth", "sso", "login", "signin",
    "id", "identity", "oauth", "cpanel", "whm", "autodiscover", "crm", "erp", "pay", "payment", "payments",
    "billing", "invoice", "shop", "store", "cart", "checkout", "dev", "dev1", "dev2", "devel", "developer",
    "api", "api-dev", "api-stage", "api-test", "api1", "api2", "app", "app1", "app2", "test", "test1", "test2",
    "demo", "preview", "sandbox", "uat", "qa", "qa1", "qa2", "prod", "production", "stage", "staging",
    "v1", "v2", "v3", "ws", "websocket", "graphql", "swagger", "openapi", "docs", "doc", "help", "kb", "wiki",
    "corp", "corporate", "internal", "intra", "intranet", "staff", "employee", "hr", "gateway", "edge", "proxy",
    "cdn", "static", "assets", "media", "images", "img", "files", "storage", "bucket", "s3", "blob", "data",
    "upload", "uploads", "download", "downloads", "db", "database", "sql", "mysql", "postgres", "redis", "mongo",
    "elastic", "kibana", "grafana", "prometheus", "monitor", "dashboard", "metrics", "logs", "ci", "cd", "build",
    "nexus", "artifactory", "sonar", "chat", "slack", "teams", "meet", "zoom", "temp", "tmp", "backup", "bak"
]

DEFAULT_DIRECTORIES = [
    "uploads/", "files/", "images/", "storage/", "assets/", "media/", "data/", "public/",
    "download/", "downloads/", "docs/", "backup/", "backups/", "archive/", "archives/",
    "export/", "tmp/", "temp/", "logs/", "admin/", "administrator/", "manage/", "dashboard/",
    "console/", "cpanel/", "phpmyadmin/", "pma/", "private/", "internal/", "api/", "api/v1/",
    "swagger/", "graphql/", "actuator/", "actuator/health", "actuator/env", "status"
]

def ensure_wordlist_dirs():
    """Creates local wordlist directory hierarchy if absent."""
    for sub in ["subdomains", "discovery", "technologies", "parameters", "custom/subdomains", "custom/discovery"]:
        os.makedirs(os.path.join(WORDLISTS_BASE_DIR, sub), exist_ok=True)

def load_wordlist_file(relative_path, fallback_list=None, max_entries=1000):
    """
    Loads entries from a local wordlist file.
    If the file does not exist, returns the fallback list and creates the baseline file.
    """
    ensure_wordlist_dirs()
    full_path = os.path.join(WORDLISTS_BASE_DIR, relative_path)

    if os.path.isfile(full_path):
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                entries = []
                for line in f:
                    clean = line.strip()
                    if clean and not clean.startswith("#"):
                        entries.append(clean)
                    if len(entries) >= max_entries:
                        break
                if entries:
                    return entries
        except Exception:
            pass

    # Write fallback baseline to file if absent
    if fallback_list:
        try:
            with open(full_path, "w", encoding="utf-8") as f:
                f.write("\n".join(fallback_list))
        except Exception:
            pass
        return fallback_list[:max_entries]

    return []

def parse_custom_wordlist_id(list_id):
    """Parse 'custom:<kind>:<filename>' safely, rejecting any path traversal."""
    if not isinstance(list_id, str) or not list_id.startswith("custom:"):
        return None
    parts = list_id.split(":", 2)
    if len(parts) != 3:
        return None
    _, kind, filename = parts
    if kind not in ("discovery", "subdomains"):
        return None
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}\.txt", filename) or filename.startswith("."):
        return None
    return kind, filename


def list_custom_wordlists(kind=None):
    """List uploaded custom .txt wordlists with entry counts and selectable IDs."""
    ensure_wordlist_dirs()
    kinds = [kind] if kind in ("discovery", "subdomains") else ["discovery", "subdomains"]
    items = []
    for k in kinds:
        custom_dir = os.path.join(WORDLISTS_BASE_DIR, "custom", k)
        for name in sorted(os.listdir(custom_dir)):
            if not name.lower().endswith(".txt") or not re.fullmatch(r"[A-Za-z0-9._-]{1,120}\.txt", name):
                continue
            full_path = os.path.join(custom_dir, name)
            if not os.path.isfile(full_path):
                continue
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    entries = sum(1 for line in f if line.strip() and not line.lstrip().startswith("#"))
            except OSError:
                entries = 0
            items.append({
                "id": f"custom:{k}:{name}",
                "kind": k,
                "filename": name,
                "label": f"Custom · {name} ({entries} entries)",
                "description": f"Uploaded custom {k} wordlist",
                "entries": entries,
                "installed": True,
                "custom": True,
            })
    return items


def delete_custom_wordlist(kind, filename):
    """Delete a previously uploaded custom wordlist safely."""
    parsed = parse_custom_wordlist_id(f"custom:{kind}:{filename}")
    if not parsed:
        return False
    safe_kind, safe_name = parsed
    full_path = os.path.join(WORDLISTS_BASE_DIR, "custom", safe_kind, safe_name)
    if not os.path.isfile(full_path):
        return False
    os.remove(full_path)
    return True


def is_valid_wordlist_id(list_id, kind):
    """Validate 'auto', a built-in SecLists ID, or an uploaded 'custom:<kind>:<file>' ID."""
    if not isinstance(list_id, str):
        return False
    if list_id == "auto":
        return True
    if list_id in WORDLIST_CHOICES and WORDLIST_CHOICES[list_id]["kind"] == kind:
        return True
    parsed = parse_custom_wordlist_id(list_id)
    return bool(parsed and parsed[0] == kind)


def get_subdomain_wordlist(profile="standard", list_id="auto", custom_entries=None):
    """
    Retrieves subdomain prefixes according to scan profile:
    - 'quick': Top 50 prefixes
    - 'standard': Top 250 prefixes
    - 'extended': Up to 1,500 prefixes from SecLists or uploaded custom wordlist
    """
    cap = 50 if profile == "quick" else (1500 if profile == "extended" else 250)
    custom_ref = parse_custom_wordlist_id(list_id)
    if custom_ref and custom_ref[0] == "subdomains":
        custom_path = os.path.join("custom", "subdomains", custom_ref[1])
        return _merge_lists([custom_path], 'subdomains', [], cap, extra_entries=custom_entries, include_all_custom=False)
    if list_id in WORDLIST_CHOICES and WORDLIST_CHOICES[list_id]["kind"] == "subdomains":
        source = GITHUB_WORDLIST_SOURCES[list_id]["relative_path"] if list_id in GITHUB_WORDLIST_SOURCES else os.path.join("subdomains", "seclists_top5000.txt")
        paths = [source]
        fallback = []
    else:
        paths = [os.path.join('subdomains', 'subdomains_curated.txt'), os.path.join('subdomains', 'seclists_top5000.txt'), os.path.join('subdomains', 'bitquark_top100000.txt')]
        fallback = DEFAULT_SUBDOMAINS
    return _merge_lists(paths, 'subdomains', fallback, cap, extra_entries=custom_entries)

def get_directory_wordlist(profile="standard", list_id="auto", custom_entries=None):
    """
    Retrieves web directory paths according to scan profile.
    """
    cap = 30 if profile == "quick" else (500 if profile in ("extended", "deep") else 100)
    custom_ref = parse_custom_wordlist_id(list_id)
    if custom_ref and custom_ref[0] == "discovery":
        custom_path = os.path.join("custom", "discovery", custom_ref[1])
        return _merge_lists([custom_path], 'discovery', [], cap, extra_entries=custom_entries, include_all_custom=False)
    if list_id in WORDLIST_CHOICES and WORDLIST_CHOICES[list_id]["kind"] == "discovery":
        source = GITHUB_WORDLIST_SOURCES[list_id]["relative_path"]
        paths = [source]
        fallback = []
    else:
        paths = [os.path.join('discovery', 'directories_curated.txt'), os.path.join('discovery', 'seclists_common.txt'), os.path.join('discovery', 'onelistforall_micro.txt'), os.path.join('discovery', 'fuzzdb_jsp_login.txt'), os.path.join('discovery', 'api_endpoints.txt')]
        fallback = DEFAULT_DIRECTORIES
    return _merge_lists(paths, 'discovery', fallback, cap, extra_entries=custom_entries)


def get_wordlist_catalog():
    """Return purpose-specific choices plus uploaded custom wordlists."""
    result = []
    for list_id, choice in WORDLIST_CHOICES.items():
        source = GITHUB_WORDLIST_SOURCES.get(list_id)
        installed = bool(source and os.path.isfile(os.path.join(WORDLISTS_BASE_DIR, source["relative_path"])))
        result.append({"id": list_id, **choice, "installed": installed})
    result.extend(list_custom_wordlists())
    return result


def wordlist_is_installed(list_id):
    custom_ref = parse_custom_wordlist_id(list_id)
    if custom_ref:
        return os.path.isfile(os.path.join(WORDLISTS_BASE_DIR, "custom", custom_ref[0], custom_ref[1]))
    source = GITHUB_WORDLIST_SOURCES.get(list_id)
    return bool(source and os.path.isfile(os.path.join(WORDLISTS_BASE_DIR, source["relative_path"])))


def parse_custom_entries(text, kind, max_chars=250_000, max_lines=5000):
    """Bound pasted entries before they reach the scanner; line validation occurs in _merge_lists."""
    if not text:
        return []
    if not isinstance(text, str) or len(text) > max_chars:
        raise ValueError("Custom wordlist text must be under 250 KB.")
    return [line.strip() for line in text.splitlines()[:max_lines] if line.strip() and not line.lstrip().startswith("#")]


def _merge_lists(paths, kind, fallback, cap, extra_entries=None, include_all_custom=True):
    """Round-robin sources so one large list cannot crowd out the others."""
    ensure_wordlist_dirs()
    paths = list(paths)
    if include_all_custom:
        custom_dir = os.path.join(WORDLISTS_BASE_DIR, 'custom', kind)
        paths += [os.path.join('custom', kind, name) for name in sorted(os.listdir(custom_dir)) if name.lower().endswith('.txt')]
    sources = [iter(load_wordlist_file(path, max_entries=cap)) for path in paths]
    sources.insert(0, iter(fallback))
    result, seen = [], set()

    def append_valid(raw_entry):
        entry = raw_entry.strip()
        if kind != 'subdomains':
            entry = entry.lstrip('/')
        if kind == 'subdomains':
            valid = len(entry) <= 253 and all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', part) for part in entry.split('.'))
        else:
            valid = len(entry) <= 300 and not entry.startswith(('/', '#')) and not any(c in entry for c in ('://', '?', '#', '\\', '\r', '\n')) and all(part not in ('.', '..') for part in entry.split('/'))
        key = entry.lower() if kind == 'subdomains' else entry
        if valid and key not in seen and len(result) < cap:
            seen.add(key)
            result.append(entry)
            return True
        return False

    # Pasted per-scan entries are honored first so the chosen custom set is not
    # crowded out by the bundled fallback list.
    for entry in extra_entries or []:
        append_valid(entry)
        if len(result) >= cap:
            return result

    while sources and len(result) < cap:
        remaining = []
        for source in sources:
            for entry in source:
                if append_valid(entry):
                    break
            else:
                continue
            remaining.append(source)
            if len(result) >= cap:
                break
        sources = remaining
    return result

def sync_github_wordlists(timeout=10, list_ids=None):
    """
    Fetches official SecLists wordlists directly from GitHub raw mirrors and saves them locally.
    Returns: dict with sync summary status for each list.
    """
    ensure_wordlist_dirs()
    results = {}

    selected = list(GITHUB_WORDLIST_SOURCES) if list_ids is None else [key for key in list_ids if key in GITHUB_WORDLIST_SOURCES]
    for key in selected:
        info = GITHUB_WORDLIST_SOURCES[key]
        dest_path = os.path.join(WORDLISTS_BASE_DIR, info["relative_path"])
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        try:
            with requests.get(info["url"], timeout=timeout, headers={"User-Agent": "WebGuard-Wordlist-Sync/2.0"}, stream=True) as resp:
                resp.raise_for_status()
                chunks, size = [], 0
                for chunk in resp.iter_content(65536):
                    size += len(chunk)
                    if size > 5 * 1024 * 1024:
                        raise ValueError('Wordlist exceeds 5 MB limit')
                    chunks.append(chunk)
                content = b''.join(chunks).decode('utf-8-sig')
            if len(content) > 100 and '\x00' not in content:
                with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=os.path.dirname(dest_path), delete=False) as f:
                    temp_path = f.name
                    f.write(content)
                os.replace(temp_path, dest_path)
                results[key] = {
                    "status": "synced",
                    "path": info["relative_path"],
                    "entries": len(content.splitlines()),
                    "description": info["description"]
                }
            else:
                results[key] = {"status": "failed", "http_status": resp.status_code}
        except Exception as exc:
            results[key] = {"status": "failed", "error": str(exc)[:80]}

    return results

