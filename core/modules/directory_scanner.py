import concurrent.futures
import threading
from urllib.parse import urljoin
from core.modules.directory_discovery import _baseline_signature, _is_soft_404
from core.wordlist_manager import get_directory_wordlist

COMMON_DIRECTORIES = [
    # Uploads & Storage
    "uploads/", "files/", "images/", "storage/", "assets/", "media/",
    "data/", "public/", "download/", "downloads/", "docs/",
    # Backups & Archives
    "backup/", "backups/", "archive/", "archives/", "export/", "tmp/", "temp/", "logs/",
    # Administrative & Management
    "admin/", "administrator/", "manage/", "dashboard/", "console/", "cpanel/",
    "phpmyadmin/", "pma/", "private/", "internal/"
]

ADMIN_PATH_KEYWORDS = ("admin", "administrator", "manage", "phpmyadmin", "pma", "cpanel", "console", "dashboard")

DIRECTORY_INDEX_SIGNATURES = [
    "index of /",
    "<title>index of",
    "directory listing for",
    "parent directory</a>",
    "last modified</a>",
    ">last modified<",
    ">description<"
]


def scan_directories(session, base_url, timeout=5, profile="standard", wordlist_id="auto", custom_entries=None, progress_callback=None, usage_out=None, max_workers=6):
    """
    Checks common and SecLists web directory paths concurrently with soft-404 baselining
    for enabled directory listing or open administrative portals.
    Returns: (findings_list, exposed_dirs_list)
    """
    findings = []
    exposed_dirs = []
    targets = get_directory_wordlist(profile=profile, list_id=wordlist_id, custom_entries=custom_entries)
    custom_keys = {entry.strip().lstrip("/") for entry in (custom_entries or []) if isinstance(entry, str) and entry.strip()}
    custom_used = len(custom_keys.intersection(targets))
    custom_checked = 0
    paths_checked = 0
    lock = threading.Lock()
    max_workers = max(1, min(int(max_workers), 8))

    if usage_out is not None:
        usage_out.update({
            "wordlist_id": wordlist_id,
            "paths_checked": 0,
            "paths_included": len(targets),
            "custom_entries_provided": len(custom_entries or []),
            "custom_entries_used": custom_used,
            "custom_entries_checked": 0,
        })

    baseline = _baseline_signature(session, base_url, timeout)

    def probe(path):
        nonlocal paths_checked, custom_checked
        if getattr(session, "rate_limited", False) or getattr(session, "outbound_count", 0) >= getattr(session, "request_limit", len(targets)):
            return None, None
        url = urljoin(base_url.rstrip("/") + "/", path)
        is_custom = path in custom_keys
        try:
            with lock:
                paths_checked += 1
                checked_now = paths_checked
                if is_custom:
                    custom_checked += 1
                if usage_out is not None:
                    usage_out.update({"paths_checked": paths_checked, "custom_entries_checked": custom_checked})
            fetcher = session.cached_get if hasattr(session, "cached_get") else session.get
            resp = fetcher(url, timeout=timeout, allow_redirects=False, stream=True)
            status = int(resp.status_code)
            raw_chunk = resp.content[:100_000] if status == 200 and getattr(resp, "content", None) else b""
            resp.close()

            if status == 200 and _is_soft_404(baseline, status, raw_chunk):
                if progress_callback:
                    progress_callback({"kind": "directory_progress", "checked": checked_now, "total": len(targets), "path": path, "status_code": status, "custom": is_custom})
                return None, None

            if progress_callback:
                progress_callback({"kind": "directory_progress", "checked": checked_now, "total": len(targets), "path": path, "status_code": status, "custom": is_custom})
                if status in (200, 204, 301, 302, 307, 308, 401, 403):
                    progress_callback({
                        "kind": "directory_result",
                        "item": {
                            "path": path,
                            "url": url,
                            "status_code": status,
                            "classification": "Available" if status in (200, 204) else "Redirect" if status in (301, 302, 307, 308) else "Authentication or access restricted",
                            "content_type": resp.headers.get("Content-Type", "")[:100],
                            "content_length": resp.headers.get("Content-Length", "")[:40],
                            "location": resp.headers.get("Location", "")[:300],
                            "custom": is_custom,
                        },
                    })

            if status == 200:
                text = raw_chunk.decode("utf-8", errors="ignore").lower()
                if any(sig in text for sig in DIRECTORY_INDEX_SIGNATURES):
                    return (
                        {
                            "id": "SEC-DIR-LIST",
                            "title": f"Directory listing enabled: /{path}",
                            "severity": "Medium",
                            "category": "Broken Access Control",
                            "owasp": "A01:2021-Broken Access Control",
                            "cwe": "CWE-548",
                            "details": f"The directory '/{path}' is publicly viewable and displays an unauthenticated index of files, potentially exposing proprietary assets, customer uploads, or backups.",
                            "evidence": f"Path: {url} returned HTTP 200 with directory listing signature.",
                            "recommendation": "Disable directory browsing in your web server (e.g. 'Options -Indexes' in Apache or 'autoindex off' in Nginx).",
                        },
                        {"path": path, "url": url, "status_code": status, "type": "Directory Index Listing"},
                    )
                if path.strip("/").lower() in ADMIN_PATH_KEYWORDS:
                    return None, {"path": path, "url": url, "status_code": status, "type": "Admin Portal"}
            elif status in (401, 403) and path.strip("/").lower() in ADMIN_PATH_KEYWORDS:
                return None, {"path": path, "url": url, "status_code": status, "type": "Admin Portal"}
        except Exception:
            if progress_callback:
                progress_callback({"kind": "directory_progress", "checked": paths_checked, "total": len(targets), "path": path, "status_code": None, "custom": is_custom})
        return None, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        for finding, exposed in executor.map(probe, targets):
            if finding:
                findings.append(finding)
            if exposed:
                exposed_dirs.append(exposed)

    return findings, exposed_dirs
