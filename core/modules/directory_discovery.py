"""Bounded, concurrent, soft-404-aware web path enumeration for directory discovery."""

import concurrent.futures
import hashlib
import re
import secrets
import threading
from urllib.parse import urljoin

from core.wordlist_manager import get_directory_wordlist


INTERESTING_STATUSES = {200, 204, 301, 302, 307, 308, 401, 403}


def _baseline_signature(session, base_url, timeout):
    """Establish a soft-404 baseline using a random non-existent path."""
    canary_path = f"_webguard_soft404_{secrets.token_hex(6)}.html"
    url = urljoin(base_url.rstrip("/") + "/", canary_path)
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
        body = resp.content[:65536] if getattr(resp, "content", None) else b""
        status = int(resp.status_code)
        resp.close()
        if status == 200:
            text = body.decode("utf-8", errors="ignore")
            title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
            return {
                "enabled": True,
                "status": status,
                "length": len(body),
                "hash": hashlib.sha256(body).hexdigest(),
                "title": " ".join(title_match.group(1).split()).lower() if title_match else "",
            }
    except Exception:
        pass
    return {"enabled": False}


def _is_soft_404(baseline, status, body):
    if not baseline.get("enabled") or status != 200:
        return False
    body_hash = hashlib.sha256(body).hexdigest()
    if body_hash == baseline.get("hash"):
        return True
    base_len = baseline.get("length", 0)
    if base_len > 0 and abs(len(body) - base_len) <= max(64, int(base_len * 0.03)):
        return True
    base_title = baseline.get("title")
    if base_title:
        text = body.decode("utf-8", errors="ignore")
        title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if title_match and " ".join(title_match.group(1).split()).lower() == base_title:
            return True
    return False


def discover_directories(session, base_url, timeout=5, profile="standard", wordlist_id="auto", custom_entries=None, progress_callback=None, max_workers=6):
    """Return same-host paths with potentially useful HTTP responses, without labeling them as vulnerabilities."""
    paths = get_directory_wordlist(profile=profile, list_id=wordlist_id, custom_entries=custom_entries)
    results = []
    soft_404_filtered = 0
    custom_keys = {entry.strip().lstrip("/") for entry in (custom_entries or []) if isinstance(entry, str) and entry.strip()}
    custom_used = len(custom_keys.intersection(paths))
    custom_checked = 0
    paths_checked = 0
    lock = threading.Lock()
    max_workers = max(1, min(int(max_workers), 8))

    baseline = _baseline_signature(session, base_url, timeout)

    def probe_path(path):
        nonlocal paths_checked, custom_checked, soft_404_filtered
        if getattr(session, "rate_limited", False) or getattr(session, "outbound_count", 0) >= getattr(session, "request_limit", len(paths)):
            return None
        url = urljoin(base_url.rstrip("/") + "/", path)
        is_custom = path in custom_keys
        try:
            with lock:
                paths_checked += 1
                checked_now = paths_checked
                if is_custom:
                    custom_checked += 1
            response = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
        except Exception:
            if progress_callback:
                progress_callback({"kind": "directory_progress", "checked": paths_checked, "total": len(paths), "path": path, "status_code": None, "custom": is_custom})
            return None

        status = int(response.status_code)
        body = response.content[:65536] if status == 200 and getattr(response, "content", None) else b""
        if status in INTERESTING_STATUSES and _is_soft_404(baseline, status, body):
            with lock:
                soft_404_filtered += 1
            response.close()
            if progress_callback:
                progress_callback({"kind": "directory_progress", "checked": checked_now, "total": len(paths), "path": path, "status_code": status, "custom": is_custom})
            return None

        item = None
        if status in INTERESTING_STATUSES:
            item = {
                "path": path,
                "url": url,
                "status_code": status,
                "classification": (
                    "Available" if status in (200, 204) else
                    "Redirect" if status in (301, 302, 307, 308) else
                    "Authentication or access restricted"
                ),
                "content_type": response.headers.get("Content-Type", "")[:100],
                "content_length": response.headers.get("Content-Length", "")[:40] or (str(len(body)) if body else ""),
                "location": response.headers.get("Location", "")[:300],
                "custom": is_custom,
            }
            if progress_callback:
                progress_callback({"kind": "directory_result", "item": item})
        response.close()
        if progress_callback:
            progress_callback({"kind": "directory_progress", "checked": checked_now, "total": len(paths), "path": path, "status_code": status, "custom": is_custom})
        return item

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(probe_path, path) for path in paths]
        for fut in concurrent.futures.as_completed(futures):
            item = fut.result()
            if item is not None:
                results.append(item)

    results.sort(key=lambda r: (r["status_code"], r["path"]))
    return {
        "base_url": base_url,
        "profile": profile,
        "wordlist_id": wordlist_id,
        "custom_entries_provided": len(custom_entries or []),
        "custom_entries_used": custom_used,
        "custom_entries_checked": custom_checked,
        "soft_404_detected": baseline.get("enabled", False),
        "soft_404_filtered": soft_404_filtered,
        "paths_included": len(paths),
        "paths_checked": paths_checked,
        "responses_found": len(results),
        "request_count": getattr(session, "outbound_count", 0),
        "request_limit": getattr(session, "request_limit", len(paths)),
        "rate_limited": bool(getattr(session, "rate_limited", False)),
        "results": results,
    }
