"""Optional, exact-version CVE context for software exposed in response headers."""

import os
import threading
import time

import requests


NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD. A CPE match is a lead, not proof that a vulnerable code path is reachable."
_CACHE_TTL_SECONDS = 24 * 60 * 60
_cache = {}
_cache_lock = threading.Lock()
_request_lock = threading.Lock()
_last_request_at = 0.0


def _cvss(cve):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if rows:
            data = rows[0].get("cvssData") or {}
            return data.get("baseScore"), data.get("baseSeverity") or rows[0].get("baseSeverity"), data.get("vectorString")
    return None, None, None


def lookup_cves_for_products(products, timeout=8, api_key=None):
    """Query NVD for one exact observed CPE, with process-wide caching and rate control."""
    product = next((p for p in products or [] if p.get("cpe_name") and p.get("version")), None)
    if not product:
        return {"status": "no_version", "matches": [], "message": "No supported exact product version was exposed in response headers."}

    cpe_name = product["cpe_name"]
    now = time.monotonic()
    with _cache_lock:
        cached = _cache.get(cpe_name)
        if cached and now - cached[0] < _CACHE_TTL_SECONDS:
            return {"status": "cached" if cached[1] else "no_matches", "matches": cached[1], "message": "Cached exact-CPE lookup."}

    key = api_key or os.environ.get("NVD_API_KEY")
    min_interval = 0.7 if key else 6.2
    global _last_request_at
    with _request_lock:
        wait = min_interval - (time.monotonic() - _last_request_at)
        if wait > 0:
            return {"status": "cooldown", "matches": [], "message": f"NVD rate-control cooldown: retry in about {wait:.1f} seconds."}
        try:
            headers = {"User-Agent": "WebGuard-Recon/2.1 (NVD exact-CPE correlation)"}
            if key:
                headers["apiKey"] = key
            response = requests.get(
                NVD_CVE_API,
                params={"cpeName": cpe_name, "isVulnerable": "true", "resultsPerPage": 20},
                headers=headers,
                timeout=timeout,
            )
            _last_request_at = time.monotonic()
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as exc:
            return {"status": "unavailable", "matches": [], "message": f"NVD lookup unavailable: {str(exc)[:180]}"}
        except ValueError:
            return {"status": "unavailable", "matches": [], "message": "NVD returned invalid JSON."}

    matches = []
    for entry in payload.get("vulnerabilities", []):
        cve = entry.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id:
            continue
        description = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score, severity, vector = _cvss(cve)
        matches.append({
            "cve_id": cve_id,
            "product": product.get("name", "Observed product"),
            "version": product["version"],
            "cpe_name": cpe_name,
            "evidence": product.get("evidence", "Version was observed in a response header."),
            "description": description[:1200],
            "cvss_score": score,
            "severity": (severity or "Unknown").title(),
            "cvss_vector": vector,
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "cisa_kev": bool(cve.get("cisaExploitAdd")),
            "cisa_exploit_added": cve.get("cisaExploitAdd"),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "confidence": "exact CPE/version match; manual verification required",
        })
    matches.sort(key=lambda item: (item["cvss_score"] is not None, item["cvss_score"] or 0), reverse=True)
    matches = matches[:10]
    with _cache_lock:
        _cache[cpe_name] = (time.monotonic(), matches)
    return {"status": "matched" if matches else "no_matches", "matches": matches, "message": NVD_NOTICE}
