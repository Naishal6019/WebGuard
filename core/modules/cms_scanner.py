"""Read-only CMS reconnaissance module (WordPress / Joomla / Drupal subset)."""

import re
from urllib.parse import urljoin


def scan_cms(session, base_url, timeout=4):
    """
    Performs read-only GET probes for common CMS indicators and version files.
    Never performs brute-force, login attempts, or exploitation.
    Returns: (findings_list, cms_data_dict)
    """
    findings = []
    cms_data = {"detected_cms": [], "exposures": []}
    fetcher = session.cached_get if hasattr(session, "cached_get") else session.get

    probes = (
        ("WordPress", "wp-login.php", ("wp-submit", "user_login", "wordpress")),
        ("WordPress", "wp-json/", ("namespaces", "wp/v2")),
        ("WordPress", "readme.html", ("wordpress",)),
        ("Joomla", "administrator/", ("joomla", "com_login")),
        ("Joomla", "language/en-GB/en-GB.xml", ("<metafile", "joomla")),
        ("Drupal", "CHANGELOG.txt", ("drupal ",)),
        ("Drupal", "core/CHANGELOG.txt", ("drupal ",)),
        ("Drupal", "user/login", ("drupal", "form-user-login")),
    )

    seen_cms = set()
    for cms_name, path, markers in probes:
        if getattr(session, "rate_limited", False) or getattr(session, "outbound_count", 0) >= getattr(session, "request_limit", 1):
            break
        url = urljoin(base_url.rstrip("/") + "/", path)
        try:
            resp = fetcher(url, timeout=timeout, allow_redirects=False)
            if resp.status_code != 200:
                continue
            body = (getattr(resp, "text", "") or "")[:65536]
            lower = body.lower()
            if any(m.lower() in lower for m in markers):
                version = None
                if path.endswith("CHANGELOG.txt"):
                    vm = re.search(r"Drupal\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", body)
                    if vm:
                        version = vm.group(1)
                elif path.endswith("en-GB.xml"):
                    vm = re.search(r"<version>([^<]{1,20})</version>", body, re.IGNORECASE)
                    if vm:
                        version = vm.group(1).strip()

                if cms_name not in seen_cms:
                    seen_cms.add(cms_name)
                    cms_data["detected_cms"].append(cms_name)
                cms_data["exposures"].append({
                    "cms": cms_name,
                    "path": path,
                    "url": url,
                    "status_code": 200,
                    "version": version,
                })
                findings.append({
                    "id": f"RECON-CMS-{cms_name.upper()}-EXPOSED",
                    "title": f"{cms_name} endpoint observed: /{path}" + (f" (v{version})" if version else ""),
                    "severity": "Info" if path in ("wp-login.php", "administrator/", "user/login") else "Low",
                    "confidence": "medium",
                    "validation": "read_only_cms_probe",
                    "category": "Reconnaissance",
                    "owasp": "A05:2021-Security Misconfiguration",
                    "cwe": "CWE-200",
                    "details": f"Read-only probe confirmed {cms_name} indicator at {url}.",
                    "evidence": f"HTTP 200 at {url}" + (f" | Version: {version}" if version else ""),
                    "recommendation": "Keep CMS core/plugins updated and restrict unnecessary metadata or admin endpoints.",
                })
        except Exception:
            continue

    return findings, cms_data
