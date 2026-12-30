"""Safe, read-only declarative HTTP template runner driven by core/rules/http_templates.json."""

from urllib.parse import urljoin
from core.rules_loader import load_rule_pack


def run_http_templates(session, base_url, timeout=4):
    """
    Evaluate declarative read-only HTTP checks (path, status, header/body substrings)
    plus a passive OPTIONS check for WebDAV headers.
    Returns: (findings_list, template_results_dict)
    """
    templates = load_rule_pack("http_templates.json", default=[])
    findings = []
    matched = []
    fetcher = session.cached_get if hasattr(session, "cached_get") else session.get
    checked = 0

    for tpl in templates:
        if not isinstance(tpl, dict) or not tpl.get("path"):
            continue
        if getattr(session, "rate_limited", False) or getattr(session, "outbound_count", 0) >= getattr(session, "request_limit", 1):
            break
        url = urljoin(base_url.rstrip("/") + "/", tpl["path"].lstrip("/"))
        try:
            checked += 1
            resp = fetcher(url, timeout=timeout, allow_redirects=False)
        except Exception:
            continue

        status_in = tpl.get("status_in") or [200]
        if int(resp.status_code) not in status_in:
            continue

        ctype = resp.headers.get("Content-Type", "").lower()
        if tpl.get("content_type_contains") and tpl["content_type_contains"].lower() not in ctype:
            continue

        body = (getattr(resp, "text", "") or "")[:65536]
        if tpl.get("body_contains") and tpl["body_contains"].lower() not in body.lower():
            continue

        item = {
            "id": tpl.get("id", "TPL-MATCH"),
            "title": tpl.get("title", tpl["path"]),
            "path": tpl["path"],
            "url": url,
            "status_code": int(resp.status_code),
            "severity": tpl.get("severity", "Info"),
        }
        matched.append(item)
        findings.append({
            "id": item["id"],
            "title": item["title"],
            "severity": item["severity"],
            "confidence": "medium",
            "validation": "declarative_http_template",
            "category": "Information Disclosure",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": tpl.get("cwe", "CWE-200"),
            "details": f"Template check matched {url} (HTTP {resp.status_code}).",
            "evidence": f"HTTP {resp.status_code} at {url}",
            "recommendation": tpl.get("recommendation", "Review whether this endpoint should be publicly exposed."),
        })

    # Read-only WebDAV header check via OPTIONS
    webdav_detected = False
    dav_header = None
    try:
        opt_resp = session.options(base_url, timeout=timeout, allow_redirects=False)
        dav_header = opt_resp.headers.get("DAV") or opt_resp.headers.get("MS-Author-Via")
        if dav_header:
            webdav_detected = True
            findings.append({
                "id": "SEC-WEBDAV-ENABLED",
                "title": "WebDAV headers advertised on endpoint",
                "severity": "Low",
                "confidence": "medium",
                "validation": "options_header_observation",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-16",
                "details": f"The OPTIONS response included WebDAV header '{dav_header}'. No write operations were attempted.",
                "evidence": f"DAV/MS-Author-Via: {dav_header}",
                "recommendation": "Disable WebDAV methods if not required or restrict them to authenticated clients.",
            })
    except Exception:
        pass

    return findings, {
        "templates_checked": checked,
        "templates_matched": matched,
        "webdav_detected": webdav_detected,
        "webdav_header": dav_header,
    }
