"""Bounded virtual host (VHost) discovery via Host-header differential checks."""

import hashlib
import secrets
from urllib.parse import urlparse


from core.rules_loader import load_rule_pack

DEFAULT_VHOST_PREFIXES = (
    "dev", "staging", "stage", "test", "qa", "uat", "admin", "internal",
    "intranet", "api", "portal", "beta", "demo", "docs", "status", "mail",
    "vpn", "dashboard", "panel", "grafana", "jenkins", "git", "old", "backup",
)


def _response_sig(resp):
    body = (getattr(resp, "content", b"") or b"")[:65536]
    return (
        int(resp.status_code),
        len(body),
        hashlib.sha256(body).hexdigest(),
        resp.headers.get("Location", ""),
    )


def discover_vhosts(session, target_url, hostname=None, prefixes=None, timeout=4, max_probes=20):
    """
    Send bounded GET requests to the target URL with candidate Host headers and
    compare responses against a random nonexistent Host baseline.
    Returns: (findings_list, vhost_data_dict)
    """
    findings = []
    parsed = urlparse(target_url)
    base_host = (hostname or parsed.hostname or "").strip().lower().rstrip(".")
    vhost_data = {"base_host": base_host, "checked": 0, "discovered": []}

    if not base_host or base_host.replace(".", "").isdigit() or ":" in base_host:
        return findings, vhost_data

    # Use registered-style parent domain when target is like www.example.com
    parts = base_host.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) > 2 else base_host

    baseline_host = f"wg-vhost-{secrets.token_hex(6)}.{root_domain}"
    try:
        baseline_resp = session.get(target_url, headers={"Host": baseline_host}, timeout=timeout, allow_redirects=False)
        base_status, base_len, base_hash, base_loc = _response_sig(baseline_resp)
    except Exception:
        return findings, vhost_data

    dynamic_prefixes = load_rule_pack("vhost_prefixes.json", default=list(DEFAULT_VHOST_PREFIXES))
    candidates = []
    for prefix in (prefixes or dynamic_prefixes or DEFAULT_VHOST_PREFIXES):
        cand = f"{prefix}.{root_domain}"
        if cand != base_host and cand not in candidates:
            candidates.append(cand)
        if len(candidates) >= max_probes:
            break

    for cand in candidates:
        if getattr(session, "rate_limited", False) or getattr(session, "outbound_count", 0) >= getattr(session, "request_limit", 1):
            break
        try:
            vhost_data["checked"] += 1
            resp = session.get(target_url, headers={"Host": cand}, timeout=timeout, allow_redirects=False)
            status, length, body_hash, loc = _response_sig(resp)
            differs_status = status != base_status
            differs_loc = loc != base_loc
            differs_body = body_hash != base_hash and abs(length - base_len) > max(80, int(base_len * 0.05))
            if differs_status or differs_loc or differs_body:
                entry = {
                    "vhost": cand,
                    "status_code": status,
                    "content_length": length,
                    "location": loc[:200],
                    "diff_reason": "status" if differs_status else ("location" if differs_loc else "body_length"),
                }
                vhost_data["discovered"].append(entry)
                findings.append({
                    "id": "RECON-VHOST-DISCOVERED",
                    "title": f"Potential virtual host responded differently: {cand}",
                    "severity": "Info",
                    "confidence": "low",
                    "validation": "host_header_differential",
                    "category": "Reconnaissance",
                    "owasp": "A05:2021-Security Misconfiguration",
                    "cwe": "CWE-200",
                    "details": f"Sending Host: {cand} to {target_url} produced a different response (HTTP {status}, {length} bytes) than an unknown Host baseline (HTTP {base_status}, {base_len} bytes).",
                    "evidence": f"Host: {cand} -> HTTP {status} ({length} bytes) vs baseline HTTP {base_status} ({base_len} bytes)",
                    "recommendation": "Verify whether this virtual host is intended to be publicly accessible and ensure it enforces proper authentication."
                })
        except Exception:
            continue

    return findings, vhost_data
