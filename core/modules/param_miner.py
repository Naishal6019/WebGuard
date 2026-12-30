"""Aggregate discovered query parameters and perform bounded hidden parameter probing."""

import hashlib
import secrets
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse


from core.rules_loader import load_rule_pack

COMMON_HIDDEN_PARAMS = (
    "debug", "test", "admin", "redirect", "next", "url", "return", "callback",
    "id", "user", "page", "q", "search", "lang", "format", "view", "preview",
    "token", "mode", "filter", "sort", "limit", "offset", "export",
)


def mine_parameters(session, target_url, known_params=None, timeout=4, max_probes=12):
    """
    Combines passively discovered parameters with a bounded GET parameter reflection probe
    comparing each candidate against a random nonexistent parameter baseline.
    Returns: (findings_list, param_data_dict)
    """
    findings = []
    merged = sorted({p.strip() for p in (known_params or []) if isinstance(p, str) and p.strip() and len(p.strip()) <= 40})
    param_data = {
        "known_parameters": merged[:80],
        "probed_count": 0,
        "hidden_parameters_found": [],
    }

    parsed = urlparse(target_url)
    base_qs = parse_qs(parsed.query)

    def build_url(extra_key, extra_val):
        params = {k: list(v) for k, v in base_qs.items()}
        params[extra_key] = [extra_val]
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(params, doseq=True), ""))

    canary_val = f"wgpm{secrets.token_hex(4)}"
    baseline_key = f"wg_nonexistent_{secrets.token_hex(4)}"
    try:
        base_resp = session.get(build_url(baseline_key, canary_val), timeout=timeout, allow_redirects=False)
        base_body = (getattr(base_resp, "content", b"") or b"")[:65536]
        base_status = int(base_resp.status_code)
        base_len = len(base_body)
        base_hash = hashlib.sha256(base_body).hexdigest()
        base_reflected = canary_val.encode("utf-8") in base_body
    except Exception:
        return findings, param_data

    dynamic_params = load_rule_pack("hidden_params.json", default=list(COMMON_HIDDEN_PARAMS))
    candidates = [p for p in (dynamic_params or COMMON_HIDDEN_PARAMS) if p not in base_qs][:max_probes]
    for param in candidates:
        if getattr(session, "rate_limited", False) or getattr(session, "outbound_count", 0) >= getattr(session, "request_limit", 1):
            break
        try:
            param_data["probed_count"] += 1
            resp = session.get(build_url(param, canary_val), timeout=timeout, allow_redirects=False)
            body = (getattr(resp, "content", b"") or b"")[:65536]
            status = int(resp.status_code)
            reflected = canary_val.encode("utf-8") in body
            body_diff = hashlib.sha256(body).hexdigest() != base_hash and abs(len(body) - base_len) > max(40, int(base_len * 0.03))
            if status != base_status or (reflected and not base_reflected) or body_diff:
                reason = "status_change" if status != base_status else ("value_reflected" if reflected and not base_reflected else "body_diff")
                param_data["hidden_parameters_found"].append({
                    "parameter": param,
                    "status_code": status,
                    "reason": reason,
                })
        except Exception:
            continue

    if param_data["hidden_parameters_found"]:
        names = ", ".join(item["parameter"] for item in param_data["hidden_parameters_found"][:8])
        findings.append({
            "id": "RECON-HIDDEN-PARAMS",
            "title": f"Potential active query parameters discovered ({len(param_data['hidden_parameters_found'])})",
            "severity": "Info",
            "confidence": "low",
            "validation": "parameter_differential_probe",
            "category": "Reconnaissance",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": "CWE-200",
            "details": f"Differential GET probing indicated response changes or reflection for candidate parameters: {names}.",
            "evidence": f"Parameters showing response delta or reflection: {names}",
            "recommendation": "Ensure all accepted parameters are strictly validated, authorized, and encoded."
        })

    return findings, param_data
