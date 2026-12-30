# WebGuard Web Application Firewall (WAF) & Edge Gateway Detector
# Driven declaratively by core/rules/waf_signatures.json

from core.rules_loader import load_rule_pack


def _matches_waf_rule(rule, headers_lower, cookie_lower):
    if any(h.lower() in headers_lower for h in rule.get("headers_any", [])):
        return True
    server_val = headers_lower.get("server", "").lower()
    if any(tok.lower() in server_val for tok in rule.get("server_contains", [])):
        return True
    via_val = headers_lower.get("via", "").lower()
    if any(tok.lower() in via_val for tok in rule.get("via_contains", [])):
        return True
    if any(tok.lower() in cookie_lower for tok in rule.get("cookies_contains", [])):
        return True
    for key, expected in (rule.get("header_contains") or {}).items():
        if key.lower() in headers_lower and expected.lower() in headers_lower[key.lower()].lower():
            return True
    return False


def detect_waf(response):
    """
    Analyzes response headers and cookies against core/rules/waf_signatures.json
    to identify active WAF / CDN edge services.
    Returns: waf_info dict
    """
    headers_lower = {k.lower(): v for k, v in response.headers.items()}
    cookie_lower = str(response.cookies.get_dict()).lower()
    rules = load_rule_pack("waf_signatures.json", default=[])

    detected = []
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("name"):
            continue
        try:
            if _matches_waf_rule(rule, headers_lower, cookie_lower):
                detected.append({
                    "name": rule["name"],
                    "type": rule.get("type", "Edge Protection"),
                })
        except Exception:
            continue

    is_behind_waf = len(detected) > 0
    primary_waf = detected[0]["name"] if detected else "Direct Origin (No Known WAF/CDN Detected)"
    waf_type = detected[0]["type"] if detected else "Origin Server"

    return {
        "is_behind_waf": is_behind_waf,
        "primary_waf": primary_waf,
        "waf_type": waf_type,
        "all_detected": detected,
    }
