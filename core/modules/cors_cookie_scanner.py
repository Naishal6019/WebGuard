# Cookie Security and CORS Misconfiguration Scanner

def scan_cookies(raw_response, is_https=True):
    """
    Evaluates Set-Cookie headers for Secure, HttpOnly, and SameSite attributes.
    Returns: (findings_list, cookies_summary_list)
    """
    findings = []
    cookies_summary = []

    # Extract all Set-Cookie headers
    cookie_headers = []
    if hasattr(raw_response, "raw") and hasattr(raw_response.raw, "headers"):
        if hasattr(raw_response.raw.headers, "getlist"):
            cookie_headers = raw_response.raw.headers.getlist("Set-Cookie")
        elif hasattr(raw_response.raw.headers, "get_all"):
            cookie_headers = raw_response.raw.headers.get_all("Set-Cookie")

    if not cookie_headers and "set-cookie" in raw_response.headers:
        cookie_headers = [raw_response.headers["set-cookie"]]

    for cookie_str in cookie_headers:
        parts = [p.strip() for p in cookie_str.split(";")]
        if not parts:
            continue
        
        name_val = parts[0]
        cookie_name = name_val.split("=")[0] if "=" in name_val else name_val
        lower_parts = [p.lower() for p in parts]

        has_secure = any(p == "secure" or p.startswith("secure") for p in lower_parts)
        has_httponly = any(p == "httponly" or p.startswith("httponly") for p in lower_parts)
        samesite_val = None
        for p in parts[1:]:
            if p.lower().startswith("samesite"):
                samesite_val = p.split("=")[1].strip() if "=" in p else "Present"

        missing = []
        if is_https and not has_secure:
            missing.append("Secure")
        if not has_httponly:
            missing.append("HttpOnly")
        if not samesite_val:
            missing.append("SameSite")

        cookies_summary.append({
            "name": cookie_name,
            "secure": has_secure,
            "httponly": has_httponly,
            "samesite": samesite_val or "Missing",
            "missing_flags": missing
        })

        if missing:
            findings.append({
                "id": "SEC-COOKIE-FLAGS",
                "title": f"Insecure cookie attributes on '{cookie_name}'",
                "severity": "Medium" if "HttpOnly" in missing or "Secure" in missing else "Low",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-614",
                "details": f"Cookie '{cookie_name}' is missing security flags: {', '.join(missing)}.",
                "evidence": f"Set-Cookie: {cookie_str[:120]}...",
                "recommendation": f"Set {', '.join(missing)} on the '{cookie_name}' cookie to protect against theft and CSRF."
            })

    return findings, cookies_summary

def scan_cors(session, target_url, headers, timeout=5):
    """
    Tests Cross-Origin Resource Sharing (CORS) policies and tests for arbitrary origin reflection.
    Returns: (findings_list, cors_info)
    """
    findings = []
    allow_origin = headers.get("Access-Control-Allow-Origin")
    allow_credentials = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

    cors_info = {
        "allow_origin": allow_origin,
        "allow_credentials": allow_credentials,
        "reflected_origin": False
    }

    if allow_origin == "*":
        if allow_credentials:
            findings.append({
                "id": "SEC-CORS-CRITICAL",
                "title": "Critical CORS misconfiguration: Wildcard with credentials",
                "severity": "Critical",
                "category": "Identification and Authentication Failures",
                "owasp": "A07:2021-Identification and Authentication Failures",
                "cwe": "CWE-346",
                "details": "The server specifies Access-Control-Allow-Origin: * along with Access-Control-Allow-Credentials: true. Browsers block this by specification, but it indicates dangerous configuration intent.",
                "evidence": "Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true",
                "recommendation": "Never use wildcard origins when credentials (cookies/auth) are accepted."
            })
        else:
            findings.append({
                "id": "SEC-CORS-WILD",
                "title": "Wildcard CORS policy (Access-Control-Allow-Origin: *)",
                "severity": "Low",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-346",
                "details": "The endpoint allows any external website to read cross-origin responses. If this endpoint returns user data or internal info, it should be restricted.",
                "evidence": f"Access-Control-Allow-Origin: {allow_origin}",
                "recommendation": "Restrict Access-Control-Allow-Origin to trusted originating domains."
            })

    # Test for dynamic arbitrary origin reflection
    try:
        test_origin = "https://untrusted-attacker.example.com"
        resp = session.get(target_url, headers={"Origin": test_origin}, timeout=timeout, allow_redirects=False)
        reflected = resp.headers.get("Access-Control-Allow-Origin")
        if reflected and (reflected == test_origin or reflected == "null"):
            cors_info["reflected_origin"] = True
            findings.append({
                "id": "SEC-CORS-REFLECTED",
                "title": "Insecure CORS: Arbitrary Origin Reflection",
                "severity": "High" if resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true" else "Medium",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-346",
                "details": f"The application reflects untrusted Origin headers back in Access-Control-Allow-Origin ('{reflected}').",
                "evidence": f"Request Origin: {test_origin} -> Response Allow-Origin: {reflected}",
                "recommendation": "Implement an explicit whitelist of permitted origins rather than reflecting arbitrary incoming Origin values."
            })
    except Exception:
        pass

    return findings, cors_info

