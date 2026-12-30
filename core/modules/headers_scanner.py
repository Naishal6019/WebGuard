# Comprehensive Enterprise Security Headers & Information Disclosure Scanner

RECOMMENDED_HEADERS = {
    "Content-Security-Policy": {
        "code": "SEC-HDR-CSP",
        "severity": "High",
        "description": "Restricts script execution sources and protects against Cross-Site Scripting (XSS), data injection, and unauthorized frame embedding."
    },
    "Strict-Transport-Security": {
        "code": "SEC-HDR-HSTS",
        "severity": "Medium",
        "description": "Enforces HTTPS connections and prevents SSL stripping and MitM downgrade attacks."
    },
    "X-Frame-Options": {
        "code": "SEC-HDR-XFO",
        "severity": "Medium",
        "description": "Guards against UI redressing / clickjacking by preventing the page from being rendered inside an iframe."
    },
    "X-Content-Type-Options": {
        "code": "SEC-HDR-XCTO",
        "severity": "Low",
        "description": "Prevents MIME-sniffing attacks by instructing browsers to strictly adhere to declared Content-Type headers."
    },
    "Referrer-Policy": {
        "code": "SEC-HDR-REF",
        "severity": "Low",
        "description": "Controls what referrer information is sent to third-party destinations when navigating off-site."
    },
    "Permissions-Policy": {
        "code": "SEC-HDR-PERM",
        "severity": "Low",
        "description": "Restricts browser and hardware API capabilities (camera, microphone, geolocation, payment request)."
    },
    "Cross-Origin-Opener-Policy": {
        "code": "SEC-HDR-COOP",
        "severity": "Low",
        "description": "Isolates top-level browsing contexts to prevent cross-origin window object manipulation and Spectre side-channel attacks."
    },
    "Cross-Origin-Embedder-Policy": {
        "code": "SEC-HDR-COEP",
        "severity": "Low",
        "description": "Prevents a document from loading cross-origin resources that have not explicitly granted loading permission."
    },
    "Cross-Origin-Resource-Policy": {
        "code": "SEC-HDR-CORP",
        "severity": "Low",
        "description": "Protects against side-channel attacks by instructing browsers to block cross-origin reads of the resource."
    }
}

INFO_DISCLOSURE_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Runtime",
    "X-Generator",
    "X-Drupal-Cache",
    "X-Varnish",
    "Via"
]

def scan_headers(headers, is_https=True):
    """
    In-depth analysis of HTTP response headers for defense-in-depth controls,
    cross-origin isolation, cache privacy, and information leakage.
    Returns: (findings_list, headers_table_data, info_leakage_list)
    """
    findings = []
    headers_table = []
    info_leakage = []

    # Case-insensitive header dictionary
    hdr_lower = {k.lower(): (k, v) for k, v in headers.items()}

    # 1. Audit Recommended Security Headers
    for name, meta in RECOMMENDED_HEADERS.items():
        entry = hdr_lower.get(name.lower())
        orig_key, value = entry if entry else (name, None)

        if value is not None:
            status = "Present"
            details = f"Configured value: {value[:120]}"

            # Specific audits for configured headers
            if name == "Strict-Transport-Security" and is_https:
                val_lower = value.lower()
                if "max-age" not in val_lower:
                    findings.append({
                        "id": "SEC-HDR-HSTS-INVALID",
                        "title": "HSTS header missing max-age directive",
                        "severity": "Low",
                        "category": "Cryptographic Failures",
                        "owasp": "A02:2021-Cryptographic Failures",
                        "cwe": "CWE-319",
                        "details": f"HSTS is present but lacks a valid 'max-age' parameter: '{value}'.",
                        "evidence": value,
                        "recommendation": "Specify 'max-age=31536000; includeSubDomains; preload'."
                    })
                elif "includesubdomains" not in val_lower:
                    findings.append({
                        "id": "SEC-HDR-HSTS-NOSUB",
                        "title": "HSTS missing includeSubDomains directive",
                        "severity": "Low",
                        "category": "Cryptographic Failures",
                        "owasp": "A02:2021-Cryptographic Failures",
                        "cwe": "CWE-319",
                        "details": "HSTS is active on root domain but does not protect subdomains via 'includeSubDomains'.",
                        "evidence": value,
                        "recommendation": "Add '; includeSubDomains' to your HSTS policy."
                    })
            elif name == "Content-Security-Policy":
                val_lower = value.lower()
                weaknesses = []
                if "'unsafe-inline'" in val_lower:
                    weaknesses.append("'unsafe-inline' permitted (weakens XSS protection)")
                if "'unsafe-eval'" in val_lower:
                    weaknesses.append("'unsafe-eval' permitted")
                if "http:" in val_lower:
                    weaknesses.append("insecure 'http:' protocol source allowed")
                if "default-src" not in val_lower and "script-src" not in val_lower:
                    weaknesses.append("missing fallback 'default-src' or 'script-src' directive")

                if weaknesses:
                    findings.append({
                        "id": "SEC-HDR-CSP-WEAK",
                        "title": "Weak Content-Security-Policy configuration",
                        "severity": "Medium",
                        "category": "Security Misconfiguration",
                        "owasp": "A05:2021-Security Misconfiguration",
                        "cwe": "CWE-693",
                        "details": f"CSP is present but contains potential weaknesses: {', '.join(weaknesses)}.",
                        "evidence": value[:220],
                        "recommendation": "Remove 'unsafe-inline' and 'unsafe-eval'; migrate inline scripts to nonces or hashes and define restrictive script-src."
                    })
        else:
            status = "Missing"
            
            # Skip HSTS warning if site is plain HTTP (HSTS can only be set over HTTPS)
            if name == "Strict-Transport-Security" and not is_https:
                continue

            findings.append({
                "id": meta["code"],
                "title": f"Missing {name} header",
                "severity": meta["severity"],
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-693",
                "details": f"The '{name}' response header was not detected. {meta['description']}",
                "evidence": f"Header '{name}' absent in response headers.",
                "recommendation": f"Configure '{name}' in your web server or reverse proxy."
            })

        headers_table.append({
            "name": name,
            "status": status,
            "value": value if value else "Not Set",
            "description": meta["description"]
        })

    # 2. Check for Deprecated X-XSS-Protection Anti-Pattern
    if "x-xss-protection" in hdr_lower:
        xss_val = hdr_lower["x-xss-protection"][1]
        if "1" in xss_val:
            findings.append({
                "id": "SEC-HDR-DEPRECATED-XSS",
                "title": "Deprecated X-XSS-Protection header active",
                "severity": "Low",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-693",
                "details": "The legacy 'X-XSS-Protection' header is obsolete and can introduce client-side security vulnerabilities in older Chromium/Safari browsers. Modern standards rely exclusively on Content-Security-Policy (CSP).",
                "evidence": f"X-XSS-Protection: {xss_val}",
                "recommendation": "Set 'X-XSS-Protection: 0' or remove the header and adopt a robust Content-Security-Policy."
            })

    # 3. Check for Information Disclosure
    for leak_hdr in INFO_DISCLOSURE_HEADERS:
        if leak_hdr.lower() in hdr_lower:
            orig_key, val = hdr_lower[leak_hdr.lower()]
            info_leakage.append({"header": orig_key, "value": val})
            findings.append({
                "id": "SEC-INFO-LEAK",
                "title": f"Information disclosure via '{orig_key}' header",
                "severity": "Low",
                "category": "Information Disclosure",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-200",
                "details": f"The server advertises internal software / framework versions: '{orig_key}: {val}'. Attackers leverage version strings to identify target CVE exploits.",
                "evidence": f"{orig_key}: {val}",
                "recommendation": f"Disable or mask the '{orig_key}' header in server configurations."
            })

    return findings, headers_table, info_leakage
