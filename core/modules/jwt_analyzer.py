# WebGuard JSON Web Token (JWT) Security Analyzer
# Detects exposed tokens, tests for 'alg: none' bypass, weak HMAC secrets, and missing expirations

import re
import json
import base64
import time
import jwt

JWT_REGEX = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*")

WEAK_SECRETS = [
    "secret", "secret123", "password", "123456", "12345678", "admin",
    "jwt", "key", "token", "auth", "development", "test", "master"
]

def base64url_decode(input_str):
    """Safely decodes base64url-encoded string."""
    rem = len(input_str) % 4
    if rem > 0:
        input_str += "=" * (4 - rem)
    return base64.urlsafe_b64decode(input_str)

def analyze_jwt_token(token_str):
    """
    Performs in-depth security analysis on a single JWT token string.
    Returns: analysis_dict
    """
    parts = token_str.split(".")
    if len(parts) != 3:
        return None

    try:
        header_bytes = base64url_decode(parts[0])
        header = json.loads(header_bytes)
        payload_bytes = base64url_decode(parts[1])
        payload = json.loads(payload_bytes)
    except Exception:
        return None

    alg = header.get("alg", "").upper()
    typ = header.get("typ", "JWT")
    issues = []

    # 1. Check for alg: none
    if alg in ["NONE", ""]:
        issues.append({
            "code": "JWT-ALG-NONE",
            "title": "Unsigned JWT observed",
            "severity": "Medium",
            "desc": "The token declares no signature algorithm. Verify whether the application accepts unsigned tokens for authorization."
        })

    # 2. Check for missing expiration (exp claim)
    exp = payload.get("exp")
    if exp is None:
        issues.append({
            "code": "JWT-NO-EXP",
            "title": "JWT Missing Expiration ('exp') Claim",
            "severity": "Medium",
            "desc": "The token has no expiration claim. Check whether the server enforces an independent expiration or revocation policy."
        })
    else:
        # Check if already expired
        now = time.time()
        if exp < now:
            issues.append({
                "code": "JWT-EXPIRED",
                "title": "Expired JWT Token Retained in Active Traffic",
                "severity": "Low",
                "desc": f"The token expired at timestamp {exp} (Current: {int(now)})."
            })

    # 3. Check for Weak HMAC Secret if HS256/HS384/HS512
    cracked_secret = None
    if alg in ["HS256", "HS384", "HS512"]:
        for secret in WEAK_SECRETS:
            try:
                jwt.decode(token_str, secret, algorithms=[alg], options={"verify_exp": False})
                cracked_secret = secret
                issues.append({
                    "code": "JWT-WEAK-SECRET",
                    "title": "Weak JWT HMAC signing key identified",
                    "severity": "High",
                    "desc": "The token signature matched a common HMAC key. Rotate the key and review how the application validates tokens."
                })
                break
            except Exception:
                continue

    # 4. Check for sensitive claims in plaintext payload
    sensitive_keys = ["password", "pass", "secret", "private_key", "api_key", "ssn"]
    leaked_keys = [k for k in sensitive_keys if k in payload]
    if leaked_keys:
        issues.append({
            "code": "JWT-LEAKED-SENSITIVE-DATA",
            "title": f"Sensitive Credentials in JWT Payload ({', '.join(leaked_keys)})",
            "severity": "High",
            "desc": "JWT payloads are base64-encoded, not encrypted. Storing sensitive data like passwords or internal keys in the payload exposes them to anyone intercepting the token."
        })

    return {
        "raw_token": token_str[:40] + "..." + token_str[-15:] if len(token_str) > 55 else token_str,
        "header": header,
        "payload_keys": list(payload.keys()),
        "alg": alg,
        "issues": issues,
        "cracked_secret": bool(cracked_secret)
    }

def scan_jwt_exposures(response_headers, response_body):
    """
    Scans HTTP response headers, Set-Cookie headers, and HTML/JS body for exposed JWT tokens.
    Returns: (findings_list, jwt_analysis_list)
    """
    findings = []
    analyzed_tokens = []
    seen_tokens = set()

    sources = []

    # Check Authorization & Custom headers
    for k, v in response_headers.items():
        if "bearer" in v.lower() or "token" in k.lower():
            sources.append((f"Header: {k}", v))

    # Check Body
    if response_body:
        sources.append(("Body/Scripts", response_body[:500000]))

    for source_name, text in sources:
        matches = JWT_REGEX.findall(text)
        for token in matches:
            if token in seen_tokens:
                continue
            seen_tokens.add(token)

            analysis = analyze_jwt_token(token)
            if analysis:
                analysis["source"] = source_name
                analyzed_tokens.append(analysis)

                for issue in analysis["issues"]:
                    findings.append({
                        "id": f"SEC-{issue['code']}",
                        "title": issue["title"],
                        "severity": issue["severity"],
                        "category": "Identification and Authentication Failures",
                        "owasp": "A07:2021-Identification and Authentication Failures",
                        "cwe": "CWE-287: Improper Authentication",
                        "details": issue["desc"],
                        "evidence": f"Found in {source_name}. Token preview: {analysis['raw_token']} (alg: {analysis['alg']})",
                        "recommendation": "Use strong cryptographic random keys (minimum 256 bits) for HMAC secrets, always enforce token expiration ('exp'), and never accept 'alg: none'."
                    })

    return findings, analyzed_tokens

