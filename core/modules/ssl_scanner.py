import socket
import ssl
from datetime import datetime

def check_ssl_tls(hostname, port=443, timeout=6):
    """
    Performs in-depth SSL/TLS certificate and protocol evaluation.
    Returns: (findings_list, tls_info_dict)
    """
    findings = []
    tls_info = {
        "status": "Unknown",
        "hostname": hostname,
        "protocol": "N/A",
        "cipher": "N/A",
        "issuer": "N/A",
        "subject": "N/A",
        "san": [],
        "expires": "N/A",
        "days_left": None,
        "is_valid": False,
        "legacy_protocols_accepted": [],
        "alpn_protocol": None,
        "serial_number": None,
        "error": None
    }

    context = ssl.create_default_context()
    try:
        context.set_alpn_protocols(["h2", "http/1.1"])
    except (NotImplementedError, ValueError, ssl.SSLError):
        pass
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()
                protocol = tls.version()
                alpn_proto = None
                try:
                    alpn_proto = tls.selected_alpn_protocol()
                except (NotImplementedError, ssl.SSLError):
                    pass

                # Extract Issuer & Subject
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                subject_dict = dict(x[0] for x in cert.get("subject", []))
                
                issuer_org = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown"
                subject_cn = subject_dict.get("commonName") or "Unknown"

                # Subject Alternative Names (keep up to 50 for subdomain pivoting)
                san_list = [entry[1] for entry in cert.get("subjectAltName", []) if entry[0] == "DNS"]

                # Expiry check
                not_after_str = cert.get("notAfter")
                days_left = None
                expires_formatted = not_after_str

                if not_after_str:
                    try:
                        # SSL date format: 'Apr 14 12:00:00 2026 GMT'
                        exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                        expires_formatted = exp_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                        days_left = (exp_dt - datetime.utcnow()).days
                    except Exception:
                        pass

                tls_info.update({
                    "status": "Valid",
                    "protocol": protocol,
                    "cipher": f"{cipher[0]} ({cipher[2]} bits)" if cipher else "Unknown",
                    "issuer": issuer_org,
                    "subject": subject_cn,
                    "san": san_list[:50],
                    "expires": expires_formatted,
                    "days_left": days_left,
                    "is_valid": True,
                    "alpn_protocol": alpn_proto,
                    "serial_number": cert.get("serialNumber"),
                })

                # Actively probe whether deprecated TLS 1.0 / 1.1 are still accepted
                legacy_accepted = []
                for label, min_max_ver in (
                    ("TLSv1", getattr(ssl.TLSVersion, "TLSv1", None)),
                    ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
                ):
                    if min_max_ver is None:
                        continue
                    try:
                        legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        legacy_ctx.check_hostname = False
                        legacy_ctx.verify_mode = ssl.CERT_NONE
                        legacy_ctx.minimum_version = min_max_ver
                        legacy_ctx.maximum_version = min_max_ver
                        try:
                            legacy_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                        except ssl.SSLError:
                            pass
                        with socket.create_connection((hostname, port), timeout=min(timeout, 3)) as lsock:
                            with legacy_ctx.wrap_socket(lsock, server_hostname=hostname) as ltls:
                                if ltls.version() == label:
                                    legacy_accepted.append(label)
                    except Exception:
                        continue
                tls_info["legacy_protocols_accepted"] = legacy_accepted
                if legacy_accepted and protocol not in legacy_accepted:
                    findings.append({
                        "id": "SEC-SSL-LEGACY-PROTO",
                        "title": f"Deprecated TLS protocols accepted ({', '.join(legacy_accepted)})",
                        "severity": "High",
                        "category": "Cryptographic Failures",
                        "owasp": "A02:2021-Cryptographic Failures",
                        "cwe": "CWE-326",
                        "details": f"Although the default handshake negotiated {protocol}, the server also accepted {', '.join(legacy_accepted)}, which are deprecated by RFC 8996.",
                        "evidence": f"Accepted legacy protocols: {', '.join(legacy_accepted)}",
                        "recommendation": "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 exclusively."
                    })

                # Check for legacy TLS protocols
                if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append({
                        "id": "SEC-SSL-LEGACY-PROTO",
                        "title": f"Deprecated protocol negotiated ({protocol})",
                        "severity": "High",
                        "category": "Cryptographic Failures",
                        "owasp": "A02:2021-Cryptographic Failures",
                        "cwe": "CWE-326",
                        "details": f"The server negotiated {protocol}, which is deprecated by RFC 8996 and susceptible to attacks (POODLE, BEAST).",
                        "evidence": f"Negotiated protocol: {protocol}",
                        "recommendation": "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 exclusively."
                    })

                # Expiry findings
                if days_left is not None:
                    if days_left < 0:
                        findings.append({
                            "id": "SEC-SSL-EXPIRED",
                            "title": "SSL Certificate has expired",
                            "severity": "Critical",
                            "category": "Cryptographic Failures",
                            "owasp": "A02:2021-Cryptographic Failures",
                            "cwe": "CWE-295",
                            "details": f"Certificate expired on {expires_formatted} ({abs(days_left)} days ago). Browsers will display security warnings.",
                            "evidence": f"Expiration date: {expires_formatted}",
                            "recommendation": "Renew and install an active SSL certificate immediately."
                        })
                    elif days_left <= 14:
                        findings.append({
                            "id": "SEC-SSL-EXPIRING-SOON",
                            "title": f"SSL Certificate expiring in {days_left} days",
                            "severity": "High",
                            "category": "Cryptographic Failures",
                            "owasp": "A02:2021-Cryptographic Failures",
                            "cwe": "CWE-295",
                            "details": f"The certificate will expire on {expires_formatted}. Plan renewal immediately.",
                            "evidence": f"Days remaining: {days_left}",
                            "recommendation": "Renew your TLS certificate before expiration."
                        })
                    elif days_left <= 30:
                        findings.append({
                            "id": "SEC-SSL-EXPIRING-WARN",
                            "title": f"SSL Certificate renewal window ({days_left} days left)",
                            "severity": "Low",
                            "category": "Cryptographic Failures",
                            "owasp": "A02:2021-Cryptographic Failures",
                            "cwe": "CWE-295",
                            "details": f"The certificate expires in {days_left} days on {expires_formatted}.",
                            "evidence": f"Days remaining: {days_left}",
                            "recommendation": "Verify auto-renewal (e.g. Certbot cron) is configured properly."
                        })

    except ssl.SSLCertVerificationError as exc:
        tls_info["status"] = "Verification Failed"
        tls_info["error"] = str(exc)
        findings.append({
            "id": "SEC-SSL-UNTRUSTED",
            "title": "Untrusted or invalid SSL certificate",
            "severity": "Critical",
            "category": "Cryptographic Failures",
            "owasp": "A02:2021-Cryptographic Failures",
            "cwe": "CWE-295",
            "details": f"Certificate validation failed: {str(exc)[:180]}",
            "evidence": str(exc),
            "recommendation": "Install a trusted certificate from an authorized certificate authority."
        })
    except Exception as exc:
        tls_info["status"] = "Connection Failed"
        tls_info["error"] = str(exc)
        findings.append({
            "id": "SEC-SSL-CONN-ERR",
            "title": "SSL/TLS handshake failed",
            "severity": "Medium",
            "category": "Cryptographic Failures",
            "owasp": "A02:2021-Cryptographic Failures",
            "cwe": "CWE-326",
            "details": f"Could not establish TLS connection on port {port}: {str(exc)[:150]}",
            "evidence": str(exc),
            "recommendation": "Check SSL/TLS server binding and firewall rules on port 443."
        })

    return findings, tls_info

