# WebGuard Favicon Cryptographic Hashing & Framework Fingerprinting
# Calculates Shodan-compatible MurmurHash3, MD5, and SHA256 hashes to identify technologies behind reverse proxies

import base64
import hashlib
from urllib.parse import urljoin
import mmh3

# Extensive database of standard framework & appliance MurmurHash3 signatures
FAVICON_DB = {
    116323821: {"framework": "Spring Boot", "vendor": "VMware / Spring", "category": "Java Framework"},
    -1352528734: {"framework": "Spring Boot (Whitelabel)", "vendor": "Spring", "category": "Java Framework"},
    81586312: {"framework": "Jenkins CI/CD", "vendor": "Jenkins", "category": "DevOps Automation"},
    -1065113904: {"framework": "Jenkins CI/CD (Legacy)", "vendor": "Jenkins", "category": "DevOps Automation"},
    -1827052353: {"framework": "Atlassian Jira", "vendor": "Atlassian", "category": "Issue Tracker"},
    -1549405619: {"framework": "phpMyAdmin", "vendor": "phpMyAdmin Team", "category": "Database Administration"},
    1376823348: {"framework": "phpMyAdmin (Legacy)", "vendor": "phpMyAdmin Team", "category": "Database Administration"},
    945408572: {"framework": "Fortinet FortiGate", "vendor": "Fortinet", "category": "Enterprise Firewall"},
    -133204907: {"framework": "Fortinet SSL-VPN", "vendor": "Fortinet", "category": "VPN Gateway"},
    -14445000: {"framework": "WordPress", "vendor": "Automattic", "category": "Content Management System"},
    -1127054940: {"framework": "Grafana Dashboard", "vendor": "Grafana Labs", "category": "Monitoring & Metrics"},
    -134543372: {"framework": "Apache Tomcat", "vendor": "Apache Software Foundation", "category": "Application Server"},
    1278323653: {"framework": "GitLab CE/EE", "vendor": "GitLab", "category": "DevOps Platform"},
    -2054668844: {"framework": "Elasticsearch Kibana", "vendor": "Elastic", "category": "Data Visualization"},
    -87453472: {"framework": "Nextcloud", "vendor": "Nextcloud GmbH", "category": "Enterprise Cloud Storage"},
    -125047437: {"framework": "SonicWall Appliance", "vendor": "SonicWall", "category": "Network Security"},
    -784841680: {"framework": "PfSense Firewall", "vendor": "Netgate", "category": "Firewall Router"},
    -1662589574: {"framework": "Synology DiskStation", "vendor": "Synology", "category": "NAS Storage"},
    -1365486505: {"framework": "cPanel Web Hosting", "vendor": "cPanel LLC", "category": "Hosting Control Panel"}
}

def scan_favicon(session, base_url, soup=None, timeout=4):
    """
    Downloads the target favicon, computes its cryptographic hashes, and maps it to known frameworks.
    Returns: (findings_list, favicon_data_dict)
    """
    findings = []
    favicon_data = {
        "found": False,
        "url": None,
        "murmur3": None,
        "md5": None,
        "sha256": None,
        "matched_framework": None,
        "vendor": None,
        "category": None
    }

    favicon_url = None

    # 1. Inspect HTML head for custom favicon links
    if soup:
        icon_link = soup.find("link", rel=lambda x: x and ("icon" in x.lower() or "shortcut icon" in x.lower()))
        if icon_link and icon_link.get("href"):
            favicon_url = urljoin(base_url, icon_link["href"])

    # Fallback to root /favicon.ico
    if not favicon_url:
        favicon_url = urljoin(base_url.rstrip("/") + "/", "favicon.ico")

    if hasattr(session, "is_host_allowed") and not session.is_host_allowed(favicon_url):
        favicon_data["external_reference"] = favicon_url
        favicon_data["skip_reason"] = "Favicon host is outside the approved scan scope"
        favicon_url = urljoin(base_url.rstrip("/") + "/", "favicon.ico")

    try:
        resp = session.get(favicon_url, timeout=timeout, allow_redirects=True, stream=True)
        if resp.status_code == 200 and resp.content:
            raw_content = resp.content
            # Ignore empty or HTML error pages
            if len(raw_content) > 30 and b"<html" not in raw_content[:100].lower():
                favicon_data["found"] = True
                favicon_data["url"] = favicon_url

                # Standard Shodan MurmurHash3 calculation
                b64_content = base64.encodebytes(raw_content)
                mmh3_hash = mmh3.hash(b64_content)
                favicon_data["murmur3"] = mmh3_hash
                favicon_data["md5"] = hashlib.md5(raw_content).hexdigest()
                favicon_data["sha256"] = hashlib.sha256(raw_content).hexdigest()

                # Check known framework matches
                if mmh3_hash in FAVICON_DB:
                    meta = FAVICON_DB[mmh3_hash]
                    favicon_data["matched_framework"] = meta["framework"]
                    favicon_data["vendor"] = meta["vendor"]
                    favicon_data["category"] = meta["category"]

                    findings.append({
                        "id": "SEC-FAVICON-FRAMEWORK-DISCOVERY",
                        "title": f"Technology Fingerprinted via Favicon Hash: {meta['framework']}",
                        "severity": "Info",
                        "category": "Reconnaissance & Asset Discovery",
                        "owasp": "A05:2021-Security Misconfiguration",
                        "cwe": "CWE-200: Exposure of Sensitive Information",
                        "details": f"The target's favicon cryptographic MurmurHash3 ({mmh3_hash}) uniquely corresponds to {meta['framework']} by {meta['vendor']} ({meta['category']}). This confirms the underlying software appliance even when custom HTTP Server headers are hidden or masked behind a CDN.",
                        "evidence": f"Favicon URL: {favicon_url} | Murmur3: {mmh3_hash} | MD5: {favicon_data['md5']}",
                        "recommendation": "Replace default framework favicons with custom branded assets to prevent passive technology fingerprinting across search engines (Shodan/Censys)."
                    })
    except Exception:
        pass

    return findings, favicon_data

