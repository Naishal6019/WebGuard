# WebGuard Historical URL & Forgotten Endpoint Miner
# Queries Wayback Machine CDX and AlienVault OTX to uncover deprecated endpoints and parameter scopes

import re
import requests
from urllib.parse import urlparse, parse_qs

SENSITIVE_KEYWORDS = [
    "admin", "login", "auth", "api", "v1", "v2", "v3", "token", "secret",
    "backup", "dump", "export", "config", "test", "staging", "dev", "debug",
    "password", "internal", "upload", "download", "graphql", "swagger"
]

def mine_historical_endpoints(domain, timeout=4, max_results=60):
    """
    Passively extracts archived endpoints, parameters, and paths from Wayback Machine & AlienVault.
    Returns: (findings_list, archive_data_dict)
    """
    findings = []
    archive_data = {
        "historical_urls_count": 0,
        "sample_historical_urls": [],
        "discovered_parameters": [],
        "high_value_endpoints": []
    }

    raw_urls = set()

    # 1. Query Wayback Machine CDX API
    try:
        wayback_url = f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit={max_results}"
        resp = requests.get(wayback_url, timeout=timeout, headers={"User-Agent": "WebGuard-Archival-Miner/2.0"})
        if resp.status_code == 200:
            data = resp.json()
            if len(data) > 1: # first row is column headers
                for row in data[1:]:
                    if row and len(row) > 0:
                        raw_urls.add(row[0])
    except Exception:
        pass

    # 2. Query AlienVault OTX API
    try:
        otx_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list?limit=40&page=1"
        resp = requests.get(otx_url, timeout=timeout, headers={"User-Agent": "WebGuard-Archival-Miner/2.0"})
        if resp.status_code == 200:
            data = resp.json()
            for item in data.get("url_list", []):
                u = item.get("url")
                if u:
                    raw_urls.add(u)
    except Exception:
        pass

    archive_data["historical_urls_count"] = len(raw_urls)

    # 3. Analyze discovered URLs for parameters and high-value endpoints
    extracted_params = set()
    high_value = []

    for u in raw_urls:
        try:
            parsed = urlparse(u)
            # Collect query parameters
            if parsed.query:
                qs = parse_qs(parsed.query)
                for param in qs.keys():
                    if len(param) <= 30:
                        extracted_params.add(param)

            # Check for high-value / sensitive routes
            path_lower = parsed.path.lower()
            if any(k in path_lower for k in SENSITIVE_KEYWORDS):
                if u not in high_value:
                    high_value.append(u)
        except Exception:
            continue

    archive_data["sample_historical_urls"] = list(raw_urls)[:15]
    archive_data["discovered_parameters"] = sorted(list(extracted_params))[:25]
    archive_data["high_value_endpoints"] = high_value[:15]

    if high_value:
        findings.append({
            "id": "SEC-ARCHIVE-ENDPOINT-DISCOVERY",
            "title": f"Historical High-Value Endpoints Discovered ({len(high_value)} routes)",
            "severity": "Info",
            "category": "Reconnaissance & Asset Discovery",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": "CWE-200: Exposure of Sensitive Information",
            "details": f"Passive historical archive mining (Wayback Machine & AlienVault OTX) identified {len(raw_urls)} previously indexed URLs, including {len(high_value)} sensitive endpoints (such as API routes, administrative consoles, and staging paths). Organizations frequently deprecate homepage links while leaving backend endpoints unpatched and accessible.",
            "evidence": f"Sample archived endpoints: {', '.join(high_value[:5])}",
            "recommendation": "Review all deprecated application routes. Ensure legacy API versions and decommissioned portals are completely removed from web server routing rather than merely unlinked from the navigation."
        })

    return findings, archive_data

