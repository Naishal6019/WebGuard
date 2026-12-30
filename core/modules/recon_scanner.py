# Reconnaissance, Technology Fingerprinting, and Compliance Scanner
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import re
import xml.etree.ElementTree as ET
import json
import os

RULES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules", "technology_signatures.json")


def load_technology_signatures(path=RULES_PATH):
    """Load editable passive fingerprint signatures from a local JSON rule pack."""
    try:
        with open(path, encoding="utf-8") as rule_file:
            rules = json.load(rule_file)
    except (OSError, ValueError):
        return []
    return [rule for rule in rules if isinstance(rule, dict) and isinstance(rule.get("name"), str)] if isinstance(rules, list) else []


TECH_SIGNATURES = load_technology_signatures()

def scan_recon(session, base_url, response, soup, is_https=True, timeout=5):
    """
    Performs passive technology fingerprinting, robots.txt review, security.txt compliance, and mixed content checks.
    Returns: (findings_list, recon_data_dict)
    """
    findings = []
    body_text = response.text.lower()
    headers_lower = {k.lower(): v for k, v in response.headers.items()}

    # 1. Technology Fingerprinting
    detected_tech = []
    
    # Meta generator check
    meta_gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if meta_gen and meta_gen.get("content"):
        detected_tech.append({
            "name": meta_gen.get("content"),
            "type": "Meta Generator / CMS",
            "source": f'<meta name="generator" content="{meta_gen.get("content")}">'
        })

    versioned_products = []
    for tech in TECH_SIGNATURES:
        try:
            matches_header = any(
                key in headers_lower and (not value or value.lower() in headers_lower[key])
                for key, value in (tech.get("header_contains") or {}).items()
            )
            matches_body = any(token.lower() in body_text for token in tech.get("body_contains_any", []))
            if matches_header or matches_body:
                detected_tech.append({
                    "name": tech["name"],
                    "type": tech["type"],
                    "source": "HTTP header" if matches_header else "HTML signature"
                })
            if tech.get("cpe_vendor") and tech.get("cpe_product") and tech.get("version_header") and tech.get("version_regex"):
                value = headers_lower.get(tech["version_header"], "")
                match = re.search(tech["version_regex"], value)
                if match:
                    version = match.group("version")
                    versioned_products.append({
                        "name": tech["name"], "version": version,
                        "evidence": f"{tech['version_header']}: {value[:160]}",
                        "cpe_name": f"cpe:2.3:a:{tech['cpe_vendor']}:{tech['cpe_product']}:{version}:*:*:*:*:*:*:*",
                    })
        except Exception:
            continue

    # Deduplicate technologies by name
    seen = set()
    unique_tech = []
    for t in detected_tech:
        if t["name"].lower() not in seen:
            seen.add(t["name"].lower())
            unique_tech.append(t)

    # 2. robots.txt Analysis
    disallowed_paths = []
    discovered_paths = []
    sitemap_urls = []
    robots_url = urljoin(base_url.rstrip("/") + "/", "robots.txt")
    has_robots = False
    try:
        r_rob = session.get(robots_url, timeout=timeout, allow_redirects=False)
        if r_rob.status_code == 200 and ("text/plain" in r_rob.headers.get("Content-Type", "").lower() or "user-agent" in r_rob.text.lower()):
            has_robots = True
            for line in r_rob.text.splitlines():
                line = line.strip()
                if line.lower().startswith("disallow:"):
                    path_val = line.split(":", 1)[1].strip()
                    if path_val and path_val not in disallowed_paths:
                        disallowed_paths.append(path_val)
                        discovered_paths.append(path_val)
                elif line.lower().startswith("sitemap:"):
                    candidate = line.split(":", 1)[1].strip()
                    if candidate and urlparse(candidate).hostname == urlparse(base_url).hostname:
                        sitemap_urls.append(candidate)

            # Check if any sensitive paths are advertised in robots.txt
            sensitive_keywords = ["admin", "backup", "secret", "private", "internal", "config", "api"]
            flagged = [p for p in disallowed_paths if any(k in p.lower() for k in sensitive_keywords)]
            if flagged:
                findings.append({
                    "id": "SEC-ROBOTS-SENSITIVE",
                    "title": "Sensitive paths referenced in robots.txt",
                    "severity": "Low",
                    "category": "Information Disclosure",
                    "owasp": "A05:2021-Security Misconfiguration",
                    "cwe": "CWE-200",
                    "details": f"The robots.txt file discloses {len(flagged)} potentially sensitive endpoints to search engine crawlers and attackers: {', '.join(flagged[:4])}.",
                    "evidence": f"Found in robots.txt: {', '.join(flagged[:4])}",
                    "recommendation": "Do not rely on robots.txt for access control. Implement robust authentication and authorization."
                })
    except Exception:
        pass

    # Index URLs are public discovery data, not access controls. Follow one sitemapindex level (bounded).
    default_sitemap = urljoin(base_url.rstrip("/") + "/", "sitemap.xml")
    sitemap_urls.append(default_sitemap)
    sitemap_urls.append(urljoin(base_url.rstrip("/") + "/", "sitemap_index.xml"))
    seen_sitemaps = set()
    sitemap_queue = list(sitemap_urls)
    base_host = urlparse(base_url).hostname
    fetcher = session.cached_get if hasattr(session, "cached_get") else session.get
    while sitemap_queue and len(seen_sitemaps) < 5:
        sitemap_url = sitemap_queue.pop(0)
        if sitemap_url in seen_sitemaps:
            continue
        seen_sitemaps.add(sitemap_url)
        try:
            sitemap_response = fetcher(sitemap_url, timeout=timeout, allow_redirects=False)
            if sitemap_response.status_code != 200:
                continue
            xml_body = sitemap_response.content[:1_000_000]
            if b"<!DOCTYPE" in xml_body.upper() or b"<!ENTITY" in xml_body.upper():
                continue
            root = ET.fromstring(xml_body)
            root_tag = root.tag.rsplit("}", 1)[-1].lower()
            for node in root.iter():
                if node.tag.rsplit("}", 1)[-1].lower() != "loc" or not node.text:
                    continue
                discovered = node.text.strip()
                parsed_discovered = urlparse(discovered)
                if parsed_discovered.scheme in ("http", "https") and parsed_discovered.hostname == base_host:
                    if root_tag == "sitemapindex" and discovered not in seen_sitemaps and discovered not in sitemap_queue:
                        sitemap_queue.append(discovered)
                        continue
                    path = parsed_discovered.path or "/"
                    if parsed_discovered.query:
                        path += "?" + parsed_discovered.query
                    if path not in discovered_paths and len(discovered_paths) < 100:
                        discovered_paths.append(path)
        except Exception:
            continue

    # 2.5 Well-known & metadata file discovery (from core/rules/well_known_paths.json)
    from core.rules_loader import load_rule_pack
    well_known_candidates = load_rule_pack("well_known_paths.json", default=[
        ".well-known/openid-configuration",
        ".well-known/oauth-authorization-server",
        ".well-known/jwks.json",
        ".well-known/assetlinks.json",
        ".well-known/apple-app-site-association",
        ".well-known/change-password",
        "humans.txt",
        "manifest.json",
    ])
    well_known_found = []
    for wk_path in well_known_candidates:
        wk_url = urljoin(base_url.rstrip("/") + "/", wk_path)
        try:
            wk_resp = fetcher(wk_url, timeout=timeout, allow_redirects=False)
            if wk_resp.status_code == 200 and wk_resp.content:
                ctype = wk_resp.headers.get("Content-Type", "").lower()
                if "text/html" not in ctype or wk_path in ("humans.txt",):
                    well_known_found.append({"path": f"/{wk_path}", "url": wk_url, "content_type": ctype[:60]})
                    if f"/{wk_path}" not in discovered_paths and len(discovered_paths) < 100:
                        discovered_paths.append(f"/{wk_path}")
        except Exception:
            continue

    # 3. security.txt (RFC 9116) Compliance
    security_txt_url = urljoin(base_url.rstrip("/") + "/", ".well-known/security.txt")
    has_sec_txt = False
    try:
        r_sec = session.get(security_txt_url, timeout=timeout, allow_redirects=False)
        if r_sec.status_code == 200 and ("Contact:" in r_sec.text or "contact:" in r_sec.text.lower()):
            has_sec_txt = True
    except Exception:
        pass

    if not has_sec_txt:
        findings.append({
            "id": "SEC-SEC-TXT",
            "title": "Missing security.txt policy (RFC 9116)",
            "severity": "Info",
            "category": "Security Misconfiguration",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": "CWE-200",
            "details": "The site does not publish a security.txt file at /.well-known/security.txt to facilitate coordinated vulnerability reporting by security researchers.",
            "evidence": "404 or missing at /.well-known/security.txt",
            "recommendation": "Publish a RFC 9116-compliant security.txt file with your security contact details."
        })

    # 4. Mixed Content (HTTPS site loading HTTP assets)
    mixed_content = []
    if is_https:
        for tag, attr in [("script", "src"), ("img", "src"), ("link", "href"), ("iframe", "src")]:
            for node in soup.find_all(tag):
                val = node.get(attr, "")
                if isinstance(val, str) and val.startswith("http://"):
                    mixed_content.append({"tag": tag, "url": val[:180]})

        if mixed_content:
            findings.append({
                "id": "SEC-MIXED-CONTENT",
                "title": f"Mixed content detected ({len(mixed_content)} resources)",
                "severity": "Medium",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-311",
                "details": f"The HTTPS page references {len(mixed_content)} unencrypted HTTP asset(s). Browsers may block them or allow man-in-the-middle tampering.",
                "evidence": f"Sample HTTP asset: {mixed_content[0]['url']}",
                "recommendation": "Update all asset links to HTTPS or configure 'upgrade-insecure-requests' in CSP."
            })

    recon_data = {
        "technologies": unique_tech,
        "versioned_products": versioned_products,
        "robots_txt": {"present": has_robots, "disallowed_count": len(disallowed_paths), "sample": disallowed_paths[:8]},
        "sitemap_count": len(seen_sitemaps),
        "discovered_paths": discovered_paths[:100],
        "security_txt": {"present": has_sec_txt},
        "well_known_found": well_known_found,
        "mixed_content_count": len(mixed_content)
    }

    return findings, recon_data

