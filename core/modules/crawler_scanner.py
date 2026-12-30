# WebGuard Recursive Application Crawler, Endpoint Mapper & JavaScript Secret Miner
from urllib.parse import urlparse, urljoin, parse_qs
from bs4 import BeautifulSoup
import re
import requests

from core.rules_loader import compile_regex_rules, load_rule_pack

SENSITIVE_DISCOVERY_PATHS = [
    # Administrative & Management
    "admin/", "admin/login", "dashboard/", "login", "register", "manage/", "console/",
    # APIs, Documentation & Schemas
    "api/", "api/v1/", "api/v2/", "api-docs", "swagger-ui.html", "swagger.json", "openapi.json",
    "graphql", "graphiql", "altair", "api/graphql",
    # Metrics, Health & Diagnostics
    "metrics", "health", "actuator", "actuator/health", "actuator/env", "status", "debug/",
    # Well-known & Developer Artifacts
    ".well-known/", "docs/", "phpmyadmin/", "server-status", "server-info"
]

# Dynamic regex patterns loaded from core/rules/secret_patterns.json
def _load_secret_patterns():
    rules = compile_regex_rules(load_rule_pack("secret_patterns.json", default=[]))
    return [{"name": r["name"], "pattern": r["compiled"], "severity": r.get("severity", "High")} for r in rules if r.get("name")]


SECRET_REGEX_PATTERNS = _load_secret_patterns()

JS_ENDPOINT_REGEX = re.compile(r"""["'`](\/(?:api|v[0-9]+|graphql|auth|admin|internal|rest|users|account|webhooks?)(?:\/[a-zA-Z0-9_\-\{\}\.:]*){0,6})["'`]""")
WEBSOCKET_REGEX = re.compile(r"""wss?://[a-zA-Z0-9.\-_]+(?::[0-9]{2,5})?(?:/[a-zA-Z0-9._\-/]*)?""", re.IGNORECASE)

def crawl_and_map_endpoints(session, base_url, primary_html, max_crawl_pages=15, timeout=4, seed_urls=None):
    """
    Multi-stage recursive application crawler:
    - Extracts internal links, parameters, and form actions
    - Fetches and inspects JavaScript files for exposed API keys and secrets
    - Probes high-value administrative and API schema endpoints
    Returns: (findings_list, crawler_data_dict)
    """
    findings = []
    parsed_base = urlparse(base_url)
    base_domain = parsed_base.netloc.lower()

    def is_in_scope(url):
        return session.is_host_allowed(url) if hasattr(session, "is_host_allowed") else urlparse(url).netloc.lower() == base_domain

    discovered_links = set([base_url])
    visited_pages = set()
    discovered_endpoints = set()
    discovered_parameters = set()
    discovered_forms = []
    discovered_js_files = set()
    external_scripts_skipped = 0
    mined_secrets = []
    js_endpoints = set()
    source_maps_found = []
    websockets_found = set()
    fetcher = session.cached_get if hasattr(session, "cached_get") else session.get

    # Queue of pages to crawl
    queue = [base_url]

    # Helper function to parse HTML on a page
    def parse_page_content(page_url, html_content):
        nonlocal external_scripts_skipped
        soup = BeautifulSoup(html_content[:1_500_000], "html.parser")

        # 1. Extract Links
        for a in soup.find_all("a", href=True):
            href = a.get("href", "").strip()
            full_url = urljoin(page_url, href)
            parsed = urlparse(full_url)

            if is_in_scope(full_url):
                clean_url = full_url.split("#")[0]
                if clean_url not in discovered_links and len(discovered_links) < 60:
                    discovered_links.add(clean_url)
                    if clean_url not in visited_pages and len(queue) < max_crawl_pages:
                        queue.append(clean_url)

                if parsed.path:
                    discovered_endpoints.add(parsed.path)
                if parsed.query:
                    for p in parse_qs(parsed.query).keys():
                        discovered_parameters.add(p)

        # 2. Extract JavaScript Source Files
        for script in soup.find_all("script", src=True):
            src = script.get("src", "").strip()
            full_js_url = urljoin(page_url, src)
            if full_js_url.endswith(".js") or ".js?" in full_js_url:
                if is_in_scope(full_js_url):
                    discovered_js_files.add(full_js_url)
                else:
                    external_scripts_skipped += 1

        # 3. Extract Forms
        for form in soup.find_all("form"):
            action = form.get("action", "")
            method = form.get("method", "GET").upper()
            target_action = urljoin(page_url, action) if action else page_url
            inputs = form.find_all("input")
            input_names = [i.get("name") for i in inputs if i.get("name")]
            has_password = any(i.get("type") == "password" for i in inputs)
            has_csrf = any(any(k in (i.get("name") or "").lower() for k in ["csrf", "token", "_token"]) for i in inputs)

            form_meta = {
                "page": page_url,
                "action": target_action,
                "method": method,
                "inputs": input_names[:6],
                "has_password": has_password,
                "has_csrf": has_csrf
            }
            if len(discovered_forms) < 15:
                discovered_forms.append(form_meta)

            if has_password and not target_action.startswith("https://"):
                findings.append({
                    "id": "SEC-FORM-INSECURE-POST",
                    "title": "Password submission over plaintext HTTP",
                    "severity": "Critical",
                    "category": "Cryptographic Failures",
                    "owasp": "A02:2021-Cryptographic Failures",
                    "cwe": "CWE-319",
                    "details": f"A login/password form at {page_url} submits credentials to unencrypted HTTP endpoint: {target_action}.",
                    "evidence": f"Action: {target_action}",
                    "recommendation": "Enforce HTTPS on all authentication forms and endpoints."
                })

    # Stage 1: Parse primary HTML immediately
    parse_page_content(base_url, primary_html)
    visited_pages.add(base_url)

    # Reuse same-host paths discovered in robots.txt and sitemap.xml.
    for seed in seed_urls or []:
        seed_url = urljoin(base_url, seed)
        if is_in_scope(seed_url) and seed_url not in discovered_links and len(discovered_links) < 100:
            discovered_links.add(seed_url)
            if len(queue) < max_crawl_pages:
                queue.append(seed_url)

    # Stage 2: Crawl queued internal links up to max_crawl_pages
    while queue and len(visited_pages) < max_crawl_pages:
        current_url = queue.pop(0)
        if current_url in visited_pages:
            continue
        visited_pages.add(current_url)

        try:
            r = fetcher(current_url, timeout=timeout, allow_redirects=True)
            if r.status_code == 200 and "text/html" in r.headers.get("Content-Type", ""):
                parse_page_content(current_url, r.text)
        except Exception:
            continue

    # Stage 3: JavaScript Secret, Endpoint, WebSocket & Source Map Mining
    # Inspect top 15 discovered JS files for hardcoded secrets, hidden API routes, and .js.map files
    for js_url in list(discovered_js_files)[:15]:
        try:
            r_js = fetcher(js_url, timeout=timeout, allow_redirects=False)
            if r_js.status_code == 200:
                js_body = r_js.text[:500_000]
                for ep_match in JS_ENDPOINT_REGEX.findall(js_body):
                    if len(ep_match) <= 120 and ep_match not in js_endpoints:
                        js_endpoints.add(ep_match)
                        discovered_endpoints.add(ep_match)
                for ws_match in WEBSOCKET_REGEX.findall(js_body):
                    websockets_found.add(ws_match[:160])
                for secret_def in SECRET_REGEX_PATTERNS:
                    match = secret_def["pattern"].search(js_body)
                    if match:
                        matched_val = match.group(0)[:50]
                        mined_secrets.append({
                            "type": secret_def["name"],
                            "file": js_url,
                            "snippet": matched_val
                        })
                        findings.append({
                            "id": "SEC-JS-SECRET-EXPOSED",
                            "title": f"Sensitive {secret_def['name']} exposed in JavaScript",
                            "severity": "High",
                            "category": "Identification and Authentication Failures",
                            "owasp": "A07:2021-Identification and Authentication Failures",
                            "cwe": "CWE-798",
                            "details": f"A potential {secret_def['name']} was identified within publicly downloadable client-side JavaScript file: {js_url}.",
                            "evidence": f"Matched pattern in {js_url}: {matched_val[:25]}...",
                            "recommendation": "Remove hardcoded credentials from frontend scripts and use backend proxy handlers."
                        })
                        break
                # Check for exposed source map (.js.map)
                map_url = js_url.split("?", 1)[0] + ".map"
                if len(source_maps_found) < 5 and is_in_scope(map_url):
                    try:
                        r_map = fetcher(map_url, timeout=timeout, allow_redirects=False)
                        if r_map.status_code == 200 and '"sources"' in r_map.text[:2000]:
                            source_maps_found.append(map_url)
                            findings.append({
                                "id": "SEC-JS-SOURCEMAP-EXPOSED",
                                "title": f"JavaScript source map exposed: {urlparse(map_url).path}",
                                "severity": "Low",
                                "category": "Information Disclosure",
                                "owasp": "A05:2021-Security Misconfiguration",
                                "cwe": "CWE-540",
                                "details": f"A publicly readable JavaScript source map was found at {map_url}, revealing original source filenames and application logic.",
                                "evidence": f"HTTP 200 at {map_url}",
                                "recommendation": "Disable source map generation or restrict *.map files in production builds."
                            })
                    except Exception:
                        pass
        except Exception:
            continue

    # Stage 4: Probe High-Value Administrative & Schema Endpoints
    active_endpoints = []
    for path in SENSITIVE_DISCOVERY_PATHS:
        probe_url = urljoin(base_url.rstrip("/") + "/", path)
        try:
            r = fetcher(probe_url, timeout=timeout, allow_redirects=False)
            if r.status_code in (200, 401, 403):
                active_endpoints.append({
                    "path": f"/{path}",
                    "url": probe_url,
                    "status_code": r.status_code,
                    "content_type": r.headers.get("Content-Type", "")[:30]
                })

                if r.status_code == 200 and any(k in path for k in ["swagger", "openapi", "metrics", "actuator"]):
                    findings.append({
                        "id": "SEC-EXPOSED-DOCS",
                        "title": f"Exposed API documentation / schema: /{path}",
                        "severity": "Low",
                        "category": "Information Disclosure",
                        "owasp": "A05:2021-Security Misconfiguration",
                        "cwe": "CWE-200",
                        "details": f"The endpoint '{probe_url}' returned HTTP 200, disclosing internal route specifications.",
                        "evidence": f"HTTP {r.status_code} at {probe_url}",
                        "recommendation": "Restrict API documentation to authenticated administrative roles."
                    })
        except Exception:
            continue

    crawler_data = {
        "pages_crawled_count": len(visited_pages),
        "internal_links_count": len(discovered_links),
        "sample_links": sorted(list(discovered_links))[:20],
        "discovered_endpoints": sorted(list(discovered_endpoints))[:30],
        "discovered_parameters": sorted(list(discovered_parameters)),
        "discovered_js_count": len(discovered_js_files),
        "discovered_js_files": sorted(list(discovered_js_files))[:25],
        "js_endpoints": sorted(list(js_endpoints))[:50],
        "source_maps_found": source_maps_found,
        "websockets_found": sorted(list(websockets_found))[:20],
        "external_scripts_skipped_count": external_scripts_skipped,
        "mined_secrets": mined_secrets,
        "forms_count": len(discovered_forms),
        "sample_forms": discovered_forms[:6],
        "sensitive_endpoints_found": active_endpoints
    }

    return findings, crawler_data
