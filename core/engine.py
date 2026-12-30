import time
import math
import concurrent.futures
import requests
from bs4 import BeautifulSoup
from core.validator import normalize_allowed_hosts, validate_target
from core.http_session import ScopedSession
from core.check_runner import CheckRunner
from core.modules.headers_scanner import scan_headers
from core.modules.ssl_scanner import check_ssl_tls
from core.modules.sensitive_files_scanner import scan_sensitive_files
from core.modules.directory_scanner import scan_directories
from core.modules.cors_cookie_scanner import scan_cookies, scan_cors
from core.modules.recon_scanner import scan_recon
from core.modules.crawler_scanner import crawl_and_map_endpoints
from core.modules.dns_scanner import audit_dns_security
from core.modules.port_scanner import scan_target_ports
from core.modules.waf_detector import detect_waf
from core.modules.api_auditor import audit_api_endpoints
from core.modules.extension_permutator import scan_backup_permutations
from core.modules.favicon_scanner import scan_favicon
from core.modules.archive_miner import mine_historical_endpoints
from core.modules.asn_lookup import lookup_asn_and_network
from core.modules.jwt_analyzer import scan_jwt_exposures
from core.modules.bucket_checker import audit_s3_buckets_and_links
from core.modules.vhost_scanner import discover_vhosts
from core.modules.param_miner import mine_parameters
from core.modules.email_harvester import harvest_emails
from core.modules.load_balancer_detector import detect_load_balancer
from core.modules.cms_scanner import scan_cms
from core.modules.template_runner import run_http_templates
from core.modules.vulnerability_scanner import (
    check_clickjacking,
    check_http_enforcement,
    check_open_redirect_heuristics,
    check_xss_reflection_heuristics
)
from core.scoring import calculate_score, generate_executive_summary
from core.remediation import get_remediation_for_issue
from core.impact_analysis import enrich_finding_with_threat_intel
from core.cve_intel import lookup_cves_for_products
from core.wordlist_manager import WORDLIST_CHOICES, is_valid_wordlist_id, wordlist_is_installed, parse_custom_entries

TIMEOUT = 6
MAX_RESPONSE_BYTES = 1_500_000

def run_webguard_scan(raw_url, allow_local=None, timeout=TIMEOUT, allowed_hosts=None, request_limit=300, min_interval=0.1, profile="standard", external_intel=False, cve_lookup=False, web_wordlist="auto", custom_wordlist="", progress_callback=None, cancel_event=None):
    """
    Executes a comprehensive, non-destructive security assessment against the target URL.
    Returns: Complete results dictionary.
    """
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        raise ValueError("Timeout must be a positive number of seconds.")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a positive number of seconds.")
    try:
        request_limit = int(request_limit)
        min_interval = float(min_interval)
    except (TypeError, ValueError):
        raise ValueError("Request limit and delay must be valid numbers.")
    if not 1 <= request_limit <= 5000:
        raise ValueError("Request limit must be between 1 and 5,000.")
    if not math.isfinite(min_interval) or not 0 <= min_interval <= 10:
        raise ValueError("Minimum request delay must be between 0 and 10 seconds.")
    if profile not in ("quick", "standard", "deep"):
        raise ValueError("Scan profile must be quick, standard, or deep.")
    if not is_valid_wordlist_id(web_wordlist, "discovery"):
        raise ValueError("Choose a valid web/API path wordlist.")
    if web_wordlist != "auto" and not wordlist_is_installed(web_wordlist):
        raise ValueError("Download or upload the selected wordlist before starting this scan.")
    custom_entries = parse_custom_entries(custom_wordlist, "discovery")
    allowed_hosts = normalize_allowed_hosts(allowed_hosts)

    start_time = time.time()
    target_url, parsed_url, resolved_ip = validate_target(raw_url, allow_local=allow_local)
    is_https = parsed_url.scheme == "https"

    session = ScopedSession(
        parsed_url.hostname,
        allow_local=allow_local,
        allowed_hosts=allowed_hosts,
        request_limit=request_limit,
        min_interval=min_interval,
    )
    checks = CheckRunner(session, progress_callback=progress_callback, cancel_event=cancel_event, total_checks=28)
    session.headers.update({
        "User-Agent": "WebGuard-Security-Assessment/2.0 (Authorized Audit Engine)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5"
    })

    # Step 1: Fetch primary page response
    primary_started = time.perf_counter()
    try:
        response = session.get(
            target_url,
            timeout=timeout,
            allow_redirects=True,
        )
        checks.checks.append({
            "name": "Primary page request",
            "status": "completed",
            "duration_ms": round((time.perf_counter() - primary_started) * 1000),
            "request_failures": 0,
            "diagnostics": "complete",
        })
        checks.publish("Primary page request")
    except requests.exceptions.SSLError as ssl_err:
        raise ValueError(f"SSL/TLS Connection Error: {str(ssl_err)[:180]}")
    except requests.exceptions.ConnectionError:
        raise ValueError(f"Connection to '{target_url}' failed. Server is unreachable or timed out.")
    except Exception as exc:
        raise ValueError(f"Scan failed: {str(exc)[:180]}")

    soup = BeautifulSoup(response.text[:MAX_RESPONSE_BYTES], "html.parser")
    page_title = soup.title.get_text(" ", strip=True) if soup.title else "No Title Found"

    all_findings = []

    def publish_findings(items):
        items = list(items or [])
        all_findings.extend(items)
        if items and progress_callback:
            progress_callback({"kind": "findings", "items": items})

    # Step 1.5: WAF & Edge Gateway Detection
    waf_info = checks.run("WAF fingerprint", lambda: detect_waf(response), {}) or {}
    if waf_info.get("is_behind_waf"):
        publish_findings([{
            "id": "SEC-WAF-DETECTED",
            "title": f"Edge Protection Layer Detected: {waf_info['primary_waf']}",
            "severity": "Info",
            "category": "Architecture & Perimeter",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": "CWE-693",
            "details": f"Response signatures suggest {waf_info['primary_waf']} ({waf_info['waf_type']}). Its configuration and effectiveness were not verified.",
            "evidence": f"Edge signatures matched in response headers/cookies ({', '.join(d['name'] for d in waf_info.get('all_detected', []))}).",
            "recommendation": "Ensure WAF rulesets (OWASP Core Rule Set / Managed Rules) are actively in blocking mode rather than detection-only mode."
        }])

    # Parallelize independent DNS, port, TLS, and opt-in external intel checks
    asn_data = {"ip": resolved_ip, "asn": "Not queried", "org": "Not queried", "network_cidr": "Unknown"}
    archive_data = {"historical_urls_count": 0, "sample_historical_urls": [], "discovered_parameters": [], "high_value_endpoints": []}
    tls_info = {"status": "Not Checked (HTTP)"}
    dns_data = {}
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as side_exec:
        f_tls = side_exec.submit(
            checks.run,
            "TLS configuration",
            lambda: check_ssl_tls(parsed_url.hostname, port=parsed_url.port or 443, timeout=timeout),
            ([], {"status": "Check failed"}),
            "best_effort",
        ) if is_https else None
        f_dns = side_exec.submit(
            checks.run,
            "DNS and email security",
            lambda: audit_dns_security(parsed_url.hostname, timeout=timeout),
            ([], {}),
            "best_effort",
        )
        f_ports = side_exec.submit(
            checks.run,
            "Common port probe",
            lambda: scan_target_ports(resolved_ip, timeout=min(timeout, 1.5), profile=profile),
            ([], []),
            "best_effort",
        )
        f_asn = side_exec.submit(
            checks.run,
            "ASN and network lookup",
            lambda: lookup_asn_and_network(resolved_ip, timeout=min(timeout, 3)),
            asn_data,
            "best_effort",
        ) if external_intel else None
        f_arch = side_exec.submit(
            checks.run,
            "Historical endpoint lookup",
            lambda: mine_historical_endpoints(parsed_url.hostname, timeout=min(timeout, 4)),
            ([], archive_data),
            "best_effort",
        ) if external_intel else None

        # Run lightweight header/cookie/CORS checks on the main thread while DNS/ports/TLS execute
        hdr_findings, headers_table, info_leakage = checks.run(
            "Security headers", lambda: scan_headers(response.headers, is_https=is_https), ([], [], {})
        )
        publish_findings(hdr_findings)

        cookie_findings, cookies_summary = checks.run("Cookie attributes", lambda: scan_cookies(response, is_https=is_https), ([], {}))
        publish_findings(cookie_findings)

        cors_findings, cors_info = checks.run("CORS policy", lambda: scan_cors(session, target_url, response.headers, timeout=timeout), ([], {}))
        publish_findings(cors_findings)

        # Collect parallel results
        if f_tls is not None:
            tls_findings, tls_info = f_tls.result()
            publish_findings(tls_findings)
        else:
            checks.skip("TLS configuration", "Target uses HTTP")

        dns_findings, dns_data = f_dns.result()
        publish_findings(dns_findings)

        port_findings, open_ports = f_ports.result()
        publish_findings(port_findings)

        if f_asn is not None and f_arch is not None:
            asn_data = f_asn.result() or asn_data
            archive_findings, archive_data = f_arch.result()
            publish_findings(archive_findings)
        else:
            checks.skip("ASN and network lookup", "External intelligence lookups were not enabled")
            checks.skip("Historical endpoint lookup", "External intelligence lookups were not enabled")

    # Step 6: Content-Verified Sensitive Files
    sens_findings, exposed_files = checks.run("Sensitive files", lambda: scan_sensitive_files(session, target_url, timeout=timeout), ([], []))
    publish_findings(sens_findings)

    # Step 7: Directory Listing
    path_profile = "extended" if profile == "deep" else profile
    wordlist_usage = {}
    dir_findings, exposed_dirs = checks.run(
        "Directory and path enumeration",
        lambda: scan_directories(session, target_url, timeout=timeout, profile=path_profile, wordlist_id=web_wordlist, custom_entries=custom_entries, progress_callback=progress_callback, usage_out=wordlist_usage),
        ([], []),
    )
    publish_findings(dir_findings)

    # Step 8: Reconnaissance & Compliance
    recon_findings, recon_data = checks.run("Technology reconnaissance", lambda: scan_recon(session, target_url, response, soup, is_https=is_https, timeout=timeout), ([], {}))
    publish_findings(recon_findings)

    cve_context = {"status": "not_enabled", "matches": [], "message": "NVD correlation was not enabled."}
    if cve_lookup:
        cve_context = checks.run(
            "Exact-version CVE correlation",
            lambda: lookup_cves_for_products((recon_data or {}).get("versioned_products", []), timeout=timeout),
            cve_context,
            diagnostics="best_effort",
        ) or cve_context
    else:
        checks.skip("Exact-version CVE correlation", "NVD correlation was not enabled")

    # Step 8.5: Favicon Cryptographic MurmurHash3 Fingerprinting
    fav_findings, favicon_data = checks.run("Favicon fingerprint", lambda: scan_favicon(session, target_url, soup=soup, timeout=timeout), ([], {}))
    publish_findings(fav_findings)

    # Step 9: Deep Crawler & Attack Surface Mapping
    crawl_findings, crawler_data = checks.run(
        "Same-host crawler",
        lambda: crawl_and_map_endpoints(
            session, target_url, response.text,
            max_crawl_pages={"quick": 8, "standard": 15, "deep": 30}[profile],
            timeout=timeout,
            seed_urls=(recon_data or {}).get("discovered_paths", []),
        ),
        ([], {}),
    )
    publish_findings(crawl_findings)

    # Step 9.5: GraphQL & API Introspection Auditor
    api_findings, api_data = checks.run("API and GraphQL checks", lambda: audit_api_endpoints(session, target_url, timeout=timeout), ([], {}))
    publish_findings(api_findings)

    # Step 9.6: Source Code & Backup File Permutator
    sample_links = crawler_data.get("sample_links", []) if crawler_data else []
    backup_findings, exposed_backups = checks.run("Backup permutations", lambda: scan_backup_permutations(
        session, target_url, discovered_links=sample_links, timeout=timeout
    ), ([], []))
    publish_findings(backup_findings)

    # Step 9.7: JSON Web Token (JWT) Security Analyzer
    jwt_findings, jwt_data = checks.run("JWT exposure analysis", lambda: scan_jwt_exposures(response.headers, response.text), ([], {}))
    publish_findings(jwt_findings)

    # Step 9.8: Dangling AWS S3 Bucket Hijack Checker
    s3_findings, bucket_data = checks.run("S3 reference checks", lambda: audit_s3_buckets_and_links(session, response.text, target_url, timeout=timeout), ([], {}))
    publish_findings(s3_findings)

    # Step 11.5: Virtual Host Discovery & Parameter Mining (DNS & ports already completed in parallel above)
    vhost_findings, vhost_data = checks.run(
        "Virtual host discovery",
        lambda: discover_vhosts(session, target_url, hostname=parsed_url.hostname, timeout=min(timeout, 4), max_probes={"quick": 8, "standard": 16, "deep": 24}[profile]),
        ([], {}),
        diagnostics="best_effort",
    )
    publish_findings(vhost_findings)

    known_params = set()
    if crawler_data:
        known_params.update(crawler_data.get("discovered_parameters", []))
    if api_data:
        known_params.update(api_data.get("openapi_parameters", []))
    if archive_data:
        known_params.update(archive_data.get("discovered_parameters", []))

    param_findings, param_data = checks.run(
        "Parameter mining",
        lambda: mine_parameters(session, target_url, known_params=known_params, timeout=min(timeout, 4), max_probes={"quick": 6, "standard": 12, "deep": 24}[profile]),
        ([], {}),
        diagnostics="best_effort",
    )
    publish_findings(param_findings)

    harvested_emails = harvest_emails(response.text)

    lbd_data = checks.run(
        "Load balancer detection",
        lambda: detect_load_balancer(session, target_url, parsed_url.hostname, timeout=min(timeout, 4), probes=2),
        {},
        diagnostics="best_effort",
    ) or {}

    cms_findings, cms_data = checks.run(
        "CMS reconnaissance",
        lambda: scan_cms(session, target_url, timeout=min(timeout, 4)),
        ([], {}),
        diagnostics="best_effort",
    )
    publish_findings(cms_findings)

    tpl_findings, template_data = checks.run(
        "HTTP template checks",
        lambda: run_http_templates(session, target_url, timeout=min(timeout, 4)),
        ([], {}),
        diagnostics="best_effort",
    )
    publish_findings(tpl_findings)

    # Step 12: Safe Vulnerability Heuristics
    clickjack_findings = checks.run("Frame protection", lambda: check_clickjacking(response.headers), []) or []
    publish_findings(clickjack_findings)

    https_findings = checks.run("HTTP to HTTPS enforcement", lambda: check_http_enforcement(session, parsed_url, primary_response=response, timeout=timeout), []) or []
    publish_findings(https_findings)

    redirect_findings = checks.run("Open redirect heuristic", lambda: check_open_redirect_heuristics(session, target_url, timeout=timeout), []) or []
    publish_findings(redirect_findings)

    xss_findings = checks.run("Reflected input heuristic", lambda: check_xss_reflection_heuristics(session, target_url, timeout=timeout), []) or []
    publish_findings(xss_findings)

    # Step 13: Enrich findings with remediation data & deep threat intel
    for finding in all_findings:
        issue_id = finding.get("id", "")
        # Match remediation by ID prefix or exact match
        rem_code = issue_id.split("-")[0] + "-" + issue_id.split("-")[1] if "-" in issue_id else issue_id
        rem_data = get_remediation_for_issue(issue_id)
        if rem_data["title"] == "General Security Remediation" and rem_code != issue_id:
            rem_data = get_remediation_for_issue(rem_code)

        finding["remediation_details"] = rem_data.get("details", "")
        finding["remediation_configs"] = rem_data.get("configs", {})
        if "recommendation" not in finding or not finding["recommendation"]:
            finding["recommendation"] = rem_data.get("fix_advice", "Follow OWASP guidelines.")

        # Deep Threat Impact & Blast Radius analysis
        enrich_finding_with_threat_intel(finding)

    # Sort findings by severity priority
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    all_findings.sort(key=lambda x: sev_order.get(x.get("severity", "Low"), 5))

    # Step 12: Calculate Score and Executive Summary
    score, grade, counts, owasp_breakdown = calculate_score(all_findings)
    exec_summary = generate_executive_summary(score, grade, counts, target_url)

    duration = round(time.time() - start_time, 2)

    return {
        "url": target_url,
        "resolved_ip": resolved_ip,
        "hostname": parsed_url.hostname,
        "status_code": response.status_code,
        "page_title": page_title,
        "duration_seconds": duration,
        "discovery_profile": profile,
        "web_wordlist": web_wordlist if is_valid_wordlist_id(web_wordlist, "discovery") else "auto",
        "wordlist_usage": wordlist_usage,
        "score": score,
        "grade": grade,
        "counts": counts,
        "executive_summary": exec_summary,
        "owasp_breakdown": owasp_breakdown,
        "findings": all_findings,
        "headers_table": headers_table,
        "tls_info": tls_info,
        "cookies_summary": cookies_summary,
        "cors_info": cors_info,
        "exposed_files": exposed_files,
        "exposed_directories": exposed_dirs,
        "recon_data": recon_data,
        "cve_context": cve_context,
        "crawler_data": crawler_data,
        "dns_data": dns_data,
        "open_ports": open_ports,
        "info_leakage": info_leakage,
        "waf_info": waf_info,
        "api_data": api_data,
        "exposed_backups": exposed_backups,
        "favicon_data": favicon_data,
        "asn_data": asn_data,
        "archive_data": archive_data,
        "jwt_data": jwt_data,
        "bucket_data": bucket_data,
        "vhost_data": vhost_data,
        "param_data": param_data,
        "harvested_emails": harvested_emails,
        "lbd_data": lbd_data,
        "cms_data": cms_data,
        "template_data": template_data,
        "coverage": {
            **checks.summary(),
            "request_failures": session.failures,
            "request_failure_count": session.failure_count,
            "request_failure_limit": 100,
            "requests_sent": session.outbound_count,
            "request_limit": session.request_limit,
            "min_interval_seconds": session.min_interval,
            "approved_hosts": sorted(session.allowed_hosts),
            "http_status_counts": session.status_counts,
            "rate_limited": session.rate_limited,
            "retry_after": session.retry_after,
            "external_intel_enabled": bool(external_intel),
            "cve_lookup_enabled": bool(cve_lookup),
            "discovery_profile": profile,
        }
    }

