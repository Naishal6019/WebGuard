# WebGuard Advanced Subdomain Discovery & HTTPX Active Web Probing Engine
import socket
import time
import re
import secrets
import concurrent.futures
from urllib.parse import urlparse
import dns.resolver
import httpx
import requests
import ipaddress
from core.validator import is_disallowed_ip, normalize_allowed_hosts
from core.wordlist_manager import get_subdomain_wordlist, is_valid_wordlist_id, wordlist_is_installed, parse_custom_entries
from core.modules.subdomain_mutator import generate_subdomain_mutations

# Dynamic rule-pack based loader replaces the legacy hardcoded subdomain list.

TAKEOVER_SIGNATURES = [
    {"service": "GitHub Pages", "pattern": "There isn't a GitHub Pages site here"},
    {"service": "AWS S3 Bucket", "pattern": "NoSuchBucket"},
    {"service": "AWS S3 Bucket", "pattern": "The specified bucket does not exist"},
    {"service": "Heroku", "pattern": "herokucdn.com/error-pages/no-such-app.html"},
    {"service": "Heroku", "pattern": "No such app"},
    {"service": "Azure Web App", "pattern": "404 Web Site not found"},
    {"service": "Pantheon", "pattern": "Project doesnt exist"},
    {"service": "Surge.sh", "pattern": "project not found"},
    {"service": "Zendesk", "pattern": "Help Center Closed"},
    {"service": "Unbounce", "pattern": "The requested URL was not found on this server"}
]

def clean_domain(raw_input):
    """Normalizes input into a clean base domain (e.g. 'https://sub.example.com/path' -> 'example.com')."""
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("Enter a valid root domain.")
    raw = raw_input.strip()
    parsed = urlparse(raw if "://" in raw else "//" + raw)
    host = parsed.hostname
    normalized = normalize_allowed_hosts([host]) if host else []
    if not normalized:
        raise ValueError("Enter a valid root domain or hostname.")
    return normalized[0]

def query_crt_sh(domain, timeout=6):
    """Passively queries Certificate Transparency logs via crt.sh."""
    discovered = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        if r.status_code == 200:
            for item in r.json():
                for sub in item.get("name_value", "").split("\n"):
                    sub = sub.strip().lower().replace("*.", "")
                    if sub.endswith('.' + domain):
                        discovered.add(sub)
    except Exception:
        pass
    return discovered

def query_hackertarget(domain, timeout=5):
    """Queries HackerTarget public host search API."""
    discovered = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "WebGuard-Recon/2.0"})
        if r.status_code == 200 and "error" not in r.text.lower():
            for line in r.text.splitlines():
                parts = line.split(",")
                if parts and parts[0]:
                    host = parts[0].strip().lower()
                    if host.endswith('.' + domain):
                        discovered.add(host)
    except Exception:
        pass
    return discovered

def query_rapiddns(domain, timeout=6):
    """Passively queries RapidDNS public subdomain listing."""
    discovered = set()
    url = f"https://rapiddns.io/subdomain/{domain}?full=1#result"
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "WebGuard-Recon/2.2"})
        if r.status_code == 200:
            pattern = re.compile(rf"([a-zA-Z0-9._-]+\.{re.escape(domain)})", re.IGNORECASE)
            for match in pattern.findall(r.text[:250_000]):
                host = match.strip().lower().lstrip(".")
                if host.endswith("." + domain):
                    discovered.add(host)
    except Exception:
        pass
    return discovered


def query_anubis(domain, timeout=6):
    """Passively queries AnubisDB public subdomain API."""
    discovered = set()
    url = f"https://jldc.me/anubis/subdomains/{domain}"
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "WebGuard-Recon/2.2"})
        if r.status_code == 200:
            for item in r.json():
                if isinstance(item, str):
                    host = item.strip().lower().lstrip(".")
                    if host.endswith("." + domain):
                        discovered.add(host)
    except Exception:
        pass
    return discovered


def detect_wildcard_dns(domain, timeout=2.5):
    """Probe random non-existent labels to detect wildcard DNS records."""
    wildcard_ips = set()
    for _ in range(2):
        label = f"wg-wc-{secrets.token_hex(6)}.{domain}"
        try:
            addr = socket.getaddrinfo(label, 80, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for item in addr:
                wildcard_ips.add(str(ipaddress.ip_address(item[4][0])))
        except Exception:
            pass
    return wildcard_ips


def resolve_dns_fast(subdomain):
    """Performs quick DNS address resolution and CNAME inspection."""
    cname = None
    ip = None
    try:
        addr = socket.getaddrinfo(subdomain, 80, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if addr:
            resolved = [ipaddress.ip_address(item[4][0]) for item in addr]
            # This discovery workflow has no local-target opt-in. Do not actively
            # probe names that resolve to private, reserved, or link-local space.
            if any(is_disallowed_ip(candidate)[0] for candidate in resolved):
                return subdomain, None, None
            ip = str(resolved[0])
    except Exception:
        pass
    if ip:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 1.5
            resolver.lifetime = 1.5
            answers = resolver.resolve(subdomain, "CNAME")
            if answers:
                cname = str(answers[0].target).rstrip(".")
        except Exception:
            pass
    return subdomain, ip, cname

def probe_subdomain_with_httpx(subdomain, ip, timeout=5.0, cname=None):
    """
    Actively probes a resolving subdomain using httpx:
    - Tests HTTPS and HTTP protocols
    - Captures status code, latency, headers, title, server, and content length
    - Records provider error-page signatures as unverified manual-review leads.
    """
    result = {
        "subdomain": subdomain,
        "ip": ip,
        "cname": cname,
        "is_alive": False,
        "active_url": None,
        "http_status": None,
        "https_available": False,
        "response_time_ms": None,
        "title": "N/A",
        "server": "Unknown",
        "content_length": 0,
        "content_type": "",
        "technologies": [],
        "takeover_risk": None
    }

    # Prober preferences: Check HTTPS first, fallback to HTTP
    try:
        client = httpx.Client(
            http2=True,
            verify=False,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout,
            headers={"User-Agent": "WebGuard-Recon/2.0 (Active Pentest Probe)"}
        )
    except Exception:
        client = httpx.Client(
            http2=False,
            verify=False,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout,
            headers={"User-Agent": "WebGuard-Recon/2.0 (Active Pentest Probe)"}
        )

    try:
        for scheme in ["https", "http"]:
            target_url = f"{scheme}://{subdomain}"
            start_t = time.time()
            try:
                with client.stream("GET", target_url) as resp:
                    body = resp.read(64 * 1024 + 1)
                    truncated = len(body) > 64 * 1024
                    text_sample = body[:64 * 1024].decode("utf-8", errors="ignore")[:15000]
                    latency = round((time.time() - start_t) * 1000, 1)

                    title = "N/A"
                    title_match = re.search(r"<title[^>]*>(.*?)</title>", text_sample, re.IGNORECASE | re.DOTALL)
                    if title_match:
                        title = " ".join(title_match.group(1).split())[:70]

                    takeover_flag = None
                    for t_sig in TAKEOVER_SIGNATURES:
                        if t_sig["pattern"].lower() in text_sample.lower():
                            cname_note = f" (CNAME -> {cname})" if cname else "; CNAME ownership was not confirmed"
                            takeover_flag = f"Unverified provider error-page indicator ({t_sig['service']}){cname_note}"
                            break

                    server_hdr = resp.headers.get("server", "Unknown")
                    techs = []
                    lower_text = text_sample.lower()
                    lower_headers = str(resp.headers).lower()
                    if "cloudflare" in server_hdr.lower() or "cf-ray" in lower_headers:
                        techs.append("Cloudflare")
                    if "nginx" in server_hdr.lower():
                        techs.append("Nginx")
                    if "apache" in server_hdr.lower():
                        techs.append("Apache")
                    if "iis" in server_hdr.lower():
                        techs.append("Microsoft-IIS")
                    if "cloudfront" in lower_headers:
                        techs.append("AWS CloudFront")
                    if "wp-content" in lower_text:
                        techs.append("WordPress")
                    if "react" in lower_text or "data-reactroot" in lower_text:
                        techs.append("React")

                    result.update({
                        "is_alive": True,
                        "active_url": str(resp.url),
                        "http_status": resp.status_code,
                        "https_available": scheme == "https",
                        "response_time_ms": latency,
                        "title": title,
                        "server": server_hdr[:35],
                        "content_length": min(len(body), 64 * 1024),
                        "response_truncated": truncated,
                        "content_type": resp.headers.get("content-type", "").split(";")[0],
                        "technologies": techs,
                        "takeover_risk": takeover_flag
                    })
                break  # Successful probe
            except (httpx.RequestError, httpx.HTTPStatusError):
                continue
    finally:
        client.close()

    return result

def discover_subdomains(domain_input, max_workers=8, profile="standard", use_passive=False, wordlist_id="auto", custom_wordlist="", progress_callback=None):
    """
    Massive, High-Performance Subdomain Enumeration & Active HTTPX Probing Engine.
    Combines passive CT logs, HackerTarget, and expanded enterprise wordlists.
    Returns: Complete dictionary with detailed active subdomains list and DNS-only entries.
    """
    if profile not in ("quick", "standard", "deep"):
        raise ValueError("Choose the quick, standard, or deep discovery profile.")
    if not is_valid_wordlist_id(wordlist_id, "subdomains"):
        raise ValueError("Choose a valid DNS prefix wordlist.")
    if wordlist_id != "auto" and not wordlist_is_installed(wordlist_id):
        raise ValueError("Download or upload the selected wordlist before starting subdomain discovery.")
    max_workers = max(1, min(int(max_workers), 8))
    candidate_limit = {"quick": 60, "standard": 250, "deep": 500}[profile]
    wordlist_profile = "extended" if profile == "deep" else profile
    domain = clean_domain(domain_input)
    candidates = set()

    # 1. Passive Sources (CT Logs + HackerTarget + RapidDNS + AnubisDB)
    if use_passive:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as passive_exec:
            f_crt = passive_exec.submit(query_crt_sh, domain)
            f_ht = passive_exec.submit(query_hackertarget, domain)
            f_rd = passive_exec.submit(query_rapiddns, domain)
            f_an = passive_exec.submit(query_anubis, domain)
            for fut in (f_crt, f_ht, f_rd, f_an):
                candidates.update(fut.result())

    # 1.5 Wildcard DNS Detection
    wildcard_ips = detect_wildcard_dns(domain)

    # 2. Add Massive Active Wordlist Candidates (Curated + SecLists)
    custom_entries = parse_custom_entries(custom_wordlist, "subdomains")
    wordlist_prefixes = get_subdomain_wordlist(profile=wordlist_profile, list_id=wordlist_id, custom_entries=custom_entries)
    custom_keys = {entry.strip().lower() for entry in custom_entries}
    custom_candidates = {f"{prefix}.{domain}" for prefix in wordlist_prefixes if prefix.strip().lower() in custom_keys}
    wordlist_candidates = {f"{prefix}.{domain}" for prefix in wordlist_prefixes}
    for prefix in wordlist_prefixes:
        candidates.add(f"{prefix}.{domain}")

    candidate_list = sorted(custom_candidates)[:candidate_limit]
    candidate_list.extend(sorted(candidates - custom_candidates)[:max(0, candidate_limit - len(candidate_list))])
    custom_used = len(set(candidate_list).intersection(custom_candidates))
    wordlist_entries_used = len(set(candidate_list).intersection(wordlist_candidates))
    if progress_callback:
        progress_callback({"kind": "enum_stage", "stage": "dns", "completed": 0, "total": len(candidate_list), "message": f"Resolving {len(candidate_list)} candidate hostnames"})

    # 3. Fast Parallel DNS Resolution (Filter live domains & wildcard noise)
    resolving_domains = {}
    cname_map = {}
    wildcard_filtered = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as dns_exec:
        dns_futures = [dns_exec.submit(resolve_dns_fast, sub) for sub in candidate_list]
        for done, f in enumerate(concurrent.futures.as_completed(dns_futures), 1):
            sub, ip, cname = f.result()
            if ip:
                if wildcard_ips and ip in wildcard_ips and not cname:
                    wildcard_filtered += 1
                else:
                    resolving_domains[sub] = ip
                    if cname:
                        cname_map[sub] = cname
            if progress_callback:
                progress_callback({"kind": "enum_stage", "stage": "dns", "completed": done, "total": len(dns_futures), "resolved": len(resolving_domains), "message": f"DNS {done}/{len(dns_futures)} · {len(resolving_domains)} resolved"})

    # 3.5 Subdomain Permutation & Mutation Engine (dedicated budget so mutations always run)
    mutation_budget = min(80, max(20, candidate_limit // 4))
    if resolving_domains and mutation_budget > 0:
        mutations = generate_subdomain_mutations(list(resolving_domains.keys()), domain, max_mutations=mutation_budget)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as mut_exec:
            mut_futures = [mut_exec.submit(resolve_dns_fast, sub) for sub in mutations if sub not in resolving_domains]
            for done, f in enumerate(concurrent.futures.as_completed(mut_futures), 1):
                sub, ip, cname = f.result()
                if ip:
                    if wildcard_ips and ip in wildcard_ips and not cname:
                        wildcard_filtered += 1
                    else:
                        resolving_domains[sub] = ip
                        if cname:
                            cname_map[sub] = cname
                if progress_callback:
                    progress_callback({"kind": "enum_stage", "stage": "mutations", "completed": done, "total": len(mut_futures), "resolved": len(resolving_domains), "message": f"Checking related prefixes {done}/{len(mut_futures)}"})

    # 4. Active Probing with HTTPX
    active_results = []
    dns_only_results = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as probe_exec:
        probe_futures = {
            probe_exec.submit(probe_subdomain_with_httpx, sub, ip, 5.0, cname_map.get(sub)): sub
            for sub, ip in resolving_domains.items()
        }
        if progress_callback:
            progress_callback({"kind": "enum_stage", "stage": "http", "completed": 0, "total": len(probe_futures), "message": f"Probing {len(probe_futures)} DNS-resolved hosts"})
        for done, f in enumerate(concurrent.futures.as_completed(probe_futures), 1):
            res = f.result()
            if res["is_alive"]:
                active_results.append(res)
                if progress_callback:
                    progress_callback({"kind": "subdomain_result", "item": res})
            else:
                dns_item = {
                    "subdomain": res["subdomain"],
                    "ip": res["ip"],
                    "cname": cname_map.get(res["subdomain"]),
                    "status": "DNS Resolves (No HTTP Service)"
                }
                dns_only_results.append(dns_item)
                if progress_callback:
                    progress_callback({"kind": "subdomain_result", "item": dns_item})
            if progress_callback:
                progress_callback({"kind": "enum_stage", "stage": "http", "completed": done, "total": len(probe_futures), "message": f"HTTP probes {done}/{len(probe_futures)} · {len(active_results)} web services"})

    # Sort active subdomains: prioritize HTTP 200, then by response time
    active_results.sort(key=lambda x: (0 if x["http_status"] == 200 else 1, x["response_time_ms"] or 9999))
    dns_only_results.sort(key=lambda x: x["subdomain"])

    return {
        "base_domain": domain,
        "profile": profile,
        "wordlist_id": wordlist_id if wordlist_id != "auto" else "auto",
        "wordlist_entries_used": wordlist_entries_used,
        "custom_prefixes_provided": len(custom_entries),
        "custom_prefixes_used": custom_used,
        "passive_sources_enabled": bool(use_passive),
        "wildcard_dns_detected": bool(wildcard_ips),
        "wildcard_ips": sorted(wildcard_ips),
        "wildcard_filtered_count": wildcard_filtered,
        "candidate_limit": candidate_limit,
        "total_candidates": len(candidate_list),
        "total_dns_resolved": len(resolving_domains),
        "active_count": len(active_results),
        "dns_only_count": len(dns_only_results),
        "inactive_count": max(0, len(candidate_list) - len(resolving_domains)),
        "subdomains": active_results,
        "dns_only": dns_only_results
    }
