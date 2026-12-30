"""Lightweight DNS & HTTP load balancer detector (lbd-style)."""

import dns.resolver


STICKY_COOKIE_HINTS = ("awsalb", "awsalbcors", "bigipserver", "routeid", "jsessionid", "serverid", "incap_ses", "cf_clearance")


def detect_load_balancer(session, target_url, hostname, timeout=4, probes=3):
    """
    Checks for multiple A/AAAA DNS records and HTTP response variations
    (Server header, sticky-session cookies, Via/X-Cache headers).
    """
    ips = set()
    resolver = dns.resolver.Resolver()
    resolver.timeout = min(timeout, 3)
    resolver.lifetime = min(timeout, 3)
    for qtype in ("A", "AAAA"):
        try:
            for r in resolver.resolve(hostname, qtype):
                ips.add(str(r))
        except Exception:
            pass

    servers = set()
    via_values = set()
    sticky_cookies = set()
    status_codes = []
    for _ in range(max(1, min(int(probes), 4))):
        try:
            resp = session.get(target_url, timeout=timeout, allow_redirects=False)
            status_codes.append(int(resp.status_code))
            if resp.headers.get("Server"):
                servers.add(resp.headers["Server"][:80])
            if resp.headers.get("Via"):
                via_values.add(resp.headers["Via"][:80])
            cookie_hdr = (resp.headers.get("Set-Cookie") or "").lower()
            for hint in STICKY_COOKIE_HINTS:
                if hint in cookie_hdr:
                    sticky_cookies.add(hint)
        except Exception:
            break

    indicators = []
    if len(ips) > 1:
        indicators.append(f"Multiple DNS addresses ({len(ips)}): {', '.join(sorted(ips)[:6])}")
    if len(servers) > 1:
        indicators.append(f"Multiple Server header values: {', '.join(sorted(servers))}")
    if via_values:
        indicators.append(f"Via proxy header observed: {', '.join(sorted(via_values)[:3])}")
    if sticky_cookies:
        indicators.append(f"Sticky-session cookie hint(s): {', '.join(sorted(sticky_cookies))}")

    return {
        "hostname": hostname,
        "load_balancer_detected": bool(indicators),
        "dns_addresses": sorted(ips),
        "servers_seen": sorted(servers),
        "sticky_cookie_hints": sorted(sticky_cookies),
        "status_codes": status_codes,
        "indicators": indicators,
    }
