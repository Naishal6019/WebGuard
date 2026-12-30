"""Lookalike / typosquat domain generator (pure-Python urlcrazy-style helper)."""

import socket
import ipaddress
import concurrent.futures
from core.validator import is_disallowed_ip

ALTERNATE_TLDS = ("com", "net", "org", "io", "co", "info", "biz", "xyz", "app", "dev")
HOMOGLYPHS = {"o": "0", "l": "1", "i": "1", "a": "4", "e": "3", "s": "5"}


def generate_lookalike_domains(domain, max_variants=40):
    """Generate bounded typosquat / lookalike domain candidates for a root domain."""
    clean = (domain or "").strip().lower().rstrip(".")
    if "." not in clean:
        return []
    parts = clean.split(".")
    label = parts[0]
    tld = ".".join(parts[1:])
    candidates = []
    seen = {clean}

    def add(name):
        if name not in seen and len(candidates) < max_variants:
            seen.add(name)
            candidates.append(name)

    # 1. Character omission
    for i in range(len(label)):
        if len(label) > 2:
            add(f"{label[:i] + label[i+1:]}.{tld}")
    # 2. Adjacent transposition
    for i in range(len(label) - 1):
        if label[i] != label[i + 1]:
            swapped = label[:i] + label[i + 1] + label[i] + label[i + 2:]
            add(f"{swapped}.{tld}")
    # 3. Character repetition
    for i in range(len(label)):
        add(f"{label[:i] + label[i] + label[i:]}.{tld}")
    # 4. Homoglyph / digit substitution
    for i, ch in enumerate(label):
        if ch in HOMOGLYPHS:
            add(f"{label[:i] + HOMOGLYPHS[ch] + label[i+1:]}.{tld}")
    # 5. Alternate TLDs
    for alt in ALTERNATE_TLDS:
        if alt != tld:
            add(f"{label}.{alt}")

    return candidates


def check_lookalike_domains(domain, resolve=False, max_variants=30, max_workers=6):
    """Generate lookalike domains and optionally check DNS resolution (public IPs only)."""
    variants = generate_lookalike_domains(domain, max_variants=max_variants)
    results = []
    if not resolve:
        return {"domain": domain, "variants_count": len(variants), "resolved_count": 0, "variants": [{"domain": v, "ip": None} for v in variants]}

    def probe(host):
        try:
            info = socket.getaddrinfo(host, 80, socket.AF_UNSPEC, socket.SOCK_STREAM)
            if info:
                ip_str = info[0][4][0]
                if not is_disallowed_ip(ipaddress.ip_address(ip_str))[0]:
                    return {"domain": host, "ip": ip_str}
        except Exception:
            pass
        return {"domain": host, "ip": None}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(int(max_workers), 8))) as pool:
        results = list(pool.map(probe, variants))

    resolved = [r for r in results if r["ip"]]
    return {
        "domain": domain,
        "variants_count": len(variants),
        "resolved_count": len(resolved),
        "resolved": resolved,
        "variants": results,
    }
