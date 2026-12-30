# DNS reconnaissance and email-security checks.
import dns.resolver
import dns.query
import dns.zone
import dns.reversename
import re
import ipaddress
from core.validator import is_disallowed_ip
from core.rules_loader import load_rule_pack

_dns_rules = load_rule_pack("dns_rules.json", default={})
DKIM_SELECTORS = tuple(_dns_rules.get("dkim_selectors") or ("default", "selector1", "selector2", "google", "k1", "mail", "s1", "s2"))
SRV_SERVICES = tuple(_dns_rules.get("srv_services") or (
    "_sip._tls", "_autodiscover._tcp", "_ldap._tcp",
    "_kerberos._tcp", "_xmpp-server._tcp", "_imaps._tcp", "_submission._tcp",
))

CLOUD_TAKEOVER_CNAME_PATTERNS = list(_dns_rules.get("cloud_takeover_cnames") or [
    "github.io",
    "s3.amazonaws.com",
    "herokuapp.com",
    "azurewebsites.net",
    "ghost.io",
    "surge.sh",
    "pantheonsite.io",
    "zendesk.com",
    "readme.io",
    "freshdesk.com",
    "unbouncepages.com",
    "bitbucket.io"
])

def audit_dns_security(domain, timeout=5):
    """
    Performs comprehensive DNS infrastructure enumeration and audits:
    - SPF & DMARC anti-spoofing policies
    - CAA (Certificate Authority Authorization) records
    - Name Servers (NS) & Start of Authority (SOA)
    - External CNAME dependencies (not takeover verification)
    Returns: (findings_list, dns_data_dict)
    """
    findings = []
    dns_data = {
        "domain": domain,
        "a_records": [],
        "aaaa_records": [],
        "cname_records": [],
        "mx_records": [],
        "ns_records": [],
        "soa_record": None,
        "caa_records": [],
        "txt_records": [],
        "dmarc_record": None,
        "spf_record": None,
        "spf_lookup_count": 0,
        "dmarc_policy": "Missing",
        "dkim_selectors_found": [],
        "dnssec_enabled": False,
        "mta_sts_record": None,
        "tls_rpt_record": None,
        "bimi_record": None,
        "srv_records": [],
        "ptr_records": [],
        "axfr_vulnerable_ns": [],
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    # 1. Query A & AAAA Records
    for qtype, key in [("A", "a_records"), ("AAAA", "aaaa_records")]:
        try:
            answers = resolver.resolve(domain, qtype)
            dns_data[key] = [str(r) for r in answers]
        except Exception:
            pass

    # 2. Query CNAME records. A provider match alone does not prove a dangling resource.
    try:
        cname_answers = resolver.resolve(domain, "CNAME")
        dns_data["cname_records"] = [str(r.target).rstrip(".") for r in cname_answers]
        for cname in dns_data["cname_records"]:
            for cloud_service in CLOUD_TAKEOVER_CNAME_PATTERNS:
                if cloud_service in cname.lower():
                    findings.append({
                        "id": "RECON-DNS-CNAME-CLOUD",
                        "title": f"External cloud CNAME observed: {cname}",
                        "severity": "Info",
                        "category": "Reconnaissance",
                        "owasp": "",
                        "cwe": "",
                        "confidence": "low",
                        "validation": "observation",
                        "details": f"The DNS record points to '{cname}', a third-party service. This observation does not establish that the resource is unclaimed or vulnerable to takeover.",
                        "evidence": f"CNAME -> {cname}",
                        "recommendation": "Confirm the destination service is expected and remains under the organization’s control."
                    })
    except Exception:
        pass

    # 3. Query MX Records
    try:
        mx_answers = resolver.resolve(domain, "MX")
        dns_data["mx_records"] = [f"{r.preference} {r.exchange}" for r in mx_answers]
    except Exception:
        pass

    # 4. Query Name Servers (NS) & SOA
    try:
        ns_answers = resolver.resolve(domain, "NS")
        dns_data["ns_records"] = [str(r.target).rstrip(".") for r in ns_answers]
    except Exception:
        pass

    try:
        soa_answers = resolver.resolve(domain, "SOA")
        if soa_answers:
            r = soa_answers[0]
            dns_data["soa_record"] = f"MNAME: {r.mname} | RNAME: {r.rname} | Serial: {r.serial}"
    except Exception:
        pass

    # 5. Query CAA Records (Certificate Authority Authorization - RFC 8659)
    try:
        caa_answers = resolver.resolve(domain, "CAA")
        dns_data["caa_records"] = [f"{r.flags} {r.tag} \"{r.value}\"" for r in caa_answers]
    except Exception:
        pass

    if not dns_data["caa_records"]:
        findings.append({
            "id": "SEC-DNS-NO-CAA",
            "title": "Missing CAA (Certification Authority Authorization) Record",
            "severity": "Low",
            "category": "Cryptographic Failures",
            "owasp": "A02:2021-Cryptographic Failures",
            "cwe": "CWE-295",
            "details": f"Domain '{domain}' does not publish a CAA record. Any public Certificate Authority worldwide can issue SSL/TLS certificates for this domain.",
            "evidence": "No CAA DNS records found.",
            "recommendation": "Configure CAA records specifying authorized certificate authorities (e.g. 'issue \"letsencrypt.org\"')."
        })

    # 6. Query TXT & Extract SPF
    try:
        txt_answers = resolver.resolve(domain, "TXT")
        for r in txt_answers:
            txt_val = "".join([part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part) for part in r.strings])
            dns_data["txt_records"].append(txt_val)
            if txt_val.startswith("v=spf1"):
                dns_data["spf_record"] = txt_val
    except Exception:
        pass

    # 7. Query DMARC (_dmarc.domain)
    dmarc_domain = f"_dmarc.{domain}"
    try:
        dmarc_answers = resolver.resolve(dmarc_domain, "TXT")
        for r in dmarc_answers:
            val = "".join([part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part) for part in r.strings])
            if val.startswith("v=DMARC1"):
                dns_data["dmarc_record"] = val
                for directive in val.split(";"):
                    directive = directive.strip()
                    if directive.startswith("p="):
                        dns_data["dmarc_policy"] = directive.split("=")[1].strip()
    except Exception:
        pass

    # 7.5. Extended DNS Security & Email Recon (DNSSEC, DKIM, MTA-STS, TLS-RPT, BIMI, SRV, PTR, AXFR)
    try:
        dnskey_answers = resolver.resolve(domain, "DNSKEY")
        dns_data["dnssec_enabled"] = bool(dnskey_answers)
    except Exception:
        pass

    for selector in DKIM_SELECTORS:
        try:
            ans = resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            for r in ans:
                val = "".join(p.decode("utf-8", errors="ignore") if isinstance(p, bytes) else str(p) for p in r.strings)
                if "v=dkim1" in val.lower() or "p=" in val.lower():
                    dns_data["dkim_selectors_found"].append(selector)
                    break
        except Exception:
            pass

    for prefix, key in (("_mta-sts", "mta_sts_record"), ("_smtp._tls", "tls_rpt_record"), ("default._bimi", "bimi_record")):
        try:
            ans = resolver.resolve(f"{prefix}.{domain}", "TXT")
            for r in ans:
                val = "".join(p.decode("utf-8", errors="ignore") if isinstance(p, bytes) else str(p) for p in r.strings)
                if val:
                    dns_data[key] = val[:240]
                    break
        except Exception:
            pass

    for srv in SRV_SERVICES:
        try:
            ans = resolver.resolve(f"{srv}.{domain}", "SRV")
            for r in ans:
                dns_data["srv_records"].append(f"{srv}.{domain} -> {r.target}:{r.port} (prio {r.priority})")
        except Exception:
            pass

    for a_ip in dns_data["a_records"][:3]:
        try:
            ip_obj = ipaddress.ip_address(a_ip)
            if is_disallowed_ip(ip_obj)[0]:
                continue
            rev_name = dns.reversename.from_address(a_ip)
            ptr_ans = resolver.resolve(rev_name, "PTR")
            for r in ptr_ans:
                dns_data["ptr_records"].append(f"{a_ip} -> {str(r).rstrip('.')}")
        except Exception:
            pass

    for ns_host in dns_data["ns_records"][:3]:
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, timeout=min(timeout, 2.5), lifetime=min(timeout, 2.5)))
            if zone and zone.nodes:
                dns_data["axfr_vulnerable_ns"].append(ns_host)
                findings.append({
                    "id": "SEC-DNS-AXFR-OPEN",
                    "title": f"DNS zone transfer (AXFR) permitted by {ns_host}",
                    "severity": "High",
                    "category": "Security Misconfiguration",
                    "owasp": "A05:2021-Security Misconfiguration",
                    "cwe": "CWE-200",
                    "details": f"Authoritative nameserver '{ns_host}' allowed a full zone transfer (AXFR) for '{domain}', disclosing internal DNS records and hostnames.",
                    "evidence": f"AXFR from {ns_host} returned {len(zone.nodes)} DNS nodes.",
                    "recommendation": "Restrict DNS AXFR transfers strictly to authorized secondary nameservers."
                })
        except Exception:
            pass

    # Audit SPF DNS lookup count (RFC 7208 max 10)
    if dns_data["spf_record"]:
        lookup_tokens = re.findall(r"\b(?:include:|a\b|mx\b|ptr\b|exists:|redirect=)", dns_data["spf_record"].lower())
        dns_data["spf_lookup_count"] = len(lookup_tokens)
        if len(lookup_tokens) > 10:
            findings.append({
                "id": "SEC-DNS-SPF-TOO-MANY-LOOKUPS",
                "title": f"SPF record exceeds 10 DNS lookup limit ({len(lookup_tokens)})",
                "severity": "Low",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-346",
                "details": f"RFC 7208 limits SPF evaluation to 10 DNS lookups. This record references {len(lookup_tokens)} mechanisms that may cause PermError failures.",
                "evidence": dns_data["spf_record"],
                "recommendation": "Flatten redundant SPF includes so total DNS lookups stay at or below 10."
            })

    # Audit Findings: SPF
    if not dns_data["spf_record"]:
        findings.append({
            "id": "SEC-DNS-NO-SPF",
            "title": "Missing SPF (Sender Policy Framework) Record",
            "severity": "Medium",
            "category": "Identification and Authentication Failures",
            "owasp": "A07:2021-Identification and Authentication Failures",
            "cwe": "CWE-346",
            "details": f"Domain '{domain}' does not publish an SPF record. External mail transfer agents cannot verify authorized outbound mail servers, making phishing easier.",
            "evidence": "No TXT record starting with 'v=spf1' found.",
            "recommendation": "Configure a valid SPF TXT record (e.g. 'v=spf1 mx -all')."
        })
    elif "+all" in dns_data["spf_record"] or "?all" in dns_data["spf_record"]:
        findings.append({
            "id": "SEC-DNS-WEAK-SPF",
            "title": "Permissive / Weak SPF Record Mechanism",
            "severity": "Medium",
            "category": "Security Misconfiguration",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": "CWE-346",
            "details": f"SPF record contains a permissive qualifier (+all or ?all): '{dns_data['spf_record']}'. Any server on the internet can spoof emails from this domain.",
            "evidence": dns_data["spf_record"],
            "recommendation": "Change SPF ending mechanism to '~all' (SoftFail) or '-all' (HardFail)."
        })

    # Audit Findings: DMARC
    if not dns_data["dmarc_record"]:
        findings.append({
            "id": "SEC-DNS-NO-DMARC",
            "title": "Missing DMARC Policy Record (_dmarc)",
            "severity": "High" if dns_data["mx_records"] else "Medium",
            "category": "Identification and Authentication Failures",
            "owasp": "A07:2021-Identification and Authentication Failures",
            "cwe": "CWE-346",
            "details": f"No DMARC record exists at '_dmarc.{domain}'. Without DMARC, receiving email servers cannot reject fraudulent or spoofed emails claiming to originate from your domain.",
            "evidence": f"DNS TXT lookup at _dmarc.{domain} returned no record.",
            "recommendation": "Publish a DMARC policy at _dmarc.{domain} (e.g. 'v=DMARC1; p=reject; rua=mailto:dmarc@domain')."
        })
    elif dns_data["dmarc_policy"].lower() == "none":
        findings.append({
            "id": "SEC-DNS-DMARC-NONE",
            "title": "Ineffective DMARC Policy (p=none)",
            "severity": "Low",
            "category": "Security Misconfiguration",
            "owasp": "A05:2021-Security Misconfiguration",
            "cwe": "CWE-346",
            "details": f"DMARC policy is set to 'p=none'. Spoofed emails are not blocked or quarantined by receiving mail servers.",
            "evidence": dns_data["dmarc_record"],
            "recommendation": "Upgrade DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'."
        })

    return findings, dns_data
