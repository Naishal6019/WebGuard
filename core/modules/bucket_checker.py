# Passive inventory of cloud storage & SaaS bucket references driven by core/rules/cloud_storage_patterns.json.

from core.rules_loader import compile_regex_rules, load_rule_pack


def _get_patterns():
    return compile_regex_rules(load_rule_pack("cloud_storage_patterns.json", default=[]))


def audit_s3_buckets_and_links(session, html_content, base_url, timeout=3.5, max_probes=20):
    """
    Passively extracts AWS S3, Azure Blob, GCS, DigitalOcean Spaces, Cloudflare R2,
    and Firebase DB references using dynamic JSON rules. External URLs are never probed.
    Returns: (findings_list, bucket_audit_data)
    """
    findings = []
    bucket_audit_data = {
        "buckets_referenced": [],
        "cloud_storage_references": [],
        "dangling_buckets": [],
    }

    if not html_content:
        return findings, bucket_audit_data

    seen_global = set()
    for rule in _get_patterns():
        provider = rule.get("provider", "Cloud Storage")
        url_template = rule.get("url_template", "{name}")
        compiled = rule["compiled"]
        for match in compiled.findall(html_content):
            name = (match[0] if isinstance(match, tuple) else match).lower()
            key = (provider, name)
            if key in seen_global:
                continue
            seen_global.add(key)
            entry = {
                "provider": provider,
                "bucket_name": name,
                "url": url_template.format(name=name),
                "status": "Referenced; not probed because it is outside the approved scan scope",
            }
            if provider == "AWS S3":
                bucket_audit_data["buckets_referenced"].append(entry)
            bucket_audit_data["cloud_storage_references"].append(entry)
            if len(bucket_audit_data["cloud_storage_references"]) >= max_probes:
                return findings, bucket_audit_data

    return findings, bucket_audit_data
