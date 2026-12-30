# WebGuard SARIF (Static Analysis Results Interchange Format) Exporter
# Generates standard OASIS SARIF v2.1.0 JSON reports for GitHub Code Scanning & CI/CD DevSecOps

import json
from datetime import datetime

SARIF_SEVERITY_MAP = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note"
}

def export_to_sarif(scan_data):
    """
    Converts WebGuard assessment findings into standard SARIF v2.1.0 format.
    Returns: dict conforming to SARIF JSON schema.
    """
    target_url = scan_data.get("url", "https://example.com")
    findings = scan_data.get("findings", [])

    rules = []
    results = []
    seen_rule_ids = set()

    for f in findings:
        rule_id = f.get("id", "SEC-GENERIC")
        title = f.get("title", "Security Finding")
        severity = f.get("severity", "Medium")
        sarif_level = SARIF_SEVERITY_MAP.get(severity, "warning")

        if rule_id not in seen_rule_ids:
            seen_rule_ids.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": title},
                "fullDescription": {"text": f.get("details", title)},
                "help": {
                    "text": f"Remediation: {f.get('recommendation', 'Follow OWASP guidelines.')}\nOWASP: {f.get('owasp', 'N/A')}\nCWE: {f.get('cwe', 'N/A')}",
                    "markdown": f"### Remediation\n{f.get('recommendation', 'Follow OWASP guidelines.')}\n\n* **OWASP:** {f.get('owasp', 'N/A')}\n* **CWE:** {f.get('cwe', 'N/A')}"
                },
                "properties": {
                    "tags": ["security", f.get("owasp", "OWASP").lower(), f.get("category", "vulnerability").lower()],
                    "confidence": f.get("confidence", "not-assessed"),
                    "validation": f.get("validation", "automated-check"),
                }
            })

        results.append({
            "ruleId": rule_id,
            "level": sarif_level,
            "message": {"text": f"{title}: {f.get('details', '')}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": target_url}
                    }
                }
            ],
            "properties": {
                "cvss_vector": f.get("cvss_vector", "N/A"),
                "evidence": f.get("evidence", ""),
                "confidence": f.get("confidence", "not-assessed"),
                "validation": f.get("validation", "automated-check"),
            }
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebGuard",
                        "version": "2.0.0",
                        "rules": rules
                    }
                },
                "properties": {
                    "webguardCoverage": scan_data.get("coverage", {}),
                    "webguardCveContext": scan_data.get("cve_context", {}),
                },
                "results": results
            }
        ]
    }

    return sarif_doc

