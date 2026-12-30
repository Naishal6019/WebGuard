"""Compare observations from saved reports without contacting either target."""


REVIEW_STATUSES = {
    "unreviewed": "Unreviewed",
    "confirmed": "Confirmed by reviewer",
    "false_positive": "False positive",
    "accepted_risk": "Accepted risk",
    "fixed": "Fix verified by reviewer",
}


def _group_findings(report):
    groups = {}
    for finding in report.get("findings") or []:
        title = (finding.get("title") or "").strip() or "Untitled finding"
        key = (finding.get("id") or "", title)
        group = groups.setdefault(key, {"title": title, "count": 0, "severities": {}})
        group["count"] += 1
        severity = finding.get("severity") or "Unknown"
        group["severities"][severity] = group["severities"].get(severity, 0) + 1

    for group in groups.values():
        group["severities"] = sorted(group["severities"].items())
    return groups


def compare_findings(baseline, comparison):
    """Match the rule and title, preserving counts for repeated observations."""
    before, after = _group_findings(baseline), _group_findings(comparison)
    rows = []
    for key in sorted(before.keys() | after.keys(), key=lambda key: (key[1].casefold(), key)):
        old, new = before.get(key), after.get(key)
        if old is None:
            change = "Newly reported"
        elif new is None:
            change = "Not reported again"
        elif old != new:
            change = "Changed"
        else:
            change = "Unchanged"
        rows.append({
            "title": (new or old)["title"],
            "rule": key[0],
            "before": old,
            "after": new,
            "change": change,
        })
    return rows
