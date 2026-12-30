# WebGuard Intelligent Risk Scoring & OWASP Mapping Engine

SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 15,
    "Medium": 7,
    "Low": 2,
    "Info": 0
}

PIPELINE_SEVERITIES = ("Critical", "High", "Medium", "Low")


def should_fail_pipeline(counts, threshold="Critical"):
    """Return whether findings meet a CI failure threshold; none disables gating."""
    if threshold == "none":
        return False
    if threshold not in PIPELINE_SEVERITIES:
        raise ValueError(f"Unsupported failure threshold: {threshold}")
    limit = PIPELINE_SEVERITIES.index(threshold)
    return any(counts.get(level, 0) > 0 for level in PIPELINE_SEVERITIES[:limit + 1])

def calculate_score(findings):
    """
    Computes an OWASP/CVSS-informed security score (0-100) and letter grade.
    Returns: (score, letter_grade, counts_dict, owasp_breakdown)
    """
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    owasp_breakdown = {}

    deductions = 0
    for f in findings:
        sev = f.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1
        else:
            counts["Low"] += 1

        deductions += SEVERITY_WEIGHTS.get(sev, 2)

        # OWASP grouping
        owasp_cat = f.get("owasp", "A05:2021-Security Misconfiguration")
        owasp_breakdown[owasp_cat] = owasp_breakdown.get(owasp_cat, 0) + 1

    # Base score is 100, clamped between 0 and 100
    raw_score = 100 - deductions
    score = max(0, min(100, raw_score))

    # Determine letter grade
    if counts["Critical"] > 0:
        # If any critical vulnerability exists (like exposed .env or untrusted cert), max grade is D or F
        grade = "F" if (score < 50 or counts["Critical"] >= 2) else "D"
    elif score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade, counts, owasp_breakdown

def generate_executive_summary(score, grade, counts, target_url):
    """Summarize observed findings without claiming complete coverage."""
    total_issues = sum(counts.values()) - counts["Info"]
    status = "Review required" if total_issues else "No findings reported"
    summary = (f"The automated checks reported {total_issues} non-informational findings for {target_url}, "
               f"including {counts['Critical']} critical and {counts['High']} high severity findings. "
               "Review the evidence and verify each finding. Some checks may have failed or been blocked; "
               "this score does not establish overall security or complete coverage.")

    return {
        "status": status,
        "summary": summary
    }

