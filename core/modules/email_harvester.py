"""Passive public email and same-domain reference harvester (theHarvester subset)."""

import re

EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{2,253}\.[a-zA-Z]{2,12}\b")
IGNORED_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".woff", ".woff2")


def harvest_emails(content, max_results=50):
    """Passively extract email addresses from already-fetched HTML/text content."""
    if not content:
        return []
    found = set()
    for match in EMAIL_REGEX.findall(content[:500_000]):
        email = match.strip().lower()
        if email.endswith(IGNORED_SUFFIXES) or email.startswith(("example@", "test@", "noreply@example")):
            continue
        found.add(email)
        if len(found) >= max_results:
            break
    return sorted(found)
