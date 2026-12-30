# WebGuard Source Code & Backup File Permutator
# Generates and probes backup/swap permutations with strict soft-404 baselining

import re
import secrets
from urllib.parse import urljoin, urlparse

BASE_CANDIDATES = [
    "index.php", "config.php", "wp-config.php", "settings.py", "app.py",
    "database.php", "db.php", "web.config", "login.php", "admin.php", "api.php"
]

BACKUP_EXTENSIONS = [
    ".bak", ".old", ".save", ".orig", "~", ".swp", ".copy", ".tmp", ".txt"
]

CODE_INDICATORS = [
    "<?php", "<?=", "<configuration>", "connectionstring", "db_password",
    "secret_key", "mysql_connect", "pdo(", "api_key", "password_hash",
    "authorization", "token", "jwt_secret", "database_url", "aws_secret"
]

def scan_backup_permutations(session, base_url, discovered_links=None, timeout=5, max_probes=40):
    """
    Permutes high-value filenames with backup extensions (.bak, .old, ~, .swp)
    and verifies responses against a baseline soft-404 signature.
    Returns: (findings_list, exposed_backups_list)
    """
    findings = []
    exposed_backups = []
    base = base_url.rstrip("/") + "/"

    # 1. Establish soft-404 baseline probe
    random_canary = f"__wg_canary_{secrets.token_hex(6)}.bak"
    canary_url = urljoin(base, random_canary)
    baseline_200 = False
    baseline_len = 0
    baseline_title = ""

    try:
        canary_resp = session.get(canary_url, timeout=timeout, allow_redirects=True)
        if canary_resp.status_code == 200:
            baseline_200 = True
            baseline_len = len(canary_resp.content)
            m = re.search(r"<title>(.*?)</title>", canary_resp.text, re.IGNORECASE)
            baseline_title = m.group(1).strip().lower() if m else ""
    except Exception:
        pass

    # 2. Gather candidates from base list and crawler links
    candidates = list(BASE_CANDIDATES)
    if discovered_links:
        for link in discovered_links[:20]:
            path = urlparse(link).path.lstrip("/")
            if path and "/" not in path and any(path.endswith(ext) for ext in (".php", ".asp", ".aspx", ".jsp", ".py", ".js")):
                if path not in candidates:
                    candidates.append(path)

    # 3. Generate permutations
    probe_queue = []
    for cand in candidates[:10]: # Cap candidates for performance
        for ext in BACKUP_EXTENSIONS:
            if ext == "~":
                probe_queue.append(f"{cand}~")
            else:
                probe_queue.append(f"{cand}{ext}")
            if len(probe_queue) >= max_probes:
                break
        if len(probe_queue) >= max_probes:
            break

    # 4. Probe permutations
    for item in probe_queue:
        url = urljoin(base, item)
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
            if resp.status_code == 200:
                raw_chunk = resp.content[:150_000]
                content_len = len(raw_chunk)

                # Ignore empty responses
                if content_len < 40:
                    continue

                # Filter out soft-404 matches
                if baseline_200:
                    len_diff = abs(content_len - baseline_len)
                    if len_diff < 120 or (baseline_len > 0 and (len_diff / baseline_len) < 0.05):
                        continue
                    m = re.search(r"<title>(.*?)</title>", raw_chunk.decode("utf-8", errors="ignore"), re.IGNORECASE)
                    if m and m.group(1).strip().lower() == baseline_title:
                        continue

                text_sample = raw_chunk.decode("utf-8", errors="ignore").lower()

                # If server returned standard HTML error page, discard
                if "<html" in text_sample and ("404 not found" in text_sample or "page not found" in text_sample):
                    continue

                # Check if it has code/config indicators or non-HTML text
                # A non-HTML response alone is not evidence of a leaked backup;
                # require recognizable source/configuration content.
                is_source_leak = any(ind in text_sample for ind in CODE_INDICATORS)

                if is_source_leak:
                    evidence_sample = raw_chunk[:200].decode("utf-8", errors="ignore").replace("\n", " ").strip()
                    exposed_backups.append({
                        "filename": item,
                        "url": url,
                        "status_code": 200,
                        "size_bytes": content_len,
                        "sample": evidence_sample[:100]
                    })

                    findings.append({
                        "id": "SEC-FILE-BACKUP-EXPOSURE",
                        "title": f"Source Code / Backup File Exposed: /{item}",
                        "severity": "High",
                        "confidence": "medium",
                        "validation": "backup_extension_and_content_indicators",
                        "category": "Security Misconfiguration",
                        "owasp": "A05:2021-Security Misconfiguration",
                        "cwe": "CWE-530: Exposure of Backup File to an Unauthorized Control Sphere",
                        "details": f"A publicly readable backup or swap file ('/{item}') was detected. Web servers serve recognized execution extensions (e.g. .php, .py) through handlers, but serve backup extensions as plain text, leaking sensitive credentials, database keys, or proprietary business logic.",
                        "evidence": f"URL: {url} returned HTTP 200 ({content_len} bytes). Sample: {evidence_sample[:120]}...",
                        "recommendation": "Immediately delete or archive all backup files outside the web root. Configure the web server (e.g., in Nginx or Apache) to deny access to files matching *.(bak|old|orig|save|swp|tmp|~)."
                    })
            else:
                resp.close()
        except Exception:
            continue

    return findings, exposed_backups

