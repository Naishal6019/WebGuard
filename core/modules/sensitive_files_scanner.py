# WebGuard Comprehensive Sensitive File & Secret Exposure Scanner
import re
from urllib.parse import urljoin

# Massive pentester-grade sensitive target matrix with content signature verification
SENSITIVE_TARGETS = [
    # 1. Environment & Cloud Secrets
    {
        "path": ".env",
        "description": "Environment configuration file containing database credentials and API secrets",
        "verify": lambda text, raw, ctype: "html" not in ctype and any(
            k in text for k in ["APP_KEY=", "DB_PASSWORD=", "DATABASE_URL=", "SECRET_KEY=", "AWS_ACCESS_KEY", "JWT_SECRET="]
        ) or ("html" not in ctype and bool(re.search(r"^[A-Z0-9_]{3,}\s*=\s*[\w\-\.\:\/]+", text, re.MULTILINE)))
    },
    {
        "path": ".env.local",
        "description": "Local development environment file",
        "verify": lambda text, raw, ctype: "html" not in ctype and ("=" in text and any(k in text for k in ["DB_", "API_", "KEY=", "SECRET"]))
    },
    {
        "path": ".env.production",
        "description": "Production environment credentials file",
        "verify": lambda text, raw, ctype: "html" not in ctype and ("=" in text and any(k in text for k in ["PROD_", "DB_", "SECRET", "KEY"]))
    },
    {
        "path": ".env.backup",
        "description": "Backup environment file",
        "verify": lambda text, raw, ctype: "html" not in ctype and ("=" in text and any(k in text for k in ["APP_", "DB_", "PASSWORD"]))
    },
    {
        "path": ".env.example",
        "description": "Example environment file disclosing internal variable naming schema",
        "verify": lambda text, raw, ctype: "html" not in ctype and bool(re.search(r"^[A-Z0-9_]{3,}\s*=", text, re.MULTILINE))
    },
    {
        "path": "docker-compose.yml",
        "description": "Docker Compose orchestration file disclosing internal network topologies and container passwords",
        "verify": lambda text, raw, ctype: "version:" in text and ("services:" in text or "image:" in text)
    },
    {
        "path": "Dockerfile",
        "description": "Container build instructions disclosing software dependencies and internal file structures",
        "verify": lambda text, raw, ctype: "FROM " in text and ("RUN " in text or "COPY " in text or "WORKDIR " in text)
    },
    {
        "path": ".gitlab-ci.yml",
        "description": "GitLab CI/CD pipeline definition disclosing build credentials and deployment targets",
        "verify": lambda text, raw, ctype: ("stages:" in text or "image:" in text) and "script:" in text
    },

    # 2. Version Control & Git Repositories
    {
        "path": ".git/HEAD",
        "description": "Exposed Git repository HEAD reference file",
        "verify": lambda text, raw, ctype: text.strip().startswith("ref: refs/") or bool(re.match(r"^[0-9a-f]{40}$", text.strip()))
    },
    {
        "path": ".git/config",
        "description": "Exposed Git repository configuration file disclosing remote repository URLs and branch topologies",
        "verify": lambda text, raw, ctype: "[core]" in text and ("repositoryformatversion" in text or "remote" in text)
    },
    {
        "path": ".git/index",
        "description": "Git repository index file allowing complete reconstruction of source code files",
        "verify": lambda text, raw, ctype: raw.startswith(b"DIRC")
    },
    {
        "path": ".gitignore",
        "description": "Git ignore file disclosing hidden directory names and private file locations",
        "verify": lambda text, raw, ctype: "html" not in ctype and any(k in text for k in [".env", "node_modules", ".pyc", ".vscode", "/build"])
    },
    {
        "path": ".svn/entries",
        "description": "Exposed Subversion (SVN) repository metadata",
        "verify": lambda text, raw, ctype: "10" in text or "dir" in text or "svn" in text.lower()
    },

    # 3. Database Dumps & SQL Archives
    {
        "path": "database.sql",
        "description": "Exposed raw SQL database dump file",
        "verify": lambda text, raw, ctype: "html" not in ctype and any(s in text.upper() for s in ["CREATE TABLE", "INSERT INTO", "-- MYSQL DUMP", "BEGIN TRANSACTION"])
    },
    {
        "path": "dump.sql",
        "description": "Exposed database export file",
        "verify": lambda text, raw, ctype: "html" not in ctype and any(s in text.upper() for s in ["CREATE TABLE", "INSERT INTO", "-- POSTGRESQL", "DROP TABLE"])
    },
    {
        "path": "backup.sql",
        "description": "Exposed SQL backup file",
        "verify": lambda text, raw, ctype: "html" not in ctype and any(s in text.upper() for s in ["CREATE TABLE", "INSERT INTO", "SET SQL_MODE"])
    },
    {
        "path": "db.sql",
        "description": "Exposed database schema dump",
        "verify": lambda text, raw, ctype: "html" not in ctype and any(s in text.upper() for s in ["CREATE TABLE", "INSERT INTO"])
    },

    # 4. Source & Site Archives
    {
        "path": "backup.zip",
        "description": "Compressed website source archive or database backup",
        "verify": lambda text, raw, ctype: raw.startswith(b"PK\x03\x04") or "application/zip" in ctype
    },
    {
        "path": "site.zip",
        "description": "Complete website zip archive backup",
        "verify": lambda text, raw, ctype: raw.startswith(b"PK\x03\x04") or "application/zip" in ctype
    },
    {
        "path": "backup.tar.gz",
        "description": "Compressed tarball archive backup",
        "verify": lambda text, raw, ctype: raw.startswith(b"\x1f\x8b") or "application/gzip" in ctype or "application/x-tar" in ctype
    },

    # 5. CMS & Application Configuration Backups
    {
        "path": "wp-config.php.bak",
        "description": "WordPress database configuration backup file",
        "verify": lambda text, raw, ctype: "DB_NAME" in text or "DB_PASSWORD" in text
    },
    {
        "path": "wp-config.php.old",
        "description": "WordPress configuration archive file",
        "verify": lambda text, raw, ctype: "DB_NAME" in text or "DB_USER" in text
    },
    {
        "path": "config.php.bak",
        "description": "PHP application configuration backup",
        "verify": lambda text, raw, ctype: "<?php" in text and ("password" in text.lower() or "db_" in text.lower())
    },
    {
        "path": "configuration.php.bak",
        "description": "Joomla application configuration backup",
        "verify": lambda text, raw, ctype: "JConfig" in text or "$password" in text
    },
    {
        "path": "appsettings.json",
        "description": "ASP.NET Core application settings disclosing database connection strings and JWT secrets",
        "verify": lambda text, raw, ctype: "application/json" in ctype and ("ConnectionStrings" in text or "Logging" in text)
    },
    {
        "path": "appsettings.Development.json",
        "description": "ASP.NET Core development settings disclosing local database credentials",
        "verify": lambda text, raw, ctype: "application/json" in ctype and ("ConnectionStrings" in text or "DefaultConnection" in text)
    },
    {
        "path": "web.config.bak",
        "description": "IIS Web.config backup disclosing connection strings and machine keys",
        "verify": lambda text, raw, ctype: "<configuration>" in text and ("connectionStrings" in text or "system.web" in text)
    },

    # 6. Diagnostics, Debuggers & Metrics
    {
        "path": "phpinfo.php",
        "description": "PHP runtime configuration information script disclosing server modules and internal paths",
        "verify": lambda text, raw, ctype: "PHP Version" in text and ("Configuration File (php.ini)" in text or "Zend Extension" in text)
    },
    {
        "path": "info.php",
        "description": "PHP information test file",
        "verify": lambda text, raw, ctype: "PHP Version" in text and "phpinfo()" in text
    },
    {
        "path": "actuator/health",
        "description": "Spring Boot Actuator health status endpoint",
        "verify": lambda text, raw, ctype: "application/json" in ctype and '"status"' in text
    },
    {
        "path": "actuator/env",
        "description": "Spring Boot Actuator environment properties endpoint leaking active passwords and cloud tokens",
        "verify": lambda text, raw, ctype: "application/json" in ctype and ("activeProfiles" in text or "propertySources" in text)
    },
    {
        "path": "actuator/mappings",
        "description": "Spring Boot Actuator API route mappings",
        "verify": lambda text, raw, ctype: "application/json" in ctype and "contexts" in text
    },
    {
        "path": "server-status",
        "description": "Apache HTTP Server scoreboard disclosing active client IPs, URLs requested, and worker threads",
        "verify": lambda text, raw, ctype: "Apache Server Status" in text or "Server Version: Apache" in text
    },

    # 7. API Schemas & Documentation
    {
        "path": "swagger.json",
        "description": "Publicly accessible Swagger API specification file mapping all internal endpoints and parameters",
        "verify": lambda text, raw, ctype: "application/json" in ctype and ("swagger" in text or "paths" in text)
    },
    {
        "path": "openapi.json",
        "description": "OpenAPI 3.0 specification mapping all backend routes, data schemas, and authentication schemes",
        "verify": lambda text, raw, ctype: "application/json" in ctype and ("openapi" in text and "paths" in text)
    },
    {
        "path": "swagger-ui.html",
        "description": "Interactive Swagger UI documentation interface",
        "verify": lambda text, raw, ctype: "swagger-ui" in text.lower() or "swagger ui" in text.lower()
    },

    # 8. Server Metadata & Operating System Artifacts
    {
        "path": ".DS_Store",
        "description": "macOS folder structure metadata file leaking internal directory and filenames",
        "verify": lambda text, raw, ctype: raw.startswith(b"\x00\x00\x00\x01Bud1")
    },
    {
        "path": "crossdomain.xml",
        "description": "Flash cross-domain policy file allowing cross-domain data reading",
        "verify": lambda text, raw, ctype: "<cross-domain-policy>" in text and "allow-access-from" in text
    },
    {
        "path": "clientaccesspolicy.xml",
        "description": "Silverlight cross-domain policy file",
        "verify": lambda text, raw, ctype: "<access-policy>" in text and "domain uri" in text
    }
]

def scan_sensitive_files(session, base_url, timeout=5):
    """
    Massive, signature-verified sensitive file scanner.
    Uses soft-404 baseline checking to ensure high accuracy without false positives.
    Returns: (findings_list, exposed_files_list)
    """
    findings = []
    exposed_files = []

    # 1. Probe for soft-404 catch-all
    baseline_probe_path = urljoin(base_url.rstrip("/") + "/", "_webguard_probe_404_baseline_check_9982.xyz")
    soft_404_detected = False
    baseline_length = 0

    try:
        r_probe = session.get(baseline_probe_path, timeout=timeout, allow_redirects=False)
        if r_probe.status_code == 200:
            soft_404_detected = True
            baseline_length = len(r_probe.content)
    except Exception:
        pass

    # 2. Check each sensitive target
    for target in SENSITIVE_TARGETS:
        url = urljoin(base_url.rstrip("/") + "/", target["path"])
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
            if resp.status_code == 200:
                raw_chunk = resp.content[:150_000]
                text_chunk = raw_chunk.decode("utf-8", errors="ignore")
                ctype = resp.headers.get("Content-Type", "").lower()

                # If server has soft 404, verify length differential
                if soft_404_detected and abs(len(raw_chunk) - baseline_length) < 50:
                    continue

                # Run signature verification
                try:
                    is_verified = target["verify"](text_chunk, raw_chunk, ctype)
                except Exception:
                    is_verified = False

                if is_verified:
                    exposed_files.append({
                        "path": target["path"],
                        "url": url,
                        "description": target["description"],
                        "content_type": ctype,
                        "size_bytes": len(raw_chunk)
                    })
                    findings.append({
                        "id": "SEC-SENS-FILE",
                        "title": f"Exposed sensitive file: {target['path']}",
                        "severity": "Low" if target["path"] in {".env.example", "Dockerfile", "docker-compose.yml", ".gitlab-ci.yml"} else "High",
                        "confidence": "medium",
                        "validation": "content_signature_match; secret_value_not_verified",
                        "category": "Broken Access Control",
                        "owasp": "A01:2021-Broken Access Control",
                        "cwe": "CWE-538",
                        "details": f"The sensitive file '{target['path']}' was publicly reachable at {url} and verified via content signature: {target['description']}.",
                        "evidence": f"HTTP 200 OK | Content-Type: {ctype} | Length: {len(raw_chunk)} bytes",
                        "recommendation": f"Immediately restrict access to '{target['path']}', move configuration files outside web root, and revoke any exposed credentials."
                    })
            else:
                resp.close()
        except Exception:
            continue

    return findings, exposed_files
