# WebGuard Deep Threat Modeling, Impact Analysis & CVSS Engine
# Provides technical blast radius, threat scenarios, CVSS v3.1 vector strings, and regulatory compliance mapping

THREAT_INTEL_DB = {
    "SEC-SENS-FILE": {
        "threat_scenario": "An unauthenticated remote attacker downloads sensitive configuration or backup files (.env, git repository, SQL dump), extracting database passwords, secret JWT keys, AWS credentials, and proprietary source code.",
        "prerequisites": "None (Publicly reachable over unauthenticated HTTP).",
        "blast_radius": "Full Server / Infrastructure Compromise. Secrets recovered from .env or database dumps typically lead to direct administrative database takeover or cloud account hijacking.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cvss_score": 10.0,
        "compliance": ["PCI-DSS v4.0 Req 6.3.1", "ISO 27001:2022 A.8.24", "HIPAA 164.312(a)(1)"]
    },
    "SEC-HDR-CSP": {
        "threat_scenario": "In the absence of a strict Content-Security-Policy, an attacker discovering an injection point or third-party script compromise can execute unauthorized JavaScript in victims' browsers, leading to session token theft, keystroke logging, and DOM manipulation.",
        "prerequisites": "Attacker must find a parameter reflection, stored HTML snippet, or compromise an external script vendor.",
        "blast_radius": "Client-Side Execution & Credential Theft. Attackers can exfiltrate sensitive form inputs and session tokens from active users.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cvss_score": 6.1,
        "compliance": ["PCI-DSS v4.0 Req 6.4.3", "OWASP ASVS V5.1.3", "ISO 27001:2022 A.8.20"]
    },
    "SEC-HDR-HSTS": {
        "threat_scenario": "Without HSTS, an attacker on the same local network (e.g. public Wi-Fi, coffee shop, airport, or compromised router) can perform SSL Stripping attacks, downgrading HTTPS connections to plaintext HTTP and intercepting credentials in real time.",
        "prerequisites": "Man-in-the-Middle (MitM) position on the network path between client and server.",
        "blast_radius": "Cleartext Interception of Session Data and Auth Credentials. Passwords and session cookies sent over HTTP can be read in the clear.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "cvss_score": 5.3,
        "compliance": ["PCI-DSS v4.0 Req 4.2.1", "NIST SP 800-52r2", "HIPAA 164.312(e)(1)"]
    },
    "SEC-COOKIE-FLAGS": {
        "threat_scenario": "Cookies missing 'HttpOnly' can be read by any JavaScript executing on the page (via XSS). Cookies missing 'Secure' can be leaked over plaintext HTTP. Cookies missing 'SameSite' can be sent automatically by the browser during Cross-Site Request Forgery (CSRF).",
        "prerequisites": "Client-side script execution (for HttpOnly) or malicious cross-origin link click (for SameSite).",
        "blast_radius": "Account Takeover. Compromise of session identifiers allows persistent impersonation of the victim user.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "cvss_score": 7.1,
        "compliance": ["OWASP ASVS V3.2.1", "PCI-DSS v4.0 Req 6.2.4", "ISO 27001:2022 A.8.24"]
    },
    "SEC-VULN-CLICKJACKING": {
        "threat_scenario": "An attacker creates a deceptive website that loads the vulnerable application inside a transparent iframe, tricking authenticated users into clicking buttons (e.g., 'Delete Account', 'Transfer Funds', 'Change Email') without their knowledge.",
        "prerequisites": "Attacker lures an authenticated user to visit a malicious third-party webpage.",
        "blast_radius": "Unauthorized State-Changing Actions. Tricking users into triggering administrative actions or transferring privileges.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "cvss_score": 4.3,
        "compliance": ["OWASP ASVS V14.4.2", "CWE-1021", "PCI-DSS v4.0 Req 6.4.1"]
    },
    "SEC-CORS-REFLECTED": {
        "threat_scenario": "The server reflects arbitrary Origin headers with Access-Control-Allow-Credentials: true. An attacker hosts a malicious website that issues cross-origin AJAX requests to the vulnerable API, reading the authenticated victim's private JSON data.",
        "prerequisites": "Authenticated victim visits an attacker-controlled website.",
        "blast_radius": "Sensitive Data Exfiltration. Full unauthorized read access to authenticated user profile data, emails, or internal financial records.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "cvss_score": 6.5,
        "compliance": ["OWASP ASVS V14.4.6", "CWE-346", "ISO 27001:2022 A.8.24"]
    },
    "SEC-SSL-EXPIRED": {
        "threat_scenario": "An expired SSL certificate breaks browser trust chains, causing modern browsers to display critical security warnings, destroying customer trust, and leaving users vulnerable to man-in-the-middle attacks who may present untrusted fake certs.",
        "prerequisites": "Passive observation or active proxying of user connections.",
        "blast_radius": "Service Disruption & Reputational Damage. Total loss of organic traffic and degradation of encryption guarantees.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
        "cvss_score": 7.5,
        "compliance": ["PCI-DSS v4.0 Req 4.1.1", "ISO 27001:2022 A.8.20"]
    },
    "SEC-SSL-LEGACY-PROTO": {
        "threat_scenario": "Negotiation of deprecated TLS 1.0 or 1.1 protocols exposes data in transit to known cryptographic attacks (BEAST, POODLE, SWEET32), allowing attackers who capture cipher traffic to decrypt session streams.",
        "prerequisites": "Attacker capable of capturing encrypted network traffic and forcing protocol downgrade.",
        "blast_radius": "Confidentiality Breakdown. Historical network captures can be decrypted if keys are recovered.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 5.9,
        "compliance": ["PCI-DSS v4.0 Req 4.1.2", "RFC 8996", "NIST SP 800-52r2"]
    },
    "SEC-DIR-LIST": {
        "threat_scenario": "Directory browsing enables attackers to map all uploaded customer documents, source files, internal scripts, or temporary logs stored in the directory without needing to guess individual filenames.",
        "prerequisites": "None (Public browsing).",
        "blast_radius": "Information Disclosure & Asset Enumeration. Can expose private PDFs, invoices, customer uploads, or uncompiled backend scripts.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 5.3,
        "compliance": ["OWASP ASVS V1.4.4", "CWE-548", "ISO 27001:2022 A.8.20"]
    },
    "SEC-OPEN-REDIRECT": {
        "threat_scenario": "An attacker creates phishing links using the trusted domain (e.g., https://trusted.com/login?redirect=https://evil.com). Victims trust the initial domain, log in or click, and are silently redirected to a credential harvesting portal.",
        "prerequisites": "Attacker convinces user to click crafted link.",
        "blast_radius": "High-Trust Phishing. Enables sophisticated spear-phishing campaigns by bypassing email reputation filters that trust the legitimate domain.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
        "cvss_score": 4.7,
        "compliance": ["CWE-601", "OWASP ASVS V5.1.5"]
    },
    "SEC-XSS-REFLECTION": {
        "threat_scenario": "Unsanitized user inputs reflected into HTML allow attackers to craft malicious URLs that execute arbitrary JavaScript in the victim's session context, enabling session hijacking, keylogging, and unauthorized API actions.",
        "prerequisites": "User clicks an attacker-supplied link with reflected parameter payload.",
        "blast_radius": "Client-Side Code Execution. Compromises victim's browser session, can steal authentication cookies, and issue state-changing requests.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cvss_score": 6.1,
        "compliance": ["PCI-DSS v4.0 Req 6.2.4", "OWASP Top 10 A03:2021", "CWE-79"]
    },
    "SEC-PORT-EXPOSED-DB": {
        "threat_scenario": "Database server port (MySQL, Postgres, Redis, MongoDB) is reachable directly on the public internet, inviting automated credential brute-forcing, default password exploitation, and remote data exfiltration.",
        "prerequisites": "Direct network routing to database port on public IP.",
        "blast_radius": "Complete Database Compromise. Attackers can dump, alter, or ransom all database tables and customer PII records.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "compliance": ["PCI-DSS v4.0 Req 1.3.1", "ISO 27001:2022 A.8.20", "HIPAA 164.312(a)(1)"]
    },
    "SEC-PORT-CONTAINER": {
        "threat_scenario": "Container daemon or Kubernetes API port is exposed without firewall restrictions, allowing unauthenticated or loosely authenticated remote actors to spin up malicious containers or extract cluster secrets.",
        "prerequisites": "Unrestricted TCP routing to container control port.",
        "blast_radius": "Host / Cluster Takeover. Complete privilege escalation to root on the underlying container host.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cvss_score": 10.0,
        "compliance": ["CIS Docker Benchmark 2.1", "ISO 27001:2022 A.8.20"]
    },
    "SEC-JS-SECRET-EXPOSED": {
        "threat_scenario": "Frontend JavaScript files contain hardcoded API keys, JWT tokens, AWS credentials, or database connection strings visible in plain text to anyone downloading client-side bundle assets.",
        "prerequisites": "None (Publicly downloadable web asset).",
        "blast_radius": "Privilege Escalation & Unauthorized API Access. Compromised cloud or database keys allow direct communication with backend APIs.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 8.2,
        "compliance": ["PCI-DSS v4.0 Req 6.3.1", "OWASP Top 10 A07:2021", "CWE-798"]
    },
    "SEC-DNS-CNAME-CLOUD": {
        "threat_scenario": "A subdomain CNAME points to an external cloud service (e.g. AWS S3, GitHub Pages, Heroku). If the cloud resource is deleted or unclaimed, an adversary can claim the matching bucket/service, hosting arbitrary malicious content on the trusted company subdomain.",
        "prerequisites": "Target cloud resource is de-provisioned while DNS CNAME remains active.",
        "blast_radius": "Subdomain Takeover & High-Trust Phishing. Complete control of web content and cookie harvesting on the subdomain.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "cvss_score": 8.5,
        "compliance": ["OWASP Top 10 A01:2021", "CWE-284", "ISO 27001:2022 A.8.20"]
    },
    "SEC-WAF-DETECTED": {
        "threat_scenario": "An edge Web Application Firewall (WAF) or CDN protects the origin server. Attackers must attempt direct origin IP bypass or WAF evasion techniques to reach unprotected backend services.",
        "prerequisites": "Reconnaissance of edge headers and routing behavior.",
        "blast_radius": "Perimeter Defense Verification. Confirms DDoS and layer-7 filtering presence.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        "cvss_score": 0.0,
        "compliance": ["PCI-DSS v4.0 Req 6.4.2", "ISO 27001:2022 A.8.20"]
    },
    "SEC-API-GRAPHQL-INTROSPECTION": {
        "threat_scenario": "With GraphQL introspection enabled, an attacker issues schema queries to dump the full object graph, uncovering internal microservice models, hidden administrative mutations, unreleased beta features, and sensitive user fields without needing access to documentation.",
        "prerequisites": "Unauthenticated access to the GraphQL HTTP endpoint.",
        "blast_radius": "Complete API Architecture Disclosure. Allows adversaries to pinpoint vulnerable mutation arguments and private database relationships.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 5.3,
        "compliance": ["OWASP Top 10 A05:2021", "OWASP API Security Top 10 API8:2023", "ISO 27001:2022 A.8.24"]
    },
    "SEC-API-DOCS-EXPOSED": {
        "threat_scenario": "Publicly accessible Swagger UI, OpenAPI JSON, or ReDoc console discloses all REST API endpoints, expected request/response structures, authorization requirements, and internal staging routes.",
        "prerequisites": "Standard web access to public documentation paths.",
        "blast_radius": "Attack Surface Reconnaissance. Enables automated scanning of all backend endpoints and targeted parameter fuzzing.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 4.3,
        "compliance": ["OWASP Top 10 A01:2021", "CWE-200", "ISO 27001:2022 A.8.20"]
    },
    "SEC-FILE-BACKUP-EXPOSURE": {
        "threat_scenario": "Source code backups (.bak, .old, ~, .swp) or editor temporary files are downloaded directly over HTTP. Because web servers treat unknown extensions as static files, executable code is served in raw plaintext, revealing hardcoded database passwords, cryptographic salts, API secrets, and proprietary source code.",
        "prerequisites": "Direct HTTP GET request to predictable backup file permutation.",
        "blast_radius": "Severe Source Code & Credential Leakage. Typically provides attackers with immediate database credentials and knowledge of internal business logic flaws.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 7.5,
        "compliance": ["PCI-DSS v4.0 Req 6.3.1", "OWASP Top 10 A05:2021", "CWE-530", "ISO 27001:2022 A.8.24"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.3.1",
            "ISO_27001_2022": "A.8.24",
            "SOC2_Type_II": "CC6.1 / CC6.6",
            "HIPAA_Security": "164.312(a)(1)",
            "NIST_CSF_v2": "PR.DS-01"
        }
    },
    "SEC-JWT-ALG-NONE": {
        "threat_scenario": "The application accepts JWT tokens signed with 'alg: none'. An attacker can forge arbitrary user identity tokens, change the role to 'admin', and bypass all authentication controls entirely.",
        "prerequisites": "Unauthenticated access to any JWT-protected endpoint.",
        "blast_radius": "Complete Authentication Bypass & Administrative Takeover.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "compliance": ["PCI-DSS v4.0 Req 6.2.4", "ISO 27001:2022 A.8.24", "OWASP A07:2021"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.2.4",
            "ISO_27001_2022": "A.8.24",
            "SOC2_Type_II": "CC6.1",
            "HIPAA_Security": "164.312(d)",
            "NIST_CSF_v2": "PR.AC-01"
        }
    },
    "SEC-JWT-WEAK-SECRET": {
        "threat_scenario": "The application signs HMAC (HS256) JWT tokens using a trivial dictionary word. An attacker can brute-force the symmetric secret offline and forge valid signed tokens.",
        "prerequisites": "Attacker captures any valid user JWT token.",
        "blast_radius": "Privilege Escalation and Token Forgery.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 8.5,
        "compliance": ["PCI-DSS v4.0 Req 6.3.1", "ISO 27001:2022 A.8.24", "OWASP A07:2021"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.3.1",
            "ISO_27001_2022": "A.8.24",
            "SOC2_Type_II": "CC6.1",
            "HIPAA_Security": "164.312(a)(1)",
            "NIST_CSF_v2": "PR.AC-03"
        }
    },
    "SEC-JWT-NO-EXP": {
        "threat_scenario": "JWT tokens lack an expiration timestamp, making them perpetually valid. If a token is ever intercepted or logged, it grants indefinite account access.",
        "prerequisites": "Passive token capture or MITM interception.",
        "blast_radius": "Persistent Account Impersonation.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cvss_score": 5.3,
        "compliance": ["PCI-DSS v4.0 Req 8.2.1", "ISO 27001:2022 A.8.20"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 8.2.1",
            "ISO_27001_2022": "A.8.20",
            "SOC2_Type_II": "CC6.1",
            "HIPAA_Security": "164.312(a)(1)",
            "NIST_CSF_v2": "PR.AC-01"
        }
    },
    "SEC-S3-BUCKET-TAKEOVER": {
        "threat_scenario": "A webpage references an AWS S3 bucket that was deleted or never claimed. An attacker registers the bucket in their own AWS account and hosts malicious JavaScript, executing stored XSS against all site visitors.",
        "prerequisites": "Dangling S3 reference in page DOM or scripts.",
        "blast_radius": "Stored Cross-Site Scripting & Supply Chain Hijack.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "cvss_score": 8.6,
        "compliance": ["PCI-DSS v4.0 Req 6.4.1", "ISO 27001:2022 A.8.20"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.4.1",
            "ISO_27001_2022": "A.8.20",
            "SOC2_Type_II": "CC6.6",
            "HIPAA_Security": "164.312(e)(1)",
            "NIST_CSF_v2": "PR.IP-01"
        }
    },
    "SEC-SUBDOMAIN-TAKEOVER": {
        "threat_scenario": "DNS CNAME points to an unclaimed cloud resource (GitHub, Heroku, S3, Azure). Attacker registers the matching cloud app and hosts malicious content on the company's verified domain.",
        "prerequisites": "Dangling DNS CNAME pointing to unclaimed cloud tenant.",
        "blast_radius": "Complete Subdomain Hijacking & Cookie Theft.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "cvss_score": 8.6,
        "compliance": ["PCI-DSS v4.0 Req 6.4.1", "ISO 27001:2022 A.8.20"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.4.1",
            "ISO_27001_2022": "A.8.20",
            "SOC2_Type_II": "CC6.6",
            "HIPAA_Security": "164.312(e)(1)",
            "NIST_CSF_v2": "PR.IP-01"
        }
    },
    "SEC-FAVICON-FRAMEWORK-DISCOVERY": {
        "threat_scenario": "Cryptographic favicon hash confirms underlying application framework even when version headers are hidden.",
        "prerequisites": "Public favicon access.",
        "blast_radius": "Passive Technology Mapping.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 2.0,
        "compliance": ["ISO 27001:2022 A.8.20"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.3.1",
            "ISO_27001_2022": "A.8.20",
            "SOC2_Type_II": "CC6.6",
            "HIPAA_Security": "164.312",
            "NIST_CSF_v2": "ID.AM-02"
        }
    },
    "SEC-ARCHIVE-ENDPOINT-DISCOVERY": {
        "threat_scenario": "Passive historical archive indexing uncovers deprecated endpoints and query parameters that remain reachable on production servers.",
        "prerequisites": "Public historical web archives.",
        "blast_radius": "Attack Surface Expansion & Parameter Discovery.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 3.0,
        "compliance": ["ISO 27001:2022 A.8.20"],
        "compliance_matrix": {
            "PCI_DSS_v4": "Req 6.3.1",
            "ISO_27001_2022": "A.8.20",
            "SOC2_Type_II": "CC6.6",
            "HIPAA_Security": "164.312",
            "NIST_CSF_v2": "ID.AM-02"
        }
    }
}

DEFAULT_THREAT_INTEL = {
    "threat_scenario": "An adversary can leverage this misconfiguration to gather intelligence, weaken client defenses, or facilitate chained exploitation against other application components.",
    "prerequisites": "Standard network access to target web application.",
    "blast_radius": "Information leakage or reduced defense-in-depth posture.",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "cvss_score": 3.7,
    "compliance": ["OWASP Top 10 A05:2021", "ISO 27001:2022 A.8.20"]
}

def enrich_finding_with_threat_intel(finding):
    """
    Enriches a finding with deep threat modeling details, CVSS v3.1 vector strings, and compliance mappings.
    """
    finding_id = finding.get("id", "")
    
    # Try exact match, then prefix match
    intel = THREAT_INTEL_DB.get(finding_id)
    if not intel:
        for prefix, data in THREAT_INTEL_DB.items():
            if finding_id.startswith(prefix) or prefix in finding_id:
                intel = data
                break

    if not intel:
        intel = DEFAULT_THREAT_INTEL

    finding["threat_scenario"] = intel["threat_scenario"]
    finding["prerequisites"] = intel["prerequisites"]
    finding["blast_radius"] = intel["blast_radius"]
    finding["cvss_vector"] = intel["cvss_vector"]
    finding["cvss_score"] = intel["cvss_score"]
    finding["compliance"] = intel["compliance"]
    finding["compliance_matrix"] = intel.get("compliance_matrix", {
        "PCI_DSS_v4": "Req 6.4.1",
        "ISO_27001_2022": "A.8.20",
        "SOC2_Type_II": "CC6.1",
        "HIPAA_Security": "164.312",
        "NIST_CSF_v2": "PR.DS-01"
    })

    return finding

