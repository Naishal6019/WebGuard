# WebGuard Remediation Knowledge Base
# Provides actionable configuration and code fixes for detected vulnerabilities

REMEDIATION_KB = {
    "SEC-HDR-CSP": {
        "title": "Configure Content-Security-Policy (CSP)",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-693: Protection Mechanism Failure",
        "severity": "High",
        "details": "CSP restricts the domains from which scripts, styles, and other resources can be loaded, preventing Cross-Site Scripting (XSS) and data injection.",
        "fix_advice": "Implement a restrictive CSP header specifying allowed resource sources.",
        "configs": {
            "Nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;\" always;",
            "Apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';\"",
            "Express.js": "const helmet = require('helmet');\napp.use(helmet.contentSecurityPolicy());",
            "Django": "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n    'csp.middleware.CSPMiddleware',\n]"
        }
    },
    "SEC-HDR-HSTS": {
        "title": "Enable Strict-Transport-Security (HSTS)",
        "owasp": "A02:2021-Cryptographic Failures",
        "cwe": "CWE-319: Cleartext Transmission of Sensitive Information",
        "severity": "Medium",
        "details": "HSTS instructs browsers to only interact with the website over HTTPS, protecting against SSL stripping and man-in-the-middle attacks.",
        "fix_advice": "Add the Strict-Transport-Security header with a minimum max-age of 1 year (31536000 seconds).",
        "configs": {
            "Nginx": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;",
            "Apache": "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"",
            "Django": "SECURE_HSTS_SECONDS = 31536000\nSECURE_HSTS_INCLUDE_SUBDOMAINS = True\nSECURE_HSTS_PRELOAD = True",
            "Express.js": "app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: true }));"
        }
    },
    "SEC-HDR-XFO": {
        "title": "Prevent Clickjacking with X-Frame-Options",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-1021: Improper Restriction of Rendered UI Layers or Frames",
        "severity": "Medium",
        "details": "X-Frame-Options protects your users from clickjacking attacks by forbidding the page from being embedded in iframes on malicious sites.",
        "fix_advice": "Set X-Frame-Options to DENY or SAMEORIGIN, or configure frame-ancestors in CSP.",
        "configs": {
            "Nginx": "add_header X-Frame-Options \"SAMEORIGIN\" always;",
            "Apache": "Header always set X-Frame-Options \"SAMEORIGIN\"",
            "Express.js": "app.use(helmet.frameguard({ action: 'sameorigin' }));",
            "Django": "X_FRAME_OPTIONS = 'DENY'"
        }
    },
    "SEC-HDR-XCTO": {
        "title": "Prevent MIME Sniffing (X-Content-Type-Options)",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-79: Cross-site Scripting",
        "severity": "Low",
        "details": "X-Content-Type-Options: nosniff forces browsers to strictly honor the declared Content-Type, mitigating drive-by download and MIME confusion attacks.",
        "fix_advice": "Configure the X-Content-Type-Options header with value 'nosniff'.",
        "configs": {
            "Nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
            "Apache": "Header always set X-Content-Type-Options \"nosniff\"",
            "Express.js": "app.use(helmet.noSniff());"
        }
    },
    "SEC-HDR-REF": {
        "title": "Configure Referrer-Policy",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-200: Exposure of Sensitive Information",
        "severity": "Low",
        "details": "Referrer-Policy determines how much referrer information (like internal query parameters or session IDs) is sent when navigating to external links.",
        "fix_advice": "Set Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
        "configs": {
            "Nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
            "Apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
            "Express.js": "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));"
        }
    },
    "SEC-HDR-PERM": {
        "title": "Restrict Browser APIs with Permissions-Policy",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-693: Protection Mechanism Failure",
        "severity": "Low",
        "details": "Permissions-Policy allows developers to selectively disable powerful browser APIs (camera, microphone, geolocation) that the application doesn't require.",
        "fix_advice": "Define permissions policy disabling unused hardware APIs.",
        "configs": {
            "Nginx": "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
            "Apache": "Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\""
        }
    },
    "SEC-INFO-LEAK": {
        "title": "Remove Server & Technology Disclosure Headers",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-200: Exposure of Sensitive Information",
        "severity": "Low",
        "details": "Headers like 'Server', 'X-Powered-By', or 'X-AspNet-Version' disclose specific software versions, aiding attackers in targeted CVE exploitation.",
        "fix_advice": "Suppress or mask software version headers in your web server and application framework.",
        "configs": {
            "Nginx": "server_tokens off; # in http block",
            "Apache": "ServerTokens Prod\nServerSignature Off",
            "Express.js": "app.disable('x-powered-by');",
            "PHP (php.ini)": "expose_php = Off"
        }
    },
    "SEC-COOKIE-FLAGS": {
        "title": "Harden Cookie Security Attributes (Secure, HttpOnly, SameSite)",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-614: Sensitive Cookie Without Secure Flag",
        "severity": "Medium",
        "details": "Cookies without Secure can be intercepted over cleartext. Without HttpOnly, JavaScript can read session tokens (XSS exploitation). Without SameSite, CSRF attacks become possible.",
        "fix_advice": "Set Secure, HttpOnly, and SameSite=Lax/Strict on all sensitive cookies.",
        "configs": {
            "Set-Cookie Example": "Set-Cookie: session_id=xyz123; Secure; HttpOnly; SameSite=Lax; Path=/",
            "Flask": "app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')",
            "Django": "SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = 'Lax'"
        }
    },
    "SEC-SENS-FILE": {
        "title": "Exposed Sensitive Configuration / Backup File",
        "owasp": "A01:2021-Broken Access Control",
        "cwe": "CWE-538: Insertion of Sensitive Information into Externally-Accessible File",
        "severity": "Critical",
        "details": "Sensitive files such as .env, .git repositories, database backups, or config files are publicly downloadable, potentially leaking database credentials, API secrets, and source code.",
        "fix_advice": "Immediately revoke exposed credentials. Move secrets outside the web root and configure your web server to block hidden files and backup extensions.",
        "configs": {
            "Nginx": "location ~ /\\.(?!well-known).* {\n    deny all;\n    access_log off;\n    log_not_found off;\n}\nlocation ~* \\.(bak|sql|zip|tar|gz|old|orig|cfg)$ {\n    deny all;\n}",
            "Apache (.htaccess)": "RedirectMatch 404 /\\.(git|env|bak)\n<FilesMatch \"\\.(env|sql|bak|config)$\">\n    Require all denied\n</FilesMatch>"
        }
    },
    "SEC-DIR-LIST": {
        "title": "Directory Listing Enabled",
        "owasp": "A01:2021-Broken Access Control",
        "cwe": "CWE-548: Exposure of Information Through Directory Listing",
        "severity": "Medium",
        "details": "Directory indexing is active, allowing visitors to view and download all files inside the folder, exposing internal assets, scripts, or customer uploads.",
        "fix_advice": "Disable directory browsing in the web server configuration.",
        "configs": {
            "Nginx": "autoindex off;",
            "Apache": "Options -Indexes"
        }
    },
    "SEC-CORS-WILD": {
        "title": "Insecure CORS (Cross-Origin Resource Sharing) Configuration",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "cwe": "CWE-346: Origin Validation Error",
        "severity": "Medium",
        "details": "Access-Control-Allow-Origin is set to '*' or dynamically reflects untrusted origins, potentially allowing malicious sites to execute authenticated cross-domain requests.",
        "fix_advice": "Whitelist only explicitly trusted partner origins. Avoid reflecting arbitrary Origin request headers.",
        "configs": {
            "Nginx": "if ($http_origin ~* (https://app\\.trusteddomain\\.com)) {\n    add_header Access-Control-Allow-Origin \"$http_origin\";\n}",
            "Express.js": "const cors = require('cors');\napp.use(cors({ origin: ['https://app.trusteddomain.com'] }));"
        }
    },
    "SEC-SSL-TLS": {
        "title": "SSL/TLS Certificate or Protocol Weakness",
        "owasp": "A02:2021-Cryptographic Failures",
        "cwe": "CWE-326: Inadequate Encryption Strength",
        "severity": "High",
        "details": "The SSL/TLS certificate is expired, self-signed, invalid, or obsolete protocols (TLS 1.0/1.1) are in use, making traffic vulnerable to decryption or MITM attacks.",
        "fix_advice": "Obtain a valid certificate from a trusted CA (e.g. Let's Encrypt) and disable legacy TLS 1.0 and 1.1 protocols.",
        "configs": {
            "Nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers HIGH:!aNULL:!MD5;",
            "Apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3"
        }
    },
    "SEC-HTTPS-ENFORCE": {
        "title": "Insecure Plaintext HTTP In Use",
        "owasp": "A02:2021-Cryptographic Failures",
        "cwe": "CWE-319: Cleartext Transmission of Sensitive Information",
        "severity": "High",
        "details": "The site does not enforce encrypted HTTPS traffic, leaving user credentials, session cookies, and transmitted data exposed to interception on the network.",
        "fix_advice": "Redirect all port 80 HTTP requests to port 443 HTTPS.",
        "configs": {
            "Nginx": "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
            "Apache": "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]"
        }
    },
    "SEC-MIXED-CONTENT": {
        "title": "Mixed Content Resources Detected",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-311: Missing Encryption of Sensitive Data",
        "severity": "Medium",
        "details": "The HTTPS page loads active or passive assets (scripts, images, stylesheets) via unencrypted http:// URLs, enabling active network tampering.",
        "fix_advice": "Update resource URLs to use HTTPS or protocol-relative paths.",
        "configs": {
            "CSP Upgrade Directive": "add_header Content-Security-Policy \"upgrade-insecure-requests;\" always;"
        }
    },
    "SEC-SEC-TXT": {
        "title": "Missing security.txt (RFC 9116)",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-200: Exposure of Sensitive Information",
        "severity": "Info",
        "details": "RFC 9116 defines a standardized security.txt location (/.well-known/security.txt) for security researchers to report vulnerabilities responsibly.",
        "fix_advice": "Publish a /.well-known/security.txt file containing contact email and encryption keys.",
        "configs": {
            "security.txt": "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59.000Z\nPreferred-Languages: en"
        }
    },
    "SEC-API-GRAPHQL-INTROSPECTION": {
        "title": "Disable GraphQL Schema Introspection in Production",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-200: Exposure of Sensitive Information",
        "severity": "Medium",
        "details": "Unrestricted introspection permits external users to query the full __schema structure, mapping internal database types, queries, and administrative mutations.",
        "fix_advice": "Disable introspection in production deployments while keeping it enabled in local development.",
        "configs": {
            "Apollo Server (Node.js)": "const server = new ApolloServer({\n  typeDefs,\n  resolvers,\n  introspection: process.env.NODE_ENV !== 'production'\n});",
            "GraphQL Yoga": "const yoga = createYoga({\n  schema,\n  plugins: [useDisableIntrospection({ isDisabled: () => process.env.NODE_ENV === 'production' })]\n});",
            "Graphene (Django/Python)": "GRAPHENE = {\n    'SCHEMA': 'app.schema',\n    'MIDDLEWARE': ['graphql_jwt.middleware.JSONWebTokenMiddleware']\n}\n# Add custom validator to reject __schema in production"
        }
    },
    "SEC-API-DOCS-EXPOSED": {
        "title": "Restrict Public Access to API Documentation & Schemas",
        "owasp": "A01:2021-Broken Access Control",
        "cwe": "CWE-200: Exposure of Sensitive Information",
        "severity": "Low",
        "details": "Public Swagger and OpenAPI documentation reveals internal API structure, parameters, and endpoints to unauthenticated users.",
        "fix_advice": "Enforce HTTP basic authentication or restrict Swagger/OpenAPI endpoints to internal subnets.",
        "configs": {
            "Nginx Reverse Proxy": "location ~* /(swagger|openapi|v2/api-docs|v3/api-docs) {\n    allow 10.0.0.0/8;\n    deny all;\n}",
            "Spring Boot (application.yml)": "springdoc:\n  api-docs:\n    enabled: false\n  swagger-ui:\n    enabled: false"
        }
    },
    "SEC-FILE-BACKUP-EXPOSURE": {
        "title": "Block Access to Backup & Editor Temporary Files",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-530: Exposure of Backup File to an Unauthorized Control Sphere",
        "severity": "High",
        "details": "Web servers serve unknown file extensions (.bak, .old, ~, .swp) as plaintext instead of executing them, exposing passwords and proprietary application code.",
        "fix_advice": "Deny web access to backup and editor temporary file extensions across the web server.",
        "configs": {
            "Nginx": "location ~* \\.(bak|old|orig|save|swp|tmp|~)$ {\n    deny all;\n    return 404;\n}",
            "Apache (.htaccess)": "<FilesMatch \"\\.(bak|old|orig|save|swp|tmp|~)$\">\n    Require all denied\n</FilesMatch>"
        }
    },
    "SEC-WAF-DETECTED": {
        "title": "Edge WAF & Gateway Verification",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-693: Protection Mechanism Failure",
        "severity": "Info",
        "details": "An edge Web Application Firewall / CDN protects the perimeter.",
        "fix_advice": "Ensure managed rule sets (OWASP Core Rule Set) are set to actively drop malicious payloads rather than alert-only.",
        "configs": {
            "Best Practice": "Configure origin firewall to only accept traffic from Cloudflare / CDN IP ranges to prevent origin IP bypass."
        }
    },
    "SEC-JWT-ALG-NONE": {
        "title": "Reject Insecure JWT 'alg: none' Signatures",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "cwe": "CWE-287: Improper Authentication",
        "severity": "Critical",
        "details": "JWT verification must strictly enforce explicit algorithm whitelisting (e.g. ['RS256', 'ES256', 'HS256']) and explicitly disallow 'none'.",
        "fix_advice": "Configure JWT validation middleware to enforce signature verification and reject 'none'.",
        "configs": {
            "Node.js (jsonwebtoken)": "jwt.verify(token, secret, { algorithms: ['HS256'] });",
            "Python (PyJWT)": "jwt.decode(token, secret, algorithms=['HS256'])",
            "Go (golang-jwt)": "token, err := jwt.Parse(tokenStr, keyFunc, jwt.WithValidMethods([]string{\"HS256\"}))"
        }
    },
    "SEC-JWT-WEAK-SECRET": {
        "title": "Rotate JWT HMAC Secret to High-Entropy Random Key",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "severity": "High",
        "details": "HMAC JWT signing keys must use at least 256 bits of cryptographically secure random entropy to withstand offline brute-force attacks.",
        "fix_advice": "Generate a 256-bit random key using openssl or Python secrets and store in environment variables.",
        "configs": {
            "Terminal (Key Generation)": "openssl rand -base64 32",
            "Python (Key Generation)": "import secrets; print(secrets.token_hex(32))"
        }
    },
    "SEC-JWT-NO-EXP": {
        "title": "Enforce Short-Lived Expiration ('exp') on JWT Tokens",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "cwe": "CWE-613: Insufficient Session Expiration",
        "severity": "Medium",
        "details": "Access tokens without expiration remain valid indefinitely, enabling session replay if leaked.",
        "fix_advice": "Set token lifetime to 15-60 minutes and implement refresh token rotation.",
        "configs": {
            "Node.js (jsonwebtoken)": "jwt.sign(payload, secret, { expiresIn: '15m' });",
            "Python (PyJWT)": "payload['exp'] = datetime.utcnow() + timedelta(minutes=15)"
        }
    },
    "SEC-S3-BUCKET-TAKEOVER": {
        "title": "Reclaim or Remove Dangling S3 Bucket Reference",
        "owasp": "A01:2021-Broken Access Control",
        "cwe": "CWE-840: Business Logic Errors",
        "severity": "High",
        "details": "A webpage references an unclaimed S3 bucket name. An external party can register it and serve hostile assets.",
        "fix_advice": "Claim the bucket in your AWS organization or remove all references to the bucket from the site.",
        "configs": {
            "AWS CLI": "aws s3 mb s3://<bucket-name> --region us-east-1"
        }
    },
    "SEC-SUBDOMAIN-TAKEOVER": {
        "title": "Deprecate Dangling CNAME Record or Reclaim Cloud Resource",
        "owasp": "A01:2021-Broken Access Control",
        "cwe": "CWE-284: Improper Access Control",
        "severity": "High",
        "details": "The DNS CNAME points to an external cloud service that has been de-provisioned, allowing attackers to claim the endpoint.",
        "fix_advice": "Immediately remove the dangling DNS CNAME record from your DNS zone editor.",
        "configs": {
            "Action Required": "Delete CNAME record in Cloudflare / Route53 / BIND DNS zone file."
        }
    }
}

def get_remediation_for_issue(issue_code):
    return REMEDIATION_KB.get(issue_code, {
        "title": "General Security Remediation",
        "owasp": "A05:2021-Security Misconfiguration",
        "cwe": "CWE-693",
        "severity": "Low",
        "details": "Follow security best practices according to OWASP guidelines.",
        "fix_advice": "Review server configuration and restrict unnecessary access.",
        "configs": {}
    })

