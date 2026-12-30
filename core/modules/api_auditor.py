# WebGuard API & GraphQL Introspection Security Auditor
# Audits GraphQL schemas, OpenAPI/Swagger definitions, and REST discovery endpoints

import json
from urllib.parse import urljoin

GRAPHQL_ENDPOINTS = [
    "graphql",
    "graphiql",
    "api/graphql",
    "v1/graphql",
    "api/v1/graphql",
    "query"
]

API_DOC_ENDPOINTS = [
    {"path": "swagger.json", "type": "OpenAPI/Swagger JSON", "is_json": True},
    {"path": "openapi.json", "type": "OpenAPI 3.0 JSON", "is_json": True},
    {"path": "v2/api-docs", "type": "Springfox Swagger JSON", "is_json": True},
    {"path": "v3/api-docs", "type": "SpringDoc OpenAPI JSON", "is_json": True},
    {"path": "api-docs", "type": "API Documentation", "is_json": True},
    {"path": "swagger-ui.html", "type": "Swagger UI Console", "is_json": False},
    {"path": "swagger/index.html", "type": "Swagger UI Interface", "is_json": False},
    {"path": "docs", "type": "Interactive API Docs", "is_json": False},
    {"path": "redoc", "type": "ReDoc API Documentation", "is_json": False}
]

INTROSPECTION_QUERY = """
query IntrospectionProbe {
  __schema {
    types {
      name
      kind
    }
  }
}
"""

def audit_api_endpoints(session, base_url, timeout=5):
    """
    Safely probes for exposed GraphQL introspection and unauthenticated Swagger/OpenAPI specifications.
    Returns: (findings_list, api_data_dict)
    """
    findings = []
    api_data = {
        "graphql_exposed": False,
        "graphql_endpoints": [],
        "api_docs_found": [],
        "openapi_paths": [],
        "openapi_parameters": [],
        "allowed_methods": [],
        "discovered_types_count": 0,
        "sample_types": []
    }

    base = base_url.rstrip("/") + "/"
    fetcher = session.cached_get if hasattr(session, "cached_get") else session.get

    # 1. Probe GraphQL Introspection
    for ep in GRAPHQL_ENDPOINTS:
        target_url = urljoin(base, ep)
        try:
            # First attempt: POST JSON body
            resp = session.post(
                target_url,
                json={"query": INTROSPECTION_QUERY},
                timeout=timeout,
                headers={"Content-Type": "application/json", "Accept": "application/json"}
            )
            
            # If POST fails with 405 Method Not Allowed, fallback to GET query param
            if resp.status_code == 405:
                resp = session.get(
                    target_url,
                    params={"query": "{__schema{types{name}}}"},
                    timeout=timeout,
                    headers={"Accept": "application/json"}
                )

            if resp.status_code == 200 and "application/json" in resp.headers.get("Content-Type", "").lower():
                try:
                    data = resp.json()
                    schema = data.get("data", {}).get("__schema")
                    if schema and "types" in schema:
                        raw_types = [t.get("name") for t in schema["types"] if t and t.get("name") and not t.get("name").startswith("__")]
                        api_data["graphql_exposed"] = True
                        api_data["graphql_endpoints"].append(target_url)
                        api_data["discovered_types_count"] = len(raw_types)
                        api_data["sample_types"] = raw_types[:10]

                        types_preview = ", ".join(raw_types[:6]) if raw_types else "Standard Scalar Types"
                        findings.append({
                            "id": "SEC-API-GRAPHQL-INTROSPECTION",
                            "title": f"GraphQL Schema Introspection Enabled: /{ep}",
                            "severity": "Medium",
                            "category": "Security Misconfiguration",
                            "owasp": "A05:2021-Security Misconfiguration",
                            "cwe": "CWE-200: Exposure of Sensitive Information",
                            "details": f"The GraphQL endpoint at '/{ep}' allows unauthenticated schema introspection. Any remote user can download the complete schema graph, mapping internal database models, queries, parameters, and mutations.",
                            "evidence": f"URL: {target_url} returned HTTP 200 with __schema types ({len(raw_types)} types found: {types_preview}).",
                            "recommendation": "Disable GraphQL schema introspection in production. For Apollo Server set 'introspection: false'; for GraphQL Java disable GraphQLSchemaProvider introspection."
                        })
                        break # Found active GraphQL introspection
                except (ValueError, KeyError):
                    pass
        except Exception:
            continue

    # 2. Probe Swagger / OpenAPI Documentation
    for doc in API_DOC_ENDPOINTS:
        target_url = urljoin(base, doc["path"])
        try:
            # Keep docs discovery inside the selected host scope. A redirect to a
            # different host is recorded by ScopedSession instead of followed.
            resp = fetcher(target_url, timeout=timeout, allow_redirects=False)
            if resp.status_code == 200:
                is_valid_doc = False
                title = doc["type"]
                paths_count = 0

                if doc["is_json"] and "application/json" in resp.headers.get("Content-Type", "").lower():
                    try:
                        spec = resp.json()
                        if any(k in spec for k in ("swagger", "openapi", "paths")):
                            is_valid_doc = True
                            title = spec.get("info", {}).get("title", doc["type"])
                            paths_obj = spec.get("paths", {})
                            paths_count = len(paths_obj) if isinstance(paths_obj, dict) else 0
                            if isinstance(paths_obj, dict):
                                for p_key, p_item in list(paths_obj.items())[:80]:
                                    if p_key not in api_data["openapi_paths"]:
                                        api_data["openapi_paths"].append(p_key)
                                    if isinstance(p_item, dict):
                                        for method_obj in p_item.values():
                                            if isinstance(method_obj, dict):
                                                for param in method_obj.get("parameters", []) or []:
                                                    pname = param.get("name") if isinstance(param, dict) else None
                                                    if pname and pname not in api_data["openapi_parameters"] and len(api_data["openapi_parameters"]) < 60:
                                                        api_data["openapi_parameters"].append(pname)
                    except Exception:
                        pass
                else:
                    # HTML Doc check
                    body_lower = resp.text[:10000].lower()
                    if ("swagger-ui" in body_lower or "redoc" in body_lower or "<title>swagger" in body_lower or "swagger ui" in body_lower):
                        is_valid_doc = True

                if is_valid_doc:
                    api_data["api_docs_found"].append({
                        "path": doc["path"],
                        "url": target_url,
                        "title": title,
                        "type": doc["type"],
                        "paths_count": paths_count
                    })
                    findings.append({
                        "id": "SEC-API-DOCS-EXPOSED",
                        "title": f"Public API Specification / Documentation Exposed: /{doc['path']}",
                        "severity": "Low",
                        "category": "Information Disclosure",
                        "owasp": "A01:2021-Broken Access Control",
                        "cwe": "CWE-200: Exposure of Sensitive Information",
                        "details": f"The API specification ({title}) is publicly accessible at '/{doc['path']}'. Exposing complete API contracts aids attackers in discovering undocumented endpoints, internal parameters, and hidden administrative routes.",
                        "evidence": f"Target: {target_url} returned HTTP 200 ({title}, {paths_count} declared paths).",
                        "recommendation": "Restrict public access to Swagger UI, ReDoc, and OpenAPI schemas in production. Require authentication or restrict via reverse proxy."
                    })
        except Exception:
            continue

    # 3. Safe OPTIONS method check on base URL
    try:
        opt_resp = session.options(base_url, timeout=timeout, allow_redirects=False)
        allow_hdr = opt_resp.headers.get("Allow") or opt_resp.headers.get("Access-Control-Allow-Methods") or ""
        if allow_hdr:
            api_data["allowed_methods"] = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
            if "TRACE" in api_data["allowed_methods"]:
                findings.append({
                    "id": "SEC-HTTP-TRACE-ENABLED",
                    "title": "HTTP TRACE method advertised in Allow header",
                    "severity": "Low",
                    "category": "Security Misconfiguration",
                    "owasp": "A05:2021-Security Misconfiguration",
                    "cwe": "CWE-693",
                    "details": "The server advertised the TRACE HTTP method, which is unnecessary for standard web applications and increases diagnostic exposure.",
                    "evidence": f"Allow: {allow_hdr}",
                    "recommendation": "Disable TRACE/TRACK HTTP methods on the web server or reverse proxy."
                })
    except Exception:
        pass

    return findings, api_data

