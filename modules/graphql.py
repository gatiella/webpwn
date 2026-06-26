"""
Module: graphql - GraphQL endpoint discovery, introspection, batching attacks
"""
import json
import re

GRAPHQL_PATHS = [
    "/graphql", "/api/graphql", "/graphql/v1", "/graphql/v2",
    "/v1/graphql", "/v2/graphql", "/api/v1/graphql", "/api/v2/graphql",
    "/graphiql", "/playground", "/gql", "/query",
    "/api/query", "/data", "/graph",
]

INTROSPECTION_QUERY = """
{
  __schema {
    types { name kind fields { name type { name kind ofType { name kind } } } }
    queryType { name }
    mutationType { name }
    subscriptionType { name }
  }
}
"""

BATCH_QUERY = '[{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"}]'

SENSITIVE_TYPES = [
    "user", "users", "account", "admin", "password", "token",
    "secret", "key", "credential", "auth", "session", "role",
    "permission", "private", "internal", "payment", "card",
]


def _post_graphql(requester, url, query, is_batch=False):
    headers = {"Content-Type": "application/json"}
    if is_batch:
        payload = query
        resp = requester.post(url, data=payload, headers=headers)
    else:
        payload = json.dumps({"query": query})
        resp = requester.post(url, data=payload, headers=headers)
    return resp


def _is_graphql_response(resp):
    if not resp:
        return False
    ct = resp.get("content_type", "").lower()
    body = resp.get("text", "")
    return (
        "application/json" in ct and
        ("data" in body or "errors" in body or "__schema" in body or "__typename" in body)
    )


def run(urls, config, requester, logger):
    findings = []
    base = config["url"].rstrip("/")
    found_endpoints = []

    # Phase 1: Discover GraphQL endpoints
    for path in GRAPHQL_PATHS:
        url = base + path
        resp = requester.get(url)
        if resp and _is_graphql_response(resp):
            found_endpoints.append(url)
            findings.append({
                "module": "graphql",
                "severity": "Info",
                "url": url,
                "title": f"GraphQL Endpoint Found: {path}",
                "description": "GraphQL endpoint discovered. Beginning deeper analysis.",
                "evidence": f"GET {url} → {resp['status']} | Content-Type: {resp.get('content_type','')}",
            })

        # Also try POST
        resp2 = _post_graphql(requester, url, "{__typename}")
        if resp2 and _is_graphql_response(resp2):
            if url not in found_endpoints:
                found_endpoints.append(url)
                findings.append({
                    "module": "graphql",
                    "severity": "Info",
                    "url": url,
                    "title": f"GraphQL Endpoint Found (POST): {path}",
                    "description": "GraphQL endpoint responds to POST queries.",
                    "evidence": f"POST {url} → {resp2['status']}",
                })

    # Also check discovered URLs
    for url in urls:
        if any(kw in url.lower() for kw in ["graphql", "graphiql", "playground", "gql"]):
            if url not in found_endpoints:
                found_endpoints.append(url)

    # Phase 2: Test each found endpoint
    for endpoint in found_endpoints:

        # Introspection check
        resp = _post_graphql(requester, endpoint, INTROSPECTION_QUERY)
        if resp and "__schema" in resp.get("text", ""):
            try:
                data = json.loads(resp["text"])
                schema = data.get("data", {}).get("__schema", {})
                types = schema.get("types", [])
                type_names = [t["name"].lower() for t in types if t.get("name")]

                sensitive_found = [t for t in type_names if any(s in t for s in SENSITIVE_TYPES)]

                findings.append({
                    "module": "graphql",
                    "severity": "High",
                    "url": endpoint,
                    "title": "GraphQL Introspection Enabled",
                    "description": (
                        "Full schema introspection is enabled. Attackers can enumerate all "
                        "queries, mutations, types, and fields — full API surface exposed."
                    ),
                    "evidence": f"Types found: {len(types)} | Sensitive types: {sensitive_found[:10]}",
                })

                # Check for sensitive fields
                for t in types:
                    if not t.get("fields"):
                        continue
                    for field in t["fields"]:
                        fname = (field.get("name") or "").lower()
                        if any(s in fname for s in SENSITIVE_TYPES):
                            findings.append({
                                "module": "graphql",
                                "severity": "Medium",
                                "url": endpoint,
                                "title": f"GraphQL Sensitive Field: {t['name']}.{field['name']}",
                                "description": f"Sensitive field '{field['name']}' exposed in type '{t['name']}'.",
                                "evidence": f"Type: {t['name']} | Field: {field['name']}",
                            })

            except (json.JSONDecodeError, KeyError):
                pass

        elif resp and "errors" in resp.get("text", ""):
            findings.append({
                "module": "graphql",
                "severity": "Medium",
                "url": endpoint,
                "title": "GraphQL Introspection Disabled (Errors Leaked)",
                "description": "Introspection blocked but error messages expose schema hints.",
                "evidence": resp["text"][:200],
            })

        # Batching attack check
        resp = _post_graphql(requester, endpoint, BATCH_QUERY, is_batch=True)
        if resp and resp["status"] == 200:
            try:
                data = json.loads(resp["text"])
                if isinstance(data, list) and len(data) >= 5:
                    findings.append({
                        "module": "graphql",
                        "severity": "Medium",
                        "url": endpoint,
                        "title": "GraphQL Batching Enabled",
                        "description": (
                            "Server accepts batched query arrays. Attackers can bypass "
                            "rate limiting by sending thousands of queries in one request."
                        ),
                        "evidence": f"Sent 5 batched queries → received {len(data)} responses",
                    })
            except (json.JSONDecodeError, TypeError):
                pass

        # CSRF via GraphQL (no token check)
        resp = requester.post(endpoint,
            data='{"query":"{__typename}"}',
            headers={"Content-Type": "text/plain"})
        if resp and _is_graphql_response(resp):
            findings.append({
                "module": "graphql",
                "severity": "High",
                "url": endpoint,
                "title": "GraphQL CSRF: Accepts text/plain Content-Type",
                "description": (
                    "GraphQL endpoint processes queries sent as text/plain. "
                    "This enables CSRF attacks from any origin using HTML forms."
                ),
                "evidence": f"POST with Content-Type: text/plain → {resp['status']}",
            })

    return findings
