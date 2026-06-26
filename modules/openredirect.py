"""
Module: openredirect - Open Redirect detection
"""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

REDIRECT_PARAMS = [
    "redirect", "return", "next", "url", "target", "dest",
    "destination", "redir", "redirect_uri", "return_to",
    "returnTo", "redirectUrl", "goto", "forward", "location",
    "continue", "successUrl", "failureUrl", "callback",
]

PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "///evil.com",
    "////evil.com",
    "/\\evil.com",
    "https://evil.com%2f@target.com",
    "https:evil.com",
    "%0d%0ahttps://evil.com",
    "javascript:alert(1)",
]


def _inject_param(url, param, payload):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [payload]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def run(urls, config, requester, logger):
    findings = []
    tested = set()

    for url in urls:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        redirect_params = [p for p in params if any(k in p.lower() for k in REDIRECT_PARAMS)]

        for param in redirect_params:
            for payload in PAYLOADS:
                key = f"{url}:{param}"
                if key in tested:
                    continue

                test_url = _inject_param(url, param, payload)
                resp = requester.get(test_url, allow_redirects=False)
                if not resp:
                    continue

                if resp["status"] in [301, 302, 303, 307, 308]:
                    location = resp["headers"].get("Location", "")
                    if "evil.com" in location or location.startswith("//evil"):
                        tested.add(key)
                        findings.append({
                            "module": "openredirect",
                            "severity": "Medium",
                            "url": test_url,
                            "title": f"Open Redirect: param={param}",
                            "description": f"Server redirects to attacker-controlled URL via parameter '{param}'.",
                            "evidence": f"Payload: {payload} | Location: {location}",
                        })

                # JavaScript redirect in body
                if "javascript:alert" in payload:
                    if payload in resp.get("text", ""):
                        findings.append({
                            "module": "openredirect",
                            "severity": "High",
                            "url": test_url,
                            "title": f"Open Redirect to javascript: URI: param={param}",
                            "description": "Server reflects javascript: URI — possible XSS via redirect.",
                            "evidence": f"Payload: {payload}",
                        })

    return findings
