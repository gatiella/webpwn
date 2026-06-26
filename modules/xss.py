"""
Module: xss - Reflected XSS detection
"""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import hashlib
import re

PAYLOADS = [
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    "'><script>alert(1)</script>",
    '<img src=x onerror=alert(1)>',
    '"><img src=x onerror=alert(1)>',
    "javascript:alert(1)",
    '<svg onload=alert(1)>',
    '<!--<script>-->',
    '<body onload=alert(1)>',
    '${alert(1)}',
    '{{7*7}}',  # template injection probe
]


def _inject_param(url, param, payload):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [payload]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _reflected(payload, body):
    return payload.lower() in body.lower()


def _html_encoded(payload, body):
    encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
    return encoded.lower() in body.lower()


def run(urls, config, requester, logger):
    findings = []
    tested = set()

    for url in urls:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if not params:
            continue

        for param in params:
            key = f"{url}:{param}"
            if key in tested:
                continue
            tested.add(key)

            for payload in PAYLOADS:
                test_url = _inject_param(url, param, payload)
                resp = requester.get(test_url)
                if not resp:
                    continue

                body = resp["text"]

                if _reflected(payload, body) and not _html_encoded(payload, body):
                    # Check if payload lands in a JS context
                    in_script = bool(re.search(
                        r'<script[^>]*>[^<]*' + re.escape(payload[:10]),
                        body, re.IGNORECASE
                    ))
                    severity = "Critical" if in_script else "High"
                    findings.append({
                        "module": "xss",
                        "severity": severity,
                        "url": test_url,
                        "title": f"Reflected XSS: param={param}",
                        "description": f"Payload reflected unencoded in response for parameter '{param}'.",
                        "evidence": f"Payload: {payload}",
                    })
                    break  # One finding per param

                # Template injection: {{7*7}} → 49 in response
                if payload == "{{7*7}}" and "49" in body:
                    findings.append({
                        "module": "xss",
                        "severity": "Critical",
                        "url": test_url,
                        "title": f"Server-Side Template Injection (SSTI): param={param}",
                        "description": f"Template expression evaluated. SSTI likely in parameter '{param}'.",
                        "evidence": f"Payload: {{{{7*7}}}} → '49' found in response",
                    })

    return findings
