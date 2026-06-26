"""
Module: cors - Deep CORS misconfiguration scanner
Tests: origin reflection, null origin, pre/post domain, protocol downgrade, credentialed
"""

from urllib.parse import urlparse


def run(urls, config, requester, logger):
    findings = []
    target = config["url"]
    parsed = urlparse(target)
    domain = parsed.netloc
    scheme = parsed.scheme

    test_origins = [
        f"{scheme}://evil.com",
        f"{scheme}://evil.{domain}",
        f"{scheme}://{domain}.evil.com",
        "null",
        f"http://{domain}",  # protocol downgrade
        f"{scheme}://{domain}",  # same origin (baseline)
        f"{scheme}://not{domain}",
    ]

    for origin in test_origins:
        headers = {"Origin": origin}
        resp = requester.get(target, headers=headers)
        if not resp:
            continue

        acao = resp["headers"].get("Access-Control-Allow-Origin", "")
        acac = resp["headers"].get("Access-Control-Allow-Credentials", "")

        if not acao:
            continue

        # Wildcard with credentials
        if acao == "*" and acac.lower() == "true":
            findings.append({
                "module": "cors",
                "severity": "Critical",
                "url": target,
                "title": "CORS: Wildcard with Credentials",
                "description": "ACAO: * combined with ACAC: true. Any origin can make credentialed requests.",
                "evidence": f"Origin: {origin} → ACAO: {acao}, ACAC: {acac}",
            })

        # Origin reflected exactly
        elif acao == origin and origin != f"{scheme}://{domain}":
            severity = "High"
            desc = f"Server reflects arbitrary origin '{origin}'"
            if acac.lower() == "true":
                severity = "Critical"
                desc += " with credentials allowed. Session cookies may be stolen cross-origin."
            findings.append({
                "module": "cors",
                "severity": severity,
                "url": target,
                "title": "CORS: Arbitrary Origin Reflected",
                "description": desc,
                "evidence": f"Origin: {origin} → ACAO: {acao}, ACAC: {acac}",
            })

        # Null origin trusted
        elif origin == "null" and acao == "null":
            findings.append({
                "module": "cors",
                "severity": "High",
                "url": target,
                "title": "CORS: Null Origin Trusted",
                "description": "Null origin is trusted. Sandboxed iframes can exploit this.",
                "evidence": f"Origin: null → ACAO: null, ACAC: {acac}",
            })

        # Protocol downgrade (https trusts http)
        elif origin.startswith("http://") and acao == origin and scheme == "https":
            findings.append({
                "module": "cors",
                "severity": "Medium",
                "url": target,
                "title": "CORS: HTTP Origin Trusted by HTTPS Site",
                "description": "HTTPS site trusts HTTP origin. Enables MitM-based CORS bypass.",
                "evidence": f"Origin: {origin} → ACAO: {acao}",
            })

    return findings
