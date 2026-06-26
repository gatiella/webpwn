"""
Module: headers - Check for missing/misconfigured security headers
"""

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "Medium",
        "description": "Missing HSTS header. Site vulnerable to protocol downgrade attacks.",
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "description": "Missing X-Frame-Options. Site may be vulnerable to clickjacking.",
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "description": "Missing X-Content-Type-Options. Browser MIME sniffing enabled.",
    },
    "Content-Security-Policy": {
        "severity": "High",
        "description": "Missing Content-Security-Policy. XSS mitigations absent.",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": "Missing Referrer-Policy. Sensitive URL data may leak.",
    },
    "Permissions-Policy": {
        "severity": "Low",
        "description": "Missing Permissions-Policy header.",
    },
    "X-XSS-Protection": {
        "severity": "Low",
        "description": "Missing legacy X-XSS-Protection header.",
    },
}

DANGEROUS_HEADERS = {
    "Server": "Exposes server software version",
    "X-Powered-By": "Exposes backend framework/version",
    "X-AspNet-Version": "Exposes ASP.NET version",
    "X-AspNetMvc-Version": "Exposes ASP.NET MVC version",
}


def run(urls, config, requester, logger):
    findings = []
    target = config["url"]
    resp = requester.get(target)
    if not resp:
        return findings

    h = {k.lower(): v for k, v in resp["headers"].items()}

    for header, meta in SECURITY_HEADERS.items():
        if header.lower() not in h:
            findings.append({
                "module": "headers",
                "severity": meta["severity"],
                "url": target,
                "title": f"Missing Header: {header}",
                "description": meta["description"],
                "evidence": f"Header '{header}' not present in response",
            })

    for header, desc in DANGEROUS_HEADERS.items():
        if header.lower() in h:
            findings.append({
                "module": "headers",
                "severity": "Info",
                "url": target,
                "title": f"Information Disclosure via Header: {header}",
                "description": desc,
                "evidence": f"{header}: {h[header.lower()]}",
            })

    # Check HSTS max-age if present
    hsts = h.get("strict-transport-security", "")
    if hsts and "max-age=0" in hsts:
        findings.append({
            "module": "headers",
            "severity": "Medium",
            "url": target,
            "title": "HSTS max-age set to 0 (disabled)",
            "description": "HSTS is present but effectively disabled.",
            "evidence": f"Strict-Transport-Security: {hsts}",
        })

    return findings
