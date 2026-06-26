"""
Module: subdomains - Subdomain enumeration via DNS brute-force + permutation
"""

import socket
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

WORDLIST = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
    "remote", "vpn", "dev", "staging", "test", "demo",
    "beta", "alpha", "api", "api2", "api-dev", "api-staging",
    "app", "app2", "mobile", "m", "portal", "dashboard",
    "admin", "admin2", "backend", "cms", "shop", "store",
    "blog", "forum", "support", "help", "docs", "documentation",
    "status", "monitor", "metrics", "grafana", "kibana",
    "jenkins", "jira", "confluence", "gitlab", "github",
    "bitbucket", "sonar", "nexus", "artifactory",
    "cdn", "static", "assets", "media", "img", "images",
    "upload", "uploads", "files",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "old", "new", "v1", "v2", "v3", "legacy", "archive",
    "internal", "intranet", "private", "corp", "corporate",
    "uat", "qa", "preprod", "prod", "production",
    "s3", "bucket", "storage", "backup",
    "auth", "sso", "login", "oauth", "id",
    "payment", "pay", "checkout", "billing",
    "search", "elastic", "solr",
    "mail2", "smtp2", "mx", "mx1", "mx2",
    "ns", "ns1", "ns2", "dns", "dns1", "dns2",
    "proxy", "gateway", "firewall", "fw",
    "stage", "stg", "uat2",
]


def _resolve(subdomain, domain):
    fqdn = f"{subdomain}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return fqdn, ip
    except socket.gaierror:
        return None, None


def _generate_permutations(found, base_domain):
    """Generate smart permutations from already discovered subdomains"""
    perms = set()
    prefixes = ["dev", "staging", "test", "api", "old", "new", "v2"]
    for sub in found:
        name = sub.replace(f".{base_domain}", "")
        for p in prefixes:
            perms.add(f"{p}-{name}")
            perms.add(f"{name}-{p}")
            perms.add(f"{p}.{name}")
    return list(perms)


def run(urls, config, requester, logger):
    findings = []
    target = config["url"]
    parsed = urlparse(target)
    domain = parsed.netloc.split(":")[0]

    # Strip www for base domain
    if domain.startswith("www."):
        domain = domain[4:]

    found_subdomains = []

    def check(sub):
        fqdn, ip = _resolve(sub, domain)
        if fqdn and ip:
            return fqdn, ip
        return None, None

    # Phase 1: wordlist
    all_subs = list(WORDLIST)
    with ThreadPoolExecutor(max_workers=config.get("threads", 20)) as ex:
        futures = {ex.submit(check, s): s for s in all_subs}
        for future in as_completed(futures):
            fqdn, ip = future.result()
            if fqdn:
                found_subdomains.append(fqdn)

    # Phase 2: permutations on discovered subdomains
    perms = _generate_permutations(found_subdomains, domain)
    with ThreadPoolExecutor(max_workers=config.get("threads", 20)) as ex:
        futures = {ex.submit(check, s.split(".")[0]): s for s in perms}
        for future in as_completed(futures):
            fqdn, ip = future.result()
            if fqdn and fqdn not in found_subdomains:
                found_subdomains.append(fqdn)

    # Check each discovered subdomain via HTTP
    for fqdn in found_subdomains:
        for scheme in ["https", "http"]:
            url = f"{scheme}://{fqdn}"
            resp = requester.get(url)
            if resp:
                server = resp["headers"].get("Server", "unknown")
                severity = "Info"
                title = f"Subdomain Discovered: {fqdn}"
                desc = f"Subdomain resolves and responds over {scheme.upper()}."

                # Flag staging/dev/internal as higher severity
                if any(kw in fqdn for kw in ["dev", "staging", "test", "internal", "beta", "admin"]):
                    severity = "Medium"
                    desc += " Non-production environments often have weaker security controls."

                findings.append({
                    "module": "subdomains",
                    "severity": severity,
                    "url": url,
                    "title": title,
                    "description": desc,
                    "evidence": f"HTTP {resp['status']} | Server: {server}",
                })
                break  # Don't check http if https worked

    return findings
