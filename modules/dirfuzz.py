"""
Module: dirfuzz - Directory & file discovery using built-in wordlist
"""

from urllib.parse import urljoin

WORDLIST = [
    # Admin panels
    "admin", "administrator", "admin/login", "admin/dashboard",
    "wp-admin", "wp-login.php", "cpanel", "phpmyadmin",
    "manager", "management", "backend", "controlpanel",
    # Config / sensitive files
    ".env", ".git/config", ".git/HEAD", ".htaccess", ".htpasswd",
    "config.php", "config.yml", "config.yaml", "config.json",
    "settings.py", "settings.php", "database.yml", "secrets.yml",
    "web.config", "appsettings.json", "application.properties",
    # Backup files
    "backup.zip", "backup.tar.gz", "backup.sql", "dump.sql",
    "db.sql", "database.sql", "site.zip", "www.zip",
    # API endpoints
    "api", "api/v1", "api/v2", "api/v3", "api/docs",
    "api/swagger", "swagger.json", "openapi.json",
    "graphql", "graphiql", "playground",
    # Auth
    "login", "logout", "register", "signup", "signin",
    "forgot-password", "reset-password", "oauth", "sso",
    "auth", "authenticate", "token", "refresh",
    # Monitoring / debug
    "debug", "test", "dev", "staging", "status",
    "health", "healthcheck", "ping", "metrics",
    "actuator", "actuator/env", "actuator/health",
    "actuator/mappings", "actuator/beans",
    # Common paths
    "robots.txt", "sitemap.xml", "crossdomain.xml",
    "security.txt", ".well-known/security.txt",
    "server-status", "server-info",
    # Exposed data
    "logs", "log", "error.log", "access.log",
    "debug.log", "app.log",
    "uploads", "files", "static", "assets", "media",
    # Framework specific
    "console", "laravel", "telescope", "horizon",
    "rails/info", "rails/info/properties",
    "flask", "django-admin",
    # Docs
    "docs", "documentation", "readme", "README.md",
    "CHANGELOG.md", "LICENSE", "Dockerfile", "docker-compose.yml",
    # Misc
    "install", "setup", "update", "upgrade",
    "old", "bak", "tmp", "temp", "cache",
]

INTERESTING_EXTENSIONS = [
    ".php.bak", ".php~", ".php.old", ".php.orig",
    ".bak", ".old", ".orig", ".copy", ".swp",
]


def run(urls, config, requester, logger):
    findings = []
    base = config["url"].rstrip("/")

    for path in WORDLIST:
        url = f"{base}/{path}"
        resp = requester.get(url, allow_redirects=False)
        if not resp:
            continue

        status = resp["status"]

        if status == 200:
            length = len(resp["text"])
            # Skip generic 200s that are just the homepage (same size check would be better)
            if length < 50:
                continue
            severity = "High"
            if any(kw in path for kw in [".env", ".git", "config", "backup", "secret", ".sql"]):
                severity = "Critical"
            findings.append({
                "module": "dirfuzz",
                "severity": severity,
                "url": url,
                "title": f"Exposed Path: /{path}",
                "description": f"Path '/{path}' returned HTTP 200. Sensitive resource may be exposed.",
                "evidence": f"Status: 200 | Size: {length} bytes",
            })

        elif status == 403:
            findings.append({
                "module": "dirfuzz",
                "severity": "Low",
                "url": url,
                "title": f"Forbidden Path (403): /{path}",
                "description": f"Path exists but access is denied. Consider testing 403 bypass techniques.",
                "evidence": f"Status: 403",
            })

        elif status in [301, 302]:
            location = resp["headers"].get("Location", "")
            if location:
                findings.append({
                    "module": "dirfuzz",
                    "severity": "Info",
                    "url": url,
                    "title": f"Redirect Found: /{path}",
                    "description": f"Path redirects — may indicate hidden content.",
                    "evidence": f"Status: {status} → {location}",
                })

    # Check for common backup variants of discovered pages
    for url in urls:
        for ext in INTERESTING_EXTENSIONS:
            if url.endswith(".php") or url.endswith(".asp"):
                test = url + ext.replace(".php", "")
                resp = requester.get(test, allow_redirects=False)
                if resp and resp["status"] == 200 and len(resp["text"]) > 50:
                    findings.append({
                        "module": "dirfuzz",
                        "severity": "High",
                        "url": test,
                        "title": f"Backup File Exposed: {test.split('/')[-1]}",
                        "description": "Source code backup file is publicly accessible.",
                        "evidence": f"Status: 200 | Size: {len(resp['text'])} bytes",
                    })

    return findings
