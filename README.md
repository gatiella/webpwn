# ⚡ WebPwn — Web Application Vulnerability Scanner

> **For authorized, ethical testing only. Never scan targets without explicit written permission.**

---

## 📁 Folder Structure

```
webpwn/
├── main.py                  # Entry point — run this
├── requirements.txt         # Python dependencies
├── core/
│   ├── scanner.py           # Orchestrates all modules
│   ├── crawler.py           # URL discovery / crawling
│   └── requester.py         # HTTP session management
├── modules/
│   ├── headers.py           # Security header analysis
│   ├── cors.py              # CORS misconfiguration scanner
│   ├── csrf.py              # CSRF token detection & bypass
│   ├── sqli.py              # SQL injection (error + time-based)
│   ├── xss.py               # Reflected XSS + SSTI
│   ├── ssrf.py              # Server-Side Request Forgery
│   ├── openredirect.py      # Open redirect detection
│   ├── jwt.py               # JWT vulnerability analysis
│   ├── dirfuzz.py           # Directory & file discovery
│   ├── subdomains.py        # Subdomain enumeration
│   ├── idor.py              # Insecure Direct Object Reference
│   ├── xxe.py               # XML External Entity injection
│   └── lfi.py               # Local File Inclusion
├── utils/
│   ├── logger.py            # Colored terminal output
│   ├── banner.py            # ASCII banner
│   └── report.py            # HTML + JSON report generator
└── output/                  # Reports saved here (auto-created)
```

---

## 🛠 Installation

### Requirements
- Ubuntu 20.04+ (or any Debian-based Linux)
- Python 3.8+
- pip3

### Step 1 — Clone / Extract

```bash
# If you downloaded the zip:
unzip webpwn.zip
cd webpwn
```

### Step 2 — Create a virtual environment (recommended)

```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install dependencies

```bash
pip3 install -r requirements.txt
```

### Step 4 — Make executable (optional)

```bash
chmod +x main.py
```

---

## 🚀 Usage

### Basic scan (all modules, with crawling)

```bash
python3 main.py https://target.com
```

### Verbose mode (see evidence for every finding)

```bash
python3 main.py https://target.com -v
```

### Skip specific modules

```bash
python3 main.py https://target.com --skip subdomains dirfuzz
```

### Run only specific modules

```bash
python3 main.py https://target.com --only cors headers jwt
```

### No crawl — scan single URL only

```bash
python3 main.py https://target.com/api/v1/user?id=5 --no-crawl
```

### Authenticated scan (with cookies)

```bash
python3 main.py https://target.com --cookies "session=abc123; auth=xyz"
```

### Custom headers (e.g. API token)

```bash
python3 main.py https://target.com --headers '{"Authorization": "Bearer eyJ..."}'
```

### Route through Burp Suite proxy

```bash
python3 main.py https://target.com --proxy http://127.0.0.1:8080
```

### Save output to custom folder

```bash
python3 main.py https://target.com -o /home/user/reports
```

### Increase threads for faster scanning

```bash
python3 main.py https://target.com -t 20
```

### Full example — real bug bounty workflow

```bash
python3 main.py https://target.com \
  --cookies "session=abc123" \
  --headers '{"X-Api-Key": "secret"}' \
  --proxy http://127.0.0.1:8080 \
  --skip subdomains \
  -t 15 \
  -v \
  -o reports/
```

---

## 📋 All Flags

| Flag | Default | Description |
|------|---------|-------------|
| `url` | required | Target URL |
| `-o`, `--output` | `output/` | Report output directory |
| `-t`, `--threads` | `10` | Number of concurrent threads |
| `--timeout` | `10` | HTTP request timeout (seconds) |
| `--no-crawl` | off | Skip crawling, scan single URL only |
| `--skip` | none | Skip specific modules |
| `--only` | none | Run only specific modules |
| `--json` | off | Output JSON summary to stdout |
| `-v`, `--verbose` | off | Show evidence for every finding |
| `--user-agent` | WebPwn | Custom User-Agent string |
| `--cookies` | none | Cookie string |
| `--headers` | none | Extra headers as JSON |
| `--proxy` | none | Proxy URL (Burp, mitmproxy) |

---

## 🔍 Modules Explained

| Module | What It Tests |
|--------|--------------|
| `headers` | Missing HSTS, CSP, X-Frame-Options, info disclosure |
| `cors` | Origin reflection, null origin, proto downgrade, credentialed |
| `csrf` | Forms without tokens, server-side token validation bypass |
| `sqli` | Error-based + time-based blind SQL injection |
| `xss` | Reflected XSS, SSTI (template injection) |
| `ssrf` | Cloud metadata endpoints, internal IP access via URL params |
| `openredirect` | Redirect param bypass (null, double-slash, protocol) |
| `jwt` | alg:none, weak secrets, missing expiry, sensitive claims |
| `dirfuzz` | 70+ common paths, backup files, admin panels, debug endpoints |
| `subdomains` | DNS brute-force + smart permutation from discovered subs |
| `idor` | Numeric + UUID ID manipulation in params and URL paths |
| `xxe` | XML entity injection, PHP wrappers, SSRF via XML |
| `lfi` | Path traversal, PHP filters, null byte bypass, proc/self |

---

## 📊 Output

Reports are saved automatically to the `output/` folder (or your `-o` path):

- **HTML Report** — Beautiful dark-theme report with severity badges, filterable table
- **JSON Report** — Machine-readable, great for piping into other tools

Example filenames:
```
output/webpwn_target.com_20250520_143022.html
output/webpwn_target.com_20250520_143022.json
```

---

## 🧪 Testing Against Intentionally Vulnerable Apps

Practice on legal targets first:

```bash
# DVWA (Docker)
docker run -d -p 80:80 vulnerables/web-dvwa
python3 main.py http://localhost

# Juice Shop (OWASP)
docker run -d -p 3000:3000 bkimminich/juice-shop
python3 main.py http://localhost:3000

# WebGoat
docker run -d -p 8080:8080 webgoat/goat-and-wolf
python3 main.py http://localhost:8080/WebGoat
```

---

## ⚙️ Extending WebPwn (Add Your Own Module)

1. Create `modules/mymodule.py`
2. Implement a `run(urls, config, requester, logger)` function
3. Return a list of finding dicts:

```python
def run(urls, config, requester, logger):
    findings = []
    for url in urls:
        resp = requester.get(url)
        if resp and "something_bad" in resp["text"]:
            findings.append({
                "module": "mymodule",
                "severity": "High",          # Critical/High/Medium/Low/Info
                "url": url,
                "title": "My Finding Title",
                "description": "What it means and why it matters.",
                "evidence": "The specific string or value that triggered this.",
            })
    return findings
```

4. Add your module name to `ALL_MODULES` in `core/scanner.py`
5. Run with `--only mymodule` to test it

---

## ⚠️ Legal Disclaimer

This tool is intended **solely for authorized security testing and educational purposes**.

- Only use WebPwn on systems you own or have **explicit written permission** to test.
- Unauthorized scanning is illegal in most jurisdictions.
- The authors take no responsibility for misuse.

---

## 🛣️ Roadmap (Build These Next)

- [ ] Rate limit detection + 429 handling
- [ ] GraphQL endpoint discovery & introspection scanner  
- [ ] WebSocket fuzzing module
- [ ] Blind SSRF with built-in OOB callback server
- [ ] WAF fingerprinting + evasion mode
- [ ] Nuclei-style custom template support
- [ ] Parallel module execution (currently sequential)
- [ ] Slack/Discord webhook for real-time finding alerts
- [ ] Diff mode: compare two scan results

---

*Built from scratch. No Metasploit. No script kiddie vibes.* ⚡
