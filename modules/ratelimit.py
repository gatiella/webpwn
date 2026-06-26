"""
Module: ratelimit - Detect rate limiting and auto-slowdown behavior
"""
import time
from urllib.parse import urlparse, urljoin

ENDPOINTS_TO_TEST = [
    "/login", "/api/login", "/auth", "/signin",
    "/api/v1/auth", "/api/v2/auth", "/reset-password",
    "/api/user", "/api/me", "/api/account",
]

def run(urls, config, requester, logger):
    findings = []
    base = config["url"].rstrip("/")
    tested = set()

    test_targets = list(set(
        [urljoin(base, ep) for ep in ENDPOINTS_TO_TEST] +
        [u for u in urls if any(kw in u.lower() for kw in
         ["login", "auth", "reset", "password", "api", "token"])]
    ))

    for url in test_targets:
        if url in tested:
            continue
        tested.add(url)

        statuses = []
        delays = []
        hit_429 = False
        hit_slowdown = False

        for i in range(15):
            start = time.time()
            resp = requester.get(url)
            elapsed = time.time() - start
            if not resp:
                break
            statuses.append(resp["status"])
            delays.append(elapsed)

            if resp["status"] == 429:
                hit_429 = True
                retry_after = resp["headers"].get("Retry-After", "not specified")
                findings.append({
                    "module": "ratelimit",
                    "severity": "Info",
                    "url": url,
                    "title": f"Rate Limiting Active (429): {url}",
                    "description": (
                        f"Endpoint returned HTTP 429 after {i+1} rapid requests. "
                        f"Rate limiting is properly enforced."
                    ),
                    "evidence": f"Request #{i+1} → 429 | Retry-After: {retry_after}",
                })
                break

            if i > 3:
                baseline_avg = sum(delays[:3]) / 3
                if elapsed > baseline_avg * 3 and elapsed > 1.0:
                    hit_slowdown = True
                    findings.append({
                        "module": "ratelimit",
                        "severity": "Info",
                        "url": url,
                        "title": f"Soft Rate Limit Detected (Slowdown): {url}",
                        "description": (
                            f"Response time increased {elapsed/baseline_avg:.1f}x after {i+1} requests. "
                            f"Server is throttling."
                        ),
                        "evidence": f"Baseline: {baseline_avg:.2f}s → Request #{i+1}: {elapsed:.2f}s",
                    })
                    break

            time.sleep(0.05)

        if not hit_429 and not hit_slowdown and len(statuses) >= 10:
            all_ok = all(s in [200, 301, 302, 404] for s in statuses)
            if all_ok and any(kw in url.lower() for kw in ["login", "auth", "reset"]):
                findings.append({
                    "module": "ratelimit",
                    "severity": "Medium",
                    "url": url,
                    "title": f"No Rate Limiting on Sensitive Endpoint",
                    "description": (
                        f"Sent 15 rapid requests to '{url}' with no 429 or slowdown. "
                        f"Endpoint may be vulnerable to brute-force attacks."
                    ),
                    "evidence": f"15 requests → statuses: {list(set(statuses))} | "
                                f"avg: {sum(delays)/len(delays):.2f}s",
                })

    return findings
