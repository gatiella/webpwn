"""
Module: websocket - WebSocket endpoint discovery and security fuzzing
"""
import re
import json
from urllib.parse import urlparse, urljoin

WS_PATHS = [
    "/ws", "/websocket", "/socket", "/socket.io",
    "/ws/v1", "/ws/v2", "/api/ws", "/api/websocket",
    "/chat", "/live", "/realtime", "/stream",
    "/events", "/feed", "/notifications", "/updates",
    "/sockjs", "/signalr", "/cable", "/faye",
]

WS_PAYLOADS = [
    # XSS via WebSocket message
    '{"message":"<script>alert(1)</script>"}',
    '{"data":"<img src=x onerror=alert(1)>"}',
    # SQLi probes
    '{"id":"1\'"}',
    '{"user":"admin\'--"}',
    # Auth bypass
    '{"action":"subscribe","channel":"admin"}',
    '{"type":"auth","token":"null"}',
    '{"type":"auth","token":"undefined"}',
    # Prototype pollution
    '{"__proto__":{"admin":true}}',
    '{"constructor":{"prototype":{"admin":true}}}',
    # SSRF via WebSocket
    '{"url":"http://169.254.169.254/latest/meta-data/"}',
    '{"endpoint":"http://localhost/admin"}',
    # Mass assignment
    '{"role":"admin","isAdmin":true,"userId":1}',
    # Oversized payload (DoS probe — small)
    '{"data":"' + "A" * 10000 + '"}',
]


def _find_ws_urls_in_source(html, base_url):
    """Extract WebSocket URLs from page source"""
    ws_urls = set()
    patterns = [
        r'new WebSocket\(["\']([^"\']+)["\']',
        r'WebSocket\(["\']([^"\']+)["\']',
        r'io\(["\']([^"\']+)["\']',
        r'ws://[^\s"\'<>]+',
        r'wss://[^\s"\'<>]+',
    ]
    for pattern in patterns:
        matches = re.findall(pattern, html)
        for m in matches:
            if m.startswith("ws://") or m.startswith("wss://"):
                ws_urls.add(m)
            elif m.startswith("/"):
                parsed = urlparse(base_url)
                ws_scheme = "wss" if parsed.scheme == "https" else "ws"
                ws_urls.add(f"{ws_scheme}://{parsed.netloc}{m}")
    return ws_urls


def _http_to_ws(url):
    return url.replace("https://", "wss://").replace("http://", "ws://")


def _check_ws_upgrade(requester, url):
    """Check if HTTP endpoint accepts WebSocket upgrade"""
    headers = {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
    }
    resp = requester.get(url, headers=headers)
    if resp and resp["status"] in [101, 200, 426]:
        return True, resp
    return False, resp


def run(urls, config, requester, logger):
    findings = []
    base = config["url"].rstrip("/")
    parsed_base = urlparse(base)
    ws_base = _http_to_ws(base)

    discovered_ws = set()

    # Phase 1: Find WebSocket URLs in page source
    for url in urls[:20]:  # Limit to first 20 pages
        resp = requester.get(url)
        if not resp or "text/html" not in resp.get("content_type", ""):
            continue
        ws_urls = _find_ws_urls_in_source(resp["text"], url)
        discovered_ws.update(ws_urls)
        if ws_urls:
            for ws_url in ws_urls:
                findings.append({
                    "module": "websocket",
                    "severity": "Info",
                    "url": url,
                    "title": f"WebSocket URL Found in Source: {ws_url}",
                    "description": "WebSocket endpoint discovered in page JavaScript.",
                    "evidence": f"Found in: {url} → WS: {ws_url}",
                })

    # Phase 2: Probe common WS paths via HTTP upgrade check
    for path in WS_PATHS:
        http_url = base + path
        ws_url = ws_base + path
        upgradeable, resp = _check_ws_upgrade(requester, http_url)
        if upgradeable:
            discovered_ws.add(ws_url)
            findings.append({
                "module": "websocket",
                "severity": "Info",
                "url": http_url,
                "title": f"WebSocket Endpoint: {path}",
                "description": "HTTP endpoint accepts WebSocket upgrade handshake.",
                "evidence": f"Upgrade request → HTTP {resp['status']}",
            })

    # Phase 3: Security checks on discovered WS endpoints
    for ws_url in discovered_ws:
        http_url = ws_url.replace("wss://", "https://").replace("ws://", "http://")

        # Check: No Origin validation (CSWSH — Cross-Site WebSocket Hijacking)
        evil_origin_resp = requester.get(http_url, headers={
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Origin": "https://evil.com",
        })
        if evil_origin_resp and evil_origin_resp["status"] in [101, 200]:
            findings.append({
                "module": "websocket",
                "severity": "High",
                "url": ws_url,
                "title": "WebSocket CSWSH: No Origin Validation",
                "description": (
                    "WebSocket handshake accepted from evil.com origin. "
                    "Cross-Site WebSocket Hijacking (CSWSH) may be possible. "
                    "Attacker can connect to WS as victim and read messages."
                ),
                "evidence": f"Origin: https://evil.com → HTTP {evil_origin_resp['status']}",
            })

        # Check: WS over plain HTTP (not WSS)
        if ws_url.startswith("ws://"):
            findings.append({
                "module": "websocket",
                "severity": "Medium",
                "url": ws_url,
                "title": "WebSocket Using Unencrypted ws:// (Not wss://)",
                "description": "WebSocket connection is unencrypted. Traffic can be intercepted via MitM.",
                "evidence": f"Protocol: ws:// | Should be: wss://",
            })

        # Check: No auth token in WS URL or headers
        if not any(kw in ws_url.lower() for kw in ["token=", "auth=", "key=", "session="]):
            findings.append({
                "module": "websocket",
                "severity": "Medium",
                "url": ws_url,
                "title": "WebSocket: No Auth Token in Handshake URL",
                "description": (
                    "No authentication parameter detected in WebSocket URL. "
                    "Connection may not require authentication. Verify manually."
                ),
                "evidence": f"URL: {ws_url}",
            })

        # Report payload test list (can't actually send WS frames over HTTP)
        findings.append({
            "module": "websocket",
            "severity": "Info",
            "url": ws_url,
            "title": f"WebSocket Fuzzing Payloads Ready ({len(WS_PAYLOADS)} payloads)",
            "description": (
                "Use a WebSocket client to test these payloads manually. "
                "Recommended tools: wscat, Burp Suite WebSocket tab, or websocat."
            ),
            "evidence": (
                f"Install wscat: npm install -g wscat\n"
                f"Connect: wscat -c {ws_url}\n"
                f"Test payloads include: XSS, SQLi, auth bypass, prototype pollution, SSRF, mass assignment"
            ),
        })

    if not discovered_ws:
        findings.append({
            "module": "websocket",
            "severity": "Info",
            "url": base,
            "title": "No WebSocket Endpoints Discovered",
            "description": "No WebSocket endpoints found via source analysis or path probing.",
            "evidence": f"Probed {len(WS_PATHS)} paths | Crawled {min(20, len(urls))} pages",
        })

    return findings
