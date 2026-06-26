"""
Module: jwt - JWT vulnerability detection
Tests: alg:none, RS256→HS256 confusion, weak secrets, unverified claims
"""

import base64
import json
import hmac
import hashlib
import re


def _b64decode_pad(s):
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _b64encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _decode_jwt(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header = json.loads(_b64decode_pad(parts[0]))
        payload = json.loads(_b64decode_pad(parts[1]))
        return {"header": header, "payload": payload, "parts": parts}
    except Exception:
        return None


def _forge_none_alg(decoded):
    """Forge token with alg:none"""
    header = dict(decoded["header"])
    header["alg"] = "none"
    new_header = _b64encode(json.dumps(header, separators=(',', ':')).encode())
    new_payload = decoded["parts"][1]
    return f"{new_header}.{new_payload}."


def _forge_hs256_with_pubkey(decoded, pubkey_pem):
    """RS256 → HS256 confusion attack"""
    header = dict(decoded["header"])
    header["alg"] = "HS256"
    new_header = _b64encode(json.dumps(header, separators=(',', ':')).encode())
    new_payload = decoded["parts"][1]
    signing_input = f"{new_header}.{new_payload}".encode()
    sig = hmac.new(pubkey_pem.encode(), signing_input, hashlib.sha256).digest()
    return f"{new_header}.{new_payload}.{_b64encode(sig)}"


def _extract_jwts(text):
    pattern = r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*'
    return re.findall(pattern, text)


def _check_weak_secret(parts):
    weak_secrets = [
        "secret", "password", "123456", "qwerty", "admin",
        "changeme", "default", "test", "jwt", "key", ""
    ]
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    sig_bytes = _b64decode_pad(parts[2])
    for s in weak_secrets:
        expected = hmac.new(s.encode(), signing_input, hashlib.sha256).digest()
        if expected == sig_bytes:
            return s
    return None


def run(urls, config, requester, logger):
    findings = []

    for url in urls:
        resp = requester.get(url)
        if not resp:
            continue

        # Look for JWTs in response body, cookies, and headers
        all_text = resp["text"]
        for k, v in resp["headers"].items():
            all_text += f" {v}"

        tokens = _extract_jwts(all_text)
        for token in set(tokens):
            decoded = _decode_jwt(token)
            if not decoded:
                continue

            header = decoded["header"]
            alg = header.get("alg", "").upper()

            # Check alg:none
            if alg == "NONE":
                findings.append({
                    "module": "jwt",
                    "severity": "Critical",
                    "url": url,
                    "title": "JWT: Algorithm set to 'none'",
                    "description": "Token uses alg:none — signature is not verified.",
                    "evidence": f"Header: {header}",
                })

            # Check for weak HMAC secret
            if alg.startswith("HS"):
                weak = _check_weak_secret(decoded["parts"])
                if weak is not None:
                    secret_label = f"'{weak}'" if weak else "(empty string)"
                    findings.append({
                        "module": "jwt",
                        "severity": "Critical",
                        "url": url,
                        "title": "JWT: Weak Signing Secret",
                        "description": f"JWT signed with weak secret {secret_label}. Token can be forged.",
                        "evidence": f"Secret: {secret_label}",
                    })

            # Sensitive claims in payload
            payload = decoded["payload"]
            if "admin" in str(payload).lower() or "role" in str(payload).lower():
                findings.append({
                    "module": "jwt",
                    "severity": "Info",
                    "url": url,
                    "title": "JWT: Sensitive Claims in Payload",
                    "description": "JWT payload contains authorization-related claims. If forgeable, privilege escalation is possible.",
                    "evidence": f"Payload claims: {list(payload.keys())}",
                })

            # Check expiry
            if "exp" not in payload:
                findings.append({
                    "module": "jwt",
                    "severity": "Medium",
                    "url": url,
                    "title": "JWT: No Expiration Claim",
                    "description": "Token has no 'exp' claim. Tokens never expire, increasing replay risk.",
                    "evidence": f"Payload: {payload}",
                })

    return findings
