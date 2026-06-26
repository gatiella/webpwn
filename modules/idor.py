"""
Module: idor - Insecure Direct Object Reference detection
Tests numeric/UUID parameter manipulation across discovered URLs
"""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import re
import hashlib

UUID_RE = re.compile(
    r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
    re.IGNORECASE
)
NUMERIC_RE = re.compile(r'\b\d{1,10}\b')


def _inject_param(url, param, value):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [str(value)]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _replace_path_id(url, old_id, new_id):
    return url.replace(str(old_id), str(new_id), 1)


def _body_fingerprint(text):
    return hashlib.md5(text[:2000].encode(errors="ignore")).hexdigest()


def run(urls, config, requester, logger):
    findings = []
    tested = set()

    for url in urls:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        # ---- Query parameter IDOR ----
        for param, values in params.items():
            for val in values:
                if not NUMERIC_RE.fullmatch(val.strip()) and not UUID_RE.fullmatch(val.strip()):
                    continue

                key = f"param:{url}:{param}:{val}"
                if key in tested:
                    continue
                tested.add(key)

                # Baseline
                baseline = requester.get(url)
                if not baseline:
                    continue
                baseline_fp = _body_fingerprint(baseline["text"])

                # Try adjacent IDs
                try:
                    original = int(val)
                    test_ids = [original - 1, original + 1, original + 100, 1, 0]
                except ValueError:
                    continue  # UUID, skip numeric checks

                for test_id in test_ids:
                    if test_id < 0:
                        continue
                    test_url = _inject_param(url, param, test_id)
                    resp = requester.get(test_url)
                    if not resp or resp["status"] not in [200]:
                        continue

                    fp = _body_fingerprint(resp["text"])
                    if fp != baseline_fp and len(resp["text"]) > 200:
                        findings.append({
                            "module": "idor",
                            "severity": "High",
                            "url": test_url,
                            "title": f"Possible IDOR: param={param} (id={test_id})",
                            "description": (
                                f"Changing parameter '{param}' from {val} to {test_id} "
                                f"returned a different, non-empty response. "
                                f"Unauthorized access to other users' data may be possible."
                            ),
                            "evidence": (
                                f"Original ID: {val} → Test ID: {test_id} | "
                                f"Status: {resp['status']} | "
                                f"Response size: {len(resp['text'])} bytes"
                            ),
                        })
                        break  # One finding per param is enough

        # ---- Path-based IDOR ----
        path = parsed.path
        num_matches = NUMERIC_RE.findall(path)
        uuid_matches = UUID_RE.findall(path)

        for match in num_matches + uuid_matches:
            key = f"path:{url}:{match}"
            if key in tested:
                continue
            tested.add(key)

            try:
                original = int(match)
                test_ids = [original + 1, original - 1, 1]
            except ValueError:
                # It's a UUID — try a dummy UUID
                test_ids = ["00000000-0000-0000-0000-000000000001"]

            for test_id in test_ids:
                if isinstance(test_id, int) and test_id < 0:
                    continue
                test_url = _replace_path_id(url, match, test_id)
                if test_url == url:
                    continue

                baseline = requester.get(url)
                resp = requester.get(test_url)
                if not resp or not baseline:
                    continue

                if (
                    resp["status"] == 200
                    and baseline["status"] == 200
                    and _body_fingerprint(resp["text"]) != _body_fingerprint(baseline["text"])
                    and len(resp["text"]) > 200
                ):
                    findings.append({
                        "module": "idor",
                        "severity": "High",
                        "url": test_url,
                        "title": f"Possible Path-Based IDOR: id={match} → {test_id}",
                        "description": (
                            f"Changing ID in path from {match} to {test_id} "
                            f"returned a different valid response."
                        ),
                        "evidence": f"Original: {url} | Test: {test_url} | Status: {resp['status']}",
                    })
                    break

    return findings
