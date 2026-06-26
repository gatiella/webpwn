"""
Module: csrf - CSRF token detection & bypass checks
"""

from bs4 import BeautifulSoup
from urllib.parse import urljoin
import re


def _find_forms(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        action = form.get("action", "")
        method = form.get("method", "get").upper()
        full_action = urljoin(base_url, action) if action else base_url
        inputs = {
            inp.get("name", ""): inp.get("value", "")
            for inp in form.find_all("input")
            if inp.get("name")
        }
        forms.append({
            "action": full_action,
            "method": method,
            "inputs": inputs,
        })
    return forms


CSRF_INDICATORS = [
    "csrf", "token", "_token", "authenticity_token",
    "csrfmiddlewaretoken", "__requestverificationtoken",
    "nonce", "xsrf"
]


def _has_csrf_token(inputs):
    for name in inputs:
        if any(ind in name.lower() for ind in CSRF_INDICATORS):
            return True
    return False


def run(urls, config, requester, logger):
    findings = []
    checked = set()

    for url in urls:
        resp = requester.get(url)
        if not resp or "text/html" not in resp.get("content_type", ""):
            continue

        forms = _find_forms(resp["text"], url)
        for form in forms:
            if form["method"] != "POST":
                continue
            key = form["action"]
            if key in checked:
                continue
            checked.add(key)

            if not _has_csrf_token(form["inputs"]):
                findings.append({
                    "module": "csrf",
                    "severity": "High",
                    "url": form["action"],
                    "title": "CSRF: POST Form Without Token",
                    "description": "A POST form was found with no CSRF token. Cross-site request forgery may be possible.",
                    "evidence": f"Form at {url} → action={form['action']}, inputs={list(form['inputs'].keys())}",
                })
            else:
                # Check: is the token validated? Try removing it
                data = {k: v for k, v in form["inputs"].items()
                        if not any(ind in k.lower() for ind in CSRF_INDICATORS)}
                resp2 = requester.post(form["action"], data=data)
                if resp2 and resp2["status"] in [200, 302]:
                    findings.append({
                        "module": "csrf",
                        "severity": "High",
                        "url": form["action"],
                        "title": "CSRF: Token Not Validated Server-Side",
                        "description": "Form accepted POST request without CSRF token. Token may not be validated.",
                        "evidence": f"POST to {form['action']} without token returned {resp2['status']}",
                    })

    return findings
