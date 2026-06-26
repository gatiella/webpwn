"""
Requester - Handles all HTTP requests with session management
"""

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class Requester:
    def __init__(self, config):
        self.config = config
        self.timeout = config.get("timeout", 10)
        self.session = self._build_session()

    def _build_session(self):
        session = requests.Session()
        session.verify = False
        retry = Retry(total=2, backoff_factor=0.3, status_forcelist=[500, 502, 503])
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.update({
            "User-Agent": self.config.get("user_agent", "Mozilla/5.0 (WebPwn Scanner)"),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        if self.config.get("extra_headers"):
            session.headers.update(self.config["extra_headers"])
        if self.config.get("cookies"):
            session.cookies.update(self.config["cookies"])
        if self.config.get("proxy"):
            session.proxies = {
                "http": self.config["proxy"],
                "https": self.config["proxy"],
            }
        return session

    def _parse_response(self, resp):
        return {
            "status": resp.status_code,
            "text": resp.text,
            "headers": dict(resp.headers),
            "content_type": resp.headers.get("Content-Type", ""),
            "url": resp.url,
            "elapsed": resp.elapsed.total_seconds(),
        }

    def get(self, url, headers=None, params=None, allow_redirects=True):
        try:
            resp = self.session.get(
                url,
                headers=headers,
                params=params,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
            )
            return self._parse_response(resp)
        except Exception:
            return None

    def post(self, url, data=None, json=None, headers=None, allow_redirects=True):
        try:
            resp = self.session.post(
                url,
                data=data,
                json=json,
                headers=headers,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
            )
            return self._parse_response(resp)
        except Exception:
            return None

    def options(self, url, headers=None):
        try:
            resp = self.session.options(url, headers=headers, timeout=self.timeout)
            return self._parse_response(resp)
        except Exception:
            return None

    def raw_get(self, url, headers=None):
        """Returns the raw requests.Response for advanced checks"""
        try:
            return self.session.get(url, headers=headers, timeout=self.timeout, allow_redirects=False)
        except Exception:
            return None
