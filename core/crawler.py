"""
Crawler - Discovers URLs from the target domain
"""

from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import re


class Crawler:
    def __init__(self, config, requester, logger):
        self.config = config
        self.requester = requester
        self.logger = logger
        self.base = config["url"].rstrip("/")
        self.domain = urlparse(self.base).netloc
        self.visited = set()
        self.urls = set()
        self.max_depth = 3
        self.max_urls = 200

    def _same_domain(self, url):
        return urlparse(url).netloc == self.domain

    def _extract_links(self, html, current_url):
        links = set()
        try:
            soup = BeautifulSoup(html, "html.parser")
            for tag in soup.find_all(["a", "form", "script", "link"]):
                for attr in ["href", "action", "src"]:
                    val = tag.get(attr)
                    if val:
                        full = urljoin(current_url, val)
                        if self._same_domain(full) and full.startswith("http"):
                            links.add(full.split("#")[0])
        except Exception:
            pass
        return links

    def _extract_params(self, html, current_url):
        """Extract endpoints with parameters from JS and forms"""
        endpoints = set()
        # Find API-like paths in JS
        js_paths = re.findall(r'["\'](/[\w/\-\.]+\?[\w=&]+)["\']', html)
        for path in js_paths:
            full = urljoin(current_url, path)
            if self._same_domain(full):
                endpoints.add(full)
        return endpoints

    def crawl(self):
        queue = [(self.base, 0)]
        while queue and len(self.urls) < self.max_urls:
            url, depth = queue.pop(0)
            if url in self.visited or depth > self.max_depth:
                continue
            self.visited.add(url)
            resp = self.requester.get(url)
            if not resp:
                continue
            self.urls.add(url)
            if resp.get("content_type", "").startswith("text/html"):
                html = resp.get("text", "")
                links = self._extract_links(html, url)
                params = self._extract_params(html, url)
                self.urls.update(params)
                for link in links:
                    if link not in self.visited:
                        queue.append((link, depth + 1))

        result = list(self.urls)
        self.logger.info(f"Crawler found {len(result)} URLs")
        return result
