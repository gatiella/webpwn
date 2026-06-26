"""
Core Scanner - Orchestrates all modules
"""

import os
import json
import importlib
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.crawler import Crawler
from core.requester import Requester
from utils.report import ReportGenerator


ALL_MODULES = [
    "headers",
    "cors",
    "csrf",
    "sqli",
    "xss",
    "ssrf",
    "openredirect",
    "jwt",
    "dirfuzz",
    "subdomains",
    "idor",
    "xxe",
    "lfi",
    "ratelimit",
    "waf",
    "ssrf_oob",
    "graphql",
    "websocket",
]


class Scanner:
    def __init__(self, config: dict, logger):
        self.config = config
        self.logger = logger
        self.requester = Requester(config)
        self.findings = []

    def _get_active_modules(self):
        if self.config["only"]:
            return [m for m in ALL_MODULES if m in self.config["only"]]
        return [m for m in ALL_MODULES if m not in self.config["skip"]]

    def _load_module(self, name):
        try:
            mod = importlib.import_module(f"modules.{name}")
            return mod
        except ImportError as e:
            self.logger.warn(f"Could not load module '{name}': {e}")
            return None

    def run(self):
        os.makedirs(self.config["output_dir"], exist_ok=True)

        # Step 1: Crawl
        urls = [self.config["url"]]
        if self.config["crawl"]:
            self.logger.info("Starting crawler...")
            crawler = Crawler(self.config, self.requester, self.logger)
            urls = crawler.crawl()
            self.logger.info(f"Crawled {len(urls)} URLs")

        # Step 2: Run modules
        active = self._get_active_modules()
        self.logger.info(f"Running {len(active)} modules: {', '.join(active)}")

        for mod_name in active:
            self.logger.info(f"[*] Running module: {mod_name}")
            mod = self._load_module(mod_name)
            if not mod:
                continue
            try:
                module_findings = mod.run(
                    urls=urls,
                    config=self.config,
                    requester=self.requester,
                    logger=self.logger,
                )
                if module_findings:
                    self.findings.extend(module_findings)
                    self.logger.success(f"    [{mod_name}] {len(module_findings)} finding(s)")
                else:
                    self.logger.info(f"    [{mod_name}] No issues found")
            except Exception as e:
                self.logger.error(f"    [{mod_name}] Module error: {e}")

        # Step 3: Generate report
        reporter = ReportGenerator(self.config, self.logger)
        report_path = reporter.generate(self.findings)

        return {
            "total_findings": len(self.findings),
            "report_path": report_path,
            "findings": self.findings,
        }
