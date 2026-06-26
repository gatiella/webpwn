#!/usr/bin/env python3
"""
WebPwn - Automated Web Application Reconnaissance & Vulnerability Scanner
Author: You
License: MIT (for educational/authorized use only)
"""

import argparse
import sys
import json
import time
from datetime import datetime
from core.scanner import Scanner
from utils.logger import Logger
from utils.banner import print_banner

def parse_args():
    parser = argparse.ArgumentParser(
        description="WebPwn - Full-spectrum web vulnerability scanner",
        formatter_class=argparse.RawTextHelpFormatter
    )
    all_modules = [
        "headers", "cors", "csrf", "sqli", "xss", "ssrf", "openredirect",
        "jwt", "dirfuzz", "subdomains", "idor", "xxe", "lfi",
        "ratelimit", "waf", "ssrf_oob", "graphql", "websocket"
    ]
    parser.add_argument("url", help="Target URL (e.g. https://example.com)")
    parser.add_argument("-o", "--output", default="output", help="Output directory (default: output/)")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads (default: 10)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--no-crawl", action="store_true", help="Skip crawling, scan single URL only")
    parser.add_argument("--skip", nargs="+", choices=all_modules, help="Skip specific modules")
    parser.add_argument("--only", nargs="+", choices=all_modules, help="Run only specific modules")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--user-agent", default=None, help="Custom User-Agent string")
    parser.add_argument("--cookies", default=None, help="Cookies string (e.g. 'session=abc123')")
    parser.add_argument("--headers", default=None, help="Extra headers as JSON string")
    parser.add_argument("--proxy", default=None, help="Proxy URL (e.g. http://127.0.0.1:8080)")
    return parser.parse_args()

def main():
    print_banner()
    args = parse_args()

    logger = Logger(verbose=args.verbose)
    logger.info(f"Target: {args.url}")
    logger.info(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    extra_headers = {}
    if args.headers:
        try:
            extra_headers = json.loads(args.headers)
        except json.JSONDecodeError:
            logger.error("Invalid JSON for --headers. Use format: '{\"X-Custom\": \"value\"}'")
            sys.exit(1)

    cookies = {}
    if args.cookies:
        for part in args.cookies.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k.strip()] = v.strip()

    config = {
        "url": args.url,
        "output_dir": args.output,
        "threads": args.threads,
        "timeout": args.timeout,
        "crawl": not args.no_crawl,
        "skip": args.skip or [],
        "only": args.only or [],
        "json_output": args.json,
        "verbose": args.verbose,
        "user_agent": args.user_agent or "Mozilla/5.0 (WebPwn Scanner)",
        "cookies": cookies,
        "extra_headers": extra_headers,
        "proxy": args.proxy,
    }

    scanner = Scanner(config, logger)
    start = time.time()
    results = scanner.run()
    elapsed = round(time.time() - start, 2)

    logger.success(f"\nScan complete in {elapsed}s")
    logger.success(f"Total findings: {results['total_findings']}")
    logger.info(f"Report saved to: {results['report_path']}")

if __name__ == "__main__":
    main()
