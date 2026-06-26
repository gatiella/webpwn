"""
ReportGenerator - Produces HTML + JSON reports
"""

import os
import json
from datetime import datetime

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_COLOR = {
    "Critical": "#ff4444",
    "High":     "#ff8800",
    "Medium":   "#ffcc00",
    "Low":      "#44aaff",
    "Info":     "#aaaaaa",
}


class ReportGenerator:
    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        self.output_dir = config["output_dir"]

    def generate(self, findings):
        os.makedirs(self.output_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target_slug = self.config["url"].replace("https://", "").replace("http://", "").replace("/", "_")

        # Sort findings by severity
        findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

        # JSON report
        json_path = os.path.join(self.output_dir, f"webpwn_{target_slug}_{timestamp}.json")
        with open(json_path, "w") as f:
            json.dump({
                "target": self.config["url"],
                "timestamp": timestamp,
                "total": len(findings_sorted),
                "findings": findings_sorted,
            }, f, indent=2)

        # HTML report
        html_path = os.path.join(self.output_dir, f"webpwn_{target_slug}_{timestamp}.html")
        with open(html_path, "w") as f:
            f.write(self._render_html(findings_sorted, timestamp))

        # Print to terminal
        if findings_sorted:
            self.logger.info("\n── FINDINGS ──────────────────────────────────")
            for finding in findings_sorted:
                self.logger.finding(finding)
        else:
            self.logger.success("No vulnerabilities found.")

        return html_path

    def _render_html(self, findings, timestamp):
        rows = ""
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            color = SEVERITY_COLOR.get(f["severity"], "#aaa")
            rows += f"""
            <tr>
                <td><span class="badge" style="background:{color}">{f['severity']}</span></td>
                <td><strong>{f['title']}</strong><br><small>{f['module']}</small></td>
                <td><a href="{f['url']}" target="_blank">{f['url'][:80]}{'...' if len(f['url'])>80 else ''}</a></td>
                <td>{f['description']}</td>
                <td><code>{f.get('evidence','N/A')}</code></td>
            </tr>"""

        summary_cards = ""
        for sev, count in counts.items():
            color = SEVERITY_COLOR.get(sev, "#aaa")
            summary_cards += f"""
            <div class="card" style="border-top: 4px solid {color}">
                <div class="count" style="color:{color}">{count}</div>
                <div class="label">{sev}</div>
            </div>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WebPwn Report — {self.config['url']}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Courier New', monospace; background: #0d0d0d; color: #e0e0e0; padding: 2rem; }}
  h1 {{ color: #ff4444; font-size: 2rem; margin-bottom: 0.25rem; }}
  .subtitle {{ color: #666; margin-bottom: 2rem; font-size: 0.9rem; }}
  .summary {{ display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .card {{ background: #1a1a1a; border-radius: 8px; padding: 1.25rem 1.75rem; min-width: 120px; text-align: center; }}
  .count {{ font-size: 2.5rem; font-weight: bold; }}
  .label {{ font-size: 0.8rem; color: #888; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #111; border-radius: 8px; overflow: hidden; }}
  th {{ background: #1f1f1f; color: #ff4444; padding: 0.75rem 1rem; text-align: left; font-size: 0.85rem; letter-spacing: 0.05em; }}
  td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #1f1f1f; font-size: 0.85rem; vertical-align: top; }}
  tr:hover td {{ background: #161616; }}
  a {{ color: #44aaff; text-decoration: none; word-break: break-all; }}
  a:hover {{ text-decoration: underline; }}
  code {{ background: #1f1f1f; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; word-break: break-all; }}
  .badge {{ padding: 3px 8px; border-radius: 4px; color: #fff; font-size: 0.75rem; font-weight: bold; }}
  .empty {{ text-align: center; padding: 3rem; color: #444; font-size: 1.2rem; }}
  .meta {{ color: #555; font-size: 0.8rem; margin-bottom: 1.5rem; }}
</style>
</head>
<body>
<h1>⚡ WebPwn Report</h1>
<div class="subtitle">Automated Web Vulnerability Scanner</div>
<div class="meta">
  Target: <strong style="color:#fff">{self.config['url']}</strong> &nbsp;|&nbsp;
  Scanned: {timestamp} &nbsp;|&nbsp;
  Total findings: <strong style="color:#ff4444">{len(findings)}</strong>
</div>
<div class="summary">{summary_cards}</div>
{'<table><thead><tr><th>Severity</th><th>Title</th><th>URL</th><th>Description</th><th>Evidence</th></tr></thead><tbody>' + rows + '</tbody></table>' if findings else '<div class="empty">✅ No vulnerabilities found.</div>'}
</body>
</html>"""
