"""
Logger - Colored terminal output
"""

import sys

COLORS = {
    "red":     "\033[91m",
    "green":   "\033[92m",
    "yellow":  "\033[93m",
    "blue":    "\033[94m",
    "magenta": "\033[95m",
    "cyan":    "\033[96m",
    "white":   "\033[97m",
    "bold":    "\033[1m",
    "reset":   "\033[0m",
}

SEVERITY_COLOR = {
    "Critical": "red",
    "High":     "red",
    "Medium":   "yellow",
    "Low":      "cyan",
    "Info":     "blue",
}


class Logger:
    def __init__(self, verbose=False):
        self.verbose = verbose

    def _c(self, color, msg):
        return f"{COLORS.get(color, '')}{msg}{COLORS['reset']}"

    def info(self, msg):
        print(f"{self._c('blue', '[*]')} {msg}")

    def success(self, msg):
        print(f"{self._c('green', '[+]')} {msg}")

    def warn(self, msg):
        print(f"{self._c('yellow', '[!]')} {msg}")

    def error(self, msg):
        print(f"{self._c('red', '[✗]')} {msg}", file=sys.stderr)

    def debug(self, msg):
        if self.verbose:
            print(f"{self._c('magenta', '[~]')} {msg}")

    def finding(self, f):
        color = SEVERITY_COLOR.get(f["severity"], "white")
        sev = self._c(color, f"[{f['severity'].upper()}]")
        print(f"  {sev} {self._c('bold', f['title'])}")
        print(f"         URL: {f['url']}")
        print(f"         {f['description']}")
        if self.verbose:
            print(f"         Evidence: {f.get('evidence', 'N/A')}")
        print()
