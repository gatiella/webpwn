"""
Banner - ASCII art banner for WebPwn
"""

BANNER = r"""
 __    __     _     ____
/ / /\ \ \___| |__ |  _ \__      ___ __  
\ \/  \/ / _ \ '_ \| |_) \ \ /\ / / '_ \ 
 \  /\  /  __/ |_) |  __/ \ V  V /| | | |
  \/  \/ \___|_.__/|_|     \_/\_/ |_| |_|

  Web Application Vulnerability Scanner
  [ For authorized testing only ]
  ─────────────────────────────────────────
"""

def print_banner():
    print("\033[91m" + BANNER + "\033[0m")
