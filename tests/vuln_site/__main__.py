"""Run the vulnerable (or secure) demo site by hand: python -m tests.vuln_site [vuln|secure] [port]"""

import sys
import time

from . import start_target_site

mode = sys.argv[1] if len(sys.argv) > 1 else "vuln"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8766
site = start_target_site(mode, port)
print(f"{mode} demo site at {site.base_url}  (Ctrl+C to stop)")
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    site.stop()
