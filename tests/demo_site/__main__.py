"""Run the demo site by hand: python -m tests.demo_site [port]"""

import sys
import time

from . import start_demo_site

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
site = start_demo_site(port)
print(f"Demo site running at {site.base_url}  (Ctrl+C to stop)")
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    site.stop()
