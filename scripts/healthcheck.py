"""Container health probe for the Docker health check.

Reads the same PORT variable the server binds to, so the probe follows the app
wherever the platform puts it: Render injects its own PORT (default 10000),
while local and Compose runs fall back to 8000.
"""

import os
import sys
import urllib.request

port = os.environ.get("PORT", "8000")
url = f"http://127.0.0.1:{port}/api/v1/health"

try:
    with urllib.request.urlopen(url, timeout=4) as response:
        sys.exit(0 if response.status == 200 else 1)
except Exception:
    sys.exit(1)
