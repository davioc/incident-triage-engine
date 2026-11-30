"""
Capture the dashboard screenshot the README publishes, from a running server.

The image is drawn from what the server actually serves, so it cannot drift
into a picture of an older release: the file is named from the version the
health endpoint reports, and the shot is taken after a real triage so the
report card, the stored-report notice and the provenance footer are all
present. Playwright is a development dependency (requirements-dev.txt), not a
runtime one, so this script never runs inside the container.

    .venv\\Scripts\\python.exe scripts/capture_dashboard.py
    .venv\\Scripts\\python.exe scripts/capture_dashboard.py --base-url
    http://127.0.0.1:8001 --size large --theme dark
"""

import argparse
import sys
from pathlib import Path
from typing import Optional

import httpx
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASE_URL = "http://localhost:8000"
SIZES = ("small", "medium", "large")
REPORT_MARKER = "Detected Anomalies"
NOTICE_MARKER = "stored"


def server_version(base_url: str) -> Optional[str]:
    """The version the answering process reports, or None if it is not ready."""
    try:
        response = httpx.get(f"{base_url}/api/v1/health", timeout=10.0)
        if response.status_code != 200:
            return None
        return str(response.json().get("version")) or None
    except (httpx.HTTPError, ValueError):
        return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help="server to capture (default: the Compose stack on 8000)",
    )
    parser.add_argument(
        "--size",
        choices=SIZES,
        default="medium",
        help="sample burst to load into the input pane (default: medium)",
    )
    parser.add_argument(
        "--theme",
        choices=("light", "dark"),
        default="light",
        help="theme to capture (default: light, the page's own default)",
    )
    parser.add_argument(
        "--width", type=int, default=1280, help="viewport width (default: 1280)"
    )
    parser.add_argument(
        "--height",
        type=int,
        default=1600,
        help="viewport height; tall enough to show the whole report column",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output path (default: docs/images/dashboard-ui-ver<version>.png)",
    )
    return parser.parse_args()


def capture(args: argparse.Namespace) -> Path:
    version = server_version(args.base_url)
    if version is None:
        raise RuntimeError(
            f"no health answer from {args.base_url}; start a server first"
        )

    out = args.out or REPO_ROOT / "docs" / "images" / f"dashboard-ui-ver{version}.png"
    if not out.is_absolute():
        out = REPO_ROOT / out

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": args.width, "height": args.height})
        page.goto(args.base_url, wait_until="networkidle")

        if args.theme == "dark":
            page.click("#theme-toggle")
            page.wait_for_timeout(150)

        page.click(f'button[data-size="{args.size}"]')
        page.wait_for_function(
            "document.getElementById('raw_logs').value.length > 0", timeout=30000
        )

        page.click("button[type=submit]")
        page.wait_for_selector(
            f"#triage-results:has-text('{REPORT_MARKER}')", timeout=60000
        )
        page.wait_for_selector(
            f"#storage-status:has-text('{NOTICE_MARKER}')", timeout=30000
        )

        page.screenshot(path=str(out), full_page=True)
        browser.close()

    return out


def main() -> int:
    args = parse_args()
    try:
        out = capture(args)
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"captured {args.size} burst on {args.theme} at {args.base_url}")
    print(f"written {out.relative_to(REPO_ROOT)} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
