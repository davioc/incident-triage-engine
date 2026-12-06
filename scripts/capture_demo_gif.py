"""
Record the short demo GIF the README publishes, from a running server.

The GIF is drawn from what the server actually serves, like the screenshot, so
it cannot drift into a picture of an older release: the file is named from the
version the health endpoint reports. Playwright records the page while the
script drives a real triage (fill a sample burst, submit, watch the report
arrive); ffmpeg then cuts the window around the report and reduces it to a
looping GIF at README size. The dark theme is seeded into localStorage before
any page script runs, so the loop shows one theme throughout instead of the
toggle flip mid-recording. `ffmpeg` is installed via winget but is not on
`PATH`, so this script finds it under the WinGet package folder when `shutil`
cannot. Playwright is a development dependency (requirements-dev.txt), not a
runtime one, so this script never runs inside the container.

    .venv\\Scripts\\python.exe scripts/capture_demo_gif.py
    .venv\\Scripts\\python.exe scripts/capture_demo_gif.py --base-url
    http://127.0.0.1:8005 --size large --theme dark
"""

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

from capture_dashboard import REPO_ROOT, SIZES, server_version

REPORT_MARKER = "Detected Anomalies"
NOTICE_MARKER = "stored"
MAX_GIF_BYTES = 1_500_000
# (frames per second, width) attempts, sharpest and largest first; the loop
# stops at the first attempt whose GIF fits under MAX_GIF_BYTES.
ENCODE_ATTEMPTS = ((10, 640), (8, 640), (8, 560), (6, 480))
WINDOW_BEFORE_REPORT = 2.0
WINDOW_AFTER_REPORT = 2.0
MIN_GIF_SECONDS = 3.0


def find_ffmpeg() -> str:
    """The ffmpeg executable, from PATH or the winget package folder."""
    found = shutil.which("ffmpeg")
    if found:
        return found
    packages = (
        Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages"
    )
    for hit in sorted(packages.glob("*FFmpeg*/**/bin/ffmpeg.exe"), reverse=True):
        return str(hit)
    raise RuntimeError("no ffmpeg found on PATH or under the winget package folder")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--base-url",
        default="http://localhost:8000",
        help="server to record (default: the Compose stack on 8000)",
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
        default="dark",
        help="theme to record (default: dark, seeded before load so the loop "
        "never shows the toggle flip)",
    )
    parser.add_argument(
        "--width", type=int, default=1280, help="viewport width (default: 1280)"
    )
    parser.add_argument(
        "--height", type=int, default=900, help="viewport height (default: 900)"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output path (default: docs/images/dashboard-demo-v<version>.gif)",
    )
    return parser.parse_args()


def record(args: argparse.Namespace) -> tuple[Path, float]:
    """Drive a real triage under Playwright; return (video path, report time)."""
    video_dir = REPO_ROOT / "build" / "demo-gif-video"
    video_dir.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": args.width, "height": args.height},
            record_video_dir=str(video_dir),
            record_video_size={"width": args.width, "height": args.height},
        )
        page = context.new_page()
        if args.theme == "dark":
            # Seed the stored theme before any page script runs, so the page
            # parses dark and the loop never shows the toggle flip.
            context.add_init_script("localStorage.setItem('triage-theme', 'dark');")
        started = time.perf_counter()
        page.goto(args.base_url, wait_until="networkidle")

        page.click(f'button[data-size="{args.size}"]')
        page.wait_for_function(
            "document.getElementById('raw_logs').value.length > 0", timeout=30000
        )

        page.click("button[type=submit]")
        page.wait_for_selector(
            f"#triage-results:has-text('{REPORT_MARKER}')", timeout=60000
        )
        reported_at = time.perf_counter() - started
        page.wait_for_selector(
            f"#storage-status:has-text('{NOTICE_MARKER}')", timeout=30000
        )
        page.wait_for_timeout(1500)

        video = Path(page.video.path())
        context.close()
        browser.close()
    return video, reported_at


def window_for(reported_at: float) -> tuple[float, float]:
    """The cut window: around the report, never shorter than MIN_GIF_SECONDS."""
    start = reported_at - WINDOW_BEFORE_REPORT
    end = reported_at + WINDOW_AFTER_REPORT
    if end - start < MIN_GIF_SECONDS:
        start = min(0.0, end - MIN_GIF_SECONDS)
        end = start + MIN_GIF_SECONDS
    return start, end


def encode(ffmpeg: str, video: Path, out: Path, window: tuple[float, float]) -> int:
    """Cut the window and reduce to a looping GIF; return its size in bytes."""
    start, end = window
    for fps, width in ENCODE_ATTEMPTS:
        graph = (
            f"fps={fps},scale={width}:-1:flags=lanczos,"
            "split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse"
            "=dither=bayer:bayer_scale=4"
        )
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-ss",
                f"{start:.2f}",
                "-to",
                f"{end:.2f}",
                "-i",
                str(video),
                "-filter_complex",
                graph,
                "-loop",
                "0",
                str(out),
            ],
            check=True,
            capture_output=True,
        )
        size = out.stat().st_size
        if size <= MAX_GIF_BYTES:
            return size
    return out.stat().st_size


def capture(args: argparse.Namespace) -> Path:
    version = server_version(args.base_url)
    if version is None:
        raise RuntimeError(
            f"no health answer from {args.base_url}; start a server first"
        )

    out = args.out or REPO_ROOT / "docs" / "images" / f"dashboard-demo-v{version}.gif"
    if not out.is_absolute():
        out = REPO_ROOT / out

    ffmpeg = find_ffmpeg()
    video, reported_at = record(args)
    encode(ffmpeg, video, out, window_for(reported_at))
    return out


def main() -> int:
    args = parse_args()
    try:
        out = capture(args)
    except (RuntimeError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"recorded {args.size} burst on {args.theme} at {args.base_url}")
    print(f"written {out.relative_to(REPO_ROOT)} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
