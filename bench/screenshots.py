"""Generate the README screenshots from real scanner output.

Two images:

  docs/console.png  the scanner's own console output, captured from a real run.
  docs/report.png   the HTML report produced by the same run.

The run is against a small local demo page served here, so the images are
fully self-contained and reproducible with no lab account, no session cookie
and no network: ``python bench/screenshots.py``. The page reflects four
parameters in four different contexts - HTML text, a double-quoted attribute,
a raw-text ``<xmp>`` element, and one value that is correctly HTML-escaped. One
scan therefore shows several browser-confirmed findings across contexts *and*
the escaped parameter being left unreported - the precision the tool is built
around - in a single, legible image.

Nothing in the image is hand-written: it is the scanner's real output against a
real (if deliberately vulnerable) page. If the output changes, regenerate and
the image follows.
"""
from __future__ import annotations

import asyncio
import html as html_mod
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

PAGE = """<!doctype html><html><head><title>demo app</title></head><body>
<h1>Search</h1>
<div>{name}</div>
<input type=text value="{title}">
<xmp>{note}</xmp>
<p>Signed in as {user}</p>
</body></html>"""


class _Demo(BaseHTTPRequestHandler):
    """A deliberately vulnerable demo page: three live contexts, one escaped."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)

        def g(k):
            return q.get(k, [""])[0]

        body = PAGE.format(
            name=g("name"),                       # HTML text - live
            title=g("title"),                     # double-quoted attribute - live
            note=g("note"),                       # raw-text <xmp> - live via </xmp>
            user=html_mod.escape(g("user")),      # correctly escaped - not XSS
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_scanner(url: str) -> str:
    proc = subprocess.run(
        [
            sys.executable, "intellixss.py",
            "-u", url,
            "--html", str(DOCS / "_report.html"),
            "-r", "8",
            "--no-detail",
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(ROOT),
    )
    return proc.stdout + proc.stderr


TERMINAL_HTML = """<!doctype html>
<meta charset="utf-8">
<style>
  body {{ margin:0; background:#0b0f17; }}
  .win {{ font: 13px/1.45 "Cascadia Mono", Consolas, monospace;
          background:#0d1117; color:#c9d1d9; border-radius:10px;
          padding:14px 16px 18px; width:1180px; box-sizing:border-box; }}
  .bar {{ display:flex; gap:7px; margin-bottom:12px; }}
  .dot {{ width:11px; height:11px; border-radius:50%; }}
  pre {{ margin:0; white-space:pre-wrap; word-break:break-word; }}
</style>
<div class="win">
  <div class="bar">
    <span class="dot" style="background:#ff5f57"></span>
    <span class="dot" style="background:#febc2e"></span>
    <span class="dot" style="background:#28c840"></span>
  </div>
  <pre>{body}</pre>
</div>
"""


def png(page_body: str, out: Path, width: int = 1212) -> None:
    from playwright.sync_api import sync_playwright

    tmp = DOCS / "_shot.html"
    tmp.write_text(page_body, encoding="utf-8")
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(viewport={"width": width, "height": 800},
                        device_scale_factor=2)
        pg.goto(tmp.as_uri())
        pg.screenshot(path=str(out), full_page=True)
        b.close()
    tmp.unlink(missing_ok=True)


def main() -> int:
    DOCS.mkdir(exist_ok=True)
    port = _free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Demo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = (
        f"http://127.0.0.1:{port}/"
        "?name=x&title=x&note=x&user=x"
    )
    print(f"demo app on http://127.0.0.1:{port}")
    try:
        output = run_scanner(url)
    finally:
        srv.shutdown()

    # Strip ANSI colour so the capture reads in one style, and the absolute
    # path of this machine: a public README should not carry a local directory.
    import re

    clean = re.sub(r"\x1b\[[0-9;]*m", "", output)
    clean = re.sub(
        r"^HTML report\s+->.*$", "HTML report  -> docs/report.html", clean,
        flags=re.MULTILINE,
    )
    clean = clean.replace(str(ROOT), ".")
    # Normalise the ephemeral port to a stable, readable host in the image.
    clean = clean.replace(f"127.0.0.1:{port}", "demo.local")
    body = html_mod.escape(clean).replace("\n", "<br>")
    png(TERMINAL_HTML.format(body=body), DOCS / "console.png")
    print(f"docs/console.png ({len(clean.splitlines())} lines)")

    report = DOCS / "_report.html"
    if report.exists():
        # Match the console: a stable, readable host rather than an ephemeral
        # loopback port.
        report.write_text(
            report.read_text(encoding="utf-8").replace(f"127.0.0.1:{port}", "demo.local"),
            encoding="utf-8",
        )
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            b = p.chromium.launch()
            # Capture the top fold only (header + stat tiles + the start of the
            # findings) rather than the whole scrolling report, so the image
            # stays short and legible. The full report is written to disk.
            pg = b.new_page(viewport={"width": 1200, "height": 760},
                            device_scale_factor=2)
            pg.goto(report.as_uri())
            pg.screenshot(path=str(DOCS / "report.png"), full_page=False)
            b.close()
        report.unlink(missing_ok=True)
        print("docs/report.png")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(asyncio.to_thread(main)))
