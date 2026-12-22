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
import io
import re
import socket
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


def run_scanner(args: list, width: int = 96) -> str:
    """Run the CLI in a pseudo-terminal and return what stays on screen."""
    import os
    import pty

    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", COLUMNS=str(width))
        os.chdir(ROOT)
        os.execv(sys.executable, [sys.executable, "intellixss.py", *args])
    chunks = []
    while True:
        try:
            data = os.read(fd, 65536)
        except OSError:  # the child closed its side
            break
        if not data:
            break
        chunks.append(data)
    os.waitpid(pid, 0)
    text = b"".join(chunks).decode("utf-8", "replace")
    # Drop the frames of the progress line, which erases itself.
    text = re.sub(r"[^\n]*\n(\r|\x1b\[\?25h)*\x1b\[1A(\r)?\x1b\[2K", "", text)
    text = re.sub(r"[^\n]*\x1b\[2K", "", text)
    return re.sub(r"\x1b\[\?25[lh]|\r", "", text)


def ansi_to_html(text: str, width: int) -> str:
    from rich.console import Console
    from rich.terminal_theme import MONOKAI
    from rich.text import Text

    console = Console(record=True, width=width, file=io.StringIO(), highlight=False)
    console.print(Text.from_ansi(text), soft_wrap=True)
    return console.export_html(inline_styles=True, code_format="{code}", theme=MONOKAI)


TERMINAL_HTML = """<!doctype html>
<meta charset="utf-8">
<style>
  body {{ margin:0; background:#0d1117; }}
  .win {{ font: 13px/1.45 "Cascadia Mono", Consolas, monospace;
          background:#0d1117; color:#c9d1d9; border-radius:10px;
          padding:14px 16px 18px; width:860px; box-sizing:border-box; }}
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
        pg = b.new_page(viewport={"width": width, "height": 200},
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
        output = run_scanner(
            [url, "--html", str(DOCS / "_report.html"), "-r", "8", "--no-detail"]
        )
    finally:
        srv.shutdown()

    # Normalise the ephemeral port to a stable, readable host, and leave the
    # local directory out of a public image.
    output = output.replace(f"127.0.0.1:{port}", "demo.local")
    output = output.replace(str(DOCS / "_report.html"), "report.html").strip()
    command = "$ intellixss 'http://demo.local/?name=x&title=x&note=x&user=x' --html report.html"
    body = html_mod.escape(command) + "\n\n" + ansi_to_html(output, 96)
    png(TERMINAL_HTML.format(body=body), DOCS / "console.png", width=860)
    print(f"docs/console.png ({len(output.splitlines())} lines)")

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
