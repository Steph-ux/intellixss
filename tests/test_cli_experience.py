"""What a person meets on the command line: inputs, failures, reports, display."""

import asyncio
import io
import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from rich.console import Console

from intellixss import cli, ui
from intellixss.config import Config
from intellixss.models import InjectionContext, ScanResult, XSSFinding
from intellixss.report.html_report import write_html_report
from intellixss.scanner.orchestrator import Scanner


def _finding(**kw):
    base = dict(
        url="http://demo.local/?q=x",
        parameter="q",
        method="GET",
        context=InjectionContext.HTML_TEXT,
        payload="<script>alert('ixmdeadbeef')</script>",
        evidence="raw",
        vulnerability_type="reflected",
        marker="ixmdeadbeef",
        browser_confirmed=True,
    )
    base.update(kw)
    return XSSFinding(**base)


def _show(render, *args, width=80, **kw) -> str:
    buf = io.StringIO()
    render(*args, console=Console(file=buf, width=width), **kw)
    return buf.getvalue()


@pytest.fixture
def site():
    """Echoes ``q`` raw; ``seen`` holds the request lines, as a proxy sees them."""
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            from urllib.parse import parse_qs, urlsplit

            seen.append(self.path)
            q = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            body = f"<html><body><p>{q}</p></body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", seen
    srv.shutdown()


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run(*argv) -> int:
    return asyncio.run(cli.async_main(list(argv)))


# -- inputs ------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, url",
    [
        ("site.com/a?b=1", "https://site.com/a?b=1"),
        ("localhost:3000", "http://localhost:3000"),
        ("192.168.1.4:8080/x", "http://192.168.1.4:8080/x"),
        (" https://site.com/ ", "https://site.com/"),
        ("site.com/?next=http://x.y/", "https://site.com/?next=http://x.y/"),
    ],
)
def test_a_url_is_accepted_the_way_people_type_it(raw, url):
    assert cli.normalize_target(raw) == url


@pytest.mark.parametrize("raw", ["ftp://x.y", "ht tp://a", "http://", "http://a:port/", "file:///etc"])
def test_an_unusable_url_is_refused(raw):
    with pytest.raises(ValueError):
        cli.normalize_target(raw)


def test_nothing_to_scan_is_not_reported_as_findings(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert _run() == 2
    assert "intellixss --help" in capsys.readouterr().err
    assert _run("-l", "/no/such/file") == 2
    assert "not found" in capsys.readouterr().err


# -- failures ----------------------------------------------------------


def test_an_unreachable_site_says_why(capsys):
    port = _closed_port()
    assert _run(f"http://127.0.0.1:{port}/", "--no-browser", "--retries", "0") == 2
    out = capsys.readouterr().out
    assert "Could not scan" in out
    assert "refused the connection" in out
    assert "No XSS" not in out


# -- network options ---------------------------------------------------


def test_every_request_goes_through_the_proxy(site):
    base, seen = site
    cfg = Config(use_browser=False, rate_limit=100, proxy=base)
    scanner = Scanner(cfg)
    scanner._mute = True
    result = asyncio.run(scanner.scan("http://target.invalid/?q=1"))
    assert result.findings, "the proxy answers for a host that does not exist"
    assert seen and all(p.startswith("http://target.invalid/") for p in seen)


def test_insecure_reaches_the_transport():
    from intellixss.http.client import transport_kwargs

    assert transport_kwargs(Config()) == {}
    assert transport_kwargs(Config(verify_tls=False)) == {"ssl": False}


# -- several targets ---------------------------------------------------


def test_reports_cover_every_target(site, tmp_path, capsys):
    base, _ = site
    out, page = tmp_path / "r.json", tmp_path / "r.html"
    rc = _run(
        f"{base}/a?q=1", f"{base}/b?q=1", "--no-browser", "-r", "100",
        "-o", str(out), "--html", str(page),
    )
    assert rc == 1
    docs = json.loads(out.read_text())
    assert [d["target_url"] for d in docs] == [f"{base}/a?q=1", f"{base}/b?q=1"]
    text = page.read_text()
    assert f"{base}/a" in text and f"{base}/b" in text
    assert "2 targets" in capsys.readouterr().out


def test_an_interrupted_scan_keeps_its_findings(monkeypatch, tmp_path, capsys):
    async def cancelled(self, url):
        self.result = ScanResult(target_url=url, findings=[_finding()], inputs_tested=1)
        raise asyncio.CancelledError

    monkeypatch.setattr(Scanner, "scan", cancelled)
    out = tmp_path / "r.json"
    assert _run("http://a.test/", "http://b.test/", "-o", str(out)) == 130
    shown = capsys.readouterr().out
    assert "Interrupted" in shown and "Reflected XSS in q" in shown
    assert "b.test" not in shown, "the remaining targets are not scanned"
    doc = json.loads(out.read_text())
    assert doc["interrupted"] and len(doc["findings"]) == 1


# -- display -----------------------------------------------------------


def test_target_text_cannot_drive_the_terminal():
    f = _finding(parameter="q\x1b[2J", payload="[red]\x1b]0;owned\x07\u202e")
    out = _show(ui.render_findings, ScanResult(target_url="x", findings=[f]))
    assert "\x1b" not in out and "\x07" not in out and "\u202e" not in out
    assert "[red]" in out, "brackets are data, not styling"


def test_what_has_to_be_copied_stays_on_one_line():
    url = "http://demo.local/?q=" + "a" * 300
    out = _show(ui.render_findings, ScanResult(target_url="x", findings=[_finding(url=url)]))
    assert any(line.endswith(url) for line in out.splitlines())


def test_a_lead_is_never_shown_as_confirmed():
    result = ScanResult(
        target_url="http://x/", findings=[_finding(browser_confirmed=False)], inputs_tested=1
    )
    out = _show(ui.render_result, result, config=Config())
    assert "none confirmed" in out
    assert "1 XSS confirmed" not in out


def test_untested_forms_are_announced(site):
    result = ScanResult(
        target_url="http://x/a/", inputs_tested=1,
        skipped_writes=["http://x/a/post"], skipped_scope=["http://x/save"],
    )
    out = re.sub(r"\s+", " ", _show(ui.render_result, result, config=Config()))
    assert "--write" in out
    assert "/save" in out


def test_output_survives_a_terminal_without_unicode():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii")
    result = ScanResult(target_url="http://x/", findings=[_finding()], inputs_tested=1)
    ui.render_result(result, Console(file=stream, width=80), Config())
    stream.flush()
    assert b"1 XSS confirmed" in raw.getvalue()


def test_the_html_report_links_only_to_web_addresses(tmp_path):
    path = tmp_path / "r.html"
    findings = [_finding(), _finding(url="javascript:alert(1)")]
    write_html_report(ScanResult(target_url="http://x/", findings=findings), str(path))
    hrefs = re.findall(r"href='([^']*)'", path.read_text())
    assert hrefs == ["http://demo.local/?q=x"]


def test_the_package_and_the_program_agree_on_the_version():
    from pathlib import Path

    from intellixss import __version__

    text = (Path(__file__).parent.parent / "pyproject.toml").read_text()
    assert f'version = "{__version__}"' in text
