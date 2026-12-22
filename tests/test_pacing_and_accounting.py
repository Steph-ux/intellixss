"""Request pacing, honest request counts, and no requests wasted on inert text."""

import asyncio
import html
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from intellixss.config import Config
from intellixss.http.client import HttpClient
from intellixss.models import ContextAnalysis, InjectionContext
from intellixss.scanner.orchestrator import Scanner, _inert_as_text


@pytest.mark.asyncio
async def test_pacer_never_exceeds_the_configured_rate():
    client = HttpClient(Config(rate_limit=50))
    left = []

    async def one():
        await client._throttle()
        left.append(time.monotonic())

    await asyncio.gather(*[one() for _ in range(21)])
    # 20 intervals of 20 ms; the pacer may win back at most 20 ms of lateness.
    assert left[-1] - left[0] >= 0.37


@pytest.mark.asyncio
async def test_queued_requests_wait_out_a_backoff_that_lands_later():
    client = HttpClient(Config(rate_limit=10))
    await client._throttle()
    queued = [asyncio.create_task(client._throttle()) for _ in range(3)]
    await asyncio.sleep(0.02)
    client._observe(429, {"Retry-After": "0.4"})
    resume = client._backoff_until
    left = []
    for t in queued:
        await t
        left.append(time.monotonic())
    assert left[0] >= resume - 0.005
    # Halved rate, and still spaced out rather than released together.
    assert left[2] - left[0] >= 0.3


def _ctx(context=InjectionContext.HTML_TEXT, reflections=1):
    return ContextAnalysis(context=context, reflections=reflections)


def test_script_syntax_is_inert_between_tags():
    assert _inert_as_text("1;alert(1)", _ctx())
    assert _inert_as_text(")+alert(1)//", _ctx(InjectionContext.TEXTAREA))


@pytest.mark.parametrize(
    "payload",
    ["<svg onload=alert(1)>", "%3Csvg onload=alert(1)%3E", "&lt;svg&gt;",
     "\\u003csvg\\u003e", "{{alert(1)}}", "\uff1csvg\uff1e"],
)
def test_anything_that_may_become_markup_is_kept(payload):
    assert not _inert_as_text(payload, _ctx())


def test_nothing_is_dropped_for_other_contexts_or_several_echoes():
    assert not _inert_as_text("1;alert(1)", _ctx(InjectionContext.JS_CODE))
    assert not _inert_as_text("1;alert(1)", _ctx(reflections=2))
    assert not _inert_as_text("1;alert(1)", _ctx(reflections=0))


@pytest.mark.asyncio
async def test_reported_request_count_matches_what_the_server_received():
    seen = []

    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.path)
            q = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            body = f"<html><body><p>{html.escape(q)}</p></body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = Config(rate_limit=200, use_browser=False, silent=True)
        result = await Scanner(cfg).scan(f"http://127.0.0.1:{srv.server_port}/?q=a")
    finally:
        srv.shutdown()
    assert result.stats.requests == len(seen)
    assert not result.findings
    assert not [p for p in seen if "alert" in p and "%3C" not in p.upper()]
