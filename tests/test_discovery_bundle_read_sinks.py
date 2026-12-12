"""An SPA defines its parameters only in the external bundle. Discovery must
mine the fetched bundle for read-side surface (client-read URL params and GET
endpoints), not just the inline HTML — otherwise the whole surface is invisible.
"""
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from intellixss.config import Config
from intellixss.http.client import HttpClient
from intellixss.discovery.targets import discover_targets

_HTML = b'<!doctype html><html><head><script src="/app.js"></script></head><body><div id=out></div></body></html>'
_APP = (
    b"const p = new URLSearchParams(location.search);"
    b"document.getElementById('out').innerHTML = p.get('view');"
    b"fetch('/api/items?term=' + encodeURIComponent(p.get('q')||''));"
)


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/app.js":
            ct, b = "application/javascript", _APP
        elif self.path.startswith("/api/items"):
            ct, b = "application/json", b'{"ok":1}'
        else:
            ct, b = "text/html", _HTML
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.end_headers()
        self.wfile.write(b)


def _serve():
    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_bundle_only_params_are_discovered():
    srv = _serve()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}/"

    async def run():
        cfg = Config(crawl=True, max_urls=40, use_browser=False)
        async with HttpClient(cfg) as c:
            return await discover_targets(c, base, cfg)

    try:
        targets = asyncio.run(run())
    finally:
        srv.shutdown()

    params = {p for t in targets for p in t.params}
    # client-read params and the GET endpoint parameter, all from app.js
    assert "view" in params
    assert "q" in params
    assert "term" in params
