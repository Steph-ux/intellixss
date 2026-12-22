"""The crawl starts from robots.txt and sitemaps too, and keeps its session."""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from intellixss.config import Config
from intellixss.discovery.targets import _robots_paths, discover_targets
from intellixss.http.client import HttpClient


def _site(pages, delay=0.0):
    seen = []
    state = {"now": 0, "peak": 0}
    lock = threading.Lock()

    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.path)
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(delay)
            with lock:
                state["now"] -= 1
            body = pages.get(urlsplit(self.path).path)
            base = f"http://{self.headers['Host']}"
            raw = (body or "nf").replace("BASE", base).encode()
            self.send_response(200 if body else 404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}", seen, state


async def _crawl(base, **kw):
    cfg = Config(crawl=True, rate_limit=500, **kw)
    async with HttpClient(cfg) as c:
        return await discover_targets(c, f"{base}/", cfg)


def test_robots_parsing_skips_patterns_and_comments():
    paths, maps = _robots_paths(
        "User-agent: *\nDisallow: /private # note\nDisallow: /*.php$\n"
        "Disallow:\nAllow: /open\nSitemap: https://h/s.xml\n"
    )
    assert paths == ["/private", "/open"]
    assert maps == ["https://h/s.xml"]


@pytest.mark.asyncio
async def test_unlinked_pages_are_reached_through_robots_and_sitemap_index():
    srv, base, seen, _ = _site({
        "/": "<p>home</p>",
        "/robots.txt": "Disallow: /hidden\nSitemap: BASE/index.xml\nSitemap: http://other.invalid/x.xml",
        "/index.xml": "<sitemapindex><sitemap><loc>BASE/a.xml</loc></sitemap></sitemapindex>",
        "/a.xml": "<urlset><url><loc>BASE/item?id=1&amp;ref=2</loc></url>"
                  "<url><loc>http://other.invalid/y?z=1</loc></url></urlset>",
        "/hidden": "<form action=/find><input name=term></form>",
        "/item": "<p>item</p>",
    })
    try:
        targets = await _crawl(base)
    finally:
        srv.shutdown()
    by_path = {urlsplit(t.url).path: set(t.params) for t in targets}
    assert "/find" in by_path
    assert {"id", "ref"} <= {p for t in targets for p in t.params}
    assert all(t.url.startswith(base) for t in targets)


@pytest.mark.asyncio
async def test_logout_links_are_never_followed():
    srv, base, seen, _ = _site({
        "/": "<a href=/logout>x</a><a href=/users/sign_out?r=1>y</a><a href=/logoutput>z</a>",
        "/robots.txt": "Disallow: /log-off.php",
        "/logoutput": "<p>ok</p>",
    })
    try:
        await _crawl(base)
    finally:
        srv.shutdown()
    paths = {urlsplit(p).path for p in seen}
    assert "/logoutput" in paths
    assert not paths & {"/logout", "/users/sign_out", "/log-off.php"}


@pytest.mark.asyncio
async def test_sitemap_cannot_crowd_out_the_page_links_and_budget_holds():
    pages = {
        "/": "".join(f"<a href=/n{i}>n</a>" for i in range(5)),
        "/sitemap.xml": "<urlset>" + "".join(
            f"<url><loc>BASE/art{i}</loc></url>" for i in range(200)) + "</urlset>",
    }
    pages.update({f"/n{i}": "<p>n</p>" for i in range(5)})
    pages.update({f"/art{i}": "<p>a</p>" for i in range(200)})
    srv, base, seen, state = _site(pages, delay=0.03)
    try:
        await _crawl(base, max_urls=12, workers=4)
    finally:
        srv.shutdown()
    paths = [urlsplit(p).path for p in seen]
    assert {f"/n{i}" for i in range(5)} <= set(paths)
    assert 0 < sum(p.startswith("/art") for p in paths) <= 6
    assert 1 < state["peak"] <= 4
