"""The open-redirect guard must require a *navigable* reflection of our marked
payload, not merely the word ``javascript:`` somewhere on the page."""
import asyncio
from intellixss.plugins import redirect_xss


class TextEchoClient:
    """Reflects the attacker value only as inert body text — never navigable."""
    async def request(self, method, url, **_kw):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(url).query)
        value = next((v[0] for v in q.values() if v), "")
        # payload echoed as text, plus an ambient javascript: link elsewhere
        return 200, f"<p>you asked for {value}</p><a href='javascript:void(0)'>x</a>", {}, url


class NavEchoClient:
    """Reflects the marked javascript: value into an href — a real sink."""
    async def request(self, method, url, **_kw):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(url).query)
        value = next((v[0] for v in q.values() if v), "")
        if "javascript:" in value.lower():
            return 200, f'<a href="{value}">go</a>', {}, url
        return 200, f"<html>{value}</html>", {}, url


def test_text_only_reflection_is_not_a_finding():
    found = asyncio.run(
        redirect_xss.scan_redirect_xss(TextEchoClient(), "https://t.test/?next=1")
    )
    assert found == [], [f.evidence for f in found]


def test_navigable_reflection_is_a_finding():
    found = asyncio.run(
        redirect_xss.scan_redirect_xss(NavEchoClient(), "https://t.test/?next=1")
    )
    assert found, "a marked javascript: value in an href must be reported"
