"""Additional DOM sources (location.pathname, document.cookie) and
parse-to-markup sinks (DOMParser, Range.createContextualFragment,
Element.setHTMLUnsafe) that a top DOM-XSS engine must cover."""
import pytest
from intellixss.analysis.static_dom import analyze_dom_flows


def _has(flows, src, sink):
    return any(f[0] == src and f[1] == sink for f in flows)


@pytest.mark.parametrize("js,src,sink", [
    ('<script>el.innerHTML=location.pathname</script>', "location.pathname", "innerHTML"),
    ('<script>document.write(document.cookie)</script>', "document.cookie", "document.write"),
    ('<script>new DOMParser().parseFromString(location.hash,"text/html")</script>', "location.hash", "DOMParser"),
    ('<script>el.setHTMLUnsafe(location.search)</script>', "location.search", "setHTMLUnsafe"),
    ('<script>r.createContextualFragment(location.href)</script>', "location.href", "createContextualFragment"),
])
def test_new_source_sink_flows(js, src, sink):
    assert _has(analyze_dom_flows(js), src, sink)


def test_sanitizer_still_clears_new_sink():
    assert analyze_dom_flows(
        '<script>new DOMParser().parseFromString(encodeURIComponent(location.hash),"text/html")</script>'
    ) == []
