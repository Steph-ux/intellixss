"""DOM taint: a source wrapped in a sanitizer does not reach a sink (precision),
and a source read by object-destructuring still does (recall — the tree engine
sees it where the regex rules name no token)."""
from intellixss.analysis.static_dom import analyze_dom_flows


def _has(flows, src, sink):
    return any(f[0] == src and f[1] == sink for f in flows)


def test_encodeuricomponent_clears_taint():
    assert analyze_dom_flows(
        '<script>el.innerHTML = encodeURIComponent(location.hash)</script>'
    ) == []


def test_dompurify_via_variable_clears_taint():
    assert analyze_dom_flows(
        '<script>var s = DOMPurify.sanitize(location.search); el.innerHTML = s;</script>'
    ) == []


def test_escape_via_document_write_clears_taint():
    assert analyze_dom_flows(
        '<script>var u = escape(location.hash); document.write(u);</script>'
    ) == []


def test_unsanitized_still_flows():
    flows = analyze_dom_flows('<script>var s = location.search; document.write(s);</script>')
    assert _has(flows, "location.search", "document.write")


def test_partial_sanitization_still_flows():
    # Concatenating a raw source with literals is not sanitization.
    flows = analyze_dom_flows('<script>el.innerHTML = "<b>"+location.hash+"</b>"</script>')
    assert _has(flows, "location.hash", "innerHTML")


def test_destructured_source_reaches_sink():
    flows = analyze_dom_flows('<script>const {search} = location; el.innerHTML = search;</script>')
    assert _has(flows, "location.search", "innerHTML")
