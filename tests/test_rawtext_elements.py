"""Raw-text elements beyond textarea/title (xmp, iframe, noembed, noframes) and
noscript: content is inert text, so an injected tag is live only once the
element is closed with its own token. Inert content must not be reported
(precision); a real close-and-open must be (recall)."""
import pytest
from intellixss.analysis.context import detect_context
from intellixss.analysis.reflection import is_payload_effective
from intellixss.payloads.generator import generate_payloads
from intellixss.models import InjectionContext as IC


@pytest.mark.parametrize("el,ctx", [
    ("xmp", IC.RAWTEXT_XMP), ("iframe", IC.RAWTEXT_IFRAME),
    ("noembed", IC.RAWTEXT_NOEMBED), ("noframes", IC.RAWTEXT_NOFRAMES),
    ("noscript", IC.NOSCRIPT),
])
def test_context_detection(el, ctx):
    assert detect_context(f"<{el}>MARKERix</{el}>", "MARKERix") == ctx


@pytest.mark.parametrize("el,ctx", [
    ("xmp", "rawtext_xmp"), ("iframe", "rawtext_iframe"),
    ("noembed", "rawtext_noembed"), ("noframes", "rawtext_noframes"),
    ("noscript", "noscript"),
])
def test_inert_is_not_executable(el, ctx):
    # Payload text survives raw, but the element was never closed: inert.
    body = f"<{el}><svg onload=alert(1)></{el}>"
    ok, tag = is_payload_effective(body, "<svg onload=alert(1)>", ctx)
    assert ok is False, tag


@pytest.mark.parametrize("el,ctx", [
    ("xmp", "rawtext_xmp"), ("iframe", "rawtext_iframe"),
    ("noembed", "rawtext_noembed"), ("noframes", "rawtext_noframes"),
    ("noscript", "noscript"),
])
def test_real_breakout_is_executable(el, ctx):
    payload = f"</{el}><img src=x onerror=alert(1)>"
    body = f"<{el}>{payload}</{el}>"
    ok, tag = is_payload_effective(body, payload, ctx)
    assert ok is True, tag


@pytest.mark.parametrize("el,ctx", [
    ("xmp", IC.RAWTEXT_XMP), ("iframe", IC.RAWTEXT_IFRAME), ("noscript", IC.NOSCRIPT),
])
def test_generator_emits_the_matching_closer(el, ctx):
    pls = generate_payloads(ctx, "ixm1234567")
    assert any(p.startswith(f"</{el}>") for p in pls), pls
    # and must not emit a wrong closer as its only breakout
    assert not all(p.startswith("</textarea>") for p in pls if p.startswith("</"))
