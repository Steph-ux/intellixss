"""JS string / <script> contexts: a breakout counts only when the delimiter
that makes it one survived un-escaped in the response. The inert twin that a
correct output encoder produces (``<\\/script>``, ``\\";``) must not confirm.
"""
from intellixss.analysis.reflection import is_payload_effective


def test_escaped_script_close_in_js_string_is_inert():
    # The app JSON-escaped the payload: "/" -> "\/", so "</script>" never
    # closes the element and the <img> stays string data. Not executable.
    payload = '</script><img src=x onerror=alert(1)>'
    body = (
        '<script>var data = "<\\/script><img src=x onerror=alert(1)>";'
        '</script>'
    )
    ok, tag = is_payload_effective(body, payload, "js_string_double")
    assert ok is False, tag


def test_raw_script_close_in_js_string_confirms():
    payload = '</script><svg onload=alert(1)>'
    body = '<script>var data = "</script><svg onload=alert(1)>";</script>'
    ok, tag = is_payload_effective(body, payload, "js_string_double")
    assert ok is True, tag


def test_escaped_quote_breakout_is_inert():
    payload = '";alert(1)//'
    body = '<script>var data = "\\";alert(1)//";</script>'
    ok, _ = is_payload_effective(body, payload, "js_string_double")
    assert ok is False


def test_raw_quote_breakout_confirms():
    payload = '";alert(1)//'
    body = '<script>var data = "";alert(1)//";</script>'
    ok, _ = is_payload_effective(body, payload, "js_string_double")
    assert ok is True


def test_html_tag_inside_js_string_without_breakout_is_inert():
    # No </script>, no quote break: an <img onerror> reflected inside the JS
    # string literal is inert, even though its text survived raw.
    payload = '<img src=x onerror=alert(1)>'
    body = '<script>var q = "<img src=x onerror=alert(1)>";</script>'
    ok, _ = is_payload_effective(body, payload, "js_string_double")
    assert ok is False


def test_mismatched_quote_does_not_break_out():
    # A single quote cannot close a double-quoted string: inert.
    body = '<script>var a="1\';alert(\'x\')//";</script>'
    ok, _ = is_payload_effective(body, "1';alert('x')//", "js_string_double")
    assert ok is False


def test_single_quote_breakout_in_single_string_confirms():
    body = "<script>var a='';alert(1)//';</script>"
    ok, _ = is_payload_effective(body, "';alert(1)//", "js_string_single")
    assert ok is True


def test_bare_code_inside_escaped_string_is_inert():
    # The string's opening delimiter followed by inert payload code must not be
    # read as a breakout.
    body = '<script>var a="eval(atob(\'x\'))";</script>'
    ok, _ = is_payload_effective(body, "eval(atob('x'))", "js_string_double")
    assert ok is False
