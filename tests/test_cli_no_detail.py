"""The ``--no-detail`` console mode prints the findings table but drops the
per-finding panels. The full evidence still lives in the JSON and HTML
reports; this only controls terminal verbosity (and keeps the README console
capture short and legible).
"""

import io
import types

from rich.console import Console

from intellixss.cli import render_findings
from intellixss.models import InjectionContext, XSSFinding


def _finding():
    return XSSFinding(
        url="http://demo.local/?title=x",
        parameter="title",
        method="GET",
        context=InjectionContext.HTML_ATTR_DOUBLE,
        payload="\"><script>alert('ixmdeadbeef')</script>",
        evidence="attr_breakout_executable [ixmdeadbeef]",
        vulnerability_type="reflected",
        marker="ixmdeadbeef",
        browser_confirmed=True,
    )


def _render(show_detail: bool) -> str:
    buf = io.StringIO()
    console = Console(file=buf, width=120, force_terminal=False)
    result = types.SimpleNamespace(findings=[_finding()])
    render_findings(result, console, show_detail=show_detail)
    return buf.getvalue()


def test_detail_panels_shown_by_default():
    out = _render(show_detail=True)
    assert "Findings" in out          # the table
    assert "Marker" in out            # a per-finding panel field
    assert "ixmdeadbeef" in out


def test_no_detail_keeps_table_drops_panels():
    out = _render(show_detail=False)
    assert "Findings" in out          # the table still prints
    assert "title" in out             # the row is there
    assert "Marker" not in out        # the panel is gone
