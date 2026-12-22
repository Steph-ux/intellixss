"""Findings and refusals in plain words, shared by the terminal and the HTML report."""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import TYPE_CHECKING, List, Tuple

from intellixss.models import BlockReason, InjectionContext, XSSFinding

if TYPE_CHECKING:
    from intellixss.models import ScanResult

_TYPE_LABEL = {
    "reflected": "Reflected XSS",
    "stored": "Stored XSS",
    "stored_client": "Stored XSS (client-side)",
    "stored_or_post": "XSS through a POST form",
    "dom": "DOM XSS",
    "header_reflected": "Reflected XSS from a header",
    "json_body": "XSS through a JSON body",
    "graphql": "XSS through GraphQL",
    "graphql_stored": "Stored XSS through GraphQL",
    "file_upload_xss": "XSS through a file upload",
    "open_redirect_xss": "XSS through a redirect",
}

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]|\n|\t")


def clean(value: object) -> str:
    """Target-controlled text, safe to print: control characters made visible."""
    return _CONTROL.sub(lambda m: m.group().encode("unicode_escape").decode(), str(value or ""))


def finding_name(f: XSSFinding) -> str:
    return clean(f.parameter) or "page"


def finding_title(f: XSSFinding) -> str:
    label = _TYPE_LABEL.get(f.vulnerability_type, f.vulnerability_type.replace("_", " "))
    if f.parameter in ("#fragment", "fragment", "#"):
        return f"{label} in the URL fragment"
    return f"{label} in {finding_name(f)}" if f.parameter else label


_PARAM = re.compile(r"^param=(\S+)")
_REASON = {
    BlockReason.WAF_PAGE: "blocked by a firewall page",
    BlockReason.CHALLENGE: "the site asked for a browser challenge",
    BlockReason.RATE_LIMITED: "the site is limiting the request rate",
    BlockReason.NETWORK_ERROR: "the request failed",
    BlockReason.HTTP_STATUS: "the server rejected the value",
    BlockReason.NO_REFLECTION: "the value does not come back in the page",
}


def _blocked_reason(d) -> str:
    if "csp-strict" in d.signals:
        return "reflected, but the page's CSP blocks execution"
    if d.reason in _REASON:
        reason = _REASON[d.reason]
        if d.reason == BlockReason.HTTP_STATUS and d.status:
            reason += f" (HTTP {d.status})"
        return reason
    dead = [c for c in "<>\"'" if d.surviving_chars or d.blocked_chars]
    dead = [c for c in dead if c not in d.surviving_chars]
    if dead:
        return f"{' '.join(dead)} encoded or removed"
    return "every payload was neutralised"


def blocked_rows(result: ScanResult) -> List[Tuple[str, str, str]]:
    """``(parameter, context, reason)`` for inputs that were tested and held."""
    rows: "OrderedDict[Tuple[str, str, str], None]" = OrderedDict()
    for d in result.diagnoses:
        if d.reason == BlockReason.NONE:
            continue
        detail = d.detail or ""
        m = _PARAM.match(detail)
        name = m.group(1) if m else detail.split(":")[0] if "csp-strict" in d.signals else ""
        ctx = re.search(r"\bcontext=(\S+)", detail)
        where = ""
        if ctx:
            try:
                where = InjectionContext(ctx.group(1)).label
            except ValueError:
                where = ctx.group(1)
        if not name:
            name = "#fragment" if detail.startswith("fragment") else "page"
        rows[(clean(name), clean(where), _blocked_reason(d))] = None
    return list(rows)
