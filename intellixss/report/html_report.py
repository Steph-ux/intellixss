"""Professional HTML report generator.

Section order matches how a reader actually consumes a pentest report:
verdict, findings (proof, CVSS, remediation), what held, metadata.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, List

if TYPE_CHECKING:
    from intellixss.models import ScanResult, XSSFinding

from intellixss import __version__
from intellixss.models import reproduce_command
from intellixss.report.remediation import remediation
from intellixss.report.wording import blocked_rows, finding_title
from intellixss.scanner.cleanup import cleanup_summary

_SEV_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
}

_VERIFIED_CLASS = {"CONFIRMED": "ok", "REFLECTED": "warn", "STATIC": "info"}


def _copyable(label: str, text: str, cls: str = "") -> str:
    """A value the reader will paste somewhere, with a button that copies it."""
    return (
        f"<div class='kv'><span>{label}</span><div class='copy'>"
        f"<code class='break {cls}'>{html.escape(text)}</code>"
        "<button type='button' title='Copy'>Copy</button></div></div>"
    )


def _row(label: str, text: str) -> str:
    return (
        f"<div class='kv'><span>{label}</span><code class='break'>{html.escape(text)}</code></div>"
        if text
        else ""
    )


def _finding_block(i: int, f: "XSSFinding") -> str:
    cvss = f.cvss
    sev = f.severity.value
    vclass = _VERIFIED_CLASS.get(f.verified_label, "")
    bypassed = ", ".join(x.label for x in f.filters_bypassed if x.value not in ("none", "unknown"))
    # Only a web address becomes a link: the URL holds target-controlled text.
    is_web = f.url.lower().startswith(("http://", "https://"))
    link = (
        f"<a class='open' href='{html.escape(f.url)}' target='_blank' rel='noopener noreferrer'>"
        "Open the page</a>"
        if is_web and f.method.upper() == "GET"
        else ""
    )

    return f"""
    <article class="finding">
      <header>
        <span class="badge {_SEV_CLASS.get(sev, '')}">{html.escape(sev.upper())} {cvss['score']:.1f}</span>
        <span class="badge {vclass}">{html.escape(f.verified_label)}</span>
        <strong>{i}. {html.escape(finding_title(f))}</strong>
        {link}
      </header>
      {_row("Where", f"{f.context.label}, {f.method} parameter {f.parameter}")}
      {_copyable("Payload", f.payload, "payload")}
      {_copyable("URL", f.url)}
      {_copyable("Replay", reproduce_command(f))}
      <div class="fix"><span>Remediation</span>{html.escape(remediation(f.vulnerability_type, f.context.value))}</div>
      <details><summary>Technical details</summary>
        {_row("Evidence", f.evidence or "")}
        {_row("Marker", f.marker or "")}
        {_row("Trigger", f.trigger or "")}
        {_row("Firewall", f.waf or "")}
        {_row("Bypassed", bypassed)}
        {_row("CVSS", cvss['vector'])}
      </details>
    </article>"""


def _held_rows(result: "ScanResult") -> str:
    """Inputs that were tested and held, and what was left out of the scan."""
    rows = "".join(
        f"<tr><td><code>{html.escape(name)}</code></td><td>{html.escape(where)}</td>"
        f"<td>{html.escape(reason)}</td></tr>"
        for name, where, reason in blocked_rows(result)[:100]
    )
    out = (
        "<table><thead><tr><th>Input</th><th>Where</th><th>Result</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        if rows
        else "<p class='empty'>Nothing to list.</p>"
    )
    left_out = [(u, "sends data, and the scan was read-only") for u in result.skipped_writes]
    left_out += [(u, "outside the scanned path") for u in result.skipped_scope]
    if left_out:
        items = "".join(
            f"<li><code class='break'>{html.escape(u)}</code> {why}</li>" for u, why in left_out[:100]
        )
        out += f"<h2>Not tested</h2><ul class='left'>{items}</ul>"
    if result.errors:
        items = "".join(f"<li>{html.escape(e)}</li>" for e in result.errors[:100])
        out += f"<h2>Errors</h2><ul class='left'>{items}</ul>"
    return out


def _cleanup_rows(rows: List) -> str:
    """What the scan wrote on the target, and what became of each record.

    A report that shows only findings hides the one lasting side effect of a
    writing scan. Every record is listed with its removal state so nothing is
    left for someone to find on the target by accident.
    """
    if not rows:
        return "<p class='empty'>None - this scan wrote nothing to the target.</p>"
    body = []
    for row in rows:
        removed = bool(row.get("removed"))
        note = row.get("reason") or ""
        if not row.get("cleanable") and not note:
            note = "no identifier in the create response"
        body.append(
            "<tr>"
            f"<td><code>{html.escape(str(row.get('surface') or ''))}</code></td>"
            f"<td class='break'>{html.escape(str(row.get('create_url') or '')[:200])}</td>"
            f"<td>{'yes' if removed else 'no'}</td>"
            f"<td>{html.escape(note)}</td>"
            "</tr>"
        )
    summary = cleanup_summary(rows)
    left = summary["records"] - summary["removed"]
    head = (
        "<table><thead><tr><th>Surface</th><th>Created at</th><th>Removed</th>"
        "<th>Note</th></tr></thead><tbody>"
    )
    foot = "</tbody></table>"
    if left:
        foot += (
            f"<p class='caveat'>{left} record(s) could not be removed and are "
            "still on the target. Remove them by hand from the surfaces above.</p>"
        )
    return head + "".join(body) + foot


def _diag_rows(diags: List) -> str:
    out = []
    for d in diags[:100]:
        sig = ", ".join(d.signals[:6]) if d.signals else ""
        out.append(
            "<tr>"
            f"<td><code>{html.escape(d.reason.value)}</code></td>"
            f"<td>{d.status if d.status is not None else ''}</td>"
            f"<td class='break'>{html.escape((d.detail or '')[:300])}"
            + (f"<div class='dim'>{html.escape(sig)}</div>" if sig else "")
            + "</td>"
            f"<td>{html.escape(d.suggestion or '')}</td>"
            "</tr>"
        )
    return "".join(out)


def write_html_report(result: "ScanResult", path: str, version: str = __version__) -> str:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    findings = result.findings
    bc = len(result.confirmed)
    counts = result.counts_by_severity()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    ordered = sorted(
        findings, key=lambda f: (not f.browser_confirmed, -f.cvss["score"], f.url)
    )
    blocks = "".join(_finding_block(i, f) for i, f in enumerate(ordered, 1))
    diag = _diag_rows(result.diagnoses)

    if findings:
        verdict = (
            (f"{bc} XSS confirmed" if bc else f"{len(findings)} possible XSS, none confirmed")
            + (
                f" &middot; max severity <span class='badge {_SEV_CLASS.get(result.max_severity.value, '')}'>"
                f"{result.max_severity.value.upper()}</span>"
                if result.max_severity
                else ""
            )
        )
        verdict_cls = "danger"
    else:
        failed = result.errors and not result.targets_tested
        verdict = (
            "This target could not be scanned" if failed else "No XSS confirmed"
        )
        verdict_cls = "danger" if failed else "safe"

    # A finding that no browser replay proved is a lead, not a result. Saying so
    # next to the headline is the difference between a report a client can act
    # on and one that overstates what was demonstrated.
    if findings and not bc:
        caveat = (
            "<div class='caveat'>No execution was proven in a browser. Every "
            "finding below is a lead: live markup reached the response, or a "
            "source reaches a sink in source analysis, but no replay observed "
            "the payload run. Treat them as candidates to confirm by hand "
            "before reporting them as exploitable.</div>"
        )
    elif bc and bc < len(findings):
        caveat = (
            f"<div class='caveat'>{len(findings) - bc} finding(s) below are "
            f"unconfirmed leads; {bc} carry browser proof.</div>"
        )
    else:
        caveat = ""

    sev_cards = "".join(
        f"<div class='card {_SEV_CLASS.get(s, '')}'><div class='n'>{counts.get(s, 0)}</div>"
        f"<div class='l'>{s.upper()}</div></div>"
        for s in ("critical", "high", "medium", "low")
        if counts.get(s, 0) or s in ("high", "critical")
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>IntelliXSS - {html.escape(result.target_url)}</title>
  <style>
    :root {{ --bg:#0b1020; --card:#141b2d; --text:#e8eefc; --muted:#9aa8c7;
             --ok:#3ddc97; --warn:#f0c14b; --accent:#6ea8fe; --border:#243049;
             --crit:#ff5c7a; --high:#ff8a4c; --med:#f0c14b; --low:#6ea8fe; }}
    * {{ box-sizing: border-box; }}
    body {{ margin:0; font-family: ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif;
           background: linear-gradient(160deg,#0b1020,#121a30 40%,#0d1424);
           color: var(--text); line-height:1.5; }}
    .wrap {{ max-width: 1080px; margin: 0 auto; padding: 32px 20px 72px; }}
    h1 {{ font-size: 1.5rem; margin: 0 0 4px; letter-spacing:-.01em; }}
    h2 {{ font-size: 1rem; text-transform: uppercase; letter-spacing:.08em;
          margin: 36px 0 14px; color: var(--accent); font-weight: 600; }}
    .sub {{ color: var(--muted); font-size: .88rem; margin-bottom: 22px; }}
    .verdict {{ border-radius:14px; padding:18px 20px; font-size:1.15rem; font-weight:600;
                border:1px solid var(--border); margin-bottom: 20px; }}
    .verdict.danger {{ background: rgba(255,92,122,.10); border-color: rgba(255,92,122,.35); }}
    .verdict.safe {{ background: rgba(61,220,151,.08); border-color: rgba(61,220,151,.3); }}
    .cards {{ display:grid; grid-template-columns: repeat(auto-fit,minmax(130px,1fr)); gap:12px; }}
    .card {{ background: var(--card); border:1px solid var(--border); border-radius:12px; padding:14px 16px; }}
    .card .n {{ font-size: 1.7rem; font-weight: 700; }}
    .card .l {{ color: var(--muted); font-size: .78rem; letter-spacing:.06em; }}
    .card.sev-critical .n {{ color: var(--crit); }}
    .card.sev-high .n {{ color: var(--high); }}
    .card.sev-medium .n {{ color: var(--med); }}
    .card.sev-low .n {{ color: var(--low); }}
    .card.zero .n {{ color: var(--warn); }}
    .caveat {{ border-radius:12px; padding:12px 16px; margin-bottom:20px;
               background: rgba(240,193,75,.10); border:1px solid rgba(240,193,75,.35);
               color: var(--warn); font-size:.9rem; }}
    .finding {{ background: var(--card); border:1px solid var(--border); border-radius:14px;
                padding: 18px 20px; margin-bottom: 16px; }}
    .finding header {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center;
                       margin-bottom: 14px; font-size: .95rem; }}
    .badge {{ display:inline-block; padding:2px 9px; border-radius:999px;
              font-size:.72rem; font-weight:700; letter-spacing:.04em; }}
    .badge.sev-critical {{ background: rgba(255,92,122,.18); color: var(--crit); }}
    .badge.sev-high {{ background: rgba(255,138,76,.18); color: var(--high); }}
    .badge.sev-medium {{ background: rgba(240,193,75,.18); color: var(--med); }}
    .badge.sev-low, .badge.info {{ background: rgba(110,168,254,.18); color: var(--low); }}
    .badge.cvss {{ background:#1c2740; color: var(--text); }}
    .badge.ok {{ background: rgba(61,220,151,.18); color: var(--ok); }}
    .badge.warn {{ background: rgba(240,193,75,.18); color: var(--warn); }}
    .kv {{ display:grid; grid-template-columns: 110px 1fr; gap:10px; padding:5px 0;
           border-bottom: 1px dashed rgba(36,48,73,.9); }}
    .kv:last-of-type {{ border-bottom: none; }}
    .kv > span {{ color: var(--muted); font-size:.82rem; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: .82rem; color:#cfe0ff; }}
    code.payload {{ color: var(--warn); }}
    .break {{ word-break: break-all; }}
    .dim {{ color: var(--muted); }}
    .fix {{ margin-top: 12px; padding: 10px 12px; border-radius:10px;
            background: rgba(61,220,151,.07); border:1px solid rgba(61,220,151,.2);
            font-size:.88rem; }}
    .fix span {{ display:block; color: var(--ok); font-weight:700; font-size:.75rem;
                 letter-spacing:.08em; text-transform:uppercase; margin-bottom:4px; }}
    table {{ width:100%; border-collapse: collapse; background: var(--card);
             border:1px solid var(--border); border-radius:12px; overflow:hidden; }}
    th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border);
              vertical-align: top; font-size: .85rem; }}
    th {{ background:#1a2338; color: var(--muted); font-weight:600; }}
    tr:last-child td {{ border-bottom:0; }}
    .copy {{ display:flex; gap:10px; align-items:flex-start; justify-content:space-between; }}
    button {{ flex:none; background:#1c2740; color:var(--text); border:1px solid var(--border);
              border-radius:8px; padding:2px 10px; font-size:.75rem; cursor:pointer; }}
    button:hover, .open:hover {{ border-color: var(--accent); }}
    .open {{ margin-left:auto; color:var(--accent); font-size:.82rem; text-decoration:none;
             border:1px solid var(--border); border-radius:8px; padding:2px 10px; }}
    details {{ margin-top:12px; }}
    summary {{ cursor:pointer; color:var(--muted); font-size:.85rem; padding:4px 0; }}
    .left {{ margin:0; padding-left:18px; font-size:.88rem; color:var(--muted); }}
    .empty {{ color: var(--muted); }}
    footer {{ margin-top: 36px; color: var(--muted); font-size: .8rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>IntelliXSS Scan Report</h1>
    <div class="sub">
      Target <code>{html.escape(result.target_url)}</code><br/>
      Generated {now} &middot; Engine v{html.escape(version)}
      {" &middot; WAF <code>" + html.escape(result.waf) + "</code>" if result.waf else ""}
    </div>

    <div class="verdict {verdict_cls}">{verdict}</div>
    {caveat}

    <div class="cards">
      {sev_cards}
      <div class="card {'' if bc else 'zero'}"><div class="n">{bc}</div><div class="l">BROWSER-CONFIRMED</div></div>
      <div class="card"><div class="n">{result.inputs_tested}</div><div class="l">INPUTS TESTED</div></div>
      <div class="card"><div class="n">{result.stats.requests}</div><div class="l">REQUESTS</div></div>
      <div class="card"><div class="n">{result.stats.duration:.0f}s</div><div class="l">DURATION</div></div>
    </div>

    <h2>Findings</h2>
    {blocks if blocks else "<p class='empty'>No findings.</p>"}

    <h2>Records created by this scan</h2>
    {_cleanup_rows(result.cleanup)}

    <h2>Tested, nothing ran</h2>
    {_held_rows(result)}

    <h2>Diagnostics</h2>
    {
        "<details><summary>Scanner log</summary><table><thead><tr><th>Reason</th><th>HTTP</th><th>Detail</th><th>Suggestion</th></tr></thead><tbody>"
        + diag + "</tbody></table></details>"
        if diag else "<p class='empty'>None.</p>"
    }

    <footer>
      IntelliXSS - authorized testing only. CONFIRMED means a headless browser
      observed execution proving the injected marker; REFLECTED means structural
      HTML/JS evidence survived but execution was not replayed; STATIC means
      source-to-sink analysis only.
    </footer>
  </div>
  <script>
    document.addEventListener("click", function (e) {{
      if (e.target.tagName !== "BUTTON") return;
      var code = e.target.previousElementSibling, range = document.createRange();
      range.selectNodeContents(code);
      var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
      document.execCommand("copy"); sel.removeAllRanges();
      e.target.textContent = "Copied";
      setTimeout(function () {{ e.target.textContent = "Copy"; }}, 1200);
    }});
  </script>
</body>
</html>
"""
    out.write_text(doc, encoding="utf-8")
    return str(out)
