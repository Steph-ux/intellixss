"""What the user sees in the terminal: live progress, results, next steps.

Everything here is presentation. The scanner reports events (a phase started, an
input was tested, something was found) and hands over a ``ScanResult``; this
module turns both into text. The rules it follows:

* Answer first: what was found, whether it was proven, and what to open.
* One vocabulary. "Confirmed" means a browser ran the payload; everything else
  is a "lead" and is never presented as proof.
* What has to be copied (payload, URL, curl) is printed as one logical line, so
  selecting it in a terminal yields the exact string.
* Text from the target is data. It is never parsed as styling, and control
  characters are made visible instead of reaching the terminal.
"""

from __future__ import annotations

import re
import sys
import time
from typing import List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from rich.console import Console
from rich.padding import Padding
from rich.progress import BarColumn, Progress, ProgressColumn, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from intellixss import __version__
from intellixss.config import Config
from intellixss.models import (
    ScanResult,
    Severity,
    XSSFinding,
    reproduce_command,
)
from intellixss.report.remediation import remediation
from intellixss.report.wording import blocked_rows, clean, finding_name, finding_title
from intellixss.scanner.cleanup import cleanup_summary

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

# Findings printed in full before the list switches to one line each.
_MAX_CARDS = 10
_MAX_BLOCKED = 8
_LABEL_WIDTH = 9
_INDENT = 4


def make_console(stderr: bool = False) -> Console:
    """The one place that decides how output reaches the terminal.

    On Windows under the PowerShell 5 host rich picks a "legacy" renderer that
    writes to a cp1252 stream and dies on the first non-ASCII character, after
    the scan has done its work. Opting out keeps it emitting ANSI, which that
    host passes through unchanged.
    """
    stream = sys.stderr if stderr else sys.stdout
    return Console(
        stderr=stderr,
        force_terminal=stream.isatty(),
        legacy_windows=False,
        soft_wrap=False,
        highlight=False,
    )


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} s"
    return f"{int(seconds // 60)} min {int(seconds % 60):02d} s"


class _Glyphs:
    """Symbols, or their ASCII stand-ins when the stream cannot encode them."""

    def __init__(self, console: Console) -> None:
        try:
            "✓●│".encode(console.encoding or "ascii")
            fancy = True
        except (UnicodeEncodeError, LookupError):
            fancy = False
        self.fancy = fancy
        self.ok = "✓" if fancy else "+"
        self.lead = "?"
        self.bad = "✗" if fancy else "x"
        self.warn = "!"
        self.arrow = "→" if fancy else "->"
        self.rule = "─" if fancy else "-"


def _proof(f: XSSFinding, g: _Glyphs) -> Text:
    if f.browser_confirmed:
        return Text(f"{g.ok} confirmed", style="bold green")
    if f.verified_label == "STATIC":
        return Text(f"{g.lead} lead, from source analysis", style="magenta")
    return Text(f"{g.lead} lead, not executed", style="yellow")


def ordered_findings(findings: Sequence[XSSFinding]) -> List[XSSFinding]:
    return sorted(findings, key=lambda f: (not f.browser_confirmed, -f.cvss["score"], f.url))


# ----------------------------------------------------------------------
# live view
# ----------------------------------------------------------------------


class _Status(ProgressColumn):
    """Requests, findings and elapsed time, read at every redraw."""

    def __init__(self, view: "ScanView") -> None:
        super().__init__()
        self._view = view

    def render(self, task) -> Text:
        return Text(self._view.status(), style="dim")


class ScanView:
    """Follows one scan. On a terminal it animates; elsewhere it prints lines."""

    def __init__(
        self,
        console: Console,
        config: Config,
        position: Tuple[int, int] = (1, 1),
    ) -> None:
        self.console = console
        self.config = config
        self.position = position
        self.g = _Glyphs(console)
        self.requests = lambda: 0
        self._found = 0
        self._seen_warnings: set = set()
        self._started = time.monotonic()
        self._task = None
        self._progress: Optional[Progress] = None

    # -- lifecycle -----------------------------------------------------

    def start(self, url: str) -> None:
        if self.config.silent:
            return
        i, n = self.position
        if i == 1:
            c = self.config
            mode = [
                "read and write" if c.writes else "read-only",
                "browser proof on" if c.use_browser else "browser proof off",
                f"{c.rate_limit:g} req/s",
            ]
            mode += [name for name in ("crawl", "deep", "aggressive") if getattr(c, name)]
            if c.proxy:
                mode.append("via proxy")
            self.console.print()
            self.console.print(
                Text.assemble(("IntelliXSS", "bold"), f" {__version__}  ", (", ".join(mode), "dim"))
            )
        head = Text()
        if n > 1:
            head.append(f"\n[{i}/{n}] ", style="dim")
        head.append(clean(url), style="cyan")
        self.console.print(head, soft_wrap=True)
        if self.console.is_terminal and not self.config.verbose:
            columns = [
                SpinnerColumn("dots" if self.g.fancy else "line", style="cyan"),
                TextColumn("{task.description}", markup=False),
                BarColumn(bar_width=16 if self.console.width >= 70 else 6, complete_style="cyan", pulse_style="cyan"),
                _Status(self),
            ]
            self._progress = Progress(*columns, console=self.console, transient=True)
            self._task = self._progress.add_task("Connecting", total=None)
            self._progress.start()

    def stop(self) -> None:
        if self._progress is not None:
            self._progress.stop()
            self._progress = None

    # -- events --------------------------------------------------------

    def phase(self, name: str, total: Optional[int] = None) -> None:
        if self._progress is not None:
            self._progress.reset(self._task, description=name, total=total)
        elif not self.config.silent:
            self.console.print(Text(f"  {name}", style="dim"))

    def advance(self) -> None:
        if self._progress is not None:
            self._progress.advance(self._task)

    def status(self) -> str:
        text = _plural(self.requests(), "request")
        if self._found:
            text += f", {self._found} found"
        seconds = int(time.monotonic() - self._started)
        return f"{text}, {seconds // 60}:{seconds % 60:02d}"

    def finding(self, f: XSSFinding) -> None:
        self._found += 1
        line = Text("  ")
        line.append_text(_proof(f, self.g))
        line.append(f"  {finding_title(f)}", style="bold")
        line.append(f"  {clean(f.context.label)}", style="dim")
        self.console.print(line)
        if self.config.silent:
            # ``-s`` prints nothing else, so the line has to stand on its own.
            self.console.print(Text(f"    {clean(f.url)}"), soft_wrap=True)
            self.console.print(Text(f"    {clean(f.payload)}"), soft_wrap=True)

    def log(self, msg: str, level: str) -> None:
        if self.config.silent:
            return
        msg = re.sub(r"^\[[*+!-]\]\s*", "", msg)
        if self.config.verbose:
            style = {"warn": "yellow", "error": "red", "vuln": "green"}.get(level, "dim")
            self.console.print(Text(f"    {clean(msg)}", style=style))
        elif level in ("warn", "error") and msg not in self._seen_warnings:
            self._seen_warnings.add(msg)
            self.console.print(Text(f"  {self.g.warn} {clean(msg)}", style="yellow"))


# ----------------------------------------------------------------------
# results
# ----------------------------------------------------------------------


def _field(console: Console, label: str, value: Text, copy: bool = False) -> None:
    head = " " * _INDENT + label.ljust(_LABEL_WIDTH)
    if copy:
        console.print(Text(head, style="dim").append_text(value), soft_wrap=True)
        return
    grid = Table.grid(padding=0)
    grid.add_column(width=_INDENT + _LABEL_WIDTH, no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(Text(head, style="dim"), value)
    console.print(grid)


def _card(console: Console, g: _Glyphs, i: int, f: XSSFinding, verbose: bool) -> None:
    head = Text(f"{i:>2}  ", style="bold")
    head.append(f" {f.severity.value.upper()} {f.cvss['score']:.1f} ", style=SEVERITY_STYLE[f.severity])
    head.append(f"  {finding_title(f)}  ", style="bold")
    head.append_text(_proof(f, g))
    console.print(head)

    where = clean(f.context.label)
    if f.waf:
        where += f", past {clean(f.waf)}"
    _field(console, "Where", Text(where))
    _field(console, "Payload", Text(clean(f.payload), style="bold"), copy=True)
    get = f.method.upper() == "GET"
    if get:
        _field(console, "Open", Text(clean(f.url), style="cyan"), copy=True)
    else:
        _field(console, "Sent to", Text(f"{clean(f.method)} {clean(f.url)}", style="cyan"), copy=True)
        _field(console, "Replay", Text(_multiline(reproduce_command(f)), style="cyan"), copy=True)
    if verbose:
        if get:
            _field(console, "Replay", Text(_multiline(reproduce_command(f)), style="cyan"), copy=True)
        if f.marker:
            _field(console, "Marker", Text(clean(f.marker)))
        if f.trigger:
            _field(console, "Trigger", Text(clean(f.trigger)))
        _field(console, "Evidence", Text(clean((f.evidence or "")[:400])))
        _field(console, "Vector", Text(f.cvss["vector"]))
        if f.notes:
            _field(console, "Notes", Text(clean("; ".join(f.notes))))
    _field(console, "Fix", Text(remediation(f.vulnerability_type, f.context.value)))
    console.print()


def _multiline(command: str) -> str:
    return "\n".join(clean(line) for line in command.splitlines())


def _lines(console: Console, g: _Glyphs, items: Sequence[Tuple[int, XSSFinding]]) -> None:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(justify="right")
    for _ in range(3):
        grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold", ratio=1)
    for i, f in items:
        grid.add_row(
            Text(str(i), style="bold"),
            Text(f"{f.severity.value.upper()} {f.cvss['score']:.1f}", style=SEVERITY_STYLE[f.severity]),
            _proof(f, g),
            Text(finding_name(f), style="bold"),
            Text(f"{clean(f.method)} {clean(urlsplit(f.url).path or '/')}", style="cyan"),
        )
    console.print(grid)
    console.print()


def render_findings(
    result: ScanResult,
    console: Console,
    verbose: bool = False,
    show_detail: bool = True,
) -> None:
    if not result.findings:
        return
    g = _Glyphs(console)
    items = list(enumerate(ordered_findings(result.findings), 1))
    if not show_detail:
        _lines(console, g, items)
        return
    cards = items if verbose else items[:_MAX_CARDS]
    for i, f in cards:
        _card(console, g, i, f, verbose)
    if len(items) > len(cards):
        console.print(Text(f"{len(items) - len(cards)} more, shown in full with -v:", style="bold"))
        _lines(console, g, items[len(cards):])


def _headline(result: ScanResult) -> Tuple[str, str]:
    total, confirmed = len(result.findings), len(result.confirmed)
    leads = total - confirmed
    if confirmed:
        text = f"{confirmed} XSS confirmed"
        if leads:
            text += f", {_plural(leads, 'lead')} to check by hand"
        return text, "bold red"
    if leads:
        return f"{_plural(leads, 'possible XSS').replace('XSSs', 'XSS')}, none confirmed", "bold yellow"
    return "No XSS found", "bold green"


def render_result(
    result: ScanResult, console: Console, config: Config, tips: bool = True
) -> None:
    """Everything printed once a scan is over."""
    g = _Glyphs(console)
    console.print()
    if could_not_scan(result):
        _render_failure(result, console, g)
        return

    text, style = _headline(result)
    if not result.findings and not result.inputs_tested:
        text, style = "Nothing to test on this page", "bold yellow"
    if result.interrupted:
        console.print(Text(f"{g.warn} Interrupted. Results so far:", style="bold yellow"))
    console.print(Text(text, style=style))
    facts = [_plural(result.inputs_tested, "input") + " tested", _plural(result.stats.requests, "request"),
             _duration(result.stats.duration)]
    if result.waf:
        facts.append(f"WAF: {clean(result.waf)}")
    console.print(Text(", ".join(facts), style="dim"))
    console.print()

    render_findings(result, console, verbose=config.verbose, show_detail=not config.no_detail)
    _render_blocked(result, console, config.verbose)
    render_cleanup(result, console)
    render_blind(result, console)
    for e in result.errors:
        console.print(Text(f"{g.warn} {clean(e)}", style="yellow"))
    if tips:
        _render_tips(next_steps(result, config), console, g)


def could_not_scan(result: ScanResult) -> bool:
    return bool(result.errors) and not result.targets_tested and not result.findings


def _render_failure(result: ScanResult, console: Console, g: _Glyphs) -> None:
    console.print(Text(f"{g.bad} Could not scan this target", style="bold red"))
    for e in result.errors:
        console.print(Padding(Text(clean(e)), (0, 0, 0, 2)))
    console.print()


def _render_blocked(result: ScanResult, console: Console, verbose: bool) -> None:
    rows = blocked_rows(result)
    if not rows:
        return
    console.print(Text("Tested, nothing ran", style="bold"))
    shown = rows if verbose else rows[:_MAX_BLOCKED]
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True, max_width=24)
    grid.add_column(style="dim")
    grid.add_column(overflow="fold")
    for name, where, reason in shown:
        grid.add_row(Text(f"    {name}"), Text(where), Text(reason))
    console.print(grid)
    if len(rows) > len(shown):
        console.print(Text(f"    {len(rows) - len(shown)} more, shown with -v", style="dim"))
    console.print()


def next_steps(result: ScanResult, config: Config) -> List[str]:
    """At most three suggestions, each a flag that would change this result."""
    tips: List[str] = []
    if config.use_browser and not result.browser_available:
        tips.append(
            "The browser did not start, so nothing could be confirmed. "
            "Run: playwright install chromium"
        )
    elif not config.use_browser and result.findings:
        tips.append("Remove --no-browser to find out which of these really execute.")
    if result.interrupted:
        return tips
    if result.skipped_writes:
        n = len(result.skipped_writes)
        tips.append(
            f"{_plural(n, 'form')} that {'sends' if n == 1 else 'send'} data "
            f"{'was' if n == 1 else 'were'} not tested (read-only scan). Add --write "
            "if you are allowed to create data on this site."
        )
    if result.skipped_scope:
        root = "{0.scheme}://{0.netloc}/".format(urlsplit(result.target_url))
        paths = ", ".join(clean(urlsplit(u).path) for u in result.skipped_scope[:3])
        more = " and others" if len(result.skipped_scope) > 3 else ""
        tips.append(f"Not tested, outside the path you gave: {paths}{more}. Scan {root} to include them.")
    if not config.crawl and not result.confirmed:
        tips.append("Add --crawl to follow the site's links and test the pages behind them.")
    if not result.inputs_tested and not config.guess_params:
        tips.append("Add --guess-params to look for parameters the page does not show.")
    if result.findings and not (config.html_report or config.output):
        tips.append("Add --html report.html to keep a report you can share.")
    return tips[:3]


def _render_tips(tips: Sequence[str], console: Console, g: _Glyphs) -> None:
    if not tips:
        return
    console.print(Text("Next", style="bold"))
    for tip in tips:
        grid = Table.grid()
        grid.add_column(width=4 + len(g.arrow) + 1, no_wrap=True)
        grid.add_column()
        grid.add_row(Text(f"    {g.arrow}", style="cyan"), Text(tip))
        console.print(grid)
    console.print()


def render_overview(results: Sequence[ScanResult], console: Console, config: Config) -> None:
    """One line per target after a multi-target run, worst first."""
    g = _Glyphs(console)
    console.print(Text(g.rule * min(console.width, 40), style="dim"))
    confirmed = sum(len(r.confirmed) for r in results)
    leads = sum(len(r.findings) for r in results) - confirmed
    failed = sum(could_not_scan(r) for r in results)
    head = f"{_plural(len(results), 'target')}: {confirmed} XSS confirmed, {_plural(leads, 'lead')}"
    if failed:
        head += f", {failed} could not be scanned"
    console.print(Text(head, style="bold red" if confirmed else "bold"))
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold")
    order = sorted(results, key=lambda r: (-len(r.confirmed), -len(r.findings), could_not_scan(r)))
    for r in order:
        if could_not_scan(r):
            status = Text(f"  {g.bad} failed", style="red")
        elif r.confirmed:
            status = Text(f"  {g.ok} {len(r.confirmed)} confirmed", style="bold green")
        elif r.findings:
            status = Text(f"  {g.lead} {_plural(len(r.findings), 'lead')}", style="yellow")
        else:
            status = Text("    nothing found", style="dim")
        grid.add_row(status, Text(clean(r.target_url)))
    console.print(grid)
    console.print()
    tips = dict.fromkeys(tip for r in results for tip in next_steps(r, config))
    _render_tips(list(tips)[:3], console, g)


def render_cleanup(result: ScanResult, console: Console) -> None:
    """What the scan wrote, what it removed, and what it could not.

    A writing scan creates records on the target. Saying nothing about them
    leaves someone to discover them by hand, so every one is listed: the ones
    removed, and the ones that are still there with the reason.
    """
    if not result.cleanup:
        return
    summary = cleanup_summary(result.cleanup)
    left = summary["records"] - summary["removed"]
    console.print(Text("Records created on the target", style="bold"))
    for row in result.cleanup:
        removed = bool(row.get("removed"))
        note = row.get("reason") or ""
        if not row.get("cleanable") and not note:
            note = "no identifier in the create response"
        line = Text("    ")
        line.append("removed    " if removed else "still there", style="green" if removed else "bold yellow")
        line.append(f"  {clean(row.get('create_url'))}", style="cyan")
        if note and not removed:
            line.append(f"  {clean(note)}", style="dim")
        console.print(line, soft_wrap=True)
    if left:
        console.print(Text(f"    {left} left on the target: remove by hand.", style="yellow"))
    console.print()


def render_blind(result: ScanResult, console: Console) -> None:
    """Out-of-band beacons this scan delivered - explicitly unconfirmed."""
    if not result.blind_deliveries:
        return
    console.print(Text("Blind payloads delivered (not confirmed)", style="bold"))
    for d in result.blind_deliveries:
        line = Text("    ")
        line.append(clean(d.get("marker")), style="magenta")
        line.append(f"  {clean(d.get('method'))} {clean(d.get('parameter'))}", style="bold")
        line.append(f"  {clean(d.get('url'))}", style="cyan")
        console.print(line, soft_wrap=True)
    console.print(
        Text(
            "    Watch your listener: a hit carrying one of these markers is the proof.",
            style="yellow",
        )
    )
    console.print()


QUICKSTART = """\
IntelliXSS {version} finds XSS and proves it in a real browser.

  intellixss 'https://site.com/page?id=1'          test one page
  intellixss https://site.com --crawl              test the whole site
  intellixss https://site.com --html report.html   save a report
  cat urls.txt | intellixss                        test a list of URLs

Scans are read-only unless you add --write. Only test sites you are allowed to.
All options: intellixss --help"""


def render_quickstart(console: Console) -> None:
    console.print(Text(QUICKSTART.format(version=__version__)))
