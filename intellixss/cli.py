"""Command line: arguments, exit codes, reports. Display lives in ``ui.py``.

Output for people goes through ``ui``; ``--json`` and ``--jsonl`` own stdout and
nothing else is written there. Without rich installed a plain renderer is used.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from colorama import Fore, Style, init as colorama_init

from intellixss import __version__
from intellixss.auth import AuthConfig, parse_header_string
from intellixss.config import Config
from intellixss.models import ScanResult, reproduce_command
from intellixss.report.html_report import write_html_report
from intellixss.scanner.orchestrator import Scanner

colorama_init(autoreset=True)

try:
    from intellixss import ui
    from intellixss.ui import make_console as _console
    from intellixss.ui import render_findings  # noqa: F401 - public entry point

    HAS_RICH = True
except ImportError:  # pragma: no cover - rich missing: plain renderer
    HAS_RICH = False


# ----------------------------------------------------------------------
# parser
# ----------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="intellixss",
        usage="intellixss [options] URL [URL ...]",
        description="Finds XSS and proves it in a real browser. Read-only unless you add --write.",
        formatter_class=lambda prog: argparse.RawDescriptionHelpFormatter(
            prog, max_help_position=30
        ),
        epilog=(
            "examples:\n"
            "  intellixss 'https://site.com/page?id=1'\n"
            "  intellixss https://site.com --crawl --html report.html\n"
            "  intellixss https://site.com --cookie 'session=abc'\n"
            "  cat urls.txt | intellixss --jsonl\n\n"
            "exit codes: 0 nothing found, 1 XSS found, 2 the scan could not run\n"
        ),
    )

    what = p.add_argument_group("what to scan")
    what.add_argument("targets", nargs="*", metavar="URL", help="Page or site to scan")
    what.add_argument("-u", "--url", metavar="URL", help="Same as giving the URL directly")
    what.add_argument(
        "-l", "--list", metavar="FILE", help="Read URLs from a file, one per line ('-' for stdin)"
    )
    what.add_argument("--pipe", action="store_true", help="Read URLs from stdin")
    what.add_argument(
        "--crawl",
        action="store_true",
        help="Follow the site's links and test every page, not just this one",
    )
    what.add_argument(
        "--crawl-depth", type=_positive_int, default=2, metavar="N",
        help="How many links deep --crawl goes (default 2)",
    )
    what.add_argument(
        "--guess-params",
        action="store_true",
        help="Also try common parameter names the page does not show",
    )

    how = p.add_argument_group("how to test")
    how.add_argument(
        "--deep",
        action="store_true",
        help="Also test headers, redirects, JSON, GraphQL and uploads",
    )
    how.add_argument(
        "--write",
        dest="writes",
        action="store_true",
        help="Allow requests that create data on the target (forms, stored XSS)",
    )
    how.add_argument(
        "-a", "--aggressive",
        action="store_true",
        help="Do not stop at the first hit, try every payload",
    )
    how.add_argument(
        "--no-browser",
        dest="use_browser",
        action="store_false",
        default=True,
        help="Faster, but nothing is confirmed",
    )
    # The default. Kept so existing command lines still parse.
    how.add_argument(
        "--browser", dest="use_browser", action="store_true", help=argparse.SUPPRESS
    )
    how.add_argument(
        "--blind", dest="blind_url", default="", metavar="URL",
        help="Send payloads that call back to your listener (interactsh, XSS Hunter)",
    )
    how.add_argument(
        "--blind-header", action="store_true", help="With --blind, use request headers too"
    )

    show = p.add_argument_group("results")
    show.add_argument("--html", metavar="FILE", help="Save an HTML report")
    show.add_argument("-o", "--output", metavar="FILE", help="Save a JSON report")
    show.add_argument("--json", action="store_true", help="Print JSON only")
    show.add_argument(
        "--jsonl", action="store_true", help="Print one JSON object per finding, as they come"
    )
    show.add_argument("--no-detail", action="store_true", help="One line per finding")
    show.add_argument("-s", "--silent", action="store_true", help="Print findings only")
    show.add_argument(
        "-v", "--verbose", action="store_true", help="Show evidence and every step of the scan"
    )

    auth = p.add_argument_group("signing in")
    auth.add_argument("--cookie", default="", metavar="'A=B; C=D'", help="Session cookies")
    auth.add_argument("--bearer", default="", metavar="TOKEN", help="Bearer token")
    auth.add_argument("--basic", default="", metavar="USER:PASS", help="HTTP Basic login")
    auth.add_argument(
        "--header", action="append", default=[], metavar="'NAME: VALUE'",
        help="Extra header, repeatable",
    )
    auth.add_argument("--login-url", default="", metavar="URL", help="Login form to submit first")
    auth.add_argument("--username", default="", help="Login form user name")
    auth.add_argument("--password", default="", help="Login form password")
    auth.add_argument(
        "--username-field", default="username", metavar="NAME",
        help="Field holding the user name (default username)",
    )
    auth.add_argument(
        "--password-field", default="password", metavar="NAME",
        help="Field holding the password (default password)",
    )

    net = p.add_argument_group("network and speed")
    net.add_argument(
        "-r", "--rate", type=_positive_float, default=4.0, metavar="N",
        help="Requests per second (default 4)",
    )
    net.add_argument(
        "-w", "--workers", type=_positive_int, default=4, metavar="N",
        help="Inputs tested at once (default 4)",
    )
    net.add_argument(
        "--proxy", default="", metavar="URL",
        help="Send everything through a proxy, e.g. http://127.0.0.1:8080",
    )
    net.add_argument(
        "-k", "--insecure", action="store_true", help="Accept untrusted TLS certificates"
    )
    net.add_argument(
        "--timeout", type=_positive_float, default=12.0, metavar="S",
        help="Seconds to wait for an answer (default 12)",
    )
    net.add_argument(
        "--retries", type=int, default=2, metavar="N", help="Retries after a failure (default 2)"
    )
    net.add_argument(
        "--no-adaptive",
        dest="adaptive",
        action="store_false",
        default=True,
        help="Do not slow down when the site answers 429 or 503",
    )
    net.add_argument(
        "--max-payloads", type=_positive_int, default=25, metavar="N",
        help="Payloads per input and technique (default 25)",
    )
    net.add_argument(
        "--max-confirm", type=int, default=12, metavar="N",
        help="Pages the browser may open per host (default 12)",
    )

    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _positive_int(raw: str) -> int:
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _positive_float(raw: str) -> float:
    value = float(raw)
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError("must be more than 0")
    return value


# ----------------------------------------------------------------------
# rendering
# ----------------------------------------------------------------------


def jsonl_lines(result: ScanResult) -> List[dict]:
    """Compact, line-delimited records for one scanned URL.

    One object per finding, highest severity first, plus one per blind delivery
    - each tagged with ``kind`` so a pipeline can tell a confirmed/reflected
    finding from an unconfirmed out-of-band delivery. Flat and compact on
    purpose: these are meant to be ``grep``/``jq``'d a line at a time, streamed
    as each URL finishes rather than buffered into one document.
    """
    lines: List[dict] = []
    findings = sorted(
        result.findings, key=lambda f: f.severity.rank, reverse=True
    )
    for f in findings:
        lines.append(
            {
                "kind": "finding",
                "target_url": result.target_url,
                "url": f.url,
                "parameter": f.parameter,
                "method": f.method,
                "vulnerability_type": f.vulnerability_type,
                "context": f.context.value,
                "severity": f.severity.value,
                "cvss": f.cvss["score"],
                "verified_by": f.verified_by,
                "verified_label": f.verified_label,
                "browser_confirmed": f.browser_confirmed,
                "confidence": round(f.confidence, 2),
                "marker": f.marker,
                "payload": f.payload,
                "reproduce": reproduce_command(f),
            }
        )
    for d in result.blind_deliveries:
        lines.append(
            {
                "kind": "blind_delivery",
                "target_url": result.target_url,
                "url": d.get("url"),
                "parameter": d.get("parameter"),
                "method": d.get("method"),
                "via": d.get("via"),
                "verified_label": "UNCONFIRMED",
                "marker": d.get("marker"),
                "oob": d.get("oob"),
            }
        )
    return lines


def render_plain(result: ScanResult) -> None:
    """Fallback renderer: clean, greppable, no rich."""
    print(f"\n=== Scan summary: {result.target_url} ===")
    print(
        f"findings={len(result.findings)} confirmed={len(result.confirmed)} "
        f"targets={result.targets_tested} requests={result.stats.requests} "
        f"duration={result.stats.duration:.1f}s"
    )
    for i, f in enumerate(result.findings, 1):
        print(
            f"\n[{i}] {f.severity.value.upper()} cvss={f.cvss['score']:.1f} "
            f"{f.vulnerability_type} ({f.verified_label})"
        )
        print(f"    url:     {f.url}")
        print(f"    param:   {f.parameter} ({f.method})")
        print(f"    context: {f.context.value}")
        print(f"    payload: {f.payload}")
        if f.marker:
            print(f"    marker:  {f.marker}")
        if f.trigger:
            print(f"    trigger: {f.trigger}")
        print(f"    evidence:{f.evidence[:200]}")
        print(f"    repro:   {reproduce_command(f)}")
    if result.blind_deliveries:
        print(
            f"\n--- blind payloads delivered (UNCONFIRMED - watch your OOB "
            f"listener): {len(result.blind_deliveries)} ---"
        )
        for d in result.blind_deliveries:
            point = f"{d.get('method', '')} {d.get('parameter', '')}".strip()
            print(f"  - [{d.get('via')}] {point}  marker={d.get('marker')}  {d.get('oob')}")
    if not result.findings:
        for d in result.diagnoses[:12]:
            print(f"  - [{d.reason.value}] status={d.status} {(d.detail or '')[:140]}")
    for e in result.errors:
        print(f"error: {e}")


# ----------------------------------------------------------------------
# runner
# ----------------------------------------------------------------------


async def _run_one(
    url: str, cfg: Config, quiet: bool, position: Tuple[int, int] = (1, 1)
) -> Tuple[ScanResult, int]:
    scanner = Scanner(cfg)
    # ``quiet`` means the caller owns stdout (``--json``): nothing from the
    # scanner may reach it, or the document stops being valid JSON.
    scanner._mute = quiet
    view = None
    if HAS_RICH and not quiet:
        view = scanner.view = ui.ScanView(_console(), cfg, position)
        view.start(url)
    try:
        result = await scanner.scan(url)
    except asyncio.CancelledError:
        # Ctrl-C. What was found so far took real requests to find: show it.
        result = scanner.result or ScanResult(target_url=url)
        result.interrupted = True
    finally:
        if view:
            view.stop()

    if not quiet and not cfg.silent:
        if view:
            ui.render_result(result, view.console, cfg, tips=position[1] == 1)
        else:
            render_plain(result)
    return result, _exit_code(result)


def _exit_code(result: ScanResult) -> int:
    if result.findings:
        return 1  # findings found - useful exit code for CI
    if result.interrupted:
        return 130
    if result.errors and result.targets_tested == 0:
        return 2  # could not scan
    return 0


def _worst(a: int, b: int) -> int:
    """Combine exit codes: an incomplete run outranks findings, then errors."""
    order = [0, 1, 2, 130]
    return max(a, b, key=order.index)


def write_reports(results: List[ScanResult], cfg: Config) -> List[str]:
    """Write ``-o`` and ``--html`` for every target scanned so far.

    Called after each target, so a long run that is cut short still leaves a
    report. One target gives the same JSON object as before; several give a
    list, the shape ``--json`` prints.
    """
    written: List[str] = []
    if cfg.output:
        path = Path(cfg.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_as_json(results), encoding="utf-8")
        written.append(f"JSON report  {path}")
    if cfg.html_report:
        path = write_html_report(merge_results(results), cfg.html_report, version=__version__)
        written.append(f"HTML report  {path}")
    return written


def _as_json(results: List[ScanResult]) -> str:
    docs = [r.to_dict() for r in results]
    return json.dumps(docs[0] if len(docs) == 1 else docs, indent=2)


def merge_results(results: List[ScanResult]) -> ScanResult:
    """One result standing for a whole run, for a single report."""
    if len(results) == 1:
        return results[0]
    merged = ScanResult(target_url=f"{len(results)} targets")
    for r in results:
        merged.findings += r.findings
        merged.diagnoses += r.diagnoses
        merged.targets_tested += r.targets_tested
        merged.inputs_tested += r.inputs_tested
        merged.skipped_writes += r.skipped_writes
        merged.skipped_scope += r.skipped_scope
        merged.errors += [f"{r.target_url}: {e}" for e in r.errors]
        merged.cleanup += r.cleanup
        merged.blind_deliveries += r.blind_deliveries
        merged.interrupted |= r.interrupted
        merged.stats.requests += r.stats.requests
        merged.stats.payloads_sent += r.stats.payloads_sent
        # Scans run one after the other, so durations add up.
        merged.stats.finished_at += r.stats.duration
    merged.waf = ", ".join(dict.fromkeys(r.waf for r in results if r.waf))
    # ``duration`` is finished - started, and a zero start means "never ran".
    merged.stats.started_at = 1.0
    merged.stats.finished_at += 1.0
    return merged


def _error(msg: str) -> None:
    print(f"{Fore.RED}{msg}{Style.RESET_ALL}", file=sys.stderr)


def normalize_target(raw: str) -> str:
    """The URL the user meant, or ``ValueError`` saying what is wrong with it.

    ``site.com/page`` is what people type. A missing scheme becomes https, or
    http for a local address, where TLS is the exception.
    """
    url = raw.strip()
    if not re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", url):
        host = url.split("/", 1)[0].split("?", 1)[0]
        local = re.match(r"(localhost|\[?::1\]?|\d+\.\d+\.\d+\.\d+)(:\d+)?$", host)
        url = f"{'http' if local else 'https'}://{url}"
    try:
        parts = urlsplit(url)
        host, _port = parts.hostname, parts.port
    except ValueError:
        host, parts = None, None
    if not host or re.search(r"\s", parts.netloc):
        raise ValueError(f"Not a valid URL: {raw}")
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Only http and https can be scanned: {raw}")
    return url


def _parse_url_lines(text: str) -> List[str]:
    """URLs from a newline-separated blob, skipping blanks and ``#`` comments.

    Shared by ``-l <file>`` and the stdin pipe so both accept the same format a
    recon tool emits (one URL per line, comments allowed).
    """
    out: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _dedupe_preserving_order(urls: List[str]) -> List[str]:
    """Drop duplicate URLs while keeping first-seen order.

    A pipeline that feeds ``gau``/``waybackurls`` output routinely repeats the
    same URL hundreds of times; scanning each once is both correct and a large
    time saving, and order is preserved so output stays predictable.
    """
    seen: set = set()
    out: List[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


# Markers of a navigation future orphaned by a cancelled confirmation. The
# confirmer bounds every ``page.goto`` with a wall-clock budget; when the scan
# cancels a probe (the stored pass hitting its time cap, the browser closing at
# shutdown) Playwright's in-flight navigation resolves *afterwards* with one of
# these and no one is left to await it.
_BENIGN_ORPHAN_FUTURE_MARKERS = (
    "err_aborted",
    "has been closed",
    "navigating to",
    "target closed",
    "target page, context or browser has been closed",
)


def _is_benign_orphan_future(message: str, exc: Optional[BaseException]) -> bool:
    """True for asyncio's "Future exception was never retrieved" nav noise.

    Only that exact benign case - a leaked Playwright navigation future from a
    cancelled probe - is matched; every other loop exception is left alone so a
    real failure still surfaces.
    """
    if message != "Future exception was never retrieved":
        return False
    text = f"{message} {exc}".lower()
    return any(m in text for m in _BENIGN_ORPHAN_FUTURE_MARKERS)


def _install_benign_future_handler() -> None:
    """Silence orphaned-navigation-future noise on the running loop.

    asyncio prints "Future exception was never retrieved" with a traceback for
    these leaked futures, which makes a clean run look broken. The default
    handler is preserved for everything else.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # pragma: no cover - no running loop
        return
    default = loop.get_exception_handler()

    def handler(loop, context):
        if _is_benign_orphan_future(
            context.get("message", ""), context.get("exception")
        ):
            return
        if default is not None:
            default(loop, context)
        else:
            loop.default_exception_handler(context)

    loop.set_exception_handler(handler)


async def async_main(argv: Optional[List[str]] = None) -> int:
    _install_benign_future_handler()
    parser = build_parser()
    args = parser.parse_args(argv)

    urls: List[str] = list(args.targets)
    if args.url:
        urls.append(args.url)
    if args.list and args.list != "-":
        path = Path(args.list)
        if not path.is_file():
            _error(f"URL list not found: {args.list}")
            return 2
        urls.extend(_parse_url_lines(path.read_text(encoding="utf-8", errors="replace")))

    # Stdin: either asked for explicitly (``--pipe`` / ``-l -``) or detected
    # because stdin is a pipe and no target was named on the command line. The
    # auto-detect is what lets ``cat urls.txt | intellixss`` work with no flag,
    # the way a recon pipeline expects - but only when nothing else gave a URL,
    # so an interactive run with no args still prints help instead of blocking
    # on a read.
    want_stdin = args.pipe or args.list == "-"
    if not want_stdin and not urls and not sys.stdin.isatty():
        want_stdin = True
    if want_stdin:
        try:
            urls.extend(_parse_url_lines(sys.stdin.read()))
        except Exception:
            pass

    asked = len(urls)
    valid: List[str] = []
    for raw in urls:
        try:
            valid.append(normalize_target(raw))
        except ValueError as exc:
            _error(str(exc))
    urls = _dedupe_preserving_order(valid)
    if not urls:
        if not asked:
            if HAS_RICH:
                ui.render_quickstart(_console(stderr=True))
            else:
                parser.print_help(sys.stderr)
        return 2
    if args.proxy and not re.match(r"https?://[^/\s]+", args.proxy):
        _error("--proxy needs a full URL, for example http://127.0.0.1:8080")
        return 2

    custom_headers = {}
    for h in args.header or []:
        custom_headers.update(parse_header_string(h))

    auth = AuthConfig(
        cookie=args.cookie or "",
        bearer=args.bearer or "",
        basic=args.basic or "",
        headers=custom_headers,
        login_url=args.login_url or "",
        username=args.username or "",
        password=args.password or "",
        username_field=args.username_field,
        password_field=args.password_field,
    )

    cfg = Config(
        rate_limit=args.rate,
        workers=args.workers,
        aggressive=args.aggressive,
        guess_params=args.guess_params,
        verbose=args.verbose,
        # ``--json`` means "machine-readable stdout and nothing else": the
        # scanner's own progress log writes to stdout too, so it has to be
        # silenced here, not only at render time.
        silent=args.silent or args.json or args.jsonl,
        no_detail=args.no_detail,
        timeout=args.timeout,
        max_payloads_per_param=args.max_payloads,
        output=args.output,
        html_report=args.html,
        use_browser=args.use_browser,
        deep=args.deep,
        writes=getattr(args, "writes", False),
        auth=auth,
        retries=args.retries,
        adaptive_throttle=args.adaptive,
        proxy=args.proxy,
        verify_tls=not args.insecure,
        max_confirm_per_host=args.max_confirm,
        blind_url=getattr(args, "blind_url", "") or "",
        blind_header=getattr(args, "blind_header", False),
        crawl=getattr(args, "crawl", False),
        max_crawl_depth=getattr(args, "crawl_depth", 2),
    )

    machine = args.json or args.jsonl
    results: List[ScanResult] = []
    code = 0
    written: List[str] = []
    for i, url in enumerate(urls, 1):
        if machine:
            result, rc = await _run_one(url, cfg, quiet=True)
        else:
            result, rc = await _run_one(url, cfg, quiet=False, position=(i, len(urls)))
        results.append(result)
        code = _worst(code, rc)
        written = write_reports(results, cfg)
        if args.jsonl:
            for line in jsonl_lines(result):
                print(json.dumps(line, separators=(",", ":")), flush=True)
        if result.interrupted:
            code = 130
            break

    if args.json:
        print(_as_json(results))
    if not machine and not cfg.silent:
        if HAS_RICH and len(results) > 1:
            ui.render_overview(results, _console(), cfg)
        for line in written:
            print(line)
    return code


def main(argv: Optional[List[str]] = None) -> None:
    # Keep machine-readable output clean when piped.
    if os.environ.get("NO_COLOR"):
        try:
            from colorama import deinit

            deinit()
        except Exception:
            pass
    try:
        raise SystemExit(asyncio.run(async_main(argv)))
    except KeyboardInterrupt:
        print("Interrupted")
        raise SystemExit(130)


if __name__ == "__main__":
    main()
