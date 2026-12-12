"""The bench must load, list and grade without a browser cookie export on disk.

The module read its session export at import time, from a hard-coded Windows
path (``D:\\tmp\\cookie.py``). On any other machine that made the module
unimportable, so ``pytest`` could not even collect ``test_bench_merge`` and
``--list`` — which scans nothing — demanded a session it never sends.

These tests pin the corrected contract: importing and listing are free, a
missing export is one clear line naming the path and the override, and a
present export still yields the same filtered Cookie header as before.
"""

import asyncio
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))


def _fresh_benchmark(monkeypatch, cookie):
    """Import the bench module against a chosen export path, unpolluted by an
    earlier test's import (the merge tests import it too)."""
    monkeypatch.setenv("INTELLIXSS_COOKIE_FILE", str(cookie))
    monkeypatch.delitem(sys.modules, "benchmark", raising=False)
    return importlib.import_module("benchmark")


def test_import_does_not_need_an_export(monkeypatch, tmp_path):
    missing = tmp_path / "no-such-export.json"
    bench = _fresh_benchmark(monkeypatch, missing)
    assert bench.COOKIE_FILE == missing
    assert not missing.exists()


def test_listing_the_roster_needs_no_session(monkeypatch, tmp_path, capsys):
    bench = _fresh_benchmark(monkeypatch, tmp_path / "no-such-export.json")
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "--list"])
    asyncio.run(bench.main())  # must not raise SystemExit
    out = capsys.readouterr().out
    assert bench.LABS[0][0] in out
    assert str(len(bench.LABS) - 1) in out


def test_missing_export_is_reported_against_its_path(monkeypatch, tmp_path):
    missing = tmp_path / "no-such-export.json"
    bench = _fresh_benchmark(monkeypatch, missing)
    with pytest.raises(SystemExit) as exc:
        bench.get(f"{bench.BASE}/web-security/cross-site-scripting")
    message = str(exc.value)
    assert str(missing) in message
    assert "INTELLIXSS_COOKIE_FILE" in message


def test_documented_invocation_runs_as_a_script():
    """CONTRIBUTING documents ``python bench/benchmark.py 0 9`` from the repo
    root. Python resolves imports against the script's directory, so the package
    only loads when the file adds the root itself."""
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bench" / "benchmark.py"), "--list"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "reflected-html" in proc.stdout


def test_present_export_still_yields_the_filtered_cookie_header(monkeypatch, tmp_path):
    export = tmp_path / "cookies.json"
    export.write_text(
        json.dumps(
            [
                {"name": "session", "value": "abc", "domain": ".portswigger.net"},
                {"name": "ph_phc_abc_posthog", "value": "x", "domain": ".portswigger.net"},
                {"name": "csrf", "value": "y", "domain": "example.com"},
            ]
        ),
        encoding="utf-8",
    )
    bench = _fresh_benchmark(monkeypatch, export)
    _opener, header = bench._session()
    assert header == "session=abc"
