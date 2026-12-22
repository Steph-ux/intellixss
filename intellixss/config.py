"""Runtime configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional, TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids config <-> auth cycle
    from intellixss.auth import AuthConfig


DEFAULT_UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)

# Rotation pool: index 0 is always the primary UA so a scan keeps a stable
# fingerprint unless the caller explicitly opts into rotation.
DEFAULT_USER_AGENTS = [
    DEFAULT_UA_CHROME,
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]


def _default_auth() -> "AuthConfig":
    """Import AuthConfig lazily (auth imports this module)."""
    from intellixss.auth import AuthConfig

    return AuthConfig()


@dataclass
class Config:
    user_agent: str = DEFAULT_UA_CHROME
    timeout: float = 12.0
    rate_limit: float = 4.0
    max_payloads_per_param: int = 25
    crawl: bool = False  # follow same-origin links and scan each page's inputs
    max_crawl_depth: int = 2
    max_urls: int = 40
    use_browser: bool = True
    browser_timeout_ms: int = 12000
    browser_concurrency: int = 2
    workers: int = 4
    deep: bool = False  # header + redirect + json + graphql + upload
    aggressive: bool = False
    # A scan is read-only unless it is explicitly told otherwise. The stored,
    # upload, JSON and GraphQL plugins post records to the target, and a scan
    # run to look for reflected XSS left reviews and uploads behind. The gate is
    # enforced in the HTTP client, so a plugin that forgets to check cannot
    # bypass it.
    writes: bool = False
    # Probe a short list of conventional parameter names on the seed path.
    # A lab (and more than a few real apps) reflects a parameter it never links
    # to or puts in a form; the only way a tester finds it is by trying the name.
    guess_params: bool = False
    verbose: bool = False
    silent: bool = False
    # Print only the summary box and the findings table, not the per-finding
    # detail panels. The full evidence still goes to the JSON and HTML reports.
    no_detail: bool = False
    # HTTP proxy for every request, browser included (Burp, ZAP, mitmproxy).
    proxy: str = ""
    # Off accepts self-signed and expired certificates, for test environments.
    verify_tls: bool = True
    output: Optional[str] = None
    html_report: Optional[str] = None
    callback_url: str = ""
    # Out-of-band (blind) XSS: an operator-controlled collaborator host
    # (interactsh / OAST, XSS Hunter, Burp Collaborator). When set, beacon
    # payloads are delivered to injection points and recorded as deliveries -
    # never auto-confirmed, since the scanner cannot observe an OOB hit.
    blind_url: str = ""
    blind_header: bool = False  # also inject blind beacons into request headers
    # Resolved lazily to keep intellixss.config <-> intellixss.auth acyclic.
    auth: "AuthConfig" = field(default_factory=_default_auth)

    # --- Capability knobs (v3.3) ---
    user_agents: list = field(default_factory=lambda: list(DEFAULT_USER_AGENTS))
    adaptive_throttle: bool = True  # back off on 429/503, recover on 200s
    retries: int = 2  # transient network retries per request
    encoding_strategies: bool = True  # evolve URL encoding when app decodes once
    callback_verify: bool = False  # use --callback URL as OOB oracle
    max_confirm_per_host: int = 12  # cap Playwright navigations per host
    sample_budget: int = 0  # 0 = unlimited payloads per param (bounded by time)
    scan_timeout: float = 0.0  # 0 = unlimited wall clock for a scan

    default_params: list = field(
        default_factory=lambda: [
            "q", "query", "search", "s", "keyword", "name", "id", "page",
            "url", "redirect", "next", "callback", "return", "msg", "message",
            "text", "input", "data", "value", "term",
        ]
    )
