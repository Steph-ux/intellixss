"""Async HTTP client with rate limiting, retries, adaptive throttling and auth."""

from __future__ import annotations

import asyncio
import random
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import aiohttp

from intellixss.config import Config
from intellixss import encode as encode_mod

# Statuses worth retrying (transient) - NOT 5xx produced by our payload.
_TRANSIENT = {429, 502, 503, 504}
# Statuses that signal "slow down"
_BACKOFF = {429, 503}
# How much timer lateness (seconds) the pacer may win back on the next request.
_MAX_PACING_CREDIT = 0.02

# Methods that change state on the target. A read-only scan sends none of them.
# PUT and PATCH are included because the API sinks the scanner probes are
# written with them, and DELETE because a cleanup phase must not be the only
# code that knows the list.
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def transport_kwargs(config: Config) -> Dict[str, Any]:
    """aiohttp request options that depend on how the user reaches the target."""
    kwargs: Dict[str, Any] = {}
    if config.proxy:
        kwargs["proxy"] = config.proxy
    if not config.verify_tls:
        kwargs["ssl"] = False
    return kwargs


def describe_error(exc: BaseException, timeout: float) -> str:
    """Why a request got no answer, in words, with the flag that would help."""
    if isinstance(exc, asyncio.TimeoutError):
        return f"No answer within {timeout:g} s. The site may be slow: try --timeout 30."
    if isinstance(exc, aiohttp.ClientProxyConnectionError):
        return "The proxy does not answer. Check --proxy and that it is running."
    if isinstance(exc, aiohttp.ClientHttpProxyError):
        return f"The proxy refused to open the connection (HTTP {exc.status})."
    if isinstance(exc, aiohttp.ClientConnectorCertificateError):
        return "The TLS certificate is not trusted. For a test site, add --insecure."
    if isinstance(exc, aiohttp.ClientSSLError):
        return "The TLS handshake failed. If the site is plain HTTP, use http:// in the URL."
    if isinstance(exc, aiohttp.ClientConnectorError):
        if isinstance(exc.os_error, socket.gaierror):
            return f"The host name {exc.host} was not found. Check the spelling of the URL."
        if isinstance(exc.os_error, ConnectionRefusedError):
            return f"{exc.host}:{exc.port} refused the connection. Is the server running?"
        return f"Could not connect to {exc.host}:{exc.port} ({exc.os_error.strerror or 'no route'})."
    if isinstance(exc, aiohttp.InvalidURL):
        return "The URL is not valid."
    return f"The connection failed ({type(exc).__name__})."


def writes_allowed(config: Config) -> bool:
    """Whether this scan may change state on the target.

    One predicate, used by the client before every request, so the answer
    cannot drift between the plugins that write.
    """
    return bool(getattr(config, "writes", False))


@dataclass
class WrittenRecord:
    """A record a scan created, and the best guess at how to remove it.

    A writing scan leaves data behind. Recording each write as it is made is
    what lets the run clean up after itself instead of leaving the target with
    test comments someone has to delete by hand; ``delete_url`` is empty when
    the response never told the scanner which identifier the record got.
    """

    surface: str
    create_url: str
    method: str
    delete_url: str = ""
    delete_method: str = "DELETE"
    reason: str = ""
    removed: int = 0

    @property
    def cleanable(self) -> bool:
        return bool(self.delete_url)

    def describe(self) -> Dict[str, Any]:
        return {
            "surface": self.surface,
            "create_url": self.create_url,
            "method": self.method,
            "delete_url": self.delete_url,
            "delete_method": self.delete_method,
            "cleanable": self.cleanable,
            "removed": self.removed,
            "reason": self.reason,
        }


class HttpClient:
    def __init__(
        self,
        config: Config,
        session: Optional[aiohttp.ClientSession] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, Any]] = None,
    ):
        self.config = config
        self._session = session
        self._owns_session = session is None
        # Earliest time the next request may leave (monotonic clock).
        self._next_slot = 0.0
        self._lock = asyncio.Lock()
        self.extra_headers = dict(extra_headers or {})
        self.cookies = dict(cookies or {})
        # adaptive throttle state
        self._rate = max(0.1, config.rate_limit)
        self._rate_cap = max(0.1, config.rate_limit)
        self._rate_floor = max(0.2, config.rate_limit / 8.0)
        self._backoff_until = 0.0
        self._ua_index = 0
        # stats
        self.requests = 0
        self.rate_limited = 0
        self.retries = 0
        # Why the most recent failed request got no answer, for the user.
        self.last_error = ""
        # Writes the read-only gate refused. A scan that reports zero findings
        # can be distinguished from a scan that was silently prevented from
        # probing the write paths at all.
        self.writes_refused = 0
        # Records this scan created on the target, in order, so the run can
        # state what it left behind and remove what it is able to remove.
        self.written: List[WrittenRecord] = []

    def note_write(
        self,
        surface: str,
        create_url: str,
        method: str,
        delete_url: str = "",
        delete_method: str = "DELETE",
        reason: str = "",
    ) -> WrittenRecord:
        """Record a write the instant it is made, before its outcome is judged.

        Registering at the call site rather than after the finding is
        confirmed is deliberate: a probe that is stored but never confirmed is
        still a record on the target, and it is the one most likely to be
        forgotten.
        """
        rec = WrittenRecord(
            surface=surface,
            create_url=create_url,
            method=method.upper(),
            delete_url=delete_url,
            delete_method=delete_method,
            reason=reason,
        )
        self.written.append(rec)
        return rec

    async def __aenter__(self) -> "HttpClient":
        if self._session is None:
            timeout = aiohttp.ClientTimeout(total=self.config.timeout, sock_connect=min(10.0, self.config.timeout))
            headers = {"User-Agent": self.config.user_agent, "Accept": "*/*"}
            headers.update(self.extra_headers)
            jar = aiohttp.CookieJar(unsafe=True)
            self._session = aiohttp.ClientSession(
                timeout=timeout,
                headers=headers,
                cookie_jar=jar,
                trust_env=True,
            )
            if self.cookies:
                self._session.cookie_jar.update_cookies(self.cookies)
        return self

    async def __aexit__(self, *args) -> None:
        if self._owns_session and self._session:
            await self._session.close()
            self._session = None

    # ------------------------------------------------------------------
    # auth mutation
    # ------------------------------------------------------------------

    def set_auth_headers(self, headers: Dict[str, str]) -> None:
        self.extra_headers.update(headers)
        if self._session is not None:
            self._session.headers.update(headers)

    def set_cookies(self, cookies: Dict[str, Any]) -> None:
        self.cookies.update(cookies)
        if self._session is not None:
            self._session.cookie_jar.update_cookies(cookies)

    # ------------------------------------------------------------------
    # core request
    # ------------------------------------------------------------------

    async def request(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, str]] = None,
        data: Optional[Any] = None,
        json_body: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        multipart: Optional[aiohttp.FormData] = None,
        allow_redirects: bool = True,
    ) -> Tuple[int, str, Dict[str, str], str]:
        """
        Returns (status, body, headers, final_url).
        On network error returns (0, "", {}, url). Retries transient failures.

        A state-changing method is refused outright unless the scan was asked
        for writes. The gate sits here, in the one place every request passes
        through, because a plugin that forgot to check a flag is exactly how the
        scanner came to post records on scans nobody asked to be destructive.
        The refusal is reported as (0, "", {}, url) - the same shape as a
        network error - so a caller that does not check cannot mistake it for a
        successful write and report a stored finding from it.
        """
        assert self._session is not None
        if method.upper() in _UNSAFE_METHODS and not writes_allowed(self.config):
            self.writes_refused += 1
            return (0, "", {}, url)
        attempts = max(0, int(self.config.retries)) + 1
        transport = transport_kwargs(self.config)
        last = (0, "", {}, url)
        for attempt in range(attempts):
            await self._throttle()
            req_headers = dict(self.extra_headers)
            if headers:
                req_headers.update(headers)
            if self.config.user_agents and attempt > 0:
                # Rotate UA only on retry (keeps the baseline fingerprint stable)
                req_headers.setdefault("User-Agent", self._rotate_ua())
            try:
                kwargs: Dict[str, Any] = {
                    "method": method.upper(),
                    "url": url,
                    "headers": req_headers or None,
                    "allow_redirects": allow_redirects,
                    **transport,
                }
                if method.upper() == "GET" and params is not None:
                    kwargs["params"] = params
                if multipart is not None:
                    kwargs["data"] = multipart
                elif json_body is not None:
                    kwargs["json"] = json_body
                elif data is not None and method.upper() != "GET":
                    kwargs["data"] = data

                self.requests += 1
                async with self._session.request(**kwargs) as resp:
                    body = await resp.text(errors="replace")
                    hdrs = {k: v for k, v in resp.headers.items()}
                    final = str(resp.url)
                    status = resp.status
                    self._observe(status, hdrs)
                    last = (status, body, hdrs, final)
                    if status in _TRANSIENT and attempt + 1 < attempts:
                        self.retries += 1
                        await asyncio.sleep(0.4 * (2**attempt) + random.uniform(0, 0.2))
                        continue
                    return last
            except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
                self.last_error = describe_error(exc, self.config.timeout)
                last = (0, "", {}, url)
            except Exception as exc:  # defensive: never crash a scan
                self.last_error = describe_error(exc, self.config.timeout)
                return 0, "", {}, f"{url}#error={exc}"
            if attempt + 1 < attempts:
                self.retries += 1
                await asyncio.sleep(0.3 * (2**attempt) + random.uniform(0, 0.15))
        return last

    # ------------------------------------------------------------------
    # injection helpers
    # ------------------------------------------------------------------

    async def inject(
        self,
        url: str,
        param: str,
        value: str,
        method: str = "GET",
        base_data: Optional[Dict[str, str]] = None,
        encoding_level: int = 0,
    ) -> Tuple[int, str, Dict[str, str], str]:
        """
        Inject *value* into a query/body parameter or URL fragment.

        *encoding_level* rewrites the raw query string (double-encoding, HTML
        entities) when the server decodes input once before echoing it.
        """
        if param in ("#fragment", "fragment", "#"):
            base = url.split("#")[0]
            st, body, hdrs, fin = await self.request("GET", base)
            return st, body, hdrs, f"{fin}#{value}"
        if method.upper() == "GET":
            if is_hash_route(url):
                injected = set_hash_query_param(url, param, value)
            elif encoding_level > 0:
                injected = encode_mod.set_query_param_encoded(
                    url, param, value, encoding_level
                )
            else:
                injected = _set_query_param(url, param, value)
            return await self.request("GET", injected)
        data = dict(base_data or {})
        data[param] = encode_mod.encode_value(value, encoding_level)
        return await self.request("POST", url, data=data)

    async def inject_json(
        self,
        url: str,
        field: str,
        value: str,
        base: Optional[Dict[str, Any]] = None,
        method: str = "POST",
    ) -> Tuple[int, str, Dict[str, str], str]:
        body = dict(base or {})
        body[field] = value
        return await self.request(method, url, json_body=body)

    async def get_headers(self, url: str) -> Dict[str, str]:
        _, _, hdrs, _ = await self.request("GET", url)
        return hdrs

    # ------------------------------------------------------------------
    # throttling
    # ------------------------------------------------------------------

    def _rotate_ua(self) -> str:
        pool: List[str] = self.config.user_agents or [self.config.user_agent]
        self._ua_index = (self._ua_index + 1) % len(pool)
        return pool[self._ua_index]

    def _observe(self, status: int, headers: Dict[str, str]) -> None:
        """Adaptive rate: slow down on 429/503, recover on healthy responses."""
        if not self.config.adaptive_throttle:
            return
        if status in _BACKOFF:
            self.rate_limited += 1
            retry_after = headers.get("Retry-After") or headers.get("retry-after")
            delay = 2.0
            if retry_after:
                try:
                    delay = min(30.0, float(retry_after))
                except ValueError:
                    delay = 3.0
            self._rate = max(self._rate_floor, self._rate / 2.0)
            self._backoff_until = max(self._backoff_until, time.monotonic() + delay)
            return
        if status and status < 400:
            # Additive increase toward the configured cap
            self._rate = min(self._rate_cap, self._rate + 0.1)

    async def _throttle(self) -> None:
        """Wait for this request's turn. Only the departure is serialized.

        Requests overlap in flight; the lock spaces out when they leave. The
        backoff is re-read after every sleep, so requests already queued when a
        429 lands wait it out too instead of being sent into it.
        """
        async with self._lock:
            while True:
                ready = self._next_slot
                if self.config.adaptive_throttle:
                    ready = max(ready, self._backoff_until)
                now = time.monotonic()
                if now >= ready:
                    break
                await asyncio.sleep(ready - now)
            # Schedule from the slot, not from the wake-up: a timer always fires
            # a little late, and adding that to every interval keeps the scan
            # below the rate it was given. The credit is capped so an idle
            # period never turns into a burst.
            self._next_slot = max(ready, now - _MAX_PACING_CREDIT) + 1.0 / self._rate


def _set_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    q[param] = value
    new_query = urlencode(q, doseq=True)
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment)
    )


def is_hash_route(url: str) -> bool:
    """True when the URL's route lives in the fragment (``#/search``).

    A hash-routed application reads its query string out of the fragment, not
    out of the request: ``http://host/#/search?q=…`` sends only ``/`` to the
    server and the router parses the rest. Writing the value into the real
    query string reaches the server and no component.
    """
    return (urlparse(url).fragment or "").startswith("/")


def set_hash_query_param(url: str, param: str, value: str) -> str:
    """Set *param* inside a hash route's own query string."""
    parsed = urlparse(url)
    route, _, query = (parsed.fragment or "").partition("?")
    pairs = dict(parse_qsl(query, keep_blank_values=True))
    pairs[param] = value
    fragment = f"{route}?{urlencode(pairs, doseq=True)}"
    return urlunparse(parsed._replace(fragment=fragment))
