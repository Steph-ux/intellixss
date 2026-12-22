# Audit status

The audit that drove this work had four points. This file states where each one
stands, what was measured, and what remains open. It is updated after every
measurement and never claims more than the evidence shows.

## 1. Detection: prove the site can execute what it places

**Done.** A finding is credited only when the browser observed the payload's own
`ixm…` marker come back. Static flows are reported as `static-only`, not as
confirmation.

**Measured** on the 30 PortSwigger labs, at commit `31c3e87`:

| Result | Count |
|--------|-------|
| Confirmed in a browser | 27 |
| Static-only (source→sink proved, execution not replayed) | 2 |
| Clean (false negative) | 1 |

The single false negative is `stored-html`, the easiest stored lab in the set:
the form posts `comment`, `name`, `email` and `website`, and only the targeted
field was sent, so the handler dropped every record. The fix fills the fields
the target's own markup declares (`intellixss/plugins/stored_xss.py`,
`_fill_untargeted_fields`).

**Open.** A re-measurement at the current commit is running; the 30-lab score
above describes the older tree. The two static-only labs are
`dom-jquery-href` and `angular-sandbox`; neither is credited, by design.

## 2. Budget: evidence first, guesses take the remainder

**Done.**

* A navigation costs one slot, charged where it is spent, never at the call
  site.
* A seeded flow - a source the page itself reads, whose sink is already named -
  declares its navigation before confirming
  (`BrowserConfirmer.note_seeded_pending`), so a route guess cannot take the
  slot first.
* A probe's reserve is the larger of the caller's and the flows still queued on
  that host, so one verification family cannot exhaust the browser.

**Proof.** `tests/test_seeded_slot_reserve.py`,
`tests/test_seeded_setup_order.py`.

## 3. Writes: opt-in, and cleaned up

**Done.**

* A read-only scan is the default. The refusal lives in `HttpClient.request`,
  the single point every request passes, so a new plugin cannot bypass it. A
  refused write returns `(0, "", {}, url)` - the shape of a network error - so
  no caller can mistake it for a success.
* A writing scan registers every record it creates *when it creates it*, builds
  the delete URL only from an identifier or `Location` header the target itself
  returned, and removes records in reverse creation order.
* What cannot be removed is reported: JSON `cleanup`, the console table, and the
  HTML report all list each record with its removal state and the reason.
* A read-only scan registers nothing and sends no `DELETE`.

**Proof.** `tests/test_read_only_default.py`, `tests/test_write_cleanup.py`,
`tests/test_cleanup_delete_url.py`, `tests/test_cleanup_wiring.py` (drives a real
local server through the orchestrator), `tests/test_cleanup_report.py`.

## 4. Analysis: a real parser beside the regex rules, not instead of them

**Done.**

* Tree-sitter and its JavaScript grammar are pinned as a verified pair.
* A scope resolver gives every declaration a symbol identity, so a shadowed
  `const hash` is not `location.hash`.
* Taint is propagated by symbol through destructuring, aliases, templates,
  closures, dynamic properties, promises and callbacks.
* Call-site arguments are joined to function parameters, gated on the body
  proving that a parameter reaches a sink, so a minified bundle's one-letter
  name collisions cannot taint anything by accident.
* The tree engine and the regex analyser run in parallel and their answers are
  merged. On any error or missing grammar the tree engine returns `None` and the
  regex answer is returned unchanged.

**Open.** On a real bundle (Juice Shop `main.js`, 1.2 MB) the tree engine still
yields no flow: the only `innerHTML` assignments write a parameter that no call
site supplies with a provable source. This is recorded, not papered over; the
regex analyser's answer is what the scanner uses there today.

**Proof.** `tests/test_js_scope_parity.py`, `tests/test_js_argument_propagation.py`,
`tests/test_js_engine_limits.py`, `tests/test_dom_engine_switch.py`.

## Fixed: false CONFIRMED under a strict CSP

An event-handler payload (`<svg onload=alert('ixm…')>`) is parsed into the DOM,
so its `on…` attribute carries the marker whether or not the handler ran. The
confirmer had a shortcut that read execution from the attribute's *presence* -
but that is the payload's source, not proof it executed. Under
`script-src 'none'` the handler never runs (verified in a real browser), yet
the shortcut reported `CONFIRMED`. Removed: execution is now credited only from
a signal the handler emits - a dialog, the console marker, or an off-origin
request - so a CSP-blocked reflection is reported at reflection confidence, not
confirmed (`tests/test_confirm_csp.py`). This was the worst class of error for
an evidence-based scanner and it is gone.

**And reflection-level too.** Every reflected XSS finding relies on inline
execution (a tag's script, an event handler, a `javascript:` URL). When the
finding's own page is served with a strict CSP that blocks those, the
reflection is not exploitable as it stands, so it is reclassified from a
reported vulnerability to a CSP-blocked lead in `diagnoses` - never silently
dropped. The CSP is read per finding from its own page, so a finding on a page
without CSP is untouched, and a browser-confirmed finding is kept always (if it
ran under the CSP, the policy was bypassed - a real finding). This is precision
a character-survival scanner with no CSP awareness cannot match: against the
same strict-CSP reflection, XSStrike reports `Efficiency: 100` (a false
positive), IntelliXSS reports a blocked lead. See
`intellixss/scanner/orchestrator.py::_reclassify_csp_blocked`,
`tests/test_csp_reclassify.py`.

## Known limits, stated rather than hidden

* The regex analyser matches tainted names by text, so unrelated code that
  mentions a tainted identifier within one sink's window can produce a
  `static-only` flow. It is never credited as confirmed.
* A page that has both a hash flow and a parameter flow into the same sink is
  reported only for the hash (`tests/test_dom_engine_switch.py`).
* A record whose create response names no identifier cannot be removed
  automatically; it is listed in the report for the operator.
* The stored pass is opened for `POST` targets only. A handler that stores on
  `PUT` and has no form on its page - `PUT /rest/products/1/reviews` on the
  Juice Shop - is measured as a reflection, so the sink it feeds is reported as
  a lead. The stored plugin itself writes the method it is given
  (`tests/test_stored_refused_field.py`); the gate is the orchestrator's call
  site.
* **Cross-page stored XSS is detected, and browser-confirmed when the render
  page is reached by the crawl and not already polluted.** A record posted to
  one endpoint and rendered on another (`/comment` → `/posts`) is correlated
  through the site's same-origin links and, with `--crawl`, through every page
  the crawl reached (`tests/test_stored_cross_url.py`,
  `tests/test_crawler.py`). On a site where the render page is not written to by
  an earlier stage, this now confirms in the browser (the unified
  `bench/site_range.py` run: the stored sink is `CONFIRMED` across repeated
  runs). It still falls back to reflection confidence when an earlier stage has
  already written its own records to the render page: the markup probe that
  gates confirmation then reads an accumulated page and its "did my element
  survive" check (`_an_element_survives`) is defeated by the sibling records.
  The finding is never dressed up as confirmed. Making confirmation robust to a
  pre-polluted render page (isolate the probe's own record) is the open part.

## 5. Second audit (subagent-driven) - precision and coverage

A follow-up audit ran three read-only reviewers in parallel (reflected-XSS
engine, DOM/JS taint, discovery/plugins) against purpose-built local ranges.
Each finding below is fixed and carries a regression test; the full suite is
**683 passing**. Measured deltas are from the expanded `bench/range.py` (25
endpoints) scanned by IntelliXSS end-to-end with the browser.

**Precision (false positives removed).**

* **JS string / `<script>` contexts were judged by the raw HTML-tag oracle.**
  An injected `<img onerror=…>` reflected inside a still-open `<script>` string
  is inert, but the oracle saw the surviving `<img` text and reported it. So an
  app that correctly escaped the delimiter (`\/` in `<\/script>`, `\"` before
  `;alert`) was graded vulnerable. These contexts are now judged by a breakout
  oracle that verifies the breakout delimiter survived *raw*, and that the
  delimiter *matches the string's own quote* (a `'` cannot close a `"` string).
  New controls: `trap_js_slash_escaped`, `trap_js_escaped` - both clean now.
  (`intellixss/analysis/reflection.py`,
  `tests/test_js_context_breakout_precision.py`.)
* **Raw-text elements other than textarea/title were mis-classified as JS.**
  `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>` fell through to the JS context,
  so an inert `<svg onload>` sitting as literal text inside `<xmp>` was reported
  executable. They are now first-class raw-text contexts, judged by the same
  close-then-open rule as textarea. Control `trap_xmp` is clean.
  (`context.py`, `models.py`, `reflection.py`,
  `tests/test_rawtext_elements.py`.)
* **DOM taint flowed through sanitizers.** `innerHTML =
  encodeURIComponent(location.hash)` and `DOMPurify.sanitize(location.search)`
  were reported though neither can carry a markup-breaking character. Both
  engines (tree and regex) now stop taint at a sanitizer call.
  (`js_scope.py`, `static_dom.py`, `tests/test_dom_sanitizer_and_destructuring.py`.)
* **The open-redirect plugin's body guard was a no-op** (`payload.split(":")[0]`
  is the literal word `javascript`), firing on any page containing
  `javascript:`. It now requires the *marked* payload in a navigable position
  (Location header or an href/src/action value).
  (`plugins/redirect_xss.py`, `tests/test_redirect_guard_precision.py`.)

**Recall (false negatives closed).**

* **The DOM merge guard discarded tree-only flows.** A source reached by
  object destructuring (`const {search} = location`) named no regex token, so
  `analyze_dom_flows` returned `[]` and dropped the flow the tree engine had
  already found. Fixed. (`static_dom.py`.)
* **New vulnerable raw-text vectors** `</xmp>…`, `</noscript>…` are generated
  and confirmed (`reflect_xmp`, `reflect_noscript_vuln` - both CONFIRMED).
* **DOM sources/sinks widened** to `location.pathname`, `document.cookie`,
  `DOMParser.parseFromString`, `Range.createContextualFragment`,
  `Element.setHTMLUnsafe`. (`js_scope.py`, `static_dom.py`,
  `tests/test_dom_new_sources_sinks.py`.)
* **External bundles are mined for read-side surface.** An SPA's GET endpoint
  (`fetch('/api?term=')`) and client-read parameter
  (`URLSearchParams(...).get('view')`) live only in the fetched bundle; the
  discovery pass now mines it, not just inline HTML.
  (`discovery/targets.py`, `tests/test_discovery_bundle_read_sinks.py`.)

**Open / not yet done.** postMessage/`message`-event sources (static + browser
seeding), GraphQL argument typing beyond `String`, and a larger `--aggressive`
parameter wordlist.

## 6. Request budget and crawl coverage

At a fixed rate limit the only way to go faster is to send fewer requests, so
this pass measured what the scanner sends, from the server's side. Test site: 15
linked pages, 15 parameters (10 escaped, 5 vulnerable), 150 ms latency, 20 req/s.

| | before | after |
|---|---|---|
| Requests received by the server, browser off | 154 | 116 |
| Requests reported by the scanner, browser off | 70 | 116 |
| Discovery time | 4.8 s | 2.7 s |
| Full scan, browser on | 15.2 s | 10.9 s |
| Findings confirmed | 5/5 | 5/5 |

On `bench/range.py` the results are unchanged (12/12 confirmed, no false
positive) and so is the cost (541 and 534 requests): the saving comes from
correctly escaped parameters, which are rare there and common on real sites.

* **Script payloads were sent into plain text.** `1;alert(1)` echoed once
  between two tags cannot execute. Those payloads are no longer sent; anything
  that could decode into markup, and any value echoed more than once, still is.
* **The request count was wrong.** It was tallied by hand per stage and missed
  payload, crawl and stored requests. It is now read from the HTTP client.
* **The crawl fetched one page at a time.** It now fetches `--workers` pages at
  once, under the same rate limit.
* **`--crawl` starts from `robots.txt` and the sitemaps too**, capped at half the
  page budget and restricted to the scan's own scope.
* **`--crawl` followed logout links**, ending an authenticated session mid-scan.
  It no longer does.
* **A 429 did not hold back requests already queued.** They now wait it out.

Correction to section 5: its open list said the throttle serialized requests. It
only spaced out their departure; they already overlapped in flight.
