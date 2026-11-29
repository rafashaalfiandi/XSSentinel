# XSS evidence regression record

## Original report limitation

The supplied workspace and archive contain no v1.1.0 source checkout, original scan log, or original test input. The terminal label `#0007` is generated from a shared result counter in completion order; it is not a catalog ordinal. The reported `selected=90` count therefore cannot identify the seventh test input, nor can the public-target issue be reproduced from available artifacts. No public host was contacted.

## Local equivalent: default catalog entry 7

- Catalog: `xssentinel_core/manifest/payloads/xss-payloads.txt`, non-comment payload entry 7 (also the forced smart-order position 7).
- Sanitized fingerprint: `sha256(payload UTF-8)[:20] = 79e68ac94012d5c7b579` (46 UTF-8 bytes); computed and asserted by `test_catalog_payload_seven_executes_in_controlled_attribute_fixture` without logging the raw payload.
- Method and parameter: GET, query parameter `q` (`query:q`).
- Transport: URL query-value encoding via `build_request_target`; one form/query decode restores the exact catalog value. The test asserts equality before making its loopback-only request.
- Local fixture: `/attribute` reflects `q` in a quoted `data-value` attribute.
- Expected signal: a browser dialog caused by the catalog payload's event handler, tagged with the current attempt ID and matched exactly against the payload's prompt function/token in a fresh browser run.
- Expected final result: `CONFIRMED` / `CONFIRMED_XSS`, with browser-confirmed evidence attached to that attempt ID.
- Actual local result: Chromium executed the controlled case; the regression passed with `CONFIRMED` / `CONFIRMED_XSS`. The test verifies its browser evidence item and `attempt_id:eNN` evidence ID are both linked to that finding's attempt. Attempt and evidence IDs are generated per run and are intentionally not hard-coded into this record.
- Nearby controls: escaped reflection and a reflected but non-executing payload must not confirm; a separate `/dom` fixture uses a non-popup attempt-specific signal.

The fixture is explicitly an equivalent local regression, not a claim that the unavailable original test input is known.

## Browser-confirmation reliability defect (v1.1.1)

A controlled target that closes a quoted attribute and opens an `<svg onload=...>`
element executed `prompt(8)` in Chromium, but v1.1.1 reported
`browser unconfirmed` for the very same payload. Three independent defects
produced the false negative; each one is now covered by a test in
`tests/test_browser_reliability.py`.

### 1. Request accounting blocked the DevTools protocol

`BrowserRequestGovernor.acquire()` slept inside the CDP event loop while
`Fetch.requestPaused` events were handled. Every paused subresource cost
~200 ms of protocol time, so the page never reached a parsed state, the
popup never fired, and every later `Runtime.evaluate` timed out.

* Fix: counting is non-blocking (`RequestGovernor.acquire(..., blocking=False)`).
  Subresource continuations are paced on a dedicated worker thread
  (`CDPClient._fetch_loop`) and page loads are spaced by
  `BrowserRequestGovernor.pace_run()`.
* Test: `test_governor_accounting_never_blocks_the_caller` (the unfixed code
  needed 4 s for five accounted requests).

### 2. The trigger script navigated the page away

The trigger script clicked every element, which submitted forms and followed
links. The document was replaced before the injected element could fire, so
the popup evidence was lost even when the payload was valid.

* Fix: `BROWSER_NAVIGATION_GUARD_SCRIPT` cancels the default action of
  synthetic clicks and submissions. Inline handlers still run, the document
  stays alive.

### 3. Popup call sites were matched with a greedy fragment

`popup_source_fragments()` returned `prompt(8)><svg/onload=prompt(8)` instead
of `prompt(8)`, so the runtime source proof never matched the event-handler
attribute and the correlation fell through to an unusable narrow fallback.
Popups reflected in a plain `html-attribute` context were rejected as well.

* Fix: balanced call extraction (`_extract_balanced_call`) and the
  `EXECUTABLE_REFLECTION_CONTEXTS` correlation set.
* Tests: `test_fragment_is_the_exact_call_text`,
  `test_attribute_reflection_context_is_accepted`.

### 4. A dialog blocked the renderer

A JavaScript dialog blocks the renderer until it is dismissed. v1.1.1 only
dismissed dialogs while an explicit collect call was running, so a dialog
raised during navigation left the renderer blocked and every later evaluation
timed out.

* Fix: the CDP client owns a reader thread that reacts to
  `Page.javascriptDialogOpening` immediately, records it, and dismisses it.

### 5. Slow targets were reported as clean negatives

A page that did not reach a parsed state was reported as
`no alert/confirm/prompt popup detected`, which is indistinguishable from a
completed negative check.

* Fix: the evidence now states `browser page did not reach a parsed state
  before the validation deadline`, which the decision layer classifies as
  `INCONCLUSIVE`. The browser window is additionally sized from the measured
  response time (`browser_validation_timeout_ms`), so a slow target still
  gets enough time to execute its payload.

## Controlled equivalent for the real-world case

`tests/test_browser_reliability.py::SlowPageBrowserTests` serves a page that
reflects the attribute-breakout payload, blocks the parser with head
scripts, answers slowly, and exposes many links. The payload executes and
the run is confirmed; the unfixed v1.1.1 code reports
`no alert/confirm/prompt popup detected` for the same fixture.
