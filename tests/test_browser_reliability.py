"""Reliability regressions for browser-based XSS confirmation.

These fixtures reproduce the conditions that made a real, executing XSS look
like "browser unconfirmed": a page that loads many subresources, a server that
answers slowly, and a payload that breaks out of a quoted attribute.

The rules the scanner has to keep:

* a popup that fires while the page is still loading is still evidence;
* counting browser subresource requests must never stall the DevTools
  protocol loop, otherwise the page never finishes loading;
* popup evidence must be correlated with the payload that produced it.
"""

import json
import os
import queue
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from xssentinel_core.scanner import browser
from xssentinel_core.scanner.http_client import configure_request_governor, configure_scope_origins
from xssentinel_core.scanner.models import Reflection
from xssentinel_core.scanner.reflection import (
    expected_popup_calls_for_function,
    popup_source_fragments,
)
from xssentinel_core.scanner.trace_intelligence import validate_browser_confirmation


# The payload the scanner sends as catalog position 7. It closes the quoted
# value attribute, adds an event handler and opens an SVG with an onload
# handler, so it executes as soon as the browser parses the response.
BREAKOUT_PAYLOAD = '"onclick=prompt(8)><svg/onload=prompt(8)>"@x.y'

ASSET_COUNT = 28
HEAD_SCRIPT_COUNT = 12
ASSET_DELAY_S = 0.3
PAGE_DELAY_S = 0.4
LINK_COUNT = 80


class SlowAssetHandler(BaseHTTPRequestHandler):
    """Reflects the payload and serves a slow, asset-heavy page."""

    protocol_version = "HTTP/1.1"

    def _write(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        value = query.get("q", [""])[0]

        if parsed.path.startswith("/asset/"):
            time.sleep(ASSET_DELAY_S)
            self._write(b"/* fixture asset */", "text/css")
            return

        time.sleep(PAGE_DELAY_S)
        # The blocking scripts sit in the head, like a real application
        # shell: the parser must wait for them before the reflected value is
        # ever inserted into the DOM.
        head = "".join(
            f'<link rel="stylesheet" href="/asset/style{index}.css">' for index in range(ASSET_COUNT)
        ) + "".join(
            f'<script src="/asset/app{index}.js"></script>' for index in range(HEAD_SCRIPT_COUNT)
        )
        body = ""
        links = "".join(f'<a href="/other/{index}">link {index}</a>' for index in range(LINK_COUNT))
        document = (
            "<!doctype html><html><head><title>fixture</title>"
            f"{head}</head><body><h1>Search</h1>"
            f'<form action="/search" method="GET"><input type="text" name="q" value="{value}"></form>'
            f"{links}{body}</body></html>"
        )
        self._write(document.encode("utf-8"), "text/html; charset=utf-8")

    def log_message(self, _format, *_args):
        return


class PopupFragmentTests(unittest.TestCase):
    def test_fragment_is_the_exact_call_text(self) -> None:
        fragments = popup_source_fragments(BREAKOUT_PAYLOAD)

        self.assertIn("prompt(8)", fragments)
        self.assertNotIn("prompt(8)><svg/onload=prompt(8)", fragments)

    def test_dynamic_argument_keeps_its_full_call_text(self) -> None:
        fragments = popup_source_fragments("<svg onload=alert(document.domain)>")

        self.assertIn("alert(document.domain)", fragments)

    def test_literal_argument_is_still_matched(self) -> None:
        calls = expected_popup_calls_for_function(BREAKOUT_PAYLOAD, "prompt")

        self.assertIn(("prompt(8)", "8"), calls)


class BrowserCorrelationTests(unittest.TestCase):
    def test_attribute_reflection_context_is_accepted(self) -> None:
        attempt_id = "0123456789abcdef0123456789abcdef"
        evidence = (
            f"attempt-popup:{attempt_id}:prompt:OA;"
            f"attempt-popup-source:{attempt_id}:prompt:event"
        )
        reflections = [
            Reflection(
                context="html-attribute",
                detail="payload reflected inside a quoted attribute",
                severity=70,
                location="input[value]",
                snippet=f'value=""{BREAKOUT_PAYLOAD}"',
            )
        ]

        confirmed = validate_browser_confirmation(
            BREAKOUT_PAYLOAD,
            True,
            evidence,
            attempt_id=attempt_id,
            allow_dom_signal=False,
            reflections=reflections,
        )

        self.assertTrue(confirmed)

    def test_unrelated_context_is_not_promoted_to_execution(self) -> None:
        attempt_id = "0123456789abcdef0123456789abcdef"
        evidence = f"attempt-popup:{attempt_id}:prompt:OA"
        reflections = [
            Reflection(
                context="html-comment",
                detail="payload reflected inside a comment",
                severity=20,
                location="body",
                snippet=BREAKOUT_PAYLOAD,
            )
        ]

        confirmed = validate_browser_confirmation(
            BREAKOUT_PAYLOAD,
            True,
            evidence,
            attempt_id=attempt_id,
            allow_dom_signal=False,
            reflections=reflections,
        )

        self.assertFalse(confirmed)


class BrowserRequestAccountingTests(unittest.TestCase):
    def test_governor_accounting_never_blocks_the_caller(self) -> None:
        browser.REQUEST_GOVERNOR.configure(max_requests=5000, requests_per_second=1)
        try:
            governor = browser.BrowserRequestGovernor(max_requests=100, requests_per_second=1)
            started = time.monotonic()
            for _ in range(5):
                self.assertTrue(governor.acquire())
            elapsed = time.monotonic() - started
            accounted = governor.used
        finally:
            browser.REQUEST_GOVERNOR.configure(max_requests=5000, requests_per_second=5)

        # A blocking governor would sleep at least one second per request here
        # and stall the DevTools protocol loop.
        self.assertLess(elapsed, 0.5)
        self.assertEqual(accounted, 5)


class SlowPageBrowserTests(unittest.TestCase):
    """End-to-end browser validation against a slow, asset-heavy target."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SlowAssetHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"
        configure_scope_origins([cls.origin])
        configure_request_governor(max_requests=5000, requests_per_second=100)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.server.server_close()
        configure_scope_origins([])
        configure_request_governor(max_requests=5000, requests_per_second=5)

    def test_attribute_breakout_is_confirmed_on_a_slow_asset_heavy_page(self) -> None:
        if not browser.local_chromium_binary():
            self.skipTest("Chromium is not available")
        url = f"{self.origin}/search?q={urllib.parse.quote(BREAKOUT_PAYLOAD, safe='')}"
        attempt_id = "0123456789abcdef0123456789abcdef"

        with browser.browser_run_context("browser-run-fixture", attempt_id):
            confirmed, evidence = browser.confirm_with_browser(
                url,
                "XSSentinel-browser-reliability",
                5000,
                BREAKOUT_PAYLOAD,
                "GET",
                None,
                "auto",
                True,
                {},
            )

        self.assertTrue(confirmed, f"popup was not confirmed: {evidence}")
        self.assertIn("dialog:prompt:8", evidence)
        self.assertIn(f"attempt-popup:{attempt_id}:prompt", evidence)
        self.assertTrue(
            validate_browser_confirmation(
                BREAKOUT_PAYLOAD,
                confirmed,
                evidence,
                attempt_id=attempt_id,
                allow_dom_signal=False,
                reflections=[
                    Reflection(
                        context="raw-response",
                        detail="payload reflected in response body",
                        severity=30,
                        location="body",
                        snippet=f'value=""{BREAKOUT_PAYLOAD}"',
                    )
                ],
            ),
            f"evidence is not correlated with the payload: {evidence}",
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
