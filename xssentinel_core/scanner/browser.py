"""Browser-based XSS confirmation helpers."""

# Created by Rafasha Alfiandi Passage | github.com/rafashaalfiandi

from contextlib import suppress
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
import ipaddress
import logging
import queue
import threading
import uuid

from .config import BrowserRuntimeConfig
from .http_client import REQUEST_GOVERNOR, RequestBudgetExceeded, is_url_in_scope
from .settings import *
from .reflection import *

LOGGER = logging.getLogger(__name__)
NO_POPUP_EVIDENCE = "no alert/confirm/prompt popup detected"
PAGE_NOT_READY_EVIDENCE = "browser page did not reach a parsed state before the validation deadline"
_ACTIVE_BROWSER_RUN_ID: ContextVar[str | None] = ContextVar("xssentinel_browser_run_id", default=None)
_ACTIVE_BROWSER_ATTEMPT_ID: ContextVar[str | None] = ContextVar("xssentinel_browser_attempt_id", default=None)


@contextmanager
def browser_run_context(run_id: str, attempt_id: str | None = None):
    """Bind browser request accounting to the caller's XTI browser run ID."""
    token = _ACTIVE_BROWSER_RUN_ID.set(run_id)
    attempt_token = _ACTIVE_BROWSER_ATTEMPT_ID.set(attempt_id)
    try:
        yield
    finally:
        _ACTIVE_BROWSER_ATTEMPT_ID.reset(attempt_token)
        _ACTIVE_BROWSER_RUN_ID.reset(token)


def browser_runtime_config() -> BrowserRuntimeConfig:
    return BrowserRuntimeConfig.from_env()


def browser_timeout_seconds(timeout_ms: int, config: BrowserRuntimeConfig) -> float:
    return max(timeout_ms / 1000, config.launch_timeout_s)


def _now() -> float:
    return time.monotonic()


def _remaining(deadline: float, fallback: float) -> float:
    return max(0.01, min(fallback, deadline - _now()))


def _extend_hits(evidence: list[str], hits: Iterable[object]) -> None:
    evidence.extend(str(hit) for hit in hits if hit)


def _safe_close(label: str, callback) -> None:
    try:
        callback()
    except Exception as exc:  # noqa: BLE001 - cleanup must be best effort.
        LOGGER.debug("browser cleanup failed label=%s error=%s", label, exc)


def is_loopback_url(url: str) -> bool:
    """Allow dedicated DOM execution signals only for local regression fixtures."""
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        return host == "localhost" or bool(ipaddress.ip_address(host).is_loopback)
    except ValueError:
        return False


def _browser_init_script(target_url: str, payload: str = "") -> str:
    attempt_id = _ACTIVE_BROWSER_ATTEMPT_ID.get()
    script = BROWSER_INIT_SCRIPT + BROWSER_NAVIGATION_GUARD_SCRIPT
    if not attempt_id:
        return script
    marker = json.dumps(attempt_id)
    script = script + f"""
(() => {{
    const marker = {marker};
    const sourceFragments = {json.dumps(popup_source_fragments(payload))};
    window.__xssScannerAttemptId = marker;
    window.__xssScannerAttemptHits = [];
    const hits = window.__xssScannerHits = window.__xssScannerHits || [];
    const originalPush = hits.push.bind(hits);
    hits.push = function(value) {{
      const match = /^(alert|confirm|prompt):(.*)$/s.exec(String(value));
      if (match) {{
        try {{
          const encoded = btoa(unescape(encodeURIComponent(match[2]))).replace(/=+$/, '').replace(/\\+/g, '-').replace(/\\//g, '_');
          window.__xssScannerAttemptHits.push(`attempt-popup:${{marker}}:${{match[1]}}:${{encoded}}`);
        }} catch (_) {{}}
      }}
      return originalPush(value);
    }};
        for (const name of ['alert', 'confirm', 'prompt']) {{
            const previous = window[name];
            if (typeof previous !== 'function') continue;
            window[name] = function(...args) {{
                try {{
                    const event = window.event;
                    const eventNodes = event
                        ? (typeof event.composedPath === 'function' ? event.composedPath() : [event.currentTarget, event.target])
                        : [];
                    const eventSources = eventNodes.flatMap((node) =>
                        node && node.attributes
                            ? Array.from(node.attributes).filter((attribute) => /^on/i.test(attribute.name)).map((attribute) => attribute.value)
                            : []
                    );
                    const scriptSource = document.currentScript ? document.currentScript.textContent || '' : '';
                    const matchingFragment = sourceFragments.find((fragment) => {{
                        const functionMatch = /^\\s*(alert|confirm|prompt)\\b/i.exec(fragment);
                        if (!functionMatch || functionMatch[1].toLowerCase() !== name) return false;
                        if (eventSources.some((source) => source.includes(fragment))) return true;
                        return scriptSource.includes(fragment);
                    }});
                    if (matchingFragment) {{
                        const eventBound = eventSources.some((source) => source.includes(matchingFragment));
                        const context = eventBound ? 'event' : 'script';
                        const evidence = `attempt-popup-source:${{marker}}:${{name}}:${{context}}`;
                        window.__xssScannerAttemptHits.push(evidence);
                        if (window.top && window.top !== window) window.top.__xssScannerAttemptHits.push(evidence);
                    }}
                }} catch (_) {{}}
                return previous.apply(this, args);
            }};
        }}
}})();
"""
    if is_loopback_url(target_url):
        script += f"""
(() => {{
    const marker = {marker};
    window.__xssentinelAttemptId = marker;
    window.__xssentinelDomSignals = [];
    try {{
        Object.defineProperty(window, '__xssentinelFixtureSignal', {{
            configurable: false,
            enumerable: false,
            set(value) {{
                if (value === marker) window.__xssentinelDomSignals.push(marker);
            }}
        }});
    }} catch (_) {{}}
}})();
"""
    return script


def _return_browser_evidence(payload: str, hits: Iterable[str], target_url: str = "") -> tuple[bool, str]:
    raw_hits = [str(hit).strip() for hit in hits]
    attempt_id = _ACTIVE_BROWSER_ATTEMPT_ID.get()
    tagged_dialogs = []
    if attempt_id:
        for hit in raw_hits:
            match = re.fullmatch(r"dialog:(alert|confirm|prompt):(.*)", hit, re.DOTALL)
            if match:
                tagged_dialogs.append(attempt_popup_evidence(attempt_id, match.group(1), match.group(2)))
    evidence = normalize_browser_evidence([*raw_hits, *tagged_dialogs])
    if attempt_id:
        confirmed = attempt_popup_evidence_is_valid(payload, evidence, attempt_id)
        if is_loopback_url(target_url):
            confirmed = confirmed or f"dom-signal:{attempt_id}" in evidence
    else:
        # Without an attempt identity the popup can only be matched against the
        # payload itself. Keep the legacy behaviour so standalone browser use
        # still reports real execution instead of silently returning nothing.
        confirmed = popup_evidence_is_valid(payload, evidence)
    return confirmed, "; ".join(evidence) if evidence else NO_POPUP_EVIDENCE


def _browser_origin(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return "", "", None
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, host, port


class BrowserRequestGovernor:
    """Per-validation identity backed by the shared scan-wide governor.

    Counting is non-blocking on purpose. Sleeping inside the CDP event loop
    stalls the browser protocol: paused requests are not continued, the page
    never finishes loading, and every later evaluation times out. Rate
    limiting therefore happens on a dedicated worker thread (see
    `CDPClient._pace_continue`) instead of inside the protocol loop.
    """

    _run_lock = threading.Lock()
    _last_run_started = 0.0

    def __init__(
        self,
        max_requests: int,
        requests_per_second: float,
        run_id: str | None = None,
        subresource_requests_per_second: float | None = None,
    ) -> None:
        self.run_id = run_id or _ACTIVE_BROWSER_RUN_ID.get() or uuid.uuid4().hex
        self.max_requests = max(1, min(int(max_requests), 1000))
        self.requests_per_second = max(0.1, min(float(requests_per_second), 30.0))
        self.subresource_requests_per_second = max(
            1.0,
            min(float(subresource_requests_per_second or browser_runtime_config().subresource_requests_per_second), 100.0),
        )

    def acquire(self) -> bool:
        """Count one browser request without blocking the calling thread."""
        try:
            REQUEST_GOVERNOR.acquire(
                "browser",
                run_id=self.run_id,
                run_limit=self.max_requests,
                channel_rate=None,
                blocking=False,
            )
            return True
        except RequestBudgetExceeded:
            return False

    @property
    def continue_interval_s(self) -> float:
        """Minimum delay between two continued browser subresource requests."""
        return 1.0 / self.subresource_requests_per_second

    @classmethod
    def pace_run(cls) -> None:
        """Space consecutive page loads so the target is not overloaded."""
        interval = 1.0 / browser_runtime_config().http_requests_per_second
        with cls._run_lock:
            now = time.monotonic()
            wait = cls._last_run_started + interval - now
            if wait > 0:
                time.sleep(wait)
                now = time.monotonic()
            cls._last_run_started = now

    @property
    def used(self) -> int:
        return REQUEST_GOVERNOR.browser_run_count(self.run_id)


def browser_request_is_scoped(url: str, initial_url: str) -> bool:
    """Allow browser requests only to the explicit scan origin and configured scope."""
    if url == "about:blank":
        return True
    return is_url_in_scope(url) and _browser_origin(url) == _browser_origin(initial_url)

def run_with_suppressed_stdio(callback):
    stdout_fd = os.dup(1)
    stderr_fd = os.dup(2)
    try:
        with open(os.devnull, "w") as devnull:
            os.dup2(devnull.fileno(), 1)
            os.dup2(devnull.fileno(), 2)
            return callback()
    finally:
        os.dup2(stdout_fd, 1)
        os.dup2(stderr_fd, 2)
        os.close(stdout_fd)
        os.close(stderr_fd)


@lru_cache(maxsize=1)
def playwright_available() -> bool:
    def check() -> bool:
        try:
            from playwright._impl._driver import compute_driver_executable  # type: ignore
            from playwright.sync_api import sync_playwright  # type: ignore

            executable = compute_driver_executable()
            if isinstance(executable, tuple) and len(executable) >= 2 and not Path(executable[1]).exists():
                return False
            with sync_playwright() as p:
                return bool(p.chromium)
        except Exception:
            return False

    return bool(run_with_suppressed_stdio(check))


class CDPClient:
    """Chrome DevTools Protocol client with a dedicated reader thread.

    The reader thread owns the socket. It continuously drains CDP frames so the
    browser is never blocked by a full socket buffer, and it reacts to protocol
    events (JavaScript dialogs, paused requests) as soon as they arrive.

    This matters for accuracy: a JavaScript dialog blocks the renderer until it
    is dismissed, and a paused request blocks the page load until it is
    continued. Handling both on the reader thread keeps every later command
    (Runtime.evaluate in particular) responsive, so popup evidence is never
    lost behind a blocked renderer.
    """

    def __init__(self, websocket_url: str, timeout: float):
        parsed = urllib.parse.urlsplit(websocket_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.next_id = 1
        # A navigation command can itself produce JavaScript dialogs. The
        # navigation caller does not inspect its returned event list, so keep
        # those signals for the later per-attempt evidence collector.
        self.dialog_events: list[dict] = []
        self.allowed_origin: tuple[str, str, int | None] | None = None
        self.request_governor: BrowserRequestGovernor | None = None
        self.load_event_seen = False
        self.dom_content_event_seen = False
        self._events: queue.Queue = queue.Queue()
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._reader_thread: threading.Thread | None = None
        self._fetch_thread: threading.Thread | None = None
        self._fetch_queue: queue.Queue = queue.Queue()
        self._closed = False
        self._last_fetch_continue = 0.0

    def __enter__(self) -> "CDPClient":
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        request = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode("ascii"))
        response = self.sock.recv(4096)
        status_line = response.split(b"\r\n", 1)[0]
        if b" 101 " not in status_line:
            _safe_close("cdp-handshake", self.sock.close)
            self.sock = None
            raise RuntimeError(f"CDP websocket handshake failed: {status_line.decode('latin1', errors='replace')}")
        # The reader thread performs blocking reads. A socket timeout in the
        # middle of a frame would desynchronize the stream and silently drop
        # every later event, so the reader uses blocking reads instead.
        self.sock.settimeout(None)
        self._reader_thread = threading.Thread(target=self._read_loop, name="xss-cdp-reader", daemon=True)
        self._reader_thread.start()
        self._fetch_thread = threading.Thread(target=self._fetch_loop, name="xss-cdp-fetch", daemon=True)
        self._fetch_thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._closed = True
        self._fetch_queue.put(None)
        if self.sock:
            # Closing the socket unblocks the reader thread immediately.
            _safe_close("cdp-socket", self.sock.close)
            self.sock = None

    def send(self, method: str, params: dict | None = None) -> int:
        with self._write_lock:
            message_id = self.next_id
            self.next_id += 1
            payload = json.dumps({"id": message_id, "method": method, "params": params or {}}).encode("utf-8")
            self._send_frame(payload)
        return message_id

    def _send_command(self, method: str, params: dict | None = None) -> None:
        """Send a fire-and-forget command (used by the reader and fetch threads)."""
        with self._write_lock:
            message_id = self.next_id
            self.next_id += 1
            payload = json.dumps({"id": message_id, "method": method, "params": params or {}}).encode("utf-8")
            self._send_frame(payload)

    def recv_until(self, wanted_id: int | None = None, seconds: float = 1.0) -> list[dict]:
        return collect_cdp_events(self, wanted_id, seconds, handle_dialogs=False)

    def call(self, method: str, params: dict | None = None, seconds: float = 2.0) -> list[dict]:
        return self.recv_until(self.send(method, params), seconds)

    def set_timeout(self, seconds: float) -> None:
        """Kept for compatibility; the reader thread owns the socket timeouts."""
        return None

    # -- reader thread -------------------------------------------------
    def _read_loop(self) -> None:
        try:
            while not self._closed:
                raw = self._recv_frame()
                if not raw:
                    break
                try:
                    event = json.loads(raw.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                self._events.put(event)
                self._react_to_event(event)
        except Exception:  # noqa: BLE001 - the browser process may vanish mid-run.
            LOGGER.debug("cdp reader stopped", exc_info=True)
        finally:
            self._events.put(None)

    def _react_to_event(self, event: dict) -> None:
        method = event.get("method")
        if method == "Page.javascriptDialogOpening":
            with self._state_lock:
                self.dialog_events.append(event)
            # Dismiss the dialog right away. A modal dialog blocks the
            # renderer, so leaving it open would make every later evaluation
            # time out and hide the very popup that proves the vulnerability.
            with suppress(Exception):
                self._send_command("Page.handleJavaScriptDialog", {"accept": False})
        elif method == "Page.loadEventFired":
            with self._state_lock:
                self.load_event_seen = True
        elif method == "Page.domContentEventFired":
            with self._state_lock:
                self.dom_content_event_seen = True
        elif method == "Fetch.requestPaused":
            self._fetch_queue.put(event)

    # -- fetch continuation worker -------------------------------------
    def _fetch_loop(self) -> None:
        while True:
            event = self._fetch_queue.get()
            if event is None:
                break
            with suppress(Exception):
                self._handle_paused_request(event)

    def _handle_paused_request(self, event: dict) -> None:
        params = event.get("params", {})
        request_id = params.get("requestId")
        request_url = params.get("request", {}).get("url", "")
        if not request_id:
            return
        allowed = self._request_is_allowed(request_url)
        if allowed:
            self._pace_continue()
            self._send_command("Fetch.continueRequest", {"requestId": request_id})
        else:
            self._send_command("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})

    def _request_is_allowed(self, request_url: str) -> bool:
        if self.allowed_origin is None:
            return True
        if not request_url or request_url == "about:blank":
            return True
        if _browser_origin(request_url) != self.allowed_origin:
            return False
        if not is_url_in_scope(request_url):
            return False
        if self.request_governor is not None and not self.request_governor.acquire():
            return False
        return True

    def _pace_continue(self) -> None:
        """Rate-limit continued subresource requests without stalling the reader."""
        governor = self.request_governor
        if governor is None:
            return
        interval = governor.continue_interval_s
        if interval <= 0:
            return
        with self._state_lock:
            now = time.monotonic()
            wait = self._last_fetch_continue + interval - now
            if wait > 0:
                self._last_fetch_continue = now + wait
            else:
                self._last_fetch_continue = now
        if wait > 0:
            time.sleep(wait)

    # -- socket helpers ------------------------------------------------
    def _send_frame(self, payload: bytes) -> None:
        if not self.sock:
            raise RuntimeError("CDP socket is not active")
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.extend([0x80 | 126, *struct.pack("!H", length)])
        else:
            header.extend([0x80 | 127, *struct.pack("!Q", length)])
        mask = os.urandom(4)
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def _recv_frame(self) -> bytes:
        if not self.sock:
            raise RuntimeError("CDP socket is not active")
        first = self._recv_exact(2)
        if not first:
            return b""
        opcode = first[0] & 0x0F
        length = first[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        if first[1] & 0x80:
            mask = self._recv_exact(4)
            data = self._recv_exact(length)
            data = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
        else:
            data = self._recv_exact(length)
        if opcode == 0x8:
            return b""
        return data

    def _recv_exact(self, length: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < length:
            chunk = self.sock.recv(length - len(chunks)) if self.sock else b""
            if not chunk:
                break
            chunks.extend(chunk)
        return bytes(chunks)



@lru_cache(maxsize=1)
def local_chromium_binary() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        path = shutil.which(name)
        if path:
            return path
    return None

def cdp_dialog_hits(events: list[dict]) -> list[str]:
    hits = []
    for event in events:
        if event.get("method") == "Page.javascriptDialogOpening":
            params = event.get("params", {})
            hits.append(f"dialog:{params.get('type', 'unknown')}:{params.get('message', '')}")
    return hits

def cdp_returned_list(events: list[dict]) -> list[str]:
    for event in events:
        value = event.get("result", {}).get("result", {}).get("value")
        if isinstance(value, list):
            return [str(item) for item in value]
    return []


def cdp_dom_signal_hits(events: list[dict]) -> list[str]:
    values = cdp_returned_list(events)
    return [f"dom-signal:{value}" for value in values if re.fullmatch(r"[0-9a-f]{32}", value)]


def collect_cdp_events(
    cdp: CDPClient,
    wanted_id: int | None = None,
    seconds: float = 1.0,
    handle_dialogs: bool = True,
) -> list[dict]:
    """Return buffered CDP events, waiting up to `seconds` for the wanted id.

    Frames are read by the client's reader thread, so this never blocks the
    protocol and never leaves a half-read frame behind.
    """
    deadline = _now() + seconds
    events: list[dict] = []
    while _now() < deadline:
        try:
            event = cdp._events.get(timeout=min(0.2, _remaining(deadline, 0.2)))
        except queue.Empty:
            continue
        if event is None:
            break
        events.append(event)
        if wanted_id is not None and event.get("id") == wanted_id:
            break
    return events

def cdp_call_collect(cdp: CDPClient, method: str, params: dict | None = None, seconds: float = 2.0) -> list[dict]:
    return collect_cdp_events(cdp, cdp.send(method, params), seconds)

def handle_cdp_dialogs(cdp: CDPClient, events: list[dict]) -> None:
    """Safety net for dialogs that were not handled by the reader thread.

    The reader thread dismisses dialogs as soon as they arrive; this keeps the
    behaviour for any code path that still feeds raw events in directly.
    """
    if any(event.get("method") == "Page.javascriptDialogOpening" for event in events):
        with suppress(Exception):
            # Do not perform a nested blocking recv here. The enclosing CDP
            # command may still be waiting for its own response, and a nested
            # recv can consume that response and lose its correlation.
            cdp.send("Page.handleJavaScriptDialog", {"accept": False})

def post_form_data_url(url: str, data: str) -> str:
    inputs = []
    for name, value in urllib.parse.parse_qsl(data, keep_blank_values=True):
        inputs.append(
            "<input type=\"hidden\" name=\"{}\" value=\"{}\">".format(
                html.escape(name, quote=True),
                html.escape(value, quote=True),
            )
        )
    document = "".join(
        [
            "<!doctype html><meta charset=\"utf-8\">",
            f"<form method=\"POST\" enctype=\"application/x-www-form-urlencoded\" action=\"{html.escape(url, quote=True)}\">",
            *inputs,
            "</form><script>document.forms[0].submit()</script>",
        ]
    )
    return "data:text/html;charset=utf-8," + urllib.parse.quote(document)


def _chromium_command(chromium: str, tmpdir: str, verify_https: bool) -> list[str]:
    cmd = [
        chromium,
        "--headless=new",
        "--disable-gpu",
        "--disable-crash-reporter",
        "--disable-crashpad",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-dev-shm-usage",
        "--remote-debugging-port=0",
        f"--user-data-dir={tmpdir}",
        "about:blank",
    ]
    if not verify_https:
        cmd.insert(-1, "--ignore-certificate-errors")
    return cmd


def _shutdown_process(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        LOGGER.debug("browser process did not exit after terminate; killing pid=%s", process.pid)
    process.kill()
    with suppress(subprocess.TimeoutExpired):
        process.wait(timeout=2)


def _wait_for_devtools_port(tmpdir: str, timeout: float, config: BrowserRuntimeConfig) -> str | None:
    active_port = Path(tmpdir) / "DevToolsActivePort"
    deadline = _now() + timeout
    while _now() < deadline:
        if active_port.exists():
            lines = active_port.read_text(encoding="utf-8", errors="ignore").splitlines()
            if lines and lines[0].strip():
                return lines[0].strip()
        time.sleep(min(config.poll_interval_s, _remaining(deadline, config.poll_interval_s)))
    return None


def _json_get_with_retries(url: str, timeout: float, config: BrowserRuntimeConfig, phase: str) -> object:
    deadline = _now() + timeout
    last_error: Exception | None = None
    attempts = max(1, config.launch_retries + 1)
    for attempt in range(1, attempts + 1):
        try:
            LOGGER.debug("browser cdp http phase=%s attempt=%d url=%s", phase, attempt, url)
            with urllib.request.urlopen(url, timeout=_remaining(deadline, timeout)) as response:
                return json.loads(response.read())
        except Exception as exc:  # noqa: BLE001 - reported as diagnostics.
            last_error = exc
            if attempt >= attempts or _now() >= deadline:
                break
            time.sleep(min(config.poll_interval_s, _remaining(deadline, config.poll_interval_s)))
    raise RuntimeError(f"{phase} failed after {attempts} attempt(s): {last_error}")


def _target_websocket_url(port: str, target_id: str | None, timeout: float, config: BrowserRuntimeConfig) -> str:
    targets = _json_get_with_retries(f"http://127.0.0.1:{port}/json", timeout, config, "target-list")
    if not isinstance(targets, list) or not targets:
        raise RuntimeError("target-list returned no debuggable pages")
    if target_id:
        for item in targets:
            if item.get("id") == target_id and item.get("webSocketDebuggerUrl"):
                return item["webSocketDebuggerUrl"]
    for item in targets:
        if item.get("webSocketDebuggerUrl"):
            return item["webSocketDebuggerUrl"]
    raise RuntimeError("target-list did not include a websocket URL")


def _create_blank_cdp_target(port: str, timeout: float, config: BrowserRuntimeConfig) -> str | None:
    version = _json_get_with_retries(f"http://127.0.0.1:{port}/json/version", timeout, config, "browser-version")
    if not isinstance(version, dict) or not version.get("webSocketDebuggerUrl"):
        raise RuntimeError("browser-version did not include a websocket URL")
    with CDPClient(version["webSocketDebuggerUrl"], timeout) as browser_cdp:
        events = browser_cdp.call("Target.createTarget", {"url": "about:blank"}, timeout)
    return next((e.get("result", {}).get("targetId") for e in events if e.get("result")), None)


def _navigate_cdp(cdp: CDPClient, url: str, timeout: float, method: str, data: str | None, content_type: str | None) -> tuple[bool, str | None]:
    if method.upper() == "POST" and data is not None:
        if content_type != "application/x-www-form-urlencoded":
            return False, "Chromium CDP POST browser validation is only accurate for application/x-www-form-urlencoded"
        cdp.call("Page.navigate", {"url": post_form_data_url(url, data)}, timeout)
    else:
        cdp.call("Page.navigate", {"url": url}, timeout)
    return True, None


def _setup_cdp_page(
    cdp: CDPClient,
    user_agent: str,
    extra_headers: dict[str, str] | None,
    target_url: str | None = None,
    request_governor: BrowserRequestGovernor | None = None,
    payload: str = "",
) -> None:
    cdp.allowed_origin = _browser_origin(target_url) if target_url else None
    cdp.request_governor = request_governor or BrowserRequestGovernor(
        browser_runtime_config().max_http_requests,
        browser_runtime_config().http_requests_per_second,
    )
    cdp.call("Runtime.enable")
    cdp.call("Page.enable")
    cdp.call("Network.enable")
    if cdp.allowed_origin is not None:
        cdp.call("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
    cdp.call("Network.setUserAgentOverride", {"userAgent": user_agent})
    if extra_headers:
        cdp.call("Network.setExtraHTTPHeaders", {"headers": extra_headers})
    cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": _browser_init_script(target_url or "", payload)})


def _collect_cdp_hits(cdp: CDPClient, timeout: float, config: BrowserRuntimeConfig) -> list[str]:
    """Collect popup evidence until the validation deadline is reached.

    The phases share one deadline: waiting for the page, triggering event
    handlers, and reading the in-page evidence buffers. A slow target can
    therefore never consume the whole budget before the popup is observed.
    """
    hits: list[str] = []
    deadline = _now() + timeout

    # Phase 1: observe the page load and any popup that fires while parsing.
    while _now() < deadline and not hits:
        events = collect_cdp_events(cdp, seconds=min(0.5, _remaining(deadline, 0.5)))
        hits.extend(cdp_dialog_hits(events))
        if cdp.load_event_seen or cdp.dom_content_event_seen:
            break

    # Phase 2: trigger inline event handlers that need user interaction.
    if not hits and _now() < deadline:
        trigger_events = cdp_call_collect(
            cdp,
            "Runtime.evaluate",
            {"expression": BROWSER_TRIGGER_SCRIPT, "returnByValue": True},
            min(config.trigger_window_s, _remaining(deadline, config.trigger_window_s)),
        )
        hits.extend(cdp_dialog_hits(trigger_events))
        hits.extend(cdp_returned_list(trigger_events))

    # Phase 3: read the in-page evidence buffers written by the init script.
    for expression, decoder in (
        ("window.__xssScannerAttemptHits || []", cdp_returned_list),
        ("window.__xssScannerHits || []", cdp_returned_list),
        ("window.__xssentinelDomSignals || []", cdp_dom_signal_hits),
    ):
        if _now() >= deadline:
            break
        events = cdp_call_collect(
            cdp,
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True},
            min(1.5, _remaining(deadline, 1.5)),
        )
        hits.extend(decoder(events))

    # Phase 4: keep listening for late popups (deferred handlers, timers).
    for _ in range(max(0, config.followup_rounds)):
        if _now() >= deadline:
            break
        if config.followup_delay_s:
            time.sleep(min(config.followup_delay_s, _remaining(deadline, config.followup_delay_s)))
        events = cdp_call_collect(
            cdp,
            "Runtime.evaluate",
            {"expression": "window.__xssScannerAttemptHits || []", "returnByValue": True},
            min(1.5, _remaining(deadline, 1.5)),
        )
        hits.extend(cdp_returned_list(events))
        hits.extend(cdp_dialog_hits(events))

    # Dialogs observed at any point of the run, including while navigating.
    hits.extend(cdp_dialog_hits(getattr(cdp, "dialog_events", [])))

    # Keep the remaining budget open for popups that only appear late.
    while _now() < deadline and not hits:
        idle_events = collect_cdp_events(cdp, seconds=_remaining(deadline, 0.5))
        hits.extend(cdp_dialog_hits(idle_events))
        if not idle_events:
            time.sleep(min(0.05, _remaining(deadline, 0.05)))
    hits.extend(cdp_dialog_hits(getattr(cdp, "dialog_events", [])))
    return hits


def _confirm_with_local_chromium_once(
    chromium: str,
    url: str,
    user_agent: str,
    timeout: float,
    payload: str,
    method: str,
    data: str | None,
    content_type: str | None,
    verify_https: bool,
    extra_headers: dict[str, str] | None,
    config: BrowserRuntimeConfig,
    request_governor: BrowserRequestGovernor | None = None,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="xss-cdp-", ignore_cleanup_errors=True) as tmpdir:
        process = subprocess.Popen(_chromium_command(chromium, tmpdir, verify_https), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            LOGGER.debug("browser cdp launch pid=%s", process.pid)
            port = _wait_for_devtools_port(tmpdir, timeout, config)
            if not port:
                return False, "Chromium CDP was not ready before timeout"
            target_id = _create_blank_cdp_target(port, timeout, config)
            page_ws = _target_websocket_url(port, target_id, timeout, config)
            with CDPClient(page_ws, timeout) as cdp:
                _setup_cdp_page(cdp, user_agent, extra_headers, url, request_governor, payload)
                navigated, reason = _navigate_cdp(cdp, url, timeout, method, data, content_type)
                if not navigated:
                    return False, reason or NO_POPUP_EVIDENCE
                hits = _collect_cdp_hits(cdp, timeout, config)
                confirmed, evidence = _return_browser_evidence(payload, hits, url)
                if not confirmed and not cdp.load_event_seen and not cdp.dom_content_event_seen:
                    # The document never reached a parsed state. Reporting this
                    # as a clean negative would hide an inconclusive check.
                    return False, f"{evidence} | {PAGE_NOT_READY_EVIDENCE}"
                return confirmed, evidence
        finally:
            _shutdown_process(process)


def _retryable_cdp_evidence(evidence: str) -> bool:
    return evidence.startswith("Chromium CDP error:") or evidence == "Chromium CDP was not ready before timeout"

def confirm_with_local_chromium(
    url: str,
    user_agent: str,
    timeout_ms: int,
    payload: str,
    method: str = "GET",
    data: str | None = None,
    content_type: str | None = None,
    verify_https: bool = True,
    extra_headers: dict[str, str] | None = None,
    request_governor: BrowserRequestGovernor | None = None,
) -> tuple[bool, str]:
    config = browser_runtime_config()
    chromium = local_chromium_binary()
    if not chromium:
        return False, "local Chromium/Chrome binary was not found"
    timeout = browser_timeout_seconds(timeout_ms, config)
    last_evidence = ""
    for attempt in range(config.launch_retries + 1):
        try:
            confirmed, evidence = _confirm_with_local_chromium_once(
                chromium,
                url,
                user_agent,
                timeout,
                payload,
                method,
                data,
                content_type,
                verify_https,
                extra_headers,
                config,
                request_governor,
            )
            if confirmed or not _retryable_cdp_evidence(evidence) or attempt >= config.launch_retries:
                return confirmed, evidence
            last_evidence = evidence
            LOGGER.debug("browser cdp retry attempt=%d evidence=%s", attempt + 1, evidence)
        except Exception as exc:  # noqa: BLE001 - evidence for operator.
            evidence = f"Chromium CDP error: {exc}"
            if attempt >= config.launch_retries:
                return False, evidence
            last_evidence = evidence
            LOGGER.debug("browser cdp retry attempt=%d error=%s", attempt + 1, exc)
    return False, last_evidence or "Chromium CDP error: validation failed"


def _record_playwright_dialog(evidence: list[str], dialog) -> None:
    evidence.append(f"dialog:{dialog.type}:{dialog.message}")
    with suppress(Exception):
        dialog.dismiss()


def _submit_playwright_post(page, url: str, data: str, content_type: str | None, timeout_ms: int) -> None:
    page.goto("about:blank", wait_until="domcontentloaded", timeout=timeout_ms)
    page.set_content("<html><body></body></html>")
    page.evaluate(
        """
        ({url, data, contentType}) => {
          if (contentType === 'application/x-www-form-urlencoded') {
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = url;
            form.enctype = contentType;
            form.style.display = 'none';
            for (const [name, value] of new URLSearchParams(data)) {
              const input = document.createElement('input');
              input.type = 'hidden';
              input.name = name;
              input.value = value;
              form.appendChild(input);
            }
            document.body.appendChild(form);
            form.submit();
            return;
          }
          fetch(url, {method: 'POST', headers: {'Content-Type': contentType}, body: data})
            .then((response) => response.text())
            .then((text) => { document.open(); document.write(text); document.close(); })
            .catch(() => {});
        }
        """,
        {"url": url, "data": data, "contentType": content_type or "application/x-www-form-urlencoded"},
    )


def _navigate_playwright(page, url: str, timeout_ms: int, method: str, data: str | None, content_type: str | None) -> None:
    if method.upper() == "POST" and data is not None:
        _submit_playwright_post(page, url, data, content_type, timeout_ms)
    else:
        page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)


def _collect_playwright_frame_hits(page, evidence: list[str]) -> None:
    for frame in page.frames:
        with suppress(Exception):
            hits = frame.evaluate(BROWSER_TRIGGER_SCRIPT)
            if hits:
                _extend_hits(evidence, hits)
        with suppress(Exception):
            signals = frame.evaluate("window.__xssentinelDomSignals || []")
            if isinstance(signals, list):
                evidence.extend(f"dom-signal:{value}" for value in signals)
        with suppress(Exception):
            attempt_hits = frame.evaluate("window.__xssScannerAttemptHits || []")
            if isinstance(attempt_hits, list):
                _extend_hits(evidence, attempt_hits)


def _collect_playwright_window_hits(page, evidence: list[str]) -> None:
    with suppress(Exception):
        hits = page.evaluate("window.__xssScannerHits || []")
        if hits:
            _extend_hits(evidence, hits)
    with suppress(Exception):
        signals = page.evaluate("window.__xssentinelDomSignals || []")
        if isinstance(signals, list):
            evidence.extend(f"dom-signal:{value}" for value in signals)
    with suppress(Exception):
        attempt_hits = page.evaluate("window.__xssScannerAttemptHits || []")
        if isinstance(attempt_hits, list):
            _extend_hits(evidence, attempt_hits)


def _run_playwright_interactions(page, evidence: list[str], config: BrowserRuntimeConfig) -> None:
    page.wait_for_timeout(config.playwright_initial_wait_ms)
    for iteration in range(config.playwright_interaction_rounds):
        with suppress(Exception):
            _collect_playwright_frame_hits(page, evidence)
            coordinate = 20 + iteration * 10
            page.mouse.move(coordinate, coordinate)
            page.mouse.click(coordinate, coordinate)
            for key in ["Tab", "Enter", "Space"]:
                page.keyboard.press(key)
            page.wait_for_timeout(config.playwright_interaction_wait_ms)
        _collect_playwright_window_hits(page, evidence)
    _collect_playwright_window_hits(page, evidence)


def _confirm_with_playwright(
    sync_playwright,
    url: str,
    user_agent: str,
    timeout_ms: int,
    payload: str,
    method: str,
    data: str | None,
    content_type: str | None,
    verify_https: bool,
    extra_headers: dict[str, str] | None,
    config: BrowserRuntimeConfig,
    request_governor: BrowserRequestGovernor | None = None,
) -> tuple[bool, str]:
    evidence: list[str] = []
    request_governor = request_governor or BrowserRequestGovernor(config.max_http_requests, config.http_requests_per_second)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(user_agent=user_agent, ignore_https_errors=not verify_https, extra_http_headers=extra_headers or None)
            try:
                page = context.new_page()
                page.on("dialog", lambda dialog: _record_playwright_dialog(evidence, dialog))
                page.add_init_script(_browser_init_script(url, payload))
                def scoped_route(route) -> None:
                    route_scheme = urllib.parse.urlsplit(route.request.url).scheme.lower()
                    if route.request.url == "about:blank":
                        route.continue_()
                    elif (
                        route_scheme in {"http", "https"}
                        and browser_request_is_scoped(route.request.url, url)
                        and request_governor.acquire()
                    ):
                        route.continue_()
                    else:
                        route.abort("blockedbyclient")

                page.route("**/*", scoped_route)
                _navigate_playwright(page, url, timeout_ms, method, data, content_type)
                _run_playwright_interactions(page, evidence, config)
            finally:
                _safe_close("playwright-context", context.close)
        finally:
            _safe_close("playwright-browser", browser.close)
    return _return_browser_evidence(payload, evidence, url)

def confirm_with_browser(
    url: str,
    user_agent: str,
    timeout_ms: int,
    payload: str,
    method: str = "GET",
    data: str | None = None,
    content_type: str | None = None,
    verify_https: bool = True,
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool, str]:
    if not is_url_in_scope(url):
        return False, "browser navigation blocked by configured scope policy"
    config = browser_runtime_config()
    # The browser validator owns its own budget: launching Chromium, loading a
    # slow page, and waiting for a deferred popup all need more time than a
    # single HTTP request.
    browser_floor_s = (
        config.launch_timeout_s + config.load_window_s
        + config.trigger_window_s + config.followup_rounds * config.followup_delay_s
    )
    timeout_ms = int(max(timeout_ms / 1000, browser_floor_s) * 1000)
    request_governor = BrowserRequestGovernor(
        config.max_http_requests,
        config.http_requests_per_second,
        subresource_requests_per_second=config.subresource_requests_per_second,
    )
    # Space consecutive page loads so one validation does not follow another
    # immediately.
    BrowserRequestGovernor.pace_run()
    confirmed, evidence = confirm_with_local_chromium(
        url,
        user_agent,
        timeout_ms,
        payload,
        method,
        data,
        content_type,
        verify_https,
        extra_headers,
        request_governor,
    )
    if confirmed or evidence == NO_POPUP_EVIDENCE or re.search(r"\b(alert|confirm|prompt|dialog):", evidence):
        return confirmed, evidence

    if not playwright_available():
        return False, evidence + " | Playwright is not available"

    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception as exc:
        LOGGER.debug("playwright import failed error=%s", exc)
        return False, evidence + " | Playwright is not available"

    try:
        return _confirm_with_playwright(
            sync_playwright,
            url,
            user_agent,
            timeout_ms,
            payload,
            method,
            data,
            content_type,
            verify_https,
            extra_headers,
            config,
            request_governor,
        )
    except Exception as exc:  # noqa: BLE001 - evidence for operator.
        return False, f"Chromium error: {exc}"
