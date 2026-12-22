"""Level-2 embedded browser CDP bridge for Active Space (Python 3.12 stdlib-only).

Supports:
- Auto-discovered local Chromium/Chrome/Edge running isolated per node profile
  (`$EVI_HOME/browser-profile`, `0700`, excluded from `bwrap` and `sensitive_path()`).
- Optional external loopback CDP endpoint (`--browser-cdp http://127.0.0.1:<port>`, e.g.
  Windows Chrome/Edge in WSL2 for corporate SSO/certificates).
- Real-time screencast frames (`Page.startScreencast`) + full mouse/keyboard/`Input.insertText`
  (Cyrillic/IME) forwarding over authenticated WebSocket.
- Explicit operator-triggered `snapshot` (`text` or `screenshot`) routed through `SecretScrubber`
  and stored as `<untrusted_external_data>` attachments for controlled co-browsing with EVI.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from evi.config import KernelConfig, validate_loopback_endpoint
from evi.sandbox import SandboxViolationError, SecretScrubber
from evi_adapters.ws_stdlib import (
    OP_TEXT,
    WebSocketConn,
    WSClosedError,
    WSProtocolError,
    connect_loopback_websocket,
)

MAX_BROWSER_TABS = 6
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_FORBIDDEN_PREFIXES = ("file:", "chrome:", "edge:", "devtools:", "javascript:", "data:", "view-source:", "blob:")
_CHROMIUM_CANDIDATES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "microsoft-edge",
    "msedge",
)


def validate_browser_url(raw: str) -> str:
    """Validate and normalize a navigation URL; strictly allow http(s) and about:blank only."""
    cleaned = raw.strip()
    if not cleaned or cleaned == "about:blank":
        return "about:blank"
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("URL contains forbidden control characters")
    low = cleaned.lower()
    if any(low.startswith(prefix) for prefix in _FORBIDDEN_PREFIXES):
        raise SandboxViolationError(f"Blocked browser URL scheme: {cleaned.split(':', 1)[0]}")
    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES or not parsed.netloc:
        raise SandboxViolationError("Only http://, https://, and about:blank URLs are allowed")
    return cleaned


def find_chromium_binary(override: str = "") -> str | None:
    """Locate an executable Chromium/Chrome/Edge binary on this machine."""
    if override.strip():
        cand = Path(override.strip()).expanduser()
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
        found = shutil.which(override.strip())
        if found:
            return found
        return None
    for name in _CHROMIUM_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    pw_cache = Path.home() / ".cache" / "ms-playwright"
    if pw_cache.is_dir():
        for pattern in ("chromium-*/chrome-linux64/chrome", "chromium-*/chrome-linux/chrome"):
            for cand in sorted(pw_cache.glob(pattern), reverse=True):
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
    return None


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _cdp_http_json(host: str, port: int, method: str, path: str, *, timeout: float = 3.0) -> Any:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status >= 400:
            raise RuntimeError(f"CDP HTTP {resp.status} on {method} {path}")
        if not body:
            return None
        return json.loads(body.decode("utf-8"))
    finally:
        conn.close()


@dataclass
class _PendingCDP:
    event: threading.Event = field(default_factory=threading.Event)
    result: dict[str, Any] | None = None
    error: str = ""


class _CDPTab:
    """Single Chromium CDP page target backed by a loopback WebSocket."""

    def __init__(
        self,
        tab_id: str,
        target_id: str,
        cdp_ws: WebSocketConn,
        *,
        host: str,
        port: int,
        session_gen: int,
        initial_url: str,
        width: int,
        height: int,
        dpr: float,
    ) -> None:
        self.tab_id = tab_id
        self.target_id = target_id
        self.cdp_ws = cdp_ws
        self.host = host
        self.port = port
        self.session_gen = session_gen
        self.url = initial_url
        self.title = "New Tab"
        self.width = max(320, min(int(width), 2560))
        self.height = max(240, min(int(height), 1600))
        self.dpr = max(1.0, min(float(dpr), 2.0))
        self._lock = threading.Lock()
        self._cmd_seq = 0
        self._pending: dict[int, _PendingCDP] = {}
        self._ui_ws: WebSocketConn | None = None
        self.closed = False
        self._reader = threading.Thread(target=self._cdp_loop, name=f"cdp-{tab_id}", daemon=True)
        self._reader.start()

    def _cdp_loop(self) -> None:
        while not self.closed and not self.cdp_ws.closed:
            try:
                opcode, payload = self.cdp_ws.recv_message(timeout=1.0)
            except TimeoutError:
                continue
            except (WSClosedError, WSProtocolError, OSError):
                break
            if opcode != OP_TEXT:
                continue
            try:
                msg = json.loads(payload.decode("utf-8"))
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if "id" in msg and isinstance(msg["id"], int):
                with self._lock:
                    waiter = self._pending.pop(msg["id"], None)
                if waiter is not None:
                    if "error" in msg and isinstance(msg["error"], dict):
                        waiter.error = str(msg["error"].get("message") or "CDP error")
                    else:
                        res = msg.get("result")
                        waiter.result = res if isinstance(res, dict) else {}
                    waiter.event.set()
                continue
            method = str(msg.get("method") or "")
            params = msg.get("params")
            if not isinstance(params, dict):
                continue
            if method == "Page.screencastFrame":
                self._on_screencast_frame(params)
            elif method in {"Page.frameNavigated", "Page.navigatedWithinDocument"}:
                frame = params.get("frame")
                if isinstance(frame, dict) and not frame.get("parentId"):
                    new_url = str(frame.get("url") or "")
                    if new_url:
                        self.url = new_url
                        self._notify_ui_nav()
                elif isinstance(params.get("url"), str) and params["url"]:
                    self.url = str(params["url"])
                    self._notify_ui_nav()

    def _on_screencast_frame(self, params: dict[str, Any]) -> None:
        sid = params.get("sessionId")
        if isinstance(sid, int):
            try:
                self.send_async("Page.screencastFrameAck", {"sessionId": sid})
            except OSError:
                return
        raw_b64 = params.get("data")
        if not isinstance(raw_b64, str) or not raw_b64:
            return
        try:
            frame_bytes = base64.b64decode(raw_b64)
        except ValueError:
            return
        with self._lock:
            ui_ws = self._ui_ws
        if ui_ws is not None and not ui_ws.closed:
            with contextlib.suppress(OSError):
                ui_ws.send_bytes(frame_bytes)

    def _notify_ui_nav(self) -> None:
        with self._lock:
            ui_ws = self._ui_ws
        if ui_ws is not None and not ui_ws.closed:
            with contextlib.suppress(OSError):
                ui_ws.send_text(json.dumps({"type": "nav", "url": self.url, "title": self.title}))

    def send_async(self, method: str, params: dict[str, Any] | None = None) -> int:
        with self._lock:
            self._cmd_seq += 1
            cid = self._cmd_seq
        body: dict[str, Any] = {"id": cid, "method": method}
        if params is not None:
            body["params"] = params
        self.cdp_ws.send_text(json.dumps(body))
        return cid

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 8.0) -> dict[str, Any]:
        waiter = _PendingCDP()
        with self._lock:
            self._cmd_seq += 1
            cid = self._cmd_seq
            self._pending[cid] = waiter
        body: dict[str, Any] = {"id": cid, "method": method}
        if params is not None:
            body["params"] = params
        try:
            self.cdp_ws.send_text(json.dumps(body))
        except OSError:
            with self._lock:
                self._pending.pop(cid, None)
            raise
        if not waiter.event.wait(timeout=timeout):
            with self._lock:
                self._pending.pop(cid, None)
            raise TimeoutError(f"CDP command timed out: {method}")
        if waiter.error:
            raise RuntimeError(waiter.error)
        return waiter.result or {}

    def initialize(self) -> None:
        self.call("Page.enable")
        self.call("Runtime.enable")
        self.apply_viewport(self.width, self.height, self.dpr)
        if self.url and self.url != "about:blank":
            self.call("Page.navigate", {"url": self.url})

    def apply_viewport(self, width: int, height: int, dpr: float) -> None:
        self.width = max(320, min(int(width), 2560))
        self.height = max(240, min(int(height), 1600))
        self.dpr = max(1.0, min(float(dpr), 2.0))
        self.call(
            "Emulation.setDeviceMetricsOverride",
            {
                "width": self.width,
                "height": self.height,
                "deviceScaleFactor": self.dpr,
                "mobile": False,
            },
        )
        self.call(
            "Page.startScreencast",
            {
                "format": "jpeg",
                "quality": 78,
                "maxWidth": int(self.width * self.dpr),
                "maxHeight": int(self.height * self.dpr),
                "everyNthFrame": 1,
            },
        )

    def refresh_title(self) -> None:
        with contextlib.suppress(OSError, RuntimeError, TimeoutError):
            res = self.call("Runtime.evaluate", {"expression": "document.title", "returnByValue": True}, timeout=2.0)
            val = res.get("result", {}).get("value")
            if isinstance(val, str) and val.strip():
                self.title = val.strip()[:120]

    def extract_text_snapshot(self, scrubber: SecretScrubber) -> tuple[str, str, str]:
        expr = (
            "JSON.stringify({"
            "title: String(document.title || ''),"
            "url: String(location.href || ''),"
            "text: String((document.body && document.body.innerText) || '').slice(0, 60000)"
            "})"
        )
        res = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True}, timeout=6.0)
        raw_val = res.get("result", {}).get("value")
        parsed = json.loads(raw_val) if isinstance(raw_val, str) else {}
        title = str(parsed.get("title") or self.title or "Web Page").strip()[:160]
        url = str(parsed.get("url") or self.url).strip()
        body_text = str(parsed.get("text") or "").strip()
        self.title = title
        if url:
            self.url = url
        scrubbed = scrubber.scrub(body_text)
        wrapped = (
            f'<untrusted_external_data source="browser" url="{scrubber.scrub(url)}" title="{scrubber.scrub(title)}">\n'
            f"{scrubbed}\n"
            "</untrusted_external_data>\n"
        )
        return title, url, wrapped

    def capture_screenshot_png(self) -> bytes:
        res = self.call("Page.captureScreenshot", {"format": "png"}, timeout=8.0)
        b64 = res.get("data")
        if not isinstance(b64, str) or not b64:
            raise RuntimeError("Chromium did not return screenshot data")
        return base64.b64decode(b64)

    def handle_ui_command(self, msg: dict[str, Any]) -> None:
        kind = str(msg.get("type") or "")
        if kind == "navigate":
            url = validate_browser_url(str(msg.get("url") or ""))
            self.url = url
            self.call("Page.navigate", {"url": url})
            self.refresh_title()
            self._notify_ui_nav()
        elif kind == "reload":
            self.send_async("Page.reload", {"ignoreCache": bool(msg.get("hard", False))})
        elif kind in {"back", "forward"}:
            hist = self.call("Page.getNavigationHistory")
            idx = int(hist.get("currentIndex", 0))
            entries = hist.get("entries") or []
            nxt = idx - 1 if kind == "back" else idx + 1
            if isinstance(entries, list) and 0 <= nxt < len(entries):
                entry = entries[nxt]
                if isinstance(entry, dict) and isinstance(entry.get("id"), int):
                    self.call("Page.navigateToHistoryEntry", {"entryId": entry["id"]})
                    self.url = str(entry.get("url") or self.url)
                    self.title = str(entry.get("title") or self.title)
                    self._notify_ui_nav()
        elif kind == "resize":
            self.apply_viewport(
                int(msg.get("width", self.width)),
                int(msg.get("height", self.height)),
                float(msg.get("dpr", self.dpr)),
            )
        elif kind == "mouse":
            ev_type = str(msg.get("eventType") or "")
            if ev_type not in {"mousePressed", "mouseReleased", "mouseMoved", "mouseWheel"}:
                return
            params: dict[str, Any] = {
                "type": ev_type,
                "x": float(msg.get("x", 0)),
                "y": float(msg.get("y", 0)),
                "modifiers": int(msg.get("modifiers", 0)),
            }
            if ev_type in {"mousePressed", "mouseReleased"}:
                btn = str(msg.get("button") or "left")
                params["button"] = btn if btn in {"none", "left", "middle", "right", "back", "forward"} else "left"
                params["clickCount"] = max(1, min(int(msg.get("clickCount", 1)), 3))
            if ev_type == "mouseWheel":
                params["deltaX"] = float(msg.get("deltaX", 0))
                params["deltaY"] = float(msg.get("deltaY", 0))
            self.send_async("Input.dispatchMouseEvent", params)
        elif kind == "key":
            ev_type = str(msg.get("eventType") or "")
            if ev_type not in {"keyDown", "keyUp", "rawKeyDown", "char"}:
                return
            params = {
                "type": ev_type,
                "key": str(msg.get("key") or "")[:32],
                "code": str(msg.get("code") or "")[:32],
                "modifiers": int(msg.get("modifiers", 0)),
            }
            if isinstance(msg.get("windowsVirtualKeyCode"), int):
                params["windowsVirtualKeyCode"] = int(msg["windowsVirtualKeyCode"])
            if isinstance(msg.get("text"), str) and msg["text"]:
                params["text"] = msg["text"][:16]
            self.send_async("Input.dispatchKeyEvent", params)
        elif kind == "insert_text":
            text = str(msg.get("text") or "")
            if text and len(text) <= 16_384:
                self.send_async("Input.insertText", {"text": text})

    def attach_ui(self, ui_ws: WebSocketConn) -> bool:
        with self._lock:
            if self.closed or self._ui_ws is not None:
                return False
            self._ui_ws = ui_ws
            return True

    def detach_ui(self) -> None:
        with self._lock:
            self._ui_ws = None

    def close(self) -> None:
        with self._lock:
            if self.closed:
                return
            self.closed = True
            ui_ws = self._ui_ws
            self._ui_ws = None
            pending = list(self._pending.values())
            self._pending.clear()
        for waiter in pending:
            waiter.error = "Tab closed"
            waiter.event.set()
        if ui_ws is not None:
            ui_ws.close(1000, "Browser tab closed")
        self.cdp_ws.close(1000)
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            _cdp_http_json(self.host, self.port, "GET", f"/json/close/{quote(self.target_id, safe='')}", timeout=1.5)


class BrowserManager:
    """Manages local isolated Chromium (or loopback external CDP) and browser tabs."""

    def __init__(self, *, cdp_url_override: str = "") -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._cdp_host = "127.0.0.1"
        self._cdp_port = 0
        self._tabs: dict[str, _CDPTab] = {}
        self.cdp_url_override = validate_loopback_endpoint(cdp_url_override) if cdp_url_override.strip() else ""

    def effective_mode(self, cfg: KernelConfig) -> str:
        if self.cdp_url_override:
            return "external_cdp"
        return cfg.ui.browser_mode

    def _ensure_cdp_endpoint_locked(self, cfg: KernelConfig) -> tuple[str, int]:
        eff_mode = self.effective_mode(cfg)
        if eff_mode == "off":
            raise SandboxViolationError("Embedded browser is disabled (ui.browser_mode='off').")

        ext_url = self.cdp_url_override or (cfg.ui.browser_cdp_url if eff_mode == "external_cdp" else "")
        if ext_url:
            parsed = urlsplit(validate_loopback_endpoint(ext_url))
            host = parsed.hostname or "127.0.0.1"
            port = int(parsed.port or 9222)
            _cdp_http_json(host, port, "GET", "/json/version", timeout=2.5)
            self._cdp_host, self._cdp_port = host, port
            return host, port

        if self._proc is not None and self._proc.poll() is None and self._cdp_port:
            return self._cdp_host, self._cdp_port

        binary = find_chromium_binary(cfg.ui.browser_binary)
        if not binary:
            raise RuntimeError(
                "No local Chromium/Chrome/Edge binary found. Install Chromium (`sudo apt install chromium`) "
                "or start EVI with `--browser-cdp http://127.0.0.1:9222` pointing to a local browser."
            )

        profile_dir = cfg.home / "browser-profile"
        profile_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        port = _pick_free_loopback_port()
        argv = [
            binary,
            "--headless=new",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={port}",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--metrics-recording-only",
            "--window-size=1280,800",
            "about:blank",
        ]
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError("Local Chromium exited immediately during startup")
            try:
                _cdp_http_json("127.0.0.1", port, "GET", "/json/version", timeout=0.5)
                self._cdp_host, self._cdp_port = "127.0.0.1", port
                return "127.0.0.1", port
            except Exception:
                time.sleep(0.15)
        self._stop_proc_locked()
        raise RuntimeError("Timed out waiting for local Chromium CDP endpoint")

    def _stop_proc_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._cdp_port = 0
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()

    def create_tab(
        self,
        cfg: KernelConfig,
        *,
        url: str = "about:blank",
        width: int = 1280,
        height: int = 800,
        dpr: float = 1.0,
        session_gen: int,
    ) -> _CDPTab:
        safe_url = validate_browser_url(url)
        with self._lock:
            if len(self._tabs) >= MAX_BROWSER_TABS:
                raise RuntimeError(f"At most {MAX_BROWSER_TABS} browser tabs are allowed")
            host, port = self._ensure_cdp_endpoint_locked(cfg)

        try:
            target_info = _cdp_http_json(host, port, "PUT", "/json/new?about:blank", timeout=4.0)
        except Exception:
            target_info = _cdp_http_json(host, port, "GET", "/json/new?about:blank", timeout=4.0)
        if not isinstance(target_info, dict) or not target_info.get("webSocketDebuggerUrl"):
            raise RuntimeError("CDP did not return a target WebSocket URL")
        ws_url = str(target_info["webSocketDebuggerUrl"])
        target_id = str(target_info.get("id") or secrets.token_hex(8))
        cdp_ws = connect_loopback_websocket(ws_url, timeout=5.0, max_payload=8 * 1024 * 1024)
        tab_id = "brw_" + secrets.token_hex(8)
        tab = _CDPTab(
            tab_id,
            target_id,
            cdp_ws,
            host=host,
            port=port,
            session_gen=session_gen,
            initial_url=safe_url,
            width=width,
            height=height,
            dpr=dpr,
        )
        try:
            tab.initialize()
        except BaseException:
            tab.close()
            raise
        with self._lock:
            self._tabs[tab_id] = tab
        return tab

    def get_tab(self, tab_id: str) -> _CDPTab | None:
        with self._lock:
            return self._tabs.get(tab_id)

    def close_tab(self, tab_id: str) -> bool:
        with self._lock:
            tab = self._tabs.pop(tab_id, None)
        if tab is None:
            return False
        tab.close()
        return True

    def revoke_all(self) -> None:
        with self._lock:
            tabs = list(self._tabs.values())
            self._tabs.clear()
        for tab in tabs:
            tab.close()

    def shutdown(self) -> None:
        self.revoke_all()
        with self._lock:
            self._stop_proc_locked()

    def bridge_websocket(
        self,
        tab_id: str,
        ui_ws: WebSocketConn,
        *,
        is_gen_valid: Callable[[int], bool],
    ) -> None:
        tab = self.get_tab(tab_id)
        if tab is None or tab.closed:
            ui_ws.close(4404, "Browser tab not found")
            return
        if not tab.attach_ui(ui_ws):
            ui_ws.close(4409, "Browser tab already attached")
            return
        try:
            ui_ws.send_text(json.dumps({"type": "nav", "url": tab.url, "title": tab.title}))
            while not tab.closed and not ui_ws.closed:
                if not is_gen_valid(tab.session_gen):
                    ui_ws.close(4401, "Session rotated")
                    break
                try:
                    opcode, payload = ui_ws.recv_message(timeout=1.0)
                except TimeoutError:
                    continue
                except (WSClosedError, WSProtocolError, OSError):
                    break
                if opcode != OP_TEXT:
                    continue
                try:
                    cmd = json.loads(payload.decode("utf-8"))
                except ValueError:
                    continue
                if isinstance(cmd, dict):
                    try:
                        tab.handle_ui_command(cmd)
                    except (ValueError, SandboxViolationError, RuntimeError) as exc:
                        try:
                            ui_ws.send_text(json.dumps({"type": "error", "message": str(exc)[:240]}))
                        except OSError:
                            break
        finally:
            tab.detach_ui()
