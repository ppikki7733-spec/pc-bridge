#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC-Bridge v1.3.3 — automated security test-suite (stdlib unittest, no GUI needed).

Run:  python3 test_security.py      (Linux / macOS / Windows, Python 3.11+)
Every test starts a real HTTP server on 127.0.0.1 with an ephemeral port and the
MockBackend, then checks the security guarantees end-to-end.

v1.3.3 unifies the connect prompt: the dashboard (ui/index.html), the Tkinter
launcher (launcher.py) and the guide mini-app generator all produce the same
5-step connect message (address placeholder + same-PC line, secure input card
for the token, then health check, headers, screenshot/click, blocked or paused
handling and the task line) — never a token value or personal address.

v1.3.2 adds: top-centre auto-sized REMOTE ON overlay badge helpers
(overlay_badge_size / overlay_badge_geometry / fit_overlay_badge), the plain-
language "Copy connect info" message in both the dashboard HTML and the
Tkinter launcher (user-facing part first, [For Pickle] headers at the end,
never a token value or personal Tailscale host), the taller allowed-apps list
(max-height 196px, clear scrollbar, auto-scroll to a newly added app) and the
second allowed-apps card note (desktop icons / sensitive windows).

v1.3.1 adds live "allowed_apps" reload (config.json changes are applied on the
next POST /app/launch without a restart — only allowed_apps is re-read,
malformed/missing files keep the last known map, no other security setting is
reloaded), the runtime launch guard (403 app_blocked for dangerous Windows
executables, non-.exe and relative paths) and the dashboard allowed-apps API
(add / delete / atomic config save / CSRF + Host + Origin checks).

v1.2.4 adds binary / image direct upload to POST /files/write via the optional
"content_base64" field: strict base64 (validate=True), max 10 MB decoded,
allow-listed extensions only (.jpg .jpeg .png .webp .gif .pdf .txt .csv .json
.html .mp3 .wav .mp4; .exe .bat .ps1 .cmd .vbs .scr .msi .dll refused),
same work_dir sandbox, response {"ok", "path", "bytes", "sha256"}; the UTF-8
"content" field (2 MB, response "size") is unchanged, as is everything else.

v1.2.3 adds: enable_dpi_awareness() (Windows-only, never raises, tries
SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2) -> shcore.
SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE) -> SetProcessDPIAware)
and WindowsBackend.capture_screen(scope="full") preferring mss's real
primary-monitor bounds (sct.monitors[1]) with get_screen_size() as fallback,
so a 4K screen at 200% scaling is captured whole (3840x2160).

v1.2.2 adds sliding token expiry (config "sliding_token_ttl": true by default):
a request that passes token authentication extends expires_at to
now + token_ttl_minutes; disk writes are throttled (60 s) and atomic; expired,
wrong, locked-out, revoked or /health (unauthenticated) traffic never extends;
with sliding_token_ttl=false the v1.2.1 fixed expiry stays in force.

v1.2.1 scopes the "설정" / "Settings" blocked keyword to the real Windows
Settings app: host processes (SystemSettings.exe, ImmersiveControlPanel.exe,
ApplicationFrameHost.exe, control.exe, rundll32.exe, mmc.exe), an empty or
unknown process, and any "Windows 설정" / "Windows Settings" title stay
blocked (403 window_blocked), while a normal app's own settings dialog
(e.g. title="설정", process="CapCut.exe") is allowed. Every other blocked
keyword (PowerShell, cmd, KakaoTalk, bank, etc.) still wins.

v1.2 adds: GET /screenshot defaults to scope="full" (whole primary monitor,
origin 0,0, width/height metadata), ?scope=window returns the foreground-window
crop, ?scope=<anything else> is 400 invalid_scope, blocked windows still return
403 window_blocked for every scope, and GET /window includes rect + screen.

v1.1 adds: allow_all_windows policy tests (desktop / CapCut / Chrome allowed
while PowerShell / cmd / KakaoTalk / bank / Settings / Task Manager stay
blocked; File Explorer windows stay blocked), and the new mouse endpoints
/move, /double_click, /drag, /scroll plus /click.clicks.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
if str(PKG_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_DIR))

import auth_setup  # noqa: E402
import server  # noqa: E402
import dashboard  # noqa: E402

DEFAULT = object()
EXPECTED_ROUTES = {
    ("GET", "/health"),
    ("GET", "/window"),
    ("GET", "/screenshot"),
    ("POST", "/click"),
    ("POST", "/move"),
    ("POST", "/double_click"),
    ("POST", "/drag"),
    ("POST", "/scroll"),
    ("POST", "/type"),
    ("POST", "/hotkey"),
    ("POST", "/files/list"),
    ("POST", "/files/read"),
    ("POST", "/files/write"),
    ("POST", "/app/launch"),
    ("POST", "/control/pause"),
}


class Harness:
    """Temporary PC-Bridge instance bound to 127.0.0.1 on an ephemeral port."""

    def __init__(self, config_overrides=None, backend=None, watchdog_interval=5.0,
                 ttl_minutes=60, issue=True, now_fn=None):
        self._tmp = tempfile.TemporaryDirectory(prefix="pcbridge-test-")
        self.base = Path(self._tmp.name)
        cfg = copy.deepcopy(server.DEFAULT_CONFIG)
        cfg["work_dir"] = str(self.base / "work")
        cfg["rate_limit_per_minute"] = 1000  # most tests focus on one control at a time
        if config_overrides:
            cfg.update(config_overrides)
        self.work = Path(cfg["work_dir"])
        self.work.mkdir(parents=True, exist_ok=True)
        (self.base / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.config = server.load_config(self.base / "config.json")
        self.backend = backend or server.MockBackend()
        self.now_fn = now_fn or time.time
        self.watchdog_interval = watchdog_interval
        self.token = None
        self.record = None
        if issue:
            issued_now = self.now_fn() if now_fn is not None else None
            self.token, self.record = auth_setup.issue_token(
                self.base, ttl_minutes=ttl_minutes, now=issued_now)
        self._start_server()

    def _start_server(self):
        self.core = server.SecurityCore(self.base, self.config, self.backend,
                                        now_fn=self.now_fn,
                                        config_path=self.base / "config.json")
        self.httpd = server.create_server(self.config, self.core, port=0)
        self.port = self.httpd.server_address[1]
        self._wd_thread, self._wd_stop = server.start_watchdog(
            self.httpd, self.core, interval=self.watchdog_interval)
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def stop_server(self):
        try:
            self._wd_stop.set()
        except Exception:
            pass
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        try:
            self.thread.join(timeout=2)
        except Exception:
            pass

    def restart(self):
        """Stop and start again on the same files without a graceful flush
        (simulates a fresh start.bat run after the PC was shut down)."""
        self.stop_server()
        self._start_server()

    # -- HTTP client -----------------------------------------------------------
    def request(self, method, path, body=None, token=DEFAULT, ts=None, nonce=None,
                auth_header=None, omit=(), timeout=10):
        headers = {}
        if "auth" not in omit:
            tok = self.token if token is DEFAULT else token
            if auth_header is not None:
                headers["Authorization"] = auth_header
            elif tok is not None:
                headers["Authorization"] = f"Bearer {tok}"
        if "ts" not in omit:
            headers["X-Timestamp"] = str(int(self.now_fn()) if ts is None else ts)
        if "nonce" not in omit:
            headers["X-Nonce"] = secrets.token_hex(16) if nonce is None else nonce
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            parsed = {"_raw": raw.decode("utf-8", "replace")}
        return status, parsed

    def close(self):
        self.stop_server()
        self._tmp.cleanup()


class BaseCase(unittest.TestCase):
    config_overrides = None
    watchdog_interval = 5.0

    def setUp(self):
        self.h = Harness(config_overrides=self.config_overrides,
                         watchdog_interval=self.watchdog_interval)
        self.addCleanup(self.h.close)


# ==============================================================================
# 1. Public health endpoint + auth basics
# ==============================================================================
class TestAuthBasics(BaseCase):
    def test_health_is_public_and_minimal(self):
        status, body = self.h.request("GET", "/health", token=None, omit=("auth", "ts", "nonce"))
        self.assertEqual(status, 200)
        self.assertEqual(set(body.keys()), {"ok", "paused"})
        self.assertIs(body["ok"], True)
        self.assertIs(body["paused"], False)

    def test_missing_token_rejected_401(self):
        status, body = self.h.request("GET", "/window", token=DEFAULT, omit=("auth",))
        self.assertEqual(status, 401)
        self.assertEqual(body, {"ok": False, "error": "missing_token"})

    def test_non_bearer_auth_rejected_401(self):
        status, _ = self.h.request("GET", "/window", auth_header="Basic dXNlcjpwYXNz")
        self.assertEqual(status, 401)

    def test_wrong_token_rejected_401(self):
        wrong = self.h.token[:-1] + ("A" if self.h.token[-1] != "A" else "B")
        status, body = self.h.request("GET", "/window", token=wrong)
        self.assertEqual(status, 401)
        self.assertIn(body["error"], ("bad_token", "locked_out"))

    def test_missing_timestamp_nonce_rejected_401(self):
        status, _ = self.h.request("GET", "/window", omit=("ts",))
        self.assertEqual(status, 401)
        status, _ = self.h.request("GET", "/window", omit=("nonce",))
        self.assertEqual(status, 401)
        status, _ = self.h.request("GET", "/window", nonce="short")
        self.assertEqual(status, 401)

    def test_valid_request_succeeds(self):
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertTrue(body["allowed"])

    def test_token_hash_only_storage_and_constant_time_compare(self):
        token_path = self.h.base / "state" / "token.json"
        raw = token_path.read_text(encoding="utf-8")
        record = json.loads(raw)
        # plaintext token must never appear in the stored file
        self.assertNotIn(self.h.token, raw)
        self.assertEqual(record["token_hash"], hashlib.sha256(self.h.token.encode()).hexdigest())
        self.assertEqual(record["hash_algorithm"], "sha256")
        self.assertRegex(record["token_hash"], r"^[0-9a-f]{64}$")
        self.assertNotIn("token", [k for k in record.keys() if k not in ("token_hash", "token_id")])
        for forbidden in ("plaintext", "secret", "raw_token", "password"):
            self.assertNotIn(forbidden, record)
        self.assertGreater(record["expires_at"], record["created_at"])
        self.assertAlmostEqual(record["expires_at"] - record["created_at"], 60 * 60, delta=5)

        src_auth = (PKG_DIR / "auth_setup.py").read_text(encoding="utf-8")
        src_srv = (PKG_DIR / "server.py").read_text(encoding="utf-8")
        self.assertIn("secrets.token_urlsafe(32)", src_auth)
        self.assertIn("hashlib.sha256", src_auth)
        self.assertIn("hmac.compare_digest", src_srv)

    def test_tokens_are_unique_and_rotation_invalidates_old(self):
        old_token = self.h.token
        status, _ = self.h.request("GET", "/window", token=old_token)
        self.assertEqual(status, 200)
        new_token, _ = auth_setup.issue_token(self.h.base, ttl_minutes=60)
        self.assertNotEqual(old_token, new_token)
        status_old, _ = self.h.request("GET", "/window", token=old_token)
        self.assertEqual(status_old, 401)
        status_new, _ = self.h.request("GET", "/window", token=new_token)
        self.assertEqual(status_new, 200)

    def test_expired_token_rejected_401(self):
        self.h.token, record = auth_setup.issue_token(
            self.h.base, ttl_minutes=1, now=time.time() - 3600)
        self.assertLess(record["expires_at"], time.time())
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "token_expired")


# ==============================================================================
# 2. Anti-replay / timestamp / rate limit / lockout
# ==============================================================================
class TestReplayAndLimits(BaseCase):
    def test_replayed_nonce_rejected(self):
        nonce = secrets.token_hex(16)
        ts = int(time.time())
        s1, _ = self.h.request("GET", "/window", ts=ts, nonce=nonce)
        self.assertEqual(s1, 200)
        s2, body = self.h.request("GET", "/window", ts=ts, nonce=nonce)
        self.assertEqual(s2, 401)
        self.assertEqual(body["error"], "replayed_nonce")
        # a fresh nonce still works
        s3, _ = self.h.request("GET", "/window")
        self.assertEqual(s3, 200)

    def test_stale_and_future_timestamp_rejected(self):
        now = int(time.time())
        status, body = self.h.request("GET", "/window", ts=now - 120)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "stale_timestamp")

        status, body = self.h.request("GET", "/window", ts=now + 120)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "stale_timestamp")

        status, _ = self.h.request("GET", "/window", ts=now - 30)
        self.assertEqual(status, 200)

    def test_brute_force_lockout_after_5_failures(self):
        wrong = "definitely-not-the-right-token"
        statuses = []
        last_body = None
        for _ in range(5):
            status, body = self.h.request("GET", "/window", token=wrong)
            statuses.append(status)
            last_body = body
        self.assertEqual(statuses[:4], [401, 401, 401, 401])
        self.assertEqual(statuses[4], 429)
        self.assertEqual(last_body["error"], "locked_out")

        # even the correct token is locked out now
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 429)
        self.assertEqual(body["error"], "locked_out")

        # after the lockout window passes, the correct token works again
        self.h.core._locked_until = 0.0
        status, _ = self.h.request("GET", "/window")
        self.assertEqual(status, 200)

    def test_lockout_expires_after_15_minutes_configured(self):
        self.assertEqual(server.LOCKOUT_DURATION_SECONDS, 15 * 60)
        self.assertEqual(server.LOCKOUT_WINDOW_SECONDS, 15 * 60)
        wrong = "nope-nope-nope"
        for _ in range(5):
            self.h.request("GET", "/window", token=wrong)
        self.assertGreater(self.h.core._locked_until, time.time() + 14 * 60)


class TestRateLimit(BaseCase):
    config_overrides = {"rate_limit_per_minute": 5}

    def test_rate_limit_exceeded_429(self):
        statuses = []
        for _ in range(5):
            status, _ = self.h.request("GET", "/window")
            statuses.append(status)
        self.assertEqual(statuses, [200] * 5)
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 429)
        self.assertEqual(body["error"], "rate_limited")


# ==============================================================================
# 3. Pause / resume / revoke lifecycle
# ==============================================================================
class TestPauseRevoke(BaseCase):
    def test_pause_blocks_actions_and_keeps_token_intact(self):
        token_path = self.h.base / "state" / "token.json"
        token_before = token_path.read_text(encoding="utf-8")

        status, body = self.h.request("POST", "/control/pause", body={})
        self.assertEqual(status, 200)
        self.assertIs(body["paused"], True)
        self.assertTrue((self.h.base / "state" / "paused.flag").exists())
        # token untouched
        self.assertTrue(token_path.exists())
        self.assertEqual(token_path.read_text(encoding="utf-8"), token_before)

        # health is public and shows paused
        status, health = self.h.request("GET", "/health", token=None, omit=("auth", "ts", "nonce"))
        self.assertEqual(status, 200)
        self.assertEqual(health, {"ok": True, "paused": True})

        # control endpoints are blocked with 503 while paused
        for method, path, payload in [
            ("GET", "/window", None),
            ("GET", "/screenshot", None),
            ("POST", "/click", {"x": 10, "y": 10}),
            ("POST", "/type", {"text": "안녕"}),
            ("POST", "/hotkey", {"keys": ["ctrl", "c"]}),
            ("POST", "/files/list", {"path": ""}),
            ("POST", "/app/launch", {"app": "notepad"}),
        ]:
            status, body = self.h.request(method, path, body=payload)
            self.assertEqual(status, 503, f"{method} {path} should be paused")
            self.assertEqual(body["error"], "paused")

        # pause is idempotent
        status, _ = self.h.request("POST", "/control/pause", body={})
        self.assertEqual(status, 200)

        # resume.bat = delete paused.flag -> same token works again immediately
        (self.h.base / "state" / "paused.flag").unlink()
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["allowed"])

    def test_revoke_deletes_token_and_invalidates_requests(self):
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        # revoke.bat equivalent: delete state/token.json (and paused.flag)
        (self.h.base / "state" / "token.json").unlink()
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "no_token")

        revoke_bat = (PKG_DIR / "revoke.bat").read_text(encoding="utf-8")
        self.assertIn("state\\token.json", revoke_bat)
        self.assertIn("del", revoke_bat.lower())

    def test_kill_switch_emergency_stop_pauses_and_shuts_down(self):
        self.h.core.emergency_stop("kill_switch")
        self.assertTrue((self.h.base / "state" / "paused.flag").exists())
        self.assertTrue((self.h.base / "state" / "token.json").exists())
        deadline = time.time() + 4
        while self.h.thread.is_alive() and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(self.h.thread.is_alive(), "emergency stop should stop the server")
        log_text = (self.h.base / "logs" / "audit.log").read_text(encoding="utf-8")
        self.assertIn("emergency_stop", log_text)


class TestAutoShutdownOnRevoke(BaseCase):
    watchdog_interval = 0.1

    def test_server_shuts_down_when_token_removed(self):
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        (self.h.base / "state" / "token.json").unlink()
        deadline = time.time() + 4
        while self.h.thread.is_alive() and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(self.h.thread.is_alive())
        log_text = (self.h.base / "logs" / "audit.log").read_text(encoding="utf-8")
        self.assertIn("token_revoked_or_missing", log_text)


class TestIdleTimeout(BaseCase):
    config_overrides = {"idle_timeout_minutes": 0.02}  # 1.2 seconds
    watchdog_interval = 0.1

    def test_idle_server_auto_shuts_down(self):
        deadline = time.time() + 6
        while self.h.thread.is_alive() and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(self.h.thread.is_alive(), "idle server should auto-shutdown")
        log_text = (self.h.base / "logs" / "audit.log").read_text(encoding="utf-8")
        self.assertIn("idle_timeout", log_text)


# ==============================================================================
# 4. Foreground window allow/block policy
# ==============================================================================
class TestWindowPolicy(BaseCase):
    def _set_window(self, title, process=""):
        self.h.backend.window_title = title
        self.h.backend.process = process

    def test_allowed_window_reports_status(self):
        self._set_window("Notepad - mock", "notepad.exe")
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["allowed"])
        self.assertFalse(body["blocked"])
        self.assertEqual(body["title"], "Notepad - mock")
        self.assertIn("process", body)

    def test_korean_allowed_keyword(self):
        self._set_window("제목 없음 - 메모장", "")
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["allowed"])

    def test_window_not_in_allowlist_blocks_gui_actions(self):
        self._set_window("Calculator", "calc.exe")
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertFalse(body["allowed"])
        self.assertFalse(body["blocked"])

        for method, path, payload in [
            ("GET", "/screenshot", None),
            ("POST", "/click", {"x": 10, "y": 10}),
            ("POST", "/type", {"text": "hello"}),
            ("POST", "/hotkey", {"keys": ["ctrl", "c"]}),
        ]:
            status, body = self.h.request(method, path, body=payload)
            self.assertEqual(status, 403, f"{method} {path}")
            self.assertEqual(body["error"], "window_blocked")
        self.assertEqual([a for a in self.h.backend.actions], [])

    def test_blocked_window_blocks_even_if_also_allowed(self):
        for title, process in [
            ("Windows PowerShell", "powershell.exe"),
            ("관리자: 명령 프롬프트", "cmd.exe"),
            ("은행 - Chrome", "chrome.exe"),        # "은행" (blocked) + "Chrome" (allowed)
            ("Settings", "SystemSettings.exe"),
            ("카카오톡", "KakaoTalk.exe"),
            ("작업 관리자", "Taskmgr.exe"),
        ]:
            self._set_window(title, process)
            status, body = self.h.request("GET", "/window")
            self.assertEqual(status, 200, title)
            self.assertTrue(body["blocked"], title)
            self.assertFalse(body["allowed"], title)
            status, _ = self.h.request("GET", "/screenshot")
            self.assertEqual(status, 403, title)
            status, _ = self.h.request("POST", "/click", body={"x": 5, "y": 5})
            self.assertEqual(status, 403, title)
        self.assertEqual(self.h.backend.actions, [])

    def test_empty_window_title_never_allowed(self):
        self._set_window("", "")
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertFalse(body["allowed"])
        status, _ = self.h.request("GET", "/screenshot")
        self.assertEqual(status, 403)

    def test_screenshot_returns_in_memory_jpeg_base64(self):
        self._set_window("Excel - 통장정리.xlsx", "EXCEL.EXE")
        status, body = self.h.request("GET", "/screenshot")
        self.assertEqual(status, 200)
        self.assertEqual(body["format"], "jpeg")
        self.assertEqual(body["mime"], "image/jpeg")
        raw = __import__("base64").b64decode(body["image_base64"])
        self.assertTrue(raw.startswith(b"\xff\xd8"))
        self.assertTrue(raw.endswith(b"\xff\xd9"))
        # zero disk save: work dir and logs must not contain an image file
        self.assertFalse(any(p.suffix.lower() in (".jpg", ".jpeg", ".png")
                             for p in self.h.base.rglob("*") if p.is_file()))


# ==============================================================================
# 4b. v1.2 full-monitor screenshot metadata + /window geometry
# ==============================================================================
class TestScreenshotScopeV12(BaseCase):
    config_overrides = {"allow_all_windows": True}

    def _set_window(self, title, process=""):
        self.h.backend.window_title = title
        self.h.backend.process = process

    def test_screenshot_defaults_to_full_scope_with_metadata(self):
        self._set_window("Notepad - mock", "notepad.exe")
        self.h.backend.window_rect = (10, 20, 410, 320)  # foreground window is smaller
        status, body = self.h.request("GET", "/screenshot")
        self.assertEqual(status, 200)
        self.assertIs(body["ok"], True)
        self.assertEqual(body["format"], "jpeg")
        self.assertEqual(body["mime"], "image/jpeg")
        self.assertEqual(body["scope"], "full")
        self.assertEqual((body["origin_x"], body["origin_y"]), (0, 0))
        self.assertEqual((body["width"], body["height"]), (1920, 1080))
        raw = __import__("base64").b64decode(body["image_base64"])
        self.assertTrue(raw.startswith(b"\xff\xd8"))
        self.assertTrue(raw.endswith(b"\xff\xd9"))

        # explicit scope=full gives the same full-monitor geometry
        status, body = self.h.request("GET", "/screenshot?scope=full")
        self.assertEqual(status, 200)
        self.assertEqual(body["scope"], "full")
        self.assertEqual((body["origin_x"], body["origin_y"], body["width"], body["height"]),
                         (0, 0, 1920, 1080))

        # full scope follows the primary screen size, never the foreground window
        self.h.backend.screen_size = (1280, 720)
        status, body = self.h.request("GET", "/screenshot")
        self.assertEqual(status, 200)
        self.assertEqual((body["origin_x"], body["origin_y"], body["width"], body["height"]),
                         (0, 0, 1280, 720))

    def test_screenshot_scope_window_returns_window_geometry(self):
        self._set_window("Excel - 통장정리.xlsx", "EXCEL.EXE")
        self.h.backend.window_rect = (50, 60, 1050, 860)
        status, body = self.h.request("GET", "/screenshot?scope=window")
        self.assertEqual(status, 200)
        self.assertEqual(body["scope"], "window")
        self.assertEqual((body["origin_x"], body["origin_y"], body["width"], body["height"]),
                         (50, 60, 1000, 800))
        self.assertEqual(body["format"], "jpeg")
        raw = __import__("base64").b64decode(body["image_base64"])
        self.assertTrue(raw.startswith(b"\xff\xd8"))

        # window rect is clipped to the primary monitor
        self.h.backend.window_rect = (-50, -20, 2000, 2000)
        status, body = self.h.request("GET", "/screenshot?scope=window")
        self.assertEqual(status, 200)
        self.assertEqual(body["scope"], "window")
        self.assertEqual((body["origin_x"], body["origin_y"], body["width"], body["height"]),
                         (0, 0, 1920, 1080))

        # unavailable window rect falls back to the full monitor
        self.h.backend.window_rect = None
        status, body = self.h.request("GET", "/screenshot?scope=window")
        self.assertEqual(status, 200)
        self.assertEqual((body["origin_x"], body["origin_y"], body["width"], body["height"]),
                         (0, 0, 1920, 1080))

    def test_screenshot_invalid_scope_returns_400(self):
        for path in ("/screenshot?scope=bad", "/screenshot?scope=", "/screenshot?scope=screen",
                     "/screenshot?scope=FULL", "/screenshot?scope=full&scope=window",
                     "/screenshot?scope=window&scope=window"):
            status, body = self.h.request("GET", path)
            self.assertEqual(status, 400, path)
            self.assertEqual(body["error"], "invalid_scope", path)
            self.assertIs(body["ok"], False, path)
        # invalid scope never triggers a capture and is audited
        self.assertIsNone(self.h.backend.last_capture)
        log = (self.h.base / "logs" / "audit.log").read_text(encoding="utf-8")
        self.assertIn("invalid_scope", log)
        # a valid request afterwards still works
        status, body = self.h.request("GET", "/screenshot")
        self.assertEqual(status, 200)
        self.assertEqual(body["scope"], "full")

    def test_screenshot_blocked_window_still_403_for_any_scope(self):
        for title, process in [
            ("Windows PowerShell", "powershell.exe"),
            ("관리자: 명령 프롬프트", "cmd.exe"),
            ("KakaoTalk", "KakaoTalk.exe"),
        ]:
            self._set_window(title, process)
            for path in ("/screenshot", "/screenshot?scope=full", "/screenshot?scope=window"):
                status, body = self.h.request("GET", path)
                self.assertEqual(status, 403, f"{title} {path}")
                self.assertEqual(body["error"], "window_blocked", f"{title} {path}")
                self.assertIs(body["ok"], False, f"{title} {path}")
        self.assertIsNone(self.h.backend.last_capture)

    def test_window_endpoint_includes_rect_and_screen(self):
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertEqual(body["screen"], [1920, 1080])
        self.assertEqual(body["rect"], [100, 100, 900, 700])

        self.h.backend.window_rect = (12, 34, 555, 666)
        self.h.backend.screen_size = (1280, 720)
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertEqual(body["rect"], [12, 34, 555, 666])
        self.assertEqual(body["screen"], [1280, 720])

        # rect is null (not omitted) when the OS cannot report it
        self.h.backend.window_rect = None
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertIn("rect", body)
        self.assertIsNone(body["rect"])
        self.assertEqual(body["screen"], [1280, 720])

    def test_mock_backend_capture_screen_backward_compatible_and_version_1_2_4(self):
        import contextlib
        import inspect
        import io

        self.assertEqual(server.VERSION, "1.3.3")
        self.assertIn("PC-Bridge v1.3.3", (PKG_DIR / "start.bat").read_text(encoding="utf-8"))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            server._print_banner(server.load_config(PKG_DIR / "config.json"), dry_run=True)
        self.assertIn("PC-Bridge v1.3.3", buf.getvalue())
        backend = server.MockBackend()
        # no-argument call (v1.0/v1.1 style) still works and defaults to full
        image = backend.capture_screen()
        self.assertTrue(image.startswith(b"\xff\xd8"))
        self.assertEqual(backend.last_capture,
                         {"scope": "full", "origin_x": 0, "origin_y": 0,
                          "width": 1920, "height": 1080})
        self.assertTrue(backend.capture_screen("window").startswith(b"\xff\xd8"))
        self.assertEqual(backend.last_capture["scope"], "window")
        self.assertEqual(backend.get_window_rect(), [100, 100, 900, 700])
        # WindowsBackend exposes the same capture_screen(scope=...) signature
        sig = inspect.signature(server.WindowsBackend.capture_screen)
        self.assertEqual(sig.parameters["scope"].default, "full")


# ==============================================================================
# 5. Blocked hotkeys, click bounds, type limits
# ==============================================================================
class TestInputActions(BaseCase):
    def test_blocked_hotkeys_rejected_403(self):
        blocked_cases = [
            {"keys": ["win"]},
            {"keys": ["win", "r"]},
            {"keys": ["win", "x"]},
            {"keys": ["win", "d"]},
            {"keys": ["win", "l"]},
            {"keys": ["win", "e"]},
            {"keys": ["ctrl", "shift", "esc"]},
            {"keys": ["ctrl", "shift", "escape"]},
            {"keys": ["ctrl", "alt", "del"]},
            {"keys": ["alt", "f4"]},
            {"keys": ["alt", "tab"]},
            {"combo": "Win+R"},
            {"combo": "ALT+F4"},
            {"hotkey": "win+e"},
        ]
        for payload in blocked_cases:
            status, body = self.h.request("POST", "/hotkey", body=payload)
            self.assertEqual(status, 403, payload)
            self.assertEqual(body["error"], "hotkey_blocked", payload)
        self.assertEqual(self.h.backend.actions, [])

        # allowed combo works
        status, body = self.h.request("POST", "/hotkey", body={"keys": ["ctrl", "c"]})
        self.assertEqual(status, 200)
        self.assertEqual(body["hotkey"], "ctrl+c")
        self.assertEqual(self.h.backend.actions[-1], ("hotkey", ("ctrl", "c")))

    def test_invalid_hotkey_rejected_400(self):
        for payload in [
            {"keys": ["notakey"]},
            {"keys": []},
            {"keys": ["ctrl", "alt", "shift", "ctrl", "a", "b", "c"]},
            {"combo": ""},
            {"keys": "ctrl"},
            {},
        ]:
            status, _ = self.h.request("POST", "/hotkey", body=payload)
            self.assertEqual(status, 400, payload)

    def test_click_bounds_checked(self):
        for payload in [
            {"x": -1, "y": 10},
            {"x": 10, "y": -1},
            {"x": 1920, "y": 10},
            {"x": 10, "y": 1080},
            {"x": 99999, "y": 99999},
            {"x": "10", "y": 10},
            {"x": True, "y": 10},
            {"x": 10.5, "y": 10},
            {"x": 10, "y": 10, "button": "side"},
        ]:
            status, body = self.h.request("POST", "/click", body=payload)
            self.assertEqual(status, 400, payload)
        self.assertEqual(self.h.backend.actions, [])

        status, body = self.h.request("POST", "/click", body={"x": 1919, "y": 1079, "button": "right"})
        self.assertEqual(status, 200)
        self.assertEqual(body["clicked"], [1919, 1079])
        self.assertEqual(self.h.backend.actions[-1], ("click", 1919, 1079, "right"))

    def test_type_length_limit_and_korean_text(self):
        text = "안녕하세요. PC-Bridge 한글 입력 테스트입니다."
        status, body = self.h.request("POST", "/type", body={"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(body["typed_chars"], len(text))
        self.assertEqual(self.h.backend.actions[-1], ("type", text))

        status, body = self.h.request("POST", "/type", body={"text": "가" * 2001})
        self.assertEqual(status, 413)
        self.assertEqual(body["error"], "text_too_long")

        for payload in [{"text": ""}, {"text": 123}, {}, {"text": None}]:
            status, _ = self.h.request("POST", "/type", body=payload)
            self.assertEqual(status, 400, payload)

    def test_type_blocked_in_blocked_window(self):
        self.h.backend.window_title = "Windows Terminal"
        self.h.backend.process = "WindowsTerminal.exe"
        status, body = self.h.request("POST", "/type", body={"text": "누르면 안돼"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "window_blocked")
        self.assertEqual(self.h.backend.actions, [])


# ==============================================================================
# 5b. v1.1 allow_all_windows policy (blocked keywords always win)
# ==============================================================================
class TestAllowAllWindowsPolicy(BaseCase):
    config_overrides = {"allow_all_windows": True}

    def _set_window(self, title, process=""):
        self.h.backend.window_title = title
        self.h.backend.process = process

    def test_window_status_reports_allow_all_windows_flag(self):
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertIs(body["allow_all_windows"], True)

    def test_any_normal_app_window_is_allowed(self):
        for title, process in [
            ("CapCut", "CapCut.exe"),
            ("CapCut - 프로젝트1", "CapCut.exe"),
            ("계산기", "CalculatorApp.exe"),
            ("Calculator", "calc.exe"),
            ("Downloads - Google Chrome", "chrome.exe"),
            ("제목 없음 - 메모장", "notepad.exe"),
            ("통장정리 - Excel", "EXCEL.EXE"),
            ("환율 계산기 - Microsoft Edge", "msedge.exe"),
        ]:
            self._set_window(title, process)
            status, body = self.h.request("GET", "/window")
            self.assertEqual(status, 200, title)
            self.assertTrue(body["allowed"], title)
            self.assertFalse(body["blocked"], title)
            self.assertEqual(self.h.request("GET", "/screenshot")[0], 200, title)
        status, body = self.h.request("POST", "/click", body={"x": 100, "y": 120})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1], ("click", 100, 120, "left"))

    def test_dangerous_windows_still_blocked_in_allow_all_mode(self):
        blocked_cases = [
            ("Windows PowerShell", "powershell.exe"),
            ("관리자: Windows PowerShell", "powershell.exe"),
            ("관리자: 명령 프롬프트", "cmd.exe"),
            ("C:\\Windows\\System32\\cmd.exe", "cmd.exe"),
            ("Command Prompt", "cmd.exe"),
            ("Windows Terminal", "WindowsTerminal.exe"),
            ("작업 관리자", "Taskmgr.exe"),
            ("Task Manager", "Taskmgr.exe"),
            ("Registry Editor", "regedit.exe"),
            ("레지스트리 편집기", "regedit.exe"),
            ("Control Panel", "control.exe"),
            ("제어판", "control.exe"),
            ("설정", "SystemSettings.exe"),
            ("Settings", "SystemSettings.exe"),
            ("KakaoTalk", "KakaoTalk.exe"),
            ("카카오톡", "KakaoTalk.exe"),
            ("인증서", "chrome.exe"),
            ("공인인증센터", "chrome.exe"),
            ("보안 - Chrome", "chrome.exe"),
            ("은행 - Chrome", "chrome.exe"),
            ("Bank - Chrome", "chrome.exe"),
            ("증권 - Chrome", "chrome.exe"),
            ("KeePass", "KeePass.exe"),
            ("1Password", "1Password.exe"),
            ("Bitwarden", "Bitwarden.exe"),
        ]
        for title, process in blocked_cases:
            self._set_window(title, process)
            status, body = self.h.request("GET", "/window")
            self.assertEqual(status, 200, title)
            self.assertTrue(body["blocked"], title)
            self.assertFalse(body["allowed"], title)
            self.assertEqual(self.h.request("GET", "/screenshot")[0], 403, title)
            status, body = self.h.request("POST", "/click", body={"x": 5, "y": 5})
            self.assertEqual(status, 403, title)
            self.assertEqual(body["error"], "window_blocked", title)
            self.assertEqual(self.h.request("POST", "/type", body={"text": "안녕"})[0], 403, title)
            self.assertEqual(self.h.request("POST", "/move", body={"x": 5, "y": 5})[0], 403, title)
        self.assertEqual(self.h.backend.actions, [])

    def test_all_mouse_endpoints_rejected_for_blocked_window(self):
        self._set_window("Windows PowerShell", "powershell.exe")
        for path, payload in [
            ("/move", {"x": 10, "y": 10}),
            ("/double_click", {"x": 10, "y": 10}),
            ("/drag", {"x1": 1, "y1": 1, "x2": 2, "y2": 2}),
            ("/scroll", {"x": 10, "y": 10, "dy": 1}),
            ("/click", {"x": 10, "y": 10, "clicks": 2}),
            ("/type", {"text": "hello"}),
            ("/hotkey", {"keys": ["ctrl", "c"]}),
        ]:
            status, body = self.h.request("POST", path, body=payload)
            self.assertEqual(status, 403, path)
            self.assertEqual(body["error"], "window_blocked", path)
        self.assertEqual(self.h.request("GET", "/screenshot")[0], 403)
        self.assertEqual(self.h.backend.actions, [])

    def test_desktop_and_taskbar_work_with_allow_all_windows(self):
        for title, process in [
            ("Program Manager", "explorer.exe"),   # desktop (Progman)
            ("", "explorer.exe"),                  # taskbar (Shell_TrayWnd)
            ("프로그램 관리자", "explorer.exe"),     # Korean desktop title
        ]:
            self._set_window(title, process)
            status, body = self.h.request("GET", "/window")
            self.assertEqual(status, 200, repr(title))
            self.assertTrue(body["allowed"], repr(title))
            self.assertFalse(body["blocked"], repr(title))
            self.assertEqual(self.h.request("GET", "/screenshot")[0], 200, repr(title))
            status, _ = self.h.request("POST", "/click", body={"x": 30, "y": 1070})
            self.assertEqual(status, 200, repr(title))
            status, _ = self.h.request("POST", "/double_click", body={"x": 30, "y": 1070})
            self.assertEqual(status, 200, repr(title))
            status, _ = self.h.request("POST", "/move", body={"x": 30, "y": 1070})
            self.assertEqual(status, 200, repr(title))
        self.assertTrue(self.h.backend.actions)

    def test_file_explorer_windows_still_blocked(self):
        for title, process in [
            ("다운로드 - 파일 탐색기", "explorer.exe"),
            ("Downloads - File Explorer", "explorer.exe"),
            ("C:\\Users\\user\\Downloads", "explorer.exe"),  # full-path title
            ("문서 - 탐색기", "explorer.exe"),
            ("실행", "explorer.exe"),                      # Run dialog (explorer.exe)
            ("Run", "explorer.exe"),
        ]:
            self._set_window(title, process)
            status, body = self.h.request("GET", "/window")
            self.assertEqual(status, 200, title)
            self.assertTrue(body["blocked"], title)
            self.assertFalse(body["allowed"], title)
            self.assertEqual(self.h.request("POST", "/click", body={"x": 10, "y": 10})[0], 403, title)
            self.assertEqual(self.h.request("GET", "/screenshot")[0], 403, title)
        self.assertEqual(self.h.backend.actions, [])

    def test_explorer_shell_surface_helper(self):
        self.assertTrue(server.is_explorer_shell_surface("Program Manager", "explorer.exe"))
        self.assertTrue(server.is_explorer_shell_surface("", "explorer.exe"))
        self.assertTrue(server.is_explorer_shell_surface("프로그램 관리자", "EXPLORER.EXE"))
        self.assertFalse(server.is_explorer_shell_surface("다운로드 - 파일 탐색기", "explorer.exe"))
        self.assertFalse(server.is_explorer_shell_surface("Program Manager", "chrome.exe"))
        self.assertFalse(server.is_explorer_shell_surface("", ""))

    def test_unknown_empty_window_identity_is_never_allowed(self):
        self._set_window("", "")
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertFalse(body["allowed"])
        self.assertEqual(self.h.request("GET", "/screenshot")[0], 403)


# ==============================================================================
# 5b-2. v1.2.1 "설정" / "Settings" keyword scoping (Windows Settings only)
# ==============================================================================
class TestSettingsKeywordV121(BaseCase):
    config_overrides = {"allow_all_windows": True}

    def _set_window(self, title, process=""):
        self.h.backend.window_title = title
        self.h.backend.process = process

    def _assert_allowed(self, title, process):
        label = f"{title!r}/{process!r}"
        self._set_window(title, process)
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200, label)
        self.assertTrue(body["allowed"], label)
        self.assertFalse(body["blocked"], label)
        self.assertEqual(self.h.request("GET", "/screenshot")[0], 200, label)
        status, _ = self.h.request("POST", "/click", body={"x": 50, "y": 60})
        self.assertEqual(status, 200, label)
        status, _ = self.h.request("POST", "/hotkey", body={"keys": ["esc"]})
        self.assertEqual(status, 200, label)

    def _assert_blocked(self, title, process):
        label = f"{title!r}/{process!r}"
        self._set_window(title, process)
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200, label)
        self.assertTrue(body["blocked"], label)
        self.assertFalse(body["allowed"], label)
        self.assertEqual(self.h.request("GET", "/screenshot")[0], 403, label)
        for path, payload in [
            ("/click", {"x": 5, "y": 5}),
            ("/type", {"text": "test"}),
            ("/hotkey", {"keys": ["esc"]}),
        ]:
            status, body = self.h.request("POST", path, body=payload)
            self.assertEqual(status, 403, f"{path} {label}")
            self.assertEqual(body["error"], "window_blocked", f"{path} {label}")

    def test_capcut_settings_dialog_is_allowed(self):
        before = len(self.h.backend.actions)
        self._assert_allowed("설정", "CapCut.exe")
        self._assert_allowed("CapCut 설정", "capcut.exe")
        self._assert_allowed("Settings", "CapCut.exe")
        self.assertGreater(len(self.h.backend.actions), before)

    def test_normal_apps_settings_windows_are_allowed(self):
        for process in ("CapCut.exe", "chrome.exe", "msedge.exe", "notepad.exe",
                        "excel.exe", "winword.exe"):
            self._assert_allowed("설정", process)
            self._assert_allowed("Settings", process)
        self.assertEqual([a for a in self.h.backend.actions if a[0] == "type"], [])

    def test_windows_settings_host_processes_blocked(self):
        for process in ("SystemSettings.exe", "ImmersiveControlPanel.exe",
                        "ApplicationFrameHost.exe", "control.exe",
                        "rundll32.exe", "mmc.exe"):
            for title in ("설정", "Settings"):
                self._assert_blocked(title, process)
        self.assertEqual(self.h.backend.actions, [])

    def test_empty_or_unknown_process_with_settings_keyword_is_blocked(self):
        self._assert_blocked("설정", "")
        self._assert_blocked("Settings", "")
        self._assert_blocked("설정", "   ")
        self.assertEqual(self.h.backend.actions, [])

    def test_windows_settings_title_blocked_for_any_process(self):
        for title in ("Windows 설정", "Windows Settings", "windows 설정 - 홈"):
            self._assert_blocked(title, "chrome.exe")
        self._assert_blocked("Windows 설정", "CapCut.exe")
        self.assertEqual(self.h.backend.actions, [])

    def test_other_blocked_keywords_still_win_with_any_process(self):
        for title, process in [
            ("PowerShell", "CapCut.exe"),
            ("관리자: Windows PowerShell", "CapCut.exe"),
            ("명령 프롬프트", "CapCut.exe"),
            ("카카오톡", "CapCut.exe"),
            ("은행 - 설정", "CapCut.exe"),
            ("인증서", "CapCut.exe"),
            ("작업 관리자", "CapCut.exe"),
            ("레지스트리 편집기", "CapCut.exe"),
            ("제어판", "CapCut.exe"),
            ("다운로드 - 파일 탐색기", "explorer.exe"),
            ("설정 - 보안", "chrome.exe"),
        ]:
            self._assert_blocked(title, process)
        self.assertEqual(self.h.backend.actions, [])

    def test_settings_helpers_and_shipped_keyword_list(self):
        kws = json.loads((PKG_DIR / "config.json").read_text(encoding="utf-8-sig"))["blocked_window_keywords"]
        self.assertEqual(server.find_blocked_keywords("설정", "CapCut.exe", kws), [])
        self.assertEqual(server.find_blocked_keywords("Settings", "chrome.exe", kws), [])
        hits = server.find_blocked_keywords("설정", "SystemSettings.exe", kws)
        self.assertIn("설정", hits)
        self.assertIn("Settings", hits)
        self.assertIn("Settings", server.find_blocked_keywords("Settings", "SystemSettings.exe", kws))
        self.assertTrue(server.find_blocked_keywords("설정", "", kws))
        self.assertTrue(server.find_blocked_keywords("Windows 설정", "chrome.exe", kws))
        self.assertEqual(server.find_blocked_keywords("PowerShell", "CapCut.exe", kws), ["PowerShell"])
        self.assertTrue(server.is_windows_settings_title("Windows Settings"))
        self.assertTrue(server.is_windows_settings_title("Windows 설정"))
        self.assertFalse(server.is_windows_settings_title("CapCut 설정"))
        self.assertTrue(server.is_settings_process_blocked(""))
        self.assertTrue(server.is_settings_process_blocked("SystemSettings.exe"))
        self.assertFalse(server.is_settings_process_blocked("CapCut.exe"))


# ==============================================================================
# 5c. v1.1 mouse / GUI endpoints (/move /double_click /drag /scroll, /click.clicks)
# ==============================================================================
class TestMouseActions(BaseCase):
    config_overrides = {"allow_all_windows": True}

    def setUp(self):
        super().setUp()
        self.h.backend.window_title = "CapCut"
        self.h.backend.process = "CapCut.exe"

    def test_move_success_defaults_and_validation(self):
        status, body = self.h.request("POST", "/move", body={"x": 100, "y": 200, "duration": 0.5})
        self.assertEqual(status, 200)
        self.assertEqual(body["moved"], [100, 200])
        self.assertEqual(body["duration"], 0.5)
        self.assertEqual(self.h.backend.actions[-1], ("move", 100, 200, 0.5))

        # duration omitted -> 0.0 (instant); screen corners accepted
        status, body = self.h.request("POST", "/move", body={"x": 0, "y": 1079})
        self.assertEqual(status, 200)
        self.assertEqual(body["duration"], 0.0)
        self.assertEqual(self.h.backend.actions[-1], ("move", 0, 1079, 0.0))
        status, body = self.h.request("POST", "/move", body={"x": 1919, "y": 0, "duration": 2})
        self.assertEqual(status, 200)
        self.assertEqual(body["duration"], 2.0)

        for payload in [
            {"x": -1, "y": 10},
            {"x": 1920, "y": 10},
            {"x": 10, "y": 1080},
            {"x": 99999, "y": 99999},
        ]:
            status, body = self.h.request("POST", "/move", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "out_of_bounds", payload)
        for payload in [
            {"x": "10", "y": 10},
            {"x": True, "y": 10},
            {"x": 10.5, "y": 10},
            {"y": 10},
            {},
        ]:
            status, body = self.h.request("POST", "/move", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_coordinates", payload)
        for duration in (-0.1, 2.01, "0.5", True, None, [1], float("nan"), float("inf")):
            payload = {"x": 10, "y": 10, "duration": duration}
            status, body = self.h.request("POST", "/move", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_duration", payload)
        self.assertEqual(len(self.h.backend.actions), 3)

    def test_double_click_success_and_validation(self):
        status, body = self.h.request("POST", "/double_click", body={"x": 50, "y": 60})
        self.assertEqual(status, 200)
        self.assertEqual(body["double_clicked"], [50, 60])
        self.assertEqual(body["button"], "left")
        self.assertEqual(self.h.backend.actions[-1], ("double_click", 50, 60, "left"))

        status, body = self.h.request(
            "POST", "/double_click", body={"x": 1919, "y": 1079, "button": "right"})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1], ("double_click", 1919, 1079, "right"))

        for payload in [
            {"x": -1, "y": 5}, {"x": 1920, "y": 5}, {"x": 10, "y": 1080},
        ]:
            status, body = self.h.request("POST", "/double_click", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "out_of_bounds", payload)
        for payload in [
            {"y": 5}, {}, {"x": True, "y": 5}, {"x": "10", "y": 5}, {"x": 10.5, "y": 5},
        ]:
            status, body = self.h.request("POST", "/double_click", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_coordinates", payload)
        for button in ("side", "", "double", None, 1):
            status, body = self.h.request("POST", "/double_click", body={"x": 10, "y": 10, "button": button})
            self.assertEqual(status, 400, button)
            self.assertEqual(body["error"], "invalid_button", button)
        self.assertEqual(len(self.h.backend.actions), 2)

    def test_drag_success_bounds_and_validation(self):
        status, body = self.h.request(
            "POST", "/drag", body={"x1": 10, "y1": 20, "x2": 300, "y2": 400, "duration": 1.2})
        self.assertEqual(status, 200)
        self.assertEqual(body["dragged"], [10, 20, 300, 400])
        self.assertEqual(body["duration"], 1.2)
        self.assertEqual(body["button"], "left")
        self.assertEqual(self.h.backend.actions[-1], ("drag", 10, 20, 300, 400, 1.2, "left"))

        # duration defaults to 0.5; full screen span accepted
        status, body = self.h.request(
            "POST", "/drag", body={"x1": 0, "y1": 0, "x2": 1919, "y2": 1079, "button": "right"})
        self.assertEqual(status, 200)
        self.assertEqual(body["duration"], 0.5)
        self.assertEqual(self.h.backend.actions[-1], ("drag", 0, 0, 1919, 1079, 0.5, "right"))
        status, body = self.h.request(
            "POST", "/drag", body={"x1": 1, "y1": 1, "x2": 2, "y2": 2, "duration": 0.1})
        self.assertEqual(status, 200)
        status, body = self.h.request(
            "POST", "/drag", body={"x1": 1, "y1": 1, "x2": 2, "y2": 2, "duration": 5})
        self.assertEqual(status, 200)
        self.assertEqual(body["duration"], 5.0)

        # either endpoint out of bounds rejects the whole drag
        for payload in [
            {"x1": -1, "y1": 0, "x2": 10, "y2": 10},
            {"x1": 0, "y1": -1, "x2": 10, "y2": 10},
            {"x1": 0, "y1": 0, "x2": 1920, "y2": 10},
            {"x1": 0, "y1": 0, "x2": 10, "y2": 1080},
            {"x1": 0, "y1": 1080, "x2": 10, "y2": 10},
        ]:
            status, body = self.h.request("POST", "/drag", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "out_of_bounds", payload)

        for payload in [
            {"x1": 0, "y1": 0, "x2": 10}, {},
            {"x1": "0", "y1": 0, "x2": 10, "y2": 10},
            {"x1": 0.5, "y1": 0, "x2": 10, "y2": 10},
            {"x1": True, "y1": 0, "x2": 10, "y2": 10},
        ]:
            status, body = self.h.request("POST", "/drag", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_coordinates", payload)

        for duration in (0, 0.09, 5.01, "1", True, None, float("nan"), float("inf")):
            payload = {"x1": 1, "y1": 1, "x2": 2, "y2": 2, "duration": duration}
            status, body = self.h.request("POST", "/drag", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_duration", payload)

        status, body = self.h.request(
            "POST", "/drag", body={"x1": 1, "y1": 1, "x2": 2, "y2": 2, "button": "side"})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_button")
        self.assertEqual(len(self.h.backend.actions), 4)

    def test_scroll_success_and_validation(self):
        status, body = self.h.request("POST", "/scroll", body={"x": 500, "y": 600, "dy": -3})
        self.assertEqual(status, 200)
        self.assertEqual(body["scrolled"], [500, 600])
        self.assertEqual((body["dx"], body["dy"]), (0, -3))
        self.assertEqual(self.h.backend.actions[-1], ("scroll", 500, 600, 0, -3))

        status, body = self.h.request("POST", "/scroll", body={"x": 0, "y": 0, "dx": 5, "dy": 10})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1], ("scroll", 0, 0, 5, 10))

        # +/-100 accepted, +/-101 rejected
        status, _ = self.h.request("POST", "/scroll", body={"x": 10, "y": 10, "dx": 100, "dy": -100})
        self.assertEqual(status, 200)
        for dx, dy in [(101, 0), (0, -101), (-101, 0)]:
            status, body = self.h.request("POST", "/scroll", body={"x": 10, "y": 10, "dx": dx, "dy": dy})
            self.assertEqual(status, 400, (dx, dy))
            self.assertEqual(body["error"], "scroll_out_of_range")

        # both zero / malformed scroll amounts
        for payload in [
            {"x": 10, "y": 10},
            {"x": 10, "y": 10, "dx": 0, "dy": 0},
            {"x": 10, "y": 10, "dy": "3"},
            {"x": 10, "y": 10, "dy": True},
            {"x": 10, "y": 10, "dy": 1.5},
            {"x": 10, "y": 10, "dx": None, "dy": 1},
        ]:
            status, body = self.h.request("POST", "/scroll", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_scroll", payload)

        for payload in [
            {"x": -1, "y": 10, "dy": 1},
            {"x": 1920, "y": 10, "dy": 1},
            {"x": 10, "y": 1080, "dy": 1},
        ]:
            status, body = self.h.request("POST", "/scroll", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "out_of_bounds", payload)
        for payload in [
            {"y": 10, "dy": 1}, {"x": "10", "y": 10, "dy": 1}, {},
        ]:
            status, body = self.h.request("POST", "/scroll", body=payload)
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["error"], "invalid_coordinates", payload)

        self.assertEqual(len(self.h.backend.actions), 3)

    def test_click_supports_clicks_1_or_2_backward_compatible(self):
        status, body = self.h.request("POST", "/click", body={"x": 10, "y": 20})
        self.assertEqual(status, 200)
        self.assertEqual(body["clicks"], 1)
        self.assertEqual(self.h.backend.actions[-1], ("click", 10, 20, "left"))

        status, body = self.h.request("POST", "/click", body={"x": 10, "y": 20, "clicks": 1})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1], ("click", 10, 20, "left"))

        status, body = self.h.request(
            "POST", "/click", body={"x": 30, "y": 40, "clicks": 2, "button": "right"})
        self.assertEqual(status, 200)
        self.assertEqual(body["clicks"], 2)
        self.assertEqual(self.h.backend.actions[-1], ("click", 30, 40, "right", 2))

        for bad in (0, 3, -1, "2", True, 1.5, 1.0, None, [2]):
            status, body = self.h.request("POST", "/click", body={"x": 10, "y": 10, "clicks": bad})
            self.assertEqual(status, 400, repr(bad))
            self.assertEqual(body["error"], "invalid_clicks", repr(bad))
        self.assertEqual(len(self.h.backend.actions), 3)

    def test_new_mouse_endpoints_blocked_when_paused(self):
        status, _ = self.h.request("POST", "/control/pause", body={})
        self.assertEqual(status, 200)
        for path, payload in [
            ("/move", {"x": 10, "y": 10}),
            ("/double_click", {"x": 10, "y": 10}),
            ("/drag", {"x1": 1, "y1": 1, "x2": 2, "y2": 2}),
            ("/scroll", {"x": 10, "y": 10, "dy": 1}),
            ("/click", {"x": 10, "y": 10, "clicks": 2}),
        ]:
            status, body = self.h.request("POST", path, body=payload)
            self.assertEqual(status, 503, path)
            self.assertEqual(body["error"], "paused", path)
        self.assertEqual(self.h.backend.actions, [])
        (self.h.base / "state" / "paused.flag").unlink()
        status, _ = self.h.request("POST", "/scroll", body={"x": 10, "y": 10, "dy": 1})
        self.assertEqual(status, 200)

    def test_new_mouse_endpoints_require_authentication(self):
        endpoints = [
            ("/move", {"x": 10, "y": 10}),
            ("/double_click", {"x": 10, "y": 10}),
            ("/drag", {"x1": 1, "y1": 1, "x2": 2, "y2": 2}),
            ("/scroll", {"x": 10, "y": 10, "dy": 1}),
        ]
        # 4 missing-token attempts (stays under the 5-failure lockout)
        for path, payload in endpoints:
            status, body = self.h.request("POST", path, body=payload, omit=("auth",))
            self.assertEqual(status, 401, path)
            self.assertEqual(body["error"], "missing_token", path)
        # a valid request still succeeds and clears the failure counter
        status, _ = self.h.request("POST", "/move", body={"x": 10, "y": 10})
        self.assertEqual(status, 200)
        # missing nonce / stale timestamp also rejected
        status, body = self.h.request("POST", "/scroll", body={"x": 10, "y": 10, "dy": 1},
                                      omit=("nonce",))
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "bad_nonce")
        status, body = self.h.request("POST", "/drag", body={"x1": 1, "y1": 1, "x2": 2, "y2": 2},
                                      ts=int(time.time()) - 600)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "stale_timestamp")
        # replayed nonce rejected on a new endpoint too
        nonce = secrets.token_hex(16)
        ts = int(time.time())
        s1, _ = self.h.request("POST", "/double_click", body={"x": 5, "y": 5}, ts=ts, nonce=nonce)
        self.assertEqual(s1, 200)
        s2, body = self.h.request("POST", "/double_click", body={"x": 5, "y": 5}, ts=ts, nonce=nonce)
        self.assertEqual(s2, 401)
        self.assertEqual(body["error"], "replayed_nonce")
        self.assertEqual(len(self.h.backend.actions), 2)

    def test_mouse_actions_are_audited(self):
        self.h.request("POST", "/drag", body={"x1": 10, "y1": 20, "x2": 300, "y2": 400, "duration": 1.2})
        self.h.request("POST", "/scroll", body={"x": 500, "y": 600, "dy": -3})
        self.h.request("POST", "/move", body={"x": 1, "y": 2})
        self.h.request("POST", "/double_click", body={"x": 3, "y": 4})
        log = (self.h.base / "logs" / "audit.log").read_text(encoding="utf-8")
        entries = [json.loads(ln) for ln in log.splitlines() if ln.strip()]
        reqs = [e for e in entries if e.get("event") == "request"]
        drag = [e for e in reqs if e.get("action") == "drag"]
        scroll = [e for e in reqs if e.get("action") == "scroll"]
        move = [e for e in reqs if e.get("action") == "move"]
        dbl = [e for e in reqs if e.get("action") == "double_click"]
        self.assertEqual((drag[-1]["x1"], drag[-1]["y2"]), (10, 400))
        self.assertEqual((scroll[-1]["x"], scroll[-1]["dy"]), (500, -3))
        self.assertEqual((move[-1]["x"], move[-1]["y"]), (1, 2))
        self.assertEqual((dbl[-1]["x"], dbl[-1]["y"]), (3, 4))
        self.assertNotIn(self.h.token, log)


# ==============================================================================
# 5d. v1.0 strict allowlist mode stays intact when allow_all_windows=false
# ==============================================================================
class TestStrictModeBackwardCompat(BaseCase):
    config_overrides = {"allow_all_windows": False}

    def test_strict_allowlist_still_blocks_unknown_windows_for_all_actions(self):
        self.h.backend.window_title = "Calculator"
        self.h.backend.process = "calc.exe"
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertIs(body["allow_all_windows"], False)
        self.assertFalse(body["allowed"])
        for path, payload in [
            ("/move", {"x": 10, "y": 10}),
            ("/double_click", {"x": 10, "y": 10}),
            ("/drag", {"x1": 1, "y1": 1, "x2": 2, "y2": 2}),
            ("/scroll", {"x": 10, "y": 10, "dy": 1}),
            ("/click", {"x": 10, "y": 10}),
        ]:
            status, body = self.h.request("POST", path, body=payload)
            self.assertEqual(status, 403, path)
            self.assertEqual(body["error"], "window_blocked", path)
        self.assertEqual(self.h.request("GET", "/screenshot")[0], 403)
        self.assertEqual(self.h.backend.actions, [])

    def test_strict_mode_desktop_is_not_allowed(self):
        self.h.backend.window_title = "Program Manager"
        self.h.backend.process = "explorer.exe"
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertFalse(body["allowed"])
        self.assertFalse(body["blocked"])
        self.assertEqual(self.h.request("POST", "/click", body={"x": 5, "y": 5})[0], 403)

    def test_strict_mode_allowlisted_window_supports_new_endpoints(self):
        self.h.backend.window_title = "제목 없음 - 메모장"
        self.h.backend.process = "notepad.exe"
        for path, payload in [
            ("/move", {"x": 10, "y": 10}),
            ("/double_click", {"x": 10, "y": 10}),
            ("/drag", {"x1": 1, "y1": 1, "x2": 2, "y2": 2}),
            ("/scroll", {"x": 10, "y": 10, "dy": 1}),
            ("/click", {"x": 10, "y": 10, "clicks": 2}),
        ]:
            status, body = self.h.request("POST", path, body=payload)
            self.assertEqual(status, 200, path)
        self.assertEqual(len(self.h.backend.actions), 5)


# ==============================================================================
# 6. File sandbox
# ==============================================================================
class TestFileSandbox(BaseCase):
    def test_write_read_list_inside_work_dir(self):
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "notes/hello.txt", "content": "안녕하세요\nline2"})
        self.assertEqual(status, 200)
        self.assertEqual(body["size"], len("안녕하세요\nline2".encode("utf-8")))
        self.assertTrue((self.h.work / "notes" / "hello.txt").exists())

        status, body = self.h.request("POST", "/files/read", body={"path": "notes/hello.txt"})
        self.assertEqual(status, 200)
        self.assertEqual(body["content"], "안녕하세요\nline2")

        status, body = self.h.request("POST", "/files/list", body={"path": ""})
        self.assertEqual(status, 200)
        names = {e["name"]: e for e in body["entries"]}
        self.assertIn("notes", names)
        self.assertEqual(names["notes"]["type"], "dir")

        # absolute path that stays inside work_dir is fine
        inside_abs = str((self.h.work / "notes" / "hello.txt").resolve())
        status, body = self.h.request("POST", "/files/read", body={"path": inside_abs})
        self.assertEqual(status, 200)
        self.assertEqual(body["content"], "안녕하세요\nline2")

    def test_path_traversal_blocked(self):
        secret = self.h.base / "outside-secret.txt"
        secret.write_text("TOP SECRET", encoding="utf-8")

        traversals = [
            ("/files/read", {"path": "../outside-secret.txt"}),
            ("/files/read", {"path": "../outside-secret.txt".replace("/", os.sep)}),
            ("/files/read", {"path": "sub/../../outside-secret.txt"}),
            ("/files/read", {"path": str(secret.resolve())}),
            ("/files/read", {"path": "/etc/passwd"}),
            ("/files/read", {"path": ".."}),
            ("/files/list", {"path": ".."}),
            ("/files/list", {"path": "/"}),
            ("/files/write", {"path": "../evil.txt", "content": "pwned"}),
            ("/files/write", {"path": str(self.h.base / "evil2.txt"), "content": "pwned"}),
            ("/files/read", {"path": "a\x00b"}),
        ]
        for path, payload in traversals:
            status, body = self.h.request("POST", path, body=payload)
            self.assertIn(status, (400, 403), f"{path} {payload!r}")
            self.assertEqual(body.get("error"), "path_not_allowed", f"{path} {payload!r}")
        self.assertFalse((self.h.base / "evil.txt").exists())
        self.assertFalse((self.h.base / "evil2.txt").exists())
        self.assertEqual((self.h.base / "outside-secret.txt").read_text(encoding="utf-8"), "TOP SECRET")

    def test_symlink_escape_blocked(self):
        secret = self.h.base / "target-outside.txt"
        secret.write_text("OUTSIDE", encoding="utf-8")
        link = self.h.work / "escape-link.txt"
        try:
            os.symlink(secret, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported here")
        status, body = self.h.request("POST", "/files/read", body={"path": "escape-link.txt"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "path_not_allowed")
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "escape-link.txt", "content": "overwrite"})
        self.assertEqual(status, 403)
        self.assertEqual(secret.read_text(encoding="utf-8"), "OUTSIDE")
        # list must not leak symlink target size
        status, body = self.h.request("POST", "/files/list", body={"path": ""})
        entry = next(e for e in body["entries"] if e["name"] == "escape-link.txt")
        self.assertEqual(entry["type"], "symlink")
        self.assertEqual(entry["size"], 0)

    def test_file_size_limit_2mb(self):
        big = "A" * (server.MAX_FILE_BYTES + 1)
        status, body = self.h.request("POST", "/files/write", body={"path": "big.txt", "content": big})
        self.assertEqual(status, 413)
        self.assertEqual(body["error"], "file_too_large")
        self.assertFalse((self.h.work / "big.txt").exists())

        # read side: pre-existing >2MB file is refused
        (self.h.work / "big2.txt").write_bytes(b"B" * (server.MAX_FILE_BYTES + 1))
        status, body = self.h.request("POST", "/files/read", body={"path": "big2.txt"})
        self.assertEqual(status, 413)

        # exactly 2MB is allowed
        ok_text = "C" * server.MAX_FILE_BYTES
        status, _ = self.h.request("POST", "/files/write", body={"path": "max.txt", "content": ok_text})
        self.assertEqual(status, 200)

    def test_missing_and_invalid_paths(self):
        status, body = self.h.request("POST", "/files/read", body={"path": "nope.txt"})
        self.assertEqual(status, 404)
        status, _ = self.h.request("POST", "/files/read", body={"path": ""})
        self.assertEqual(status, 400)
        status, _ = self.h.request("POST", "/files/write", body={"path": "", "content": "x"})
        self.assertEqual(status, 400)
        status, _ = self.h.request("POST", "/files/write", body={"path": "x.txt"})
        self.assertEqual(status, 400)
        # list on a regular file -> 400, list on a missing dir -> 404
        (self.h.work / "plain.txt").write_text("x", encoding="utf-8")
        status, body = self.h.request("POST", "/files/list", body={"path": "plain.txt"})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "not_a_directory")
        status, _ = self.h.request("POST", "/files/list", body={"path": "missing-dir"})
        self.assertEqual(status, 404)
        # read/write on a directory -> 400
        status, _ = self.h.request("POST", "/files/read", body={"path": ""})
        self.assertEqual(status, 400)

    def test_no_delete_endpoint(self):
        (self.h.work / "keep.txt").write_text("keep", encoding="utf-8")
        for path in ("/files/delete", "/files/remove", "/files/unlink"):
            status, body = self.h.request("POST", path, body={"path": "keep.txt"})
            self.assertEqual(status, 404)
            self.assertEqual(body["error"], "not_found")
        self.assertTrue((self.h.work / "keep.txt").exists())


# ==============================================================================
# 6b. v1.2.4 binary / image direct upload (POST /files/write content_base64)
# ==============================================================================
class TestBinaryUploadV124(BaseCase):
    @staticmethod
    def _b64(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    def test_base64_jpg_and_png_write_exact_bytes_and_sha256(self):
        jpeg = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 16 + b"\xff\xd9"
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "photo.jpg", "content_base64": self._b64(jpeg)})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["ok"])
        self.assertEqual(body["path"], "photo.jpg")
        self.assertEqual(body["bytes"], len(jpeg))
        self.assertEqual(body["sha256"], hashlib.sha256(jpeg).hexdigest())
        self.assertEqual((self.h.work / "photo.jpg").read_bytes(), jpeg)

        png = b"\x89PNG\r\n\x1a\n" + secrets.token_bytes(2048)
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "photos/cat.png", "content_base64": self._b64(png)})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["path"], "photos/cat.png")
        self.assertEqual(body["bytes"], len(png))
        self.assertEqual(body["sha256"], hashlib.sha256(png).hexdigest())
        self.assertEqual((self.h.work / "photos" / "cat.png").read_bytes(), png)

    def test_all_allow_listed_extensions_accepted(self):
        data = b"\x00\x01\x02binary-ish" * 4
        expected = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".pdf",
                    ".txt", ".csv", ".json", ".html", ".mp3", ".wav", ".mp4"}
        self.assertEqual(set(server.BINARY_UPLOAD_EXTENSIONS), expected)
        for ext in sorted(expected):
            status, body = self.h.request("POST", "/files/write",
                                          body={"path": f"files/sample{ext}",
                                                "content_base64": self._b64(data)})
            self.assertEqual(status, 200, (ext, body))
            self.assertEqual(body["bytes"], len(data))
            self.assertEqual(body["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual((self.h.work / "files" / f"sample{ext}").read_bytes(), data)

    def test_executable_and_unknown_extensions_rejected(self):
        b64 = self._b64(b"MZ\x90\x00fake-executable")
        for name in ("evil.exe", "run.BAT", "script.ps1", "x.cmd", "x.vbs", "x.scr",
                     "x.msi", "x.dll", "x.js", "x.py", "x.sh", "x.lnk", "x.hta",
                     "photo.jpg.exe", "noext", "dir.d/evil"):
            status, body = self.h.request("POST", "/files/write",
                                          body={"path": f"bad/{name}", "content_base64": b64})
            self.assertEqual(status, 403, (name, body))
            self.assertEqual(body["error"], "extension_not_allowed", (name, body))
            self.assertFalse((self.h.work / "bad" / name).exists(), name)
        self.assertFalse((self.h.work / "bad").exists())

    def test_invalid_base64_rejected(self):
        for bad in ("!!!not-base64!!!", "AAA", "AA=A", "AAAA\n", "AAAA ", "\u00e9\u00e9\u00e9", "AAA=extra"):
            status, body = self.h.request("POST", "/files/write",
                                          body={"path": "bad.jpg", "content_base64": bad})
            self.assertEqual(status, 400, (bad, body))
            self.assertEqual(body["error"], "invalid_base64", (bad, body))
            self.assertFalse((self.h.work / "bad.jpg").exists())
        for not_str in (123, None, ["AAAA"], {"b64": "AAAA"}, True):
            status, body = self.h.request("POST", "/files/write",
                                          body={"path": "bad.jpg", "content_base64": not_str})
            self.assertEqual(status, 400, (not_str, body))
            self.assertEqual(body["error"], "invalid_content", (not_str, body))
        self.assertFalse((self.h.work / "bad.jpg").exists())

    def test_content_and_content_base64_conflict_and_text_path_unchanged(self):
        b64 = self._b64(b"image-bytes")
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "both.jpg", "content": "hello",
                                            "content_base64": b64})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "conflicting_content")
        self.assertFalse((self.h.work / "both.jpg").exists())

        status, body = self.h.request("POST", "/files/write", body={"path": "none.jpg"})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_content")
        self.assertFalse((self.h.work / "none.jpg").exists())

        # the UTF-8 text path is unchanged: same response shape ("size"), 2 MB cap
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "note.txt", "content": "안녕하세요"})
        self.assertEqual(status, 200)
        self.assertEqual(body["size"], len("안녕하세요".encode("utf-8")))
        self.assertNotIn("bytes", body)
        self.assertNotIn("sha256", body)
        self.assertEqual((self.h.work / "note.txt").read_text(encoding="utf-8"), "안녕하세요")

    def test_base64_path_traversal_blocked(self):
        b64 = self._b64(b"\xff\xd8\xff\xe0outside-attempt")
        outside = self.h.base / "evil.jpg"
        absolute_outside = str((self.h.base / "evil-abs.jpg").resolve())
        attempts = ["../evil.jpg", "../evil.jpg".replace("/", os.sep),
                    "sub/../../evil.jpg", absolute_outside, "/etc/evil.jpg", ".."]
        for rel in attempts:
            status, body = self.h.request("POST", "/files/write",
                                          body={"path": rel, "content_base64": b64})
            self.assertIn(status, (400, 403), (rel, body))
            self.assertEqual(body["error"], "path_not_allowed", (rel, body))
        self.assertFalse(outside.exists())
        self.assertFalse((self.h.base / "evil-abs.jpg").exists())

    def test_base64_symlink_escape_blocked(self):
        outside = self.h.base / "target-outside.jpg"
        outside.write_bytes(b"OUTSIDE")
        link = self.h.work / "escape-link.jpg"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported here")
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "escape-link.jpg",
                                            "content_base64": self._b64(b"\xff\xd8pwn")})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "path_not_allowed")
        self.assertEqual(outside.read_bytes(), b"OUTSIDE")

    def test_oversized_base64_payload_rejected(self):
        over = b"\xff\xd8" + b"A" * (server.MAX_BINARY_FILE_BYTES - 1)
        self.assertEqual(len(over), server.MAX_BINARY_FILE_BYTES + 1)
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "big.jpg", "content_base64": self._b64(over)})
        self.assertEqual(status, 413, body)
        self.assertEqual(body["error"], "file_too_large")
        self.assertFalse((self.h.work / "big.jpg").exists())

        # exactly 10 MB decoded is accepted
        exact = b"\xff\xd8" + b"B" * (server.MAX_BINARY_FILE_BYTES - 2)
        self.assertEqual(len(exact), server.MAX_BINARY_FILE_BYTES)
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "max.jpg", "content_base64": self._b64(exact)})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["bytes"], server.MAX_BINARY_FILE_BYTES)
        self.assertEqual(body["sha256"], hashlib.sha256(exact).hexdigest())
        self.assertEqual((self.h.work / "max.jpg").stat().st_size, server.MAX_BINARY_FILE_BYTES)

        # far over the cap is refused before decoding (413 file_too_large)
        huge = "A" * (((server.MAX_BINARY_FILE_BYTES + 2) // 3) * 4 + 8)
        status, body = self.h.request("POST", "/files/write",
                                      body={"path": "huge.jpg", "content_base64": huge})
        self.assertEqual(status, 413, body)
        self.assertEqual(body["error"], "file_too_large")
        self.assertFalse((self.h.work / "huge.jpg").exists())

    def test_write_body_over_limit_rejected_before_read(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.h.port, timeout=10)
        try:
            conn.putrequest("POST", "/files/write")
            conn.putheader("Authorization", f"Bearer {self.h.token}")
            conn.putheader("X-Timestamp", str(int(self.h.now_fn())))
            conn.putheader("X-Nonce", secrets.token_hex(16))
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(server.MAX_WRITE_BODY_BYTES + 1))
            conn.endheaders()
            resp = conn.getresponse()
            status = resp.status
            parsed = json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()
        self.assertEqual(status, 413)
        self.assertEqual(parsed["error"], "payload_too_large")

        # other endpoints keep the 4 MB body cap (Content-Length check)
        conn = http.client.HTTPConnection("127.0.0.1", self.h.port, timeout=10)
        try:
            conn.putrequest("POST", "/type")
            conn.putheader("Authorization", f"Bearer {self.h.token}")
            conn.putheader("X-Timestamp", str(int(self.h.now_fn())))
            conn.putheader("X-Nonce", secrets.token_hex(16))
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(server.MAX_BODY_BYTES + 1))
            conn.endheaders()
            resp = conn.getresponse()
            status = resp.status
            parsed = json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()
        self.assertEqual(status, 413)
        self.assertEqual(parsed["error"], "payload_too_large")

    def test_audit_log_records_upload_without_payload(self):
        data = b"\xff\xd8SECRET-SCREEN-BYTES-0123456789"
        b64 = self._b64(data)
        status, _ = self.h.request("POST", "/files/write",
                                   body={"path": "shot.jpg", "content_base64": b64})
        self.assertEqual(status, 200)
        log_text = (self.h.base / "logs" / "audit.log").read_text(encoding="utf-8")
        entries = [json.loads(ln) for ln in log_text.splitlines() if ln.strip()]
        last = [e for e in entries if e.get("action") == "files_write"][-1]
        self.assertEqual(last["file"], "shot.jpg")
        self.assertEqual(last["mode"], "base64")
        self.assertEqual(last["size"], len(data))
        self.assertEqual(last["sha256"], hashlib.sha256(data).hexdigest()[:16])
        self.assertNotIn(b64, log_text)
        self.assertNotIn("SECRET-SCREEN-BYTES", log_text)


# ==============================================================================
# 7. App launch allowlist
# ==============================================================================
class TestAppLaunch(BaseCase):
    def test_empty_allowed_apps_denies_everything(self):
        self.assertEqual(self.h.config["allowed_apps"], {})
        for app in ("notepad", "cmd", "calc", "C:\\Windows\\System32\\cmd.exe"):
            status, body = self.h.request("POST", "/app/launch", body={"app": app})
            self.assertEqual(status, 403, app)
            self.assertEqual(body["error"], "app_not_allowed")
        self.assertEqual(self.h.backend.actions, [])

    def test_only_configured_app_keys_launch(self):
        self.h.config["allowed_apps"] = {
            "notepad": "C:\\Windows\\System32\\notepad.exe",
            "notes2": {"path": "C:\\Apps\\safe.exe", "args": ["--safe"]},
        }
        status, body = self.h.request("POST", "/app/launch", body={"app": "notepad"})
        self.assertEqual(status, 200)
        self.assertEqual(body["pid"], 4242)
        self.assertEqual(self.h.backend.actions[-1],
                         ("launch", "C:\\Windows\\System32\\notepad.exe", ()))

        status, _ = self.h.request("POST", "/app/launch", body={"app": "notes2"})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1],
                         ("launch", "C:\\Apps\\safe.exe", ("--safe",)))

        # arbitrary path / unknown key is refused
        for payload in [
            {"app": "cmd"},
            {"app": "C:\\Windows\\System32\\cmd.exe"},
            {"app": ""},
            {},
            {"app": None},
        ]:
            status, _ = self.h.request("POST", "/app/launch", body=payload)
            self.assertIn(status, (400, 403), payload)

        # an extra "path" field in the request is ignored: only the configured
        # exe is launched, never the path supplied by the caller
        status, _ = self.h.request("POST", "/app/launch",
                                   body={"app": "notepad", "path": "C:\\Windows\\System32\\cmd.exe"})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1],
                         ("launch", "C:\\Windows\\System32\\notepad.exe", ()))


# ==============================================================================
# 8. No shell endpoint anywhere
# ==============================================================================
class TestNoShellEscape(BaseCase):
    def test_unknown_and_shell_routes_return_404(self):
        for method in ("POST", "GET"):
            for path in ("/shell", "/exec", "/run", "/command", "/cmd", "/system",
                         "/shell/exec", "/app/shell", "/control/exec"):
                status, body = self.h.request(method, path, body={"cmd": "whoami"} if method == "POST" else None)
                self.assertEqual(status, 404, f"{method} {path}")
                self.assertEqual(body["error"], "not_found")

    def test_route_table_is_exact_and_has_no_shell(self):
        self.assertEqual(set(server.ALLOWED_ROUTE_KEYS), EXPECTED_ROUTES)
        for _, path in server.ALLOWED_ROUTE_KEYS:
            for bad in ("shell", "exec", "cmd", "run", "command", "delete"):
                self.assertNotIn(bad, path.lower())

    def test_source_contains_no_shell_execution(self):
        src = (PKG_DIR / "server.py").read_text(encoding="utf-8")
        for forbidden in [
            r"os\.system\s*\(", r"os\.popen\s*\(", r"shell\s*=\s*True",
            r"subprocess\.call\s*\(", r"subprocess\.run\s*\(", r"subprocess\.check_output\s*\(",
            r"subprocess\.getoutput\s*\(", r"pty\.spawn\s*\(", r"(?<![\w.])eval\s*\(",
            r"(?<![\w.])exec\s*\(", r"__import__\s*\(",
        ]:
            self.assertIsNone(re.search(forbidden, src), f"forbidden pattern in server.py: {forbidden}")
        # the only process spawn is the allow-listed app launcher, with shell=False
        self.assertEqual(len(re.findall(r"subprocess\.Popen\s*\(", src)), 1)
        self.assertIn("shell=False", src)

    def test_methods_other_than_get_post_rejected(self):
        status, _ = self.h.request("PUT", "/files/write", body={"path": "a.txt", "content": "x"})
        self.assertEqual(status, 405)
        status, _ = self.h.request("DELETE", "/files/write", body={"path": "a.txt"})
        self.assertEqual(status, 405)


# ==============================================================================
# 9. Audit log hygiene
# ==============================================================================
class TestAuditLog(BaseCase):
    def test_audit_log_records_requests_without_secrets(self):
        typed_secret = "SUPER-SECRET-TEXT-1234-5678-안녕"
        wrong_token = "WRONG-TOKEN-MUST-NOT-LEAK"
        nonce_type = secrets.token_hex(16)
        nonce_shot = secrets.token_hex(16)

        s, _ = self.h.request("POST", "/type", body={"text": typed_secret}, nonce=nonce_type)
        self.assertEqual(s, 200)
        s, shot = self.h.request("GET", "/screenshot", nonce=nonce_shot)
        self.assertEqual(s, 200)
        image_b64 = shot["image_base64"]
        self.assertGreater(len(image_b64), 40)

        # failed auth with a wrong token (do this last-ish; 1 failure < lockout)
        s, _ = self.h.request("GET", "/window", token=wrong_token)
        self.assertEqual(s, 401)

        # file write content must not appear either
        s, _ = self.h.request("POST", "/files/write",
                              body={"path": "a.txt", "content": "FILE-CONTENT-ORIGINAL"})
        self.assertEqual(s, 200)

        log_path = self.h.base / "logs" / "audit.log"
        self.assertTrue(log_path.exists())
        log_text = log_path.read_text(encoding="utf-8")
        lines = [ln for ln in log_text.splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 4)
        entries = [json.loads(ln) for ln in lines]
        for e in entries:
            self.assertIn("ts", e)
            self.assertIn("time", e)
            self.assertIn("event", e)

        # request entries exist with status codes
        reqs = [e for e in entries if e["event"] == "request"]
        type_entries = [e for e in reqs if e.get("action") == "type"]
        self.assertEqual(len(type_entries), 1)
        self.assertEqual(type_entries[0]["status"], 200)
        self.assertEqual(type_entries[0]["text_len"], len(typed_secret))
        self.assertNotIn("text", type_entries[0])

        shot_entries = [e for e in reqs if e.get("action") == "screenshot"]
        self.assertEqual(len(shot_entries), 1)
        self.assertEqual(shot_entries[0]["status"], 200)
        self.assertGreater(shot_entries[0]["image_bytes"], 0)
        self.assertNotIn("image_base64", shot_entries[0])

        auth_failures = [e for e in entries if e["event"] == "auth_failure"]
        self.assertGreaterEqual(len(auth_failures), 1)
        self.assertEqual(auth_failures[-1]["status"], 401)
        self.assertEqual(auth_failures[-1]["reason"], "bad_token")

        # ---- nothing sensitive may appear in the audit log ----
        self.assertNotIn(typed_secret, log_text)
        self.assertNotIn("SUPER-SECRET", log_text)
        self.assertNotIn(self.h.token, log_text)
        self.assertNotIn(wrong_token, log_text)
        self.assertNotIn("WRONG-TOKEN", log_text)
        self.assertNotIn(nonce_type, log_text)
        self.assertNotIn(nonce_shot, log_text)
        self.assertNotIn(image_b64, log_text)
        self.assertNotIn(image_b64[:40], log_text)
        self.assertNotIn("FILE-CONTENT-ORIGINAL", log_text)


# ==============================================================================
# 10. Config defaults & loopback bind refusal
# ==============================================================================
class TestConfigAndBind(unittest.TestCase):
    def test_default_config_file_is_safe(self):
        raw = json.loads((PKG_DIR / "config.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(raw["bind_host"], "127.0.0.1")
        self.assertEqual(raw["port"], 8787)
        self.assertEqual(raw["work_dir"], "C:\\PC-Bridge-Work")
        # v1.1 defaults: 3 h idle shutdown, 7-day token, all-window mouse mode
        self.assertEqual(raw["idle_timeout_minutes"], 180)
        self.assertEqual(raw["token_ttl_minutes"], 10080)
        self.assertIs(raw["sliding_token_ttl"], True)  # v1.2.2: sliding expiry on by default
        self.assertIs(raw["allow_all_windows"], True)
        self.assertEqual(raw["rate_limit_per_minute"], 60)
        self.assertEqual(raw["max_auth_failures"], 5)
        self.assertEqual(raw["allowed_apps"], {
            "chrome": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "edge": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "notepad": "C:\\Windows\\System32\\notepad.exe",
        })
        for kw in ["Chrome", "Edge", "Excel", "Notepad", "메모장", "크롬"]:
            self.assertIn(kw, raw["allowed_window_keywords"])
        # blocked_window_keywords is identical to v1.0 — no keyword removed
        self.assertEqual(raw["blocked_window_keywords"], [
            "PowerShell", "cmd.exe", "Command Prompt", "명령 프롬프트", "Windows Terminal",
            "Task Manager", "작업 관리자", "Registry", "레지스트리", "Control Panel", "제어판",
            "설정", "Settings", "KakaoTalk", "카카오톡", "인증서", "공인인증", "보안", "은행",
            "Bank", "증권", "KeePass", "1Password", "Bitwarden", "탐색기", "Explorer",
        ])
        self.assertEqual(raw["blocked_hotkeys"], [
            "win", "win+r", "win+x", "win+d", "win+l", "win+e", "ctrl+shift+esc",
            "ctrl+alt+del", "alt+f4", "alt+tab",
        ])
        loaded = server.load_config(PKG_DIR / "config.json")
        self.assertEqual(loaded["bind_host"], "127.0.0.1")
        self.assertIs(loaded["allow_all_windows"], True)
        self.assertEqual(loaded["token_ttl_minutes"], 10080)
        self.assertIs(loaded["sliding_token_ttl"], True)
        self.assertEqual(loaded["idle_timeout_minutes"], 180)
        core = server.SecurityCore(PKG_DIR, loaded, server.MockBackend("CapCut", "CapCut.exe"))
        self.assertTrue(core.window_status()["allowed"])
        self.assertTrue(core.window_status()["allow_all_windows"])

    def test_allow_all_windows_must_be_bool(self):
        with tempfile.TemporaryDirectory(prefix="pcbridge-cfg-") as tmp:
            base = Path(tmp)
            cfg = copy.deepcopy(server.DEFAULT_CONFIG)
            cfg["work_dir"] = str(base / "work")
            cfg_path = base / "config.json"
            for bad in ("true", 1, 0, None, [], {}):
                cfg["allow_all_windows"] = bad
                cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                with self.assertRaises(server.ConfigError, msg=repr(bad)):
                    server.load_config(cfg_path)
            cfg["allow_all_windows"] = True
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            self.assertIs(server.load_config(cfg_path)["allow_all_windows"], True)

    def test_token_ttl_defaults_to_7_days_from_shipped_config(self):
        with tempfile.TemporaryDirectory(prefix="pcbridge-ttl-") as tmp:
            base = Path(tmp)
            (base / "config.json").write_text(
                (PKG_DIR / "config.json").read_text(encoding="utf-8"), encoding="utf-8")
            token, record = auth_setup.issue_token(base)  # ttl from config.json
            self.assertAlmostEqual(record["expires_at"] - record["created_at"],
                                   7 * 24 * 60 * 60, delta=5)
            self.assertNotIn(token, json.dumps(record))

    def test_validate_bind_host(self):
        self.assertTrue(server.validate_bind_host("127.0.0.1", False))
        self.assertTrue(server.validate_bind_host("127.0.0.2", False))
        self.assertTrue(server.validate_bind_host("::1", False))
        self.assertTrue(server.validate_bind_host("localhost", False))
        self.assertFalse(server.validate_bind_host("0.0.0.0", False))
        self.assertFalse(server.validate_bind_host("192.168.0.10", False))
        self.assertFalse(server.validate_bind_host("", False))
        self.assertTrue(server.validate_bind_host("0.0.0.0", True))

    def test_server_refuses_to_start_with_non_loopback_bind(self):
        with tempfile.TemporaryDirectory(prefix="pcbridge-bind-") as tmp:
            base = Path(tmp)
            cfg = copy.deepcopy(server.DEFAULT_CONFIG)
            cfg["bind_host"] = "0.0.0.0"
            cfg["work_dir"] = str(base / "work")
            cfg_path = base / "config.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(PKG_DIR / "server.py"), "--dry-run",
                 "--base-dir", str(base), "--config", str(cfg_path)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("loopback", proc.stdout.lower())

    def test_bat_files_contract(self):
        start = (PKG_DIR / "start.bat").read_text(encoding="utf-8")
        pause = (PKG_DIR / "pause.bat").read_text(encoding="utf-8")
        resume = (PKG_DIR / "resume.bat").read_text(encoding="utf-8")
        revoke = (PKG_DIR / "revoke.bat").read_text(encoding="utf-8")
        self.assertIn("auth_setup.py", start)
        self.assertIn("server.py", start)
        self.assertIn("requirements.txt", start)
        self.assertIn("token.json", start)
        self.assertIn("paused.flag", pause)
        self.assertIn("paused.flag", resume)
        self.assertNotIn("token.json", pause)   # pause must never touch the token
        self.assertNotIn("token.json", resume)
        self.assertIn("token.json", revoke)
        self.assertIn("del", revoke.lower())
        for name in ("start.bat", "pause.bat", "resume.bat", "revoke.bat"):
            data = (PKG_DIR / name).read_bytes()
            self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), name)  # CRLF only
            self.assertFalse(data.startswith(b"\xef\xbb\xbf"), name)        # no BOM


# ==============================================================================
# 11. v1.2.2 sliding token expiry (config "sliding_token_ttl", default true)
# ==============================================================================
DAY = 24 * 60 * 60


class SlidingBase(unittest.TestCase):
    """Harness with a controllable clock (fake epoch) so expiry is deterministic."""

    ttl_minutes = 10080  # 7 days

    def setUp(self):
        self.clock = [1_800_000_000.0]
        self.h = Harness(config_overrides={"sliding_token_ttl": True,
                                           "token_ttl_minutes": self.ttl_minutes},
                         now_fn=lambda: self.clock[0])
        self.addCleanup(self.h.close)

    def reissue(self, created_at, ttl_minutes=None):
        self.h.token, self.h.record = auth_setup.issue_token(
            self.h.base, ttl_minutes=self.ttl_minutes if ttl_minutes is None else ttl_minutes,
            now=created_at)
        return self.h.record

    def token_path(self):
        return self.h.base / "state" / "token.json"

    def token_file(self):
        return json.loads(self.token_path().read_text(encoding="utf-8"))


class TestSlidingTokenTTL(SlidingBase):
    def test_valid_request_extends_expires_at_to_now_plus_ttl(self):
        now = self.clock[0]
        rec = self.reissue(now - 3 * DAY)        # issued 3 days ago -> ~4 days left
        old_exp = rec["expires_at"]
        self.assertAlmostEqual(old_exp, now + 4 * DAY, delta=1)

        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

        expected = now + 7 * DAY
        # in-memory expiry extended immediately
        self.assertAlmostEqual(self.h.core.token_expires_at(), expected, delta=1)
        # persisted to disk (the gap was > 60 s, so the throttled flush ran now)
        self.assertAlmostEqual(self.token_file()["expires_at"], expected, delta=1)
        self.assertGreater(self.h.core.token_expires_at(), old_exp)

        # only expires_at / expires_iso change: hash and identity fields stay
        after = self.token_file()
        for field in ("version", "token_id", "hash_algorithm", "token_hash",
                      "created_at", "created_iso"):
            self.assertEqual(after[field], rec[field], field)
        self.assertNotIn(self.h.token, self.token_path().read_text(encoding="utf-8"))

    def test_sliding_expiry_persists_to_disk_and_survives_restart(self):
        now = self.clock[0]
        self.reissue(now - 3 * DAY)
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        expected = now + 7 * DAY
        self.assertAlmostEqual(self.token_file()["expires_at"], expected, delta=1)

        # restart the server on the same files (fresh SecurityCore, new process state)
        self.clock[0] = now + DAY
        self.h.restart()
        self.assertAlmostEqual(self.h.core.token_expires_at(), expected, delta=1)
        # the same token (not re-issued) is still accepted; expiry is the persisted one
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        # and it slides again from the persisted value
        self.assertAlmostEqual(self.token_file()["expires_at"], now + 8 * DAY, delta=1)

    def test_expired_token_is_never_extended(self):
        now = self.clock[0]
        rec = self.reissue(now - 8 * DAY)        # 7-day TTL -> expired 1 day ago
        before = self.token_path().read_text(encoding="utf-8")
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "token_expired")
        self.assertEqual(self.token_path().read_text(encoding="utf-8"), before)
        self.assertAlmostEqual(self.h.core.token_expires_at(), rec["expires_at"], delta=1e-6)

    def test_malformed_or_missing_expires_at_rejected_not_extended(self):
        now = self.clock[0]
        rec = self.reissue(now - 3 * DAY)
        for bad in (None, "soon", True, [1], float("nan")):
            broken = dict(rec)
            if bad is None:
                broken.pop("expires_at")
            else:
                broken["expires_at"] = bad
            self.token_path().write_text(json.dumps(broken), encoding="utf-8")
            before = self.token_path().read_text(encoding="utf-8")
            status, body = self.h.request("GET", "/window")
            self.assertEqual(status, 401, repr(bad))
            self.assertEqual(body["error"], "token_invalid", repr(bad))
            self.assertEqual(self.token_path().read_text(encoding="utf-8"), before, repr(bad))
            self.h.core._failures.clear()  # keep the loop under the 5-failure lockout

    def test_wrong_token_does_not_change_expires_at(self):
        now = self.clock[0]
        rec = self.reissue(now - 3 * DAY)   # >60 s gap: an extension would be flushed at once
        before = self.token_path().read_text(encoding="utf-8")
        wrong = self.h.token[:-1] + ("A" if self.h.token[-1] != "A" else "B")
        status, body = self.h.request("GET", "/window", token=wrong)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "bad_token")
        self.assertEqual(self.token_path().read_text(encoding="utf-8"), before)
        self.assertAlmostEqual(self.h.core.token_expires_at(), rec["expires_at"], delta=1e-6)

    def test_lockout_never_extends_token(self):
        now = self.clock[0]
        rec = self.reissue(now - 3 * DAY)
        wrong = "wrong-" + "x" * 20
        for _ in range(5):
            self.h.request("GET", "/window", token=wrong)
        before = self.token_path().read_text(encoding="utf-8")
        status, body = self.h.request("GET", "/window")  # correct token, but locked out
        self.assertEqual(status, 429)
        self.assertEqual(body["error"], "locked_out")
        self.assertEqual(self.token_path().read_text(encoding="utf-8"), before)
        self.assertAlmostEqual(self.h.core.token_expires_at(), rec["expires_at"], delta=1e-6)

    def test_health_does_not_extend_expires_at(self):
        now = self.clock[0]
        rec = self.reissue(now - 3 * DAY)
        before = self.token_path().read_text(encoding="utf-8")
        status, body = self.h.request("GET", "/health", token=None, omit=("auth", "ts", "nonce"))
        self.assertEqual(status, 200)
        self.assertEqual((body["ok"], body["paused"]), (True, False))
        self.assertEqual(self.token_path().read_text(encoding="utf-8"), before)
        self.assertAlmostEqual(self.h.core.token_expires_at(), rec["expires_at"], delta=1e-6)

    def test_disk_write_is_throttled_and_flushed(self):
        now = self.clock[0]
        self.reissue(now - 3 * DAY)
        # first valid request: the gap is > 60 s -> persisted immediately
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        t1 = now + 7 * DAY
        self.assertAlmostEqual(self.token_file()["expires_at"], t1, delta=1)

        # requests within the next 60 s extend memory only (disk untouched)
        self.clock[0] = now + 20
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        self.assertAlmostEqual(self.h.core.token_expires_at(), now + 20 + 7 * DAY, delta=1)
        self.assertAlmostEqual(self.token_file()["expires_at"], t1, delta=1)

        self.clock[0] = now + 59
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        self.assertAlmostEqual(self.token_file()["expires_at"], t1, delta=1)
        self.assertAlmostEqual(self.h.core.token_expires_at(), now + 59 + 7 * DAY, delta=1)

        # once 60 s have accumulated, the extension is flushed atomically
        self.clock[0] = now + 61
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        t2 = now + 61 + 7 * DAY
        self.assertAlmostEqual(self.token_file()["expires_at"], t2, delta=1)
        leftovers = [p.name for p in (self.h.base / "state").iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

        # a pending extension (not yet 60 s) is saved on graceful shutdown
        self.clock[0] = now + 80
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        self.assertAlmostEqual(self.token_file()["expires_at"], t2, delta=1)
        self.h.core.flush_token_state()
        self.assertAlmostEqual(self.token_file()["expires_at"], now + 80 + 7 * DAY, delta=1)

    def test_short_ttl_stays_alive_on_in_memory_extension_until_flushed(self):
        now = self.clock[0]
        self.h.config["token_ttl_minutes"] = 0.5   # 30 s TTL -> persist interval 15 s
        self.reissue(now - 5, ttl_minutes=0.5)     # disk expiry = now + 25
        self.assertAlmostEqual(self.token_file()["expires_at"], now + 25, delta=0.01)
        self.assertEqual(self.h.request("GET", "/window")[0], 200)  # memory: now + 30
        self.assertAlmostEqual(self.token_file()["expires_at"], now + 25, delta=0.01)
        self.clock[0] = now + 28                   # past disk expiry, still valid in memory
        status, _ = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertAlmostEqual(self.h.core.token_expires_at(), now + 58, delta=0.01)
        self.assertAlmostEqual(self.token_file()["expires_at"], now + 58, delta=0.01)

    def test_revoke_and_flush_never_recreate_or_extend_token(self):
        now = self.clock[0]
        self.reissue(now - 3 * DAY)
        self.assertEqual(self.h.request("GET", "/window")[0], 200)
        self.token_path().unlink()                 # revoke.bat
        self.clock[0] = now + 30
        self.h.core.flush_token_state()
        self.assertFalse(self.token_path().exists())
        status, body = self.h.request("GET", "/window")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "no_token")
        self.h.core.flush_token_state()
        self.assertFalse(self.token_path().exists())
        self.assertIsNone(self.h.core.token_expires_at())

    def test_rotated_token_is_never_extended_with_the_old_expiry(self):
        now = self.clock[0]
        self.reissue(now - 3 * DAY)
        self.assertEqual(self.h.request("GET", "/window")[0], 200)  # old token slides
        old_token = self.h.token
        new_token, new_rec = auth_setup.issue_token(
            self.h.base, ttl_minutes=self.ttl_minutes, now=now)
        self.h.token = new_token
        # old token is now invalid and the new token file is untouched
        status, body = self.h.request("GET", "/window", token=old_token)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "bad_token")
        self.assertAlmostEqual(self.token_file()["expires_at"], new_rec["expires_at"], delta=1)
        # a valid request with the new token works (issue was <60 s ago, no rewrite needed)
        status, _ = self.h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertAlmostEqual(self.token_file()["expires_at"], new_rec["expires_at"], delta=1)


class TestSlidingDisabled(unittest.TestCase):
    def test_fixed_expiry_when_sliding_disabled(self):
        clock = [1_800_000_000.0]
        h = Harness(config_overrides={"sliding_token_ttl": False,
                                      "token_ttl_minutes": 10080},
                    now_fn=lambda: clock[0])
        self.addCleanup(h.close)
        now = clock[0]
        h.token, rec = auth_setup.issue_token(h.base, ttl_minutes=10080, now=now - 3 * DAY)
        token_path = h.base / "state" / "token.json"
        before = token_path.read_text(encoding="utf-8")
        status, body = h.request("GET", "/window")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(token_path.read_text(encoding="utf-8"), before)
        self.assertAlmostEqual(h.core.token_expires_at(), rec["expires_at"], delta=1e-6)
        h.core.flush_token_state()
        self.assertEqual(token_path.read_text(encoding="utf-8"), before)
        # the fixed expiry really is still enforced
        clock[0] = now + 4 * DAY + 1   # past the original expires_at (now + 4 days)
        status, body = h.request("GET", "/window")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "token_expired")


class TestSlidingConfigAndBanner(unittest.TestCase):
    def test_sliding_token_ttl_must_be_bool_and_defaults_on(self):
        with tempfile.TemporaryDirectory(prefix="pcbridge-slide-cfg-") as tmp:
            base = Path(tmp)
            cfg = copy.deepcopy(server.DEFAULT_CONFIG)
            cfg["work_dir"] = str(base / "work")
            cfg_path = base / "config.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            self.assertIs(server.DEFAULT_CONFIG["sliding_token_ttl"], True)
            self.assertIs(server.load_config(cfg_path)["sliding_token_ttl"], True)
            for bad in ("true", 1, 0, None, [], {}):
                cfg["sliding_token_ttl"] = bad
                cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                with self.assertRaises(server.ConfigError, msg=repr(bad)):
                    server.load_config(cfg_path)
            cfg["sliding_token_ttl"] = False
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            self.assertIs(server.load_config(cfg_path)["sliding_token_ttl"], False)

    def test_v121_config_without_key_defaults_to_sliding_on(self):
        with tempfile.TemporaryDirectory(prefix="pcbridge-oldcfg-") as tmp:
            base = Path(tmp)
            cfg = copy.deepcopy(server.DEFAULT_CONFIG)
            cfg.pop("sliding_token_ttl")
            cfg["work_dir"] = str(base / "work")
            cfg["token_ttl_minutes"] = 10080
            cfg_path = base / "config.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            self.assertIs(server.load_config(cfg_path)["sliding_token_ttl"], True)
        # shipped config.json also sets the key explicitly
        shipped = json.loads((PKG_DIR / "config.json").read_text(encoding="utf-8-sig"))
        self.assertIs(shipped["sliding_token_ttl"], True)

    def test_banner_shows_sliding_status_on_and_off(self):
        import contextlib
        import io

        base_cfg = copy.deepcopy(server.DEFAULT_CONFIG)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            server._print_banner({**base_cfg, "sliding_token_ttl": True}, dry_run=True)
        self.assertIn("PC-Bridge v1.3.3", buf.getvalue())
        self.assertIn("슬라이딩 만료: 켜짐(사용 시 자동 연장)", buf.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            server._print_banner({**base_cfg, "sliding_token_ttl": False}, dry_run=True)
        self.assertIn("슬라이딩 만료: 꺼짐(고정 만료)", buf.getvalue())


# ==============================================================================
# 12. v1.2.3 DPI awareness + full-screen 4K capture via sct.monitors[1]
# ==============================================================================
class _FakeProc:
    """Mock Win32 function object that records calls and returns a fixed value."""

    def __init__(self, name, result, log, raises=False):
        self.name = name
        self.result = result
        self.log = log
        self.raises = raises

    def __call__(self, *args):
        self.log.append((self.name, args))
        if self.raises:
            raise OSError(f"{self.name} boom")
        return self.result


def _fake_ctypes(**tiers):
    """Build a fake ctypes module whose windll exposes the given functions.

    tiers: user32=dict(name=callable), shcore=dict(name=callable) or None.
    """
    import types as _types
    windll = _types.SimpleNamespace()
    for dll_name in ("user32", "shcore"):
        if dll_name in tiers:
            spec = tiers[dll_name]
            if spec is None:
                continue  # leave the DLL attribute missing -> AttributeError
            setattr(windll, dll_name, _types.SimpleNamespace(**spec))
    return _types.SimpleNamespace(windll=windll, c_void_p=lambda v: ("c_void_p", v))


class TestDpiAwarenessV123(unittest.TestCase):
    def test_non_windows_returns_not_windows_without_error(self):
        self.assertEqual(server.enable_dpi_awareness(platform="linux", ctypes_mod=None),
                         "not_windows")
        self.assertEqual(server.enable_dpi_awareness(platform="darwin",
                                                     ctypes_mod=object()), "not_windows")
        if sys.platform != "win32":
            # calling with the real interpreter defaults is safe on Linux/macOS
            self.assertEqual(server.enable_dpi_awareness(), "not_windows")

    def test_missing_windll_returns_unavailable(self):
        import types as _types
        self.assertEqual(server.enable_dpi_awareness(platform="win32",
                                                     ctypes_mod=_types.SimpleNamespace()),
                         "unavailable")

    def test_first_choice_per_monitor_v2_succeeds_with_minus_4_context(self):
        log = []
        ct = _fake_ctypes(
            user32={"SetProcessDpiAwarenessContext": _FakeProc("ctx", 1, log),
                    "SetProcessDPIAware": _FakeProc("legacy", 1, log)},
            shcore={"SetProcessDpiAwareness": _FakeProc("shcore", 0, log)},
        )
        self.assertEqual(server.enable_dpi_awareness(platform="win32", ctypes_mod=ct),
                         "per_monitor_v2")
        self.assertEqual([c[0] for c in log], ["ctx"])
        self.assertEqual(log[0][1][0], ("c_void_p", -4))  # PER_MONITOR_AWARE_V2

    def test_fallback_to_shcore_per_monitor_when_v2_fails(self):
        log = []
        ct = _fake_ctypes(
            user32={"SetProcessDpiAwarenessContext": _FakeProc("ctx", 0, log),
                    "SetProcessDPIAware": _FakeProc("legacy", 1, log)},
            shcore={"SetProcessDpiAwareness": _FakeProc("shcore", 0, log)},
        )
        self.assertEqual(server.enable_dpi_awareness(platform="win32", ctypes_mod=ct),
                         "per_monitor")
        self.assertEqual([c[0] for c in log], ["ctx", "shcore"])
        self.assertEqual(log[1][1], (2,))  # PROCESS_PER_MONITOR_DPI_AWARE

    def test_fallback_to_setprocessdpiaware_when_earlier_tiers_fail_or_raise(self):
        log = []
        ct = _fake_ctypes(
            user32={"SetProcessDpiAwarenessContext": _FakeProc("ctx", 0, log, raises=True),
                    "SetProcessDPIAware": _FakeProc("legacy", 1, log)},
            shcore={"SetProcessDpiAwareness": _FakeProc("shcore", 1, log)},  # nonzero != S_OK
        )
        self.assertEqual(server.enable_dpi_awareness(platform="win32", ctypes_mod=ct),
                         "system_aware")
        self.assertEqual([c[0] for c in log], ["ctx", "shcore", "legacy"])

    def test_missing_shcore_dll_falls_through_to_legacy(self):
        log = []
        ct = _fake_ctypes(
            user32={"SetProcessDpiAwarenessContext": _FakeProc("ctx", 0, log),
                    "SetProcessDPIAware": _FakeProc("legacy", 1, log)},
            shcore=None,  # Windows 7 style: no shcore
        )
        self.assertEqual(server.enable_dpi_awareness(platform="win32", ctypes_mod=ct),
                         "system_aware")
        self.assertEqual([c[0] for c in log], ["ctx", "legacy"])

    def test_all_tiers_fail_returns_failed_without_raising(self):
        log = []
        ct = _fake_ctypes(
            user32={"SetProcessDpiAwarenessContext": _FakeProc("ctx", 0, log, raises=True),
                    "SetProcessDPIAware": _FakeProc("legacy", 0, log)},
            shcore={"SetProcessDpiAwareness": _FakeProc("shcore", -1, log, raises=True)},
        )
        self.assertEqual(server.enable_dpi_awareness(platform="win32", ctypes_mod=ct),
                         "failed")
        # a ctypes module whose windll property explodes is also contained
        class _Boom:
            @property
            def windll(self):
                raise RuntimeError("no windll")
        self.assertEqual(server.enable_dpi_awareness(platform="win32", ctypes_mod=_Boom()),
                         "failed")

    def test_main_calls_enable_dpi_awareness_first(self):
        import contextlib
        import io
        from unittest import mock
        with tempfile.TemporaryDirectory(prefix="pcbridge-dpi-main-") as tmp:
            missing = str(Path(tmp) / "no-such-config.json")
            with mock.patch.object(server, "enable_dpi_awareness", return_value="not_windows") as m:
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = server.main(["--config", missing])
            self.assertEqual(rc, 2)  # config missing -> exits early, but after DPI setup
            m.assert_called_once_with()


class _FakeShot:
    def __init__(self, size):
        self.size = size
        self.rgb = bytes(size[0] * size[1] * 3)


class _FakeMss:
    """Context-manager stand-in for mss.mss()."""

    def __init__(self, log, monitors=None, has_monitors=True):
        self.log = log
        self._monitors = monitors
        self._has_monitors = has_monitors

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @property
    def monitors(self):
        if not self._has_monitors:
            raise RuntimeError("no monitors")
        return self._monitors

    def grab(self, region):
        self.log.append(dict(region))
        return _FakeShot((int(region["width"]), int(region["height"])))


def _patch_mss(fake_mss_instance):
    import types as _types
    from unittest import mock
    mod = _types.ModuleType("mss")
    mod.mss = lambda: fake_mss_instance
    return mock.patch.dict(sys.modules, {"mss": mod})


class TestFullCaptureMonitorsV123(unittest.TestCase):
    def _backend(self, screen_size):
        tmp = tempfile.TemporaryDirectory(prefix="pcbridge-cap-")
        self.addCleanup(tmp.cleanup)
        b = server.WindowsBackend(tmp.name)
        b.get_screen_size = lambda: screen_size
        return b

    def test_full_scope_prefers_mss_monitors_1_over_get_screen_size(self):
        # Simulate a 4K @ 200% display for a non-DPI-aware process: Win32 says
        # 1920x1080 but mss knows the real primary monitor bounds (3840x2160).
        # (Sized down here so the test stays fast; same code path.)
        log = []
        monitors = [
            {"left": 0, "top": 0, "width": 640, "height": 360},   # union
            {"left": 0, "top": 0, "width": 320, "height": 180},   # primary (real px)
        ]
        b = self._backend((160, 90))
        with _patch_mss(_FakeMss(log, monitors=monitors)):
            data = b.capture_screen(scope="full")
        self.assertTrue(data.startswith(b"\xff\xd8"))
        self.assertEqual(log, [{"left": 0, "top": 0, "width": 320, "height": 180}])
        self.assertEqual(b.last_capture,
                         {"scope": "full", "origin_x": 0, "origin_y": 0,
                          "width": 320, "height": 180})

    def test_full_scope_default_argument_also_uses_monitors_1(self):
        log = []
        monitors = [{"left": 0, "top": 0, "width": 200, "height": 100},
                    {"left": 0, "top": 0, "width": 200, "height": 100}]
        b = self._backend((100, 50))
        with _patch_mss(_FakeMss(log, monitors=monitors)):
            data = b.capture_screen()  # default scope="full"
        self.assertTrue(data.startswith(b"\xff\xd8"))
        self.assertEqual(b.last_capture["width"], 200)
        self.assertEqual(b.last_capture["height"], 100)

    def test_full_scope_falls_back_to_get_screen_size_when_monitors_invalid(self):
        for monitors, has_monitors in (
            ([], True),                          # no entries
            ([{"left": 0, "top": 0, "width": 400, "height": 300}], True),  # no [1]
            ([{"left": 0, "top": 0, "width": 1, "height": 1},
              {"left": 0, "top": 0, "width": 0, "height": 0}], True),     # zero size
            ([{"left": 0, "top": 0, "width": 1, "height": 1}, None], True),  # missing
            (None, False),                       # monitors property raises
        ):
            log = []
            b = self._backend((128, 72))
            with _patch_mss(_FakeMss(log, monitors=monitors, has_monitors=has_monitors)):
                data = b.capture_screen(scope="full")
            self.assertTrue(data.startswith(b"\xff\xd8"), repr(monitors))
            self.assertEqual(log, [{"left": 0, "top": 0, "width": 128, "height": 72}],
                             repr(monitors))
            self.assertEqual(b.last_capture,
                             {"scope": "full", "origin_x": 0, "origin_y": 0,
                              "width": 128, "height": 72}, repr(monitors))

    def test_window_scope_behaviour_unchanged(self):
        log = []
        monitors = [{"left": 0, "top": 0, "width": 320, "height": 180},
                    {"left": 0, "top": 0, "width": 320, "height": 180}]
        b = self._backend((160, 90))
        b._window_rect = lambda: (10, 20, 110, 120)
        with _patch_mss(_FakeMss(log, monitors=monitors)):
            data = b.capture_screen(scope="window")
        self.assertTrue(data.startswith(b"\xff\xd8"))
        self.assertEqual(log, [{"left": 10, "top": 20, "width": 100, "height": 70}])
        self.assertEqual(b.last_capture,
                         {"scope": "window", "origin_x": 10, "origin_y": 20,
                          "width": 100, "height": 70})

    def test_window_scope_clips_to_screen_size_as_in_v12(self):
        log = []
        b = self._backend((160, 90))
        b._window_rect = lambda: (-20, -10, 500, 500)
        with _patch_mss(_FakeMss(log, monitors=[{"left": 0, "top": 0, "width": 320, "height": 180},
                                                {"left": 0, "top": 0, "width": 320, "height": 180}])):
            b.capture_screen(scope="window")
        self.assertEqual(log, [{"left": 0, "top": 0, "width": 160, "height": 90}])


# ==============================================================================
# 12. v1.3.1 allowed_apps live reload + runtime launch guard
# ==============================================================================
DANGEROUS_APP_BASENAMES = [
    "cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe", "windowsterminal.exe",
    "regedit.exe", "reg.exe", "taskmgr.exe", "explorer.exe", "mmc.exe",
    "control.exe", "rundll32.exe", "cscript.exe", "wscript.exe", "mshta.exe",
    "schtasks.exe", "net.exe", "sc.exe", "diskpart.exe", "bcdedit.exe",
    "certutil.exe", "bitsadmin.exe", "psexec.exe", "systemsettings.exe",
    "immersivecontrolpanel.exe",
]


class LiveReloadBase(BaseCase):
    def setUp(self):
        super().setUp()
        self._raw = json.loads((self.h.base / "config.json").read_text(encoding="utf-8"))

    def write_config(self, allowed_apps=None, **extra):
        raw = copy.deepcopy(self._raw)
        if allowed_apps is not None:
            raw["allowed_apps"] = allowed_apps
        raw.update(extra)
        path = self.h.base / "config.json"
        path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        return raw


class TestAppLaunchLiveReload(LiveReloadBase):
    def test_config_change_adds_app_without_restart(self):
        h = self.h
        self.assertEqual(h.config["allowed_apps"], {})
        self.write_config({"capcut": "C:\\Program Files\\CapCut\\CapCut.exe"})
        status, body = h.request("POST", "/app/launch", body={"app": "capcut"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["pid"], 4242)
        self.assertEqual(h.backend.actions[-1],
                         ("launch", "C:\\Program Files\\CapCut\\CapCut.exe", ()))
        self.assertIn("capcut", h.core.config["allowed_apps"])

    def test_config_change_removes_app_without_restart(self):
        h = self.h
        self.write_config({"capcut": "C:\\Program Files\\CapCut\\CapCut.exe"})
        status, _ = h.request("POST", "/app/launch", body={"app": "capcut"})
        self.assertEqual(status, 200)
        before = len(h.backend.actions)
        self.write_config({})
        status, body = h.request("POST", "/app/launch", body={"app": "capcut"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "app_not_allowed")
        self.assertEqual(len(h.backend.actions), before)
        self.assertNotIn("capcut", h.core.config["allowed_apps"])

    def test_struct_entry_with_args_is_reloaded(self):
        self.write_config({"notes2": {"path": "C:\\Apps\\safe.exe", "args": ["--safe"]}})
        status, _ = self.h.request("POST", "/app/launch", body={"app": "notes2"})
        self.assertEqual(status, 200)
        self.assertEqual(self.h.backend.actions[-1],
                         ("launch", "C:\\Apps\\safe.exe", ("--safe",)))

    def test_malformed_json_or_shape_keeps_last_known_apps(self):
        h = self.h
        good = {"notepad": "C:\\Windows\\System32\\notepad.exe"}
        self.write_config(good)
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)

        path = h.base / "config.json"
        path.write_text("{ this is not json", encoding="utf-8")
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)

        self.write_config(["not", "a", "dict"])
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)

        self.write_config({"notepad": ""})          # empty path -> invalid map
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)

        self.write_config({"notepad": {"path": "C:\\Windows\\System32\\notepad.exe",
                                       "args": "not-a-list"}})
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)

        # deleted file: keep the last known map (fail-safe)
        path.unlink()
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)

        # the file comes back with a different map -> applied at once
        self.write_config({})
        status, body = h.request("POST", "/app/launch", body={"app": "notepad"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "app_not_allowed")

    def test_only_allowed_apps_is_reloaded(self):
        h = self.h
        before = copy.deepcopy(h.core.config)
        raw = copy.deepcopy(self._raw)
        raw["allowed_apps"] = {"notepad": "C:\\Windows\\System32\\notepad.exe"}
        raw["allow_all_windows"] = not before["allow_all_windows"]
        raw["blocked_window_keywords"] = []
        raw["allowed_window_keywords"] = ["Hacked"]
        raw["token_ttl_minutes"] = 1
        raw["idle_timeout_minutes"] = 1
        (h.base / "config.json").write_text(json.dumps(raw, indent=2), encoding="utf-8")
        self.assertEqual(h.request("POST", "/app/launch", body={"app": "notepad"})[0], 200)
        self.assertEqual(h.core.config["allow_all_windows"], before["allow_all_windows"])
        self.assertEqual(h.core.config["blocked_window_keywords"],
                         before["blocked_window_keywords"])
        self.assertEqual(h.core.config["allowed_window_keywords"],
                         before["allowed_window_keywords"])
        self.assertEqual(h.core.config["token_ttl_minutes"], before["token_ttl_minutes"])
        self.assertEqual(h.core.config["idle_timeout_minutes"],
                         before["idle_timeout_minutes"])
        # blocked windows still win
        h.backend.window_title, h.backend.process = "PowerShell", "powershell.exe"
        self.assertFalse(h.core.window_status()["allowed"])

    def test_memory_only_change_is_not_overwritten_by_unchanged_file(self):
        h = self.h
        h.config["allowed_apps"] = {"memo": "C:\\Apps\\memo.exe"}
        # the file on disk is still {} — no change -> the in-memory map is used
        status, _ = h.request("POST", "/app/launch", body={"app": "memo"})
        self.assertEqual(status, 200)
        self.assertEqual(h.backend.actions[-1], ("launch", "C:\\Apps\\memo.exe", ()))
        self.assertIn("memo", h.core.config["allowed_apps"])

    def test_security_core_without_config_path_never_reads_disk(self):
        with tempfile.TemporaryDirectory(prefix="pcbridge-nopath-") as tmp:
            base = Path(tmp)
            cfg = copy.deepcopy(server.DEFAULT_CONFIG)
            cfg["work_dir"] = str(base / "work")
            cfg["allowed_apps"] = {}
            cfg_path = base / "config.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            core = server.SecurityCore(base, server.load_config(cfg_path), server.MockBackend())
            cfg["allowed_apps"] = {"capcut": "C:\\Program Files\\CapCut\\CapCut.exe"}
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            self.assertEqual(core.get_allowed_apps(), {})


class TestAppLaunchRuntimeGuard(BaseCase):
    def test_every_dangerous_basename_is_blocked(self):
        h = self.h
        h.config["allowed_apps"] = {
            f"bad{i}": "C:\\Windows\\System32\\" + name
            for i, name in enumerate(DANGEROUS_APP_BASENAMES)
        }
        for i, name in enumerate(DANGEROUS_APP_BASENAMES):
            status, body = h.request("POST", "/app/launch", body={"app": f"bad{i}"})
            self.assertEqual(status, 403, name)
            self.assertEqual(body["error"], "app_blocked", name)
        self.assertEqual(h.backend.actions, [])

    def test_blacklist_is_case_insensitive_and_uses_basename(self):
        h = self.h
        h.config["allowed_apps"] = {
            "a": "C:\\Windows\\System32\\CMD.EXE",
            "b": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE",
            "c": "D:/Tools/RegEdit.exe",
            "d": "C:\\Windows\\explorer.exe",
        }
        for key in "abcd":
            status, body = h.request("POST", "/app/launch", body={"app": key})
            self.assertEqual(status, 403, key)
            self.assertEqual(body["error"], "app_blocked", key)
        self.assertEqual(h.backend.actions, [])

    def test_non_exe_relative_and_malformed_paths_are_blocked(self):
        h = self.h
        h.config["allowed_apps"] = {
            "bat": "C:\\Tools\\run.bat",
            "ps1": "C:\\Tools\\run.ps1",
            "cmd": "C:\\Tools\\run.cmd",
            "lnk": "C:\\Tools\\app.lnk",
            "rel": "notepad.exe",
            "rel2": ".\\capcut.exe",
            "rel3": "..\\..\\Windows\\System32\\notepad.exe",
            "bare": "C:\\Tools\\.exe",
            "nul": "C:\\Tools\\bad\x00.exe",
            "newline": "C:\\Tools\\bad\n.exe",
        }
        for key in h.config["allowed_apps"]:
            status, body = h.request("POST", "/app/launch", body={"app": key})
            self.assertEqual(status, 403, key)
            self.assertEqual(body["error"], "app_blocked", key)
        self.assertEqual(h.backend.actions, [])

    def test_safe_windows_exe_paths_still_launch(self):
        h = self.h
        h.config["allowed_apps"] = {
            "capcut": "C:\\Program Files\\CapCut\\CapCut.exe",
            "chrome": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "unc": "\\\\fileserver\\share\\tools\\safe.exe",
        }
        for key in ("capcut", "chrome", "unc"):
            status, _ = h.request("POST", "/app/launch", body={"app": key})
            self.assertEqual(status, 200, key)
        self.assertEqual(h.backend.actions[-1],
                         ("launch", "\\\\fileserver\\share\\tools\\safe.exe", ()))


# ==============================================================================
# 13. v1.3.1 dashboard allowed-apps API (add / delete / atomic save / CSRF)
# ==============================================================================
class DashHarness:
    """Real dashboard HTTP server on 127.0.0.1 with a temporary config.json."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pcbridge-dash-")
        self.base = Path(self._tmp.name)
        (self.base / "ui").mkdir()
        shutil.copyfile(PKG_DIR / "ui" / "index.html", self.base / "ui" / "index.html")
        shutil.copyfile(PKG_DIR / "config.json", self.base / "config.json")
        self.config_path = self.base / "config.json"
        self.app = dashboard.DashboardApp(self.base, dry_run=True)
        self.httpd, self.port = dashboard.bind_dashboard(self.app, 0)
        self.app.httpd = self.httpd
        self.app.port = self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.csrf = self._read_csrf()

    def _read_csrf(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        resp = conn.getresponse()
        html = resp.read().decode("utf-8")
        conn.close()
        m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert m, "csrf meta missing"
        return m.group(1)

    def request(self, method, path, body=None, csrf=True, origin=None, host=None, sfs=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host if host is not None else f"127.0.0.1:{self.port}"}
        payload = None
        if method == "POST":
            headers["Origin"] = origin if origin is not None else f"http://127.0.0.1:{self.port}"
            if csrf is True:
                headers["X-PC-Bridge-CSRF"] = self.csrf
            elif csrf:
                headers["X-PC-Bridge-CSRF"] = csrf
            if sfs is not None:
                headers["Sec-Fetch-Site"] = sfs
            payload = json.dumps(body or {}).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            data = {"_raw": raw.decode("utf-8", "replace")}
        return status, data

    def raw_config(self):
        return json.loads(self.config_path.read_text(encoding="utf-8"))

    def close(self):
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        try:
            self.thread.join(timeout=2)
        except Exception:
            pass
        try:
            if getattr(self.app, "_dash_log_file", None) is not None:
                self.app._dash_log_file.close()
                self.app._dash_log_file = None
        except Exception:
            pass
        self._tmp.cleanup()


class TestDashboardAllowedAppsAPI(unittest.TestCase):
    def setUp(self):
        self.d = DashHarness()
        self.addCleanup(self.d.close)
        self.before = self.d.raw_config()

    # ---- CSRF / Host / Origin --------------------------------------------
    def test_post_without_or_wrong_csrf_is_rejected(self):
        body = {"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"}
        status, data = self.d.request("POST", "/api/apps/add", body, csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "csrf_failed")
        status, data = self.d.request("POST", "/api/apps/add", body, csrf="wrong-token")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "csrf_failed")
        status, data = self.d.request("POST", "/api/apps/delete", {"name": "chrome"}, csrf=False)
        self.assertEqual(status, 403)
        status, data = self.d.request("POST", "/api/apps/browse", {}, csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(self.d.raw_config(), self.before)

    def test_bad_origin_host_and_cross_site_are_rejected(self):
        body = {"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"}
        status, data = self.d.request("POST", "/api/apps/add", body, origin="http://evil.example")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "bad_origin")
        status, data = self.d.request("POST", "/api/apps/add", body, host="evil.example")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "bad_host")
        status, data = self.d.request("POST", "/api/apps/add", body, sfs="cross-site")
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "cross_site")
        self.assertEqual(self.d.raw_config(), self.before)

    def test_rejected_post_closes_socket_so_body_is_not_parsed_as_next_request(self):
        # A 403 returned before the body is read must close the keep-alive
        # connection; otherwise the unread JSON body would be parsed as the
        # next request line on that socket.
        conn = http.client.HTTPConnection("127.0.0.1", self.d.port, timeout=10)
        body = json.dumps({"name": "capcut",
                           "path": "C:\\Program Files\\CapCut\\CapCut.exe"}).encode("utf-8")
        headers = {"Host": f"127.0.0.1:{self.d.port}",
                   "Origin": f"http://127.0.0.1:{self.d.port}",
                   "Content-Type": "application/json"}
        conn.request("POST", "/api/apps/add", body=body, headers=headers)  # no CSRF header
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 403)
        # the same connection object reconnects and the next legitimate request works
        headers["X-PC-Bridge-CSRF"] = self.d.csrf
        conn.request("POST", "/api/apps/add", body=body, headers=headers)
        resp2 = conn.getresponse()
        data = json.loads(resp2.read().decode("utf-8"))
        conn.close()
        self.assertEqual(resp2.status, 200)
        self.assertTrue(data["ok"], data)

    # ---- add / delete ------------------------------------------------------
    def test_add_app_saves_config_atomically_and_returns_list(self):
        status, data = self.d.request(
            "POST", "/api/apps/add",
            {"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"], data)
        names = [a["name"] for a in data["allowed_apps"]]
        self.assertIn("capcut", names)
        raw = self.d.raw_config()
        self.assertEqual(raw["allowed_apps"]["capcut"], "C:\\Program Files\\CapCut\\CapCut.exe")
        for key, value in self.before.items():
            if key != "allowed_apps":
                self.assertEqual(raw[key], value, key)
        self.assertEqual(set(raw["allowed_apps"]), set(self.before["allowed_apps"]) | {"capcut"})
        leftovers = [p.name for p in self.d.base.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])
        loaded = server.load_config(self.d.config_path)
        self.assertEqual(loaded["allowed_apps"]["capcut"],
                         "C:\\Program Files\\CapCut\\CapCut.exe")
        log_text = (self.d.base / "logs" / "dashboard.log").read_text(encoding="utf-8")
        self.assertIn("capcut", log_text)

    def test_delete_app_removes_only_that_entry(self):
        status, data = self.d.request("POST", "/api/apps/delete", {"name": "notepad"})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"], data)
        raw = self.d.raw_config()
        self.assertNotIn("notepad", raw["allowed_apps"])
        self.assertIn("chrome", raw["allowed_apps"])
        self.assertIn("edge", raw["allowed_apps"])
        self.assertEqual([a["name"] for a in data["allowed_apps"]], ["chrome", "edge"])
        status, data = self.d.request("POST", "/api/apps/delete", {"name": "notepad"})
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "app_not_found")

    def test_status_lists_allowed_apps_and_flags_blocked_ones(self):
        status, data = self.d.request("GET", "/api/status")
        self.assertEqual(status, 200)
        apps = {a["name"]: a for a in data["allowed_apps"]}
        self.assertEqual(set(apps), {"chrome", "edge", "notepad"})
        self.assertFalse(apps["chrome"]["blocked"])
        self.assertEqual(apps["notepad"]["path"], "C:\\Windows\\System32\\notepad.exe")
        raw = self.d.raw_config()
        raw["allowed_apps"]["evil"] = "C:\\Windows\\System32\\cmd.exe"
        self.d.config_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        status, data = self.d.request("GET", "/api/status")
        apps = {a["name"]: a for a in data["allowed_apps"]}
        self.assertTrue(apps["evil"]["blocked"])
        self.assertEqual(apps["evil"]["issue"], "app_blocked")

    def test_duplicate_name_is_refused(self):
        status, data = self.d.request("POST", "/api/apps/add",
                                       {"name": "chrome", "path": "C:\\Tools\\other.exe"})
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "app_exists")
        self.assertEqual(self.d.raw_config()["allowed_apps"]["chrome"],
                         self.before["allowed_apps"]["chrome"])

    def test_invalid_names_are_refused(self):
        for bad in ["", " ", "a b", "한글", "cap.cut", "../x", "a" * 41, "a/b", None, 123, "a\nb"]:
            status, data = self.d.request("POST", "/api/apps/add",
                                           {"name": bad, "path": "C:\\Tools\\ok.exe"})
            self.assertEqual(status, 200, repr(bad))
            self.assertFalse(data["ok"], repr(bad))
            self.assertEqual(data["error"], "app_name_invalid", repr(bad))
        self.assertEqual(self.d.raw_config(), self.before)

    def test_dangerous_non_exe_and_relative_paths_are_refused(self):
        cases = []
        for name in DANGEROUS_APP_BASENAMES:
            cases.append(("C:\\Windows\\System32\\" + name, "app_blocked"))
        cases += [
            ("C:\\Windows\\System32\\CMD.EXE", "app_blocked"),
            ("D:/Tools/RegEdit.exe", "app_blocked"),
            ("C:\\Tools\\run.bat", "app_path_not_exe"),
            ("C:\\Tools\\run.ps1", "app_path_not_exe"),
            ("C:\\Tools\\run.cmd", "app_path_not_exe"),
            ("C:\\Tools\\app.lnk", "app_path_not_exe"),
            ("C:\\Tools\\.exe", "app_path_not_exe"),
            ("notepad.exe", "app_path_relative"),
            (".\\capcut.exe", "app_path_relative"),
            ("..\\Tools\\x.exe", "app_path_relative"),
            ("C:\\Tools\\..\\Windows\\notepad.exe", "app_path_invalid"),
            ("C:\\Tools\\a\x00b.exe", "app_path_invalid"),
            ("C:\\Tools\\a\nb.exe", "app_path_invalid"),
            ("", "app_path_invalid"),
            ("   ", "app_path_invalid"),
            (None, "app_path_invalid"),
        ]
        for i, (path, expected) in enumerate(cases):
            status, data = self.d.request("POST", "/api/apps/add",
                                           {"name": f"app{i}", "path": path})
            self.assertEqual(status, 200, path)
            self.assertFalse(data["ok"], path)
            self.assertEqual(data["error"], expected, repr(path))
        self.assertEqual(self.d.raw_config(), self.before)

    def test_atomic_save_failure_leaves_original_file_intact(self):
        original_bytes = self.d.config_path.read_bytes()
        calls = []
        orig_replace = dashboard._replace_file

        def boom(src, dst):
            calls.append((src, dst))
            raise OSError("disk full")

        dashboard._replace_file = boom
        try:
            status, data = self.d.request(
                "POST", "/api/apps/add",
                {"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"})
        finally:
            dashboard._replace_file = orig_replace
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "save_failed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.d.config_path.read_bytes(), original_bytes)
        leftovers = [p.name for p in self.d.base.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_unreadable_config_refuses_save(self):
        self.d.config_path.write_text("{broken", encoding="utf-8")
        status, data = self.d.request(
            "POST", "/api/apps/add",
            {"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"})
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "config_unreadable")
        self.assertEqual(self.d.config_path.read_text(encoding="utf-8"), "{broken")

    def test_browse_returns_json_and_is_unavailable_off_windows(self):
        status, data = self.d.request("POST", "/api/apps/browse", {})
        self.assertEqual(status, 200)
        if not dashboard.IS_WIN:
            self.assertFalse(data["ok"])
            self.assertEqual(data["error"], "browse_unavailable")
            self.assertTrue(data.get("message"))

    def test_version_is_1_3_3(self):
        self.assertEqual(server.VERSION, "1.3.3")
        self.assertEqual(dashboard.APP_VERSION, "1.3.3")
        self.assertIn('VERSION = "1.3.3"',
                      (PKG_DIR / "server.py").read_text(encoding="utf-8"))
        self.assertIn('APP_VERSION = "1.3.3"',
                      (PKG_DIR / "dashboard.py").read_text(encoding="utf-8"))
        self.assertIn('APP_VERSION = "1.3.3"',
                      (PKG_DIR / "launcher.py").read_text(encoding="utf-8"))
        self.assertIn("PC-Bridge-Dashboard/1.3.3",
                      (PKG_DIR / "dashboard.py").read_text(encoding="utf-8"))
        status, data = self.d.request("GET", "/api/ping")
        self.assertEqual(status, 200)
        self.assertEqual(data["version"], "1.3.3")
        status, data = self.d.request("GET", "/api/status")
        self.assertEqual(data["app"]["version"], "1.3.3")
        html = (PKG_DIR / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("v1.3.0", html)
        self.assertNotIn("v1.3.1", html)
        self.assertNotIn("v1.3.2", html)
        self.assertIn("__PCBRIDGE_VERSION__", html)


# ==============================================================================
# 14. v1.3.2 overlay badge (top-centre, auto-sized) + app list; v1.3.3 connect prompt
# ==============================================================================
class _StubOverlayRoot:
    """Minimal Tk root stand-in for fit_overlay_badge()."""

    def __init__(self, screen_width):
        self.sw = screen_width
        self.geometries = []
        self.idle_calls = 0

    def update_idletasks(self):
        self.idle_calls += 1

    def winfo_screenwidth(self):
        return self.sw

    def geometry(self, geom):
        self.geometries.append(geom)


class _StubOverlayLabel:
    """Minimal Tk Label stand-in: returns a fixed requested size."""

    def __init__(self, width, height):
        self.width = width
        self.height = height

    def winfo_reqwidth(self):
        return self.width

    def winfo_reqheight(self):
        return self.height


def _read_pkg(name):
    return (PKG_DIR / name).read_text(encoding="utf-8")


class TestOverlayBadgeV132(unittest.TestCase):
    def test_badge_constants(self):
        self.assertEqual(server.OVERLAY_TOP_MARGIN, 8)
        self.assertGreaterEqual(server.OVERLAY_MIN_WIDTH, 160)
        self.assertGreaterEqual(server.OVERLAY_MIN_HEIGHT, 30)
        self.assertGreaterEqual(server.OVERLAY_PAD_X, 28)
        self.assertGreaterEqual(server.OVERLAY_PAD_Y, 10)
        self.assertEqual(server.OVERLAY_BADGE_REMOTE, "● REMOTE ON")
        self.assertEqual(server.OVERLAY_BADGE_PAUSED, "● PAUSED")

    def test_size_minimum_and_padding(self):
        # tiny or missing measurements -> the 160x30 minimum
        self.assertEqual(server.overlay_badge_size(0, 0), (160, 30))
        self.assertEqual(server.overlay_badge_size(132, 20), (160, 30))
        self.assertEqual(server.overlay_badge_size(150, 26), (178, 36))
        # 4K @ 200%: the label measures ~420x64 physical pixels -> nothing clips
        self.assertEqual(server.overlay_badge_size(420, 64), (448, 74))
        # bad values fall back to the minimum
        for bad in (None, "abc", float("nan"), float("inf"), -50):
            self.assertEqual(server.overlay_badge_size(bad, bad), (160, 30))

    def test_geometry_is_top_centre_fhd_and_4k(self):
        self.assertEqual(server.overlay_badge_geometry(1920, 160, 30), "160x30+880+8")
        self.assertEqual(server.overlay_badge_geometry(3840, 448, 74), "448x74+1696+8")
        self.assertEqual(server.overlay_badge_geometry(2560, 178, 36), "178x36+1191+8")
        # a screen narrower than the badge clamps x to 0
        self.assertEqual(server.overlay_badge_geometry(100, 160, 30), "160x30+0+8")
        self.assertEqual(server.overlay_badge_geometry(0, 160, 30), "160x30+0+8")
        # never in the top-right corner (old v1.3.1 placement)
        self.assertNotIn("+1766+12", server.overlay_badge_geometry(1920, 150, 28))

    def test_fit_applies_then_recentres_when_text_width_changes(self):
        root = _StubOverlayRoot(3840)
        label = _StubOverlayLabel(420, 64)
        g1 = server.fit_overlay_badge(root, label, None)
        self.assertEqual(g1, "448x74+1696+8")
        self.assertEqual(root.geometries, ["448x74+1696+8"])
        # unchanged size -> no new geometry call
        self.assertEqual(server.fit_overlay_badge(root, label, g1), g1)
        self.assertEqual(len(root.geometries), 1)
        # ● REMOTE ON <-> ● PAUSED changes the requested width -> re-fit, stay centred
        label.width, label.height = 300, 60
        g2 = server.fit_overlay_badge(root, label, g1)
        self.assertEqual(g2, "328x70+1756+8")
        self.assertEqual(root.geometries[-1], "328x70+1756+8")
        # same label on a normal FHD screen -> centred for that screen
        root.sw = 1920
        g3 = server.fit_overlay_badge(root, label, g2)
        self.assertEqual(g3, "328x70+796+8")
        self.assertEqual(root.geometries[-1], "328x70+796+8")

    def test_fit_tolerates_broken_widgets(self):
        class Broken:
            def update_idletasks(self):
                raise RuntimeError("boom")

        self.assertEqual(server.fit_overlay_badge(Broken(), Broken(), "old"), "old")

    def test_start_overlay_badge_is_windows_only_and_uses_the_helper(self):
        import inspect

        if sys.platform != "win32":
            self.assertIsNone(server.start_overlay_badge(None))
        src = inspect.getsource(server.start_overlay_badge)
        self.assertNotIn("width, height = 150, 28", src)
        self.assertIn("fit_overlay_badge", src)
        self.assertIn("OVERLAY_BADGE_PAUSED", src)
        self.assertIn("cget(\"text\")", src)


class TestConnectInfoV133(unittest.TestCase):
    """v1.3.3: the same 5-step connect prompt in the launcher and the dashboard."""

    KO_EXPECTED = (
        "내 PC에 설치한 PC-Bridge v1.3.3에 연결해 줘.\n"
        "\n"
        "- 주소: https://내PC이름.tailnet.ts.net\n"
        "  (같은 PC: http://127.0.0.1:8787)\n"
        "- 토큰: 채팅에 쓰지 않을 테니까 보안 입력 카드로 요청해 줘.\n"
        "- 비상 정지: Ctrl + Alt + Shift + X\n"
        "\n"
        "연결 방법:\n"
        "1. GET https://내PC이름.tailnet.ts.net/health 로 서버가 살아 있는지 확인해. {\"ok\": true, \"paused\": false} 이면 정상이야.\n"
        "2. 보안 입력 카드로 받은 토큰으로 모든 요청에 헤더를 붙여:\n"
        "   Authorization: Bearer <보안 카드로 받은 토큰>\n"
        "   X-Timestamp: 현재 유닉스 시각(초, ±60초 이내)\n"
        "   X-Nonce: 매 요청마다 다른 임의 문자열\n"
        "3. GET /screenshot 으로 전체 화면을 받아(응답의 origin_x·origin_y·width·height로 기준 좌표 확인) 화면을 보고, POST /click {\"x\": …, \"y\": …} 등으로 조작해 줘. (/move·/double_click·/drag·/scroll·/type·/app/launch 사용 가능)\n"
        "4. 403 window_blocked 가 오면 그 창은 건드리지 말고 알려 줘. 503 paused 이면 일시정지 상태니 내가 대시보드에서 재개할 때까지 기다려 줘.\n"
        "5. 할 일: (여기에 원하는 작업을 적으세요)"
    )
    EN_EXPECTED = (
        "Connect to the PC-Bridge v1.3.3 installed on my PC.\n"
        "\n"
        "- Address: https://my-pc-name.tailnet.ts.net\n"
        "  (Same PC: http://127.0.0.1:8787)\n"
        "- Token: I won't put it in chat — please ask for it with the secure input card.\n"
        "- Emergency stop: Ctrl + Alt + Shift + X\n"
        "\n"
        "How to connect:\n"
        "1. Run GET https://my-pc-name.tailnet.ts.net/health to check that the server is alive. If it returns {\"ok\": true, \"paused\": false}, it's normal.\n"
        "2. With the token from the secure input card, add these headers to every request:\n"
        "   Authorization: Bearer <token from the secure card>\n"
        "   X-Timestamp: current Unix time in seconds (±60 seconds)\n"
        "   X-Nonce: a different random string for each request\n"
        "3. Use GET /screenshot to get the full screen (confirm the base coordinates from origin_x·origin_y·width·height in the response), look at the screen, and act with POST /click {\"x\": …, \"y\": …}, etc. (/move, /double_click, /drag, /scroll, /type, and /app/launch are also available)\n"
        "4. If 403 window_blocked comes back, don't touch that window and let me know. If 503 paused comes back, it's paused — wait until I resume it in the dashboard.\n"
        "5. Task: (write the task you want here)"
    )

    def _launcher_connect_block(self):
        src = _read_pkg("launcher.py")
        start = src.index("    def _connect_text(self)")
        end = src.index("    def copy_connect_info(self)")
        return src[start:end]

    def _run_launcher_connect(self, lang):
        """Run launcher.py's _connect_text() source without importing tkinter."""
        import textwrap
        block = self._launcher_connect_block()
        fn_src = textwrap.dedent(block).strip()
        ns = {"APP_VERSION": "1.3.3", "EMERGENCY_HOTKEY": "Ctrl + Alt + Shift + X"}
        exec(compile(fn_src, "launcher_connect_text", "exec"), ns)
        stub = type("Stub", (), {"config": {"bind_host": "127.0.0.1", "port": 8787}, "lang": lang})()
        return ns["_connect_text"](stub)

    def test_launcher_connect_message_is_the_v133_prompt(self):
        self.assertEqual(self._run_launcher_connect("ko"), self.KO_EXPECTED)
        self.assertEqual(self._run_launcher_connect("en"), self.EN_EXPECTED)
        block = self._launcher_connect_block()
        # both languages have the same 5-step structure
        for text in (self.KO_EXPECTED, self.EN_EXPECTED):
            for step in ("1. ", "2. ", "3. ", "4. ", "5. "):
                self.assertIn("\n" + step, text)
        # old wording is gone
        for old in ("내 PC(PC-Bridge)에 연결해 줘!", "Connect to my PC (PC-Bridge)!",
                    "[피클 참고용", "[For Pickle", "헤더 3개", "Headers (3)",
                    "확인 순서:", "Check order:"):
            self.assertNotIn(old, block)
        # free of personal data and real token values
        self.assertIsNone(re.search(r"Bearer (?!<)[A-Za-z0-9_\-]{20,}", block))
        self.assertIsNone(re.search(r"\b0\d{1,2}[- ]?\d{3,4}[- ]?\d{4}\b", block))
        self.assertIsNone(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", block))

    def test_dashboard_connect_text_is_the_same_prompt(self):
        html = _read_pkg("ui/index.html")
        start = html.index("function connectText()")
        end = html.index("function doCopyConnect()")
        block = html[start:end]
        self.assertIn("var base = 'https://내PC이름.tailnet.ts.net';", block)
        self.assertIn("var enBase = 'https://my-pc-name.tailnet.ts.net';", block)
        for phrase in (
            "'내 PC에 설치한 PC-Bridge v__PCBRIDGE_VERSION__에 연결해 줘.\\n'",
            "'- 주소: ' + base + '\\n'",
            "'  (같은 PC: ' + addr + ')\\n'",
            "- 토큰: 채팅에 쓰지 않을 테니까 보안 입력 카드로 요청해 줘.\\n",
            "- 비상 정지: Ctrl + Alt + Shift + X\\n",
            "연결 방법:\\n",
            "'1. GET ' + base + '/health 로 서버가 살아 있는지 확인해. {\"ok\": true, \"paused\": false} 이면 정상이야.\\n'",
            "2. 보안 입력 카드로 받은 토큰으로 모든 요청에 헤더를 붙여:\\n",
            "Authorization: Bearer <보안 카드로 받은 토큰>\\n",
            "X-Timestamp: 현재 유닉스 시각(초, ±60초 이내)\\n",
            "X-Nonce: 매 요청마다 다른 임의 문자열\\n",
            "3. GET /screenshot 으로 전체 화면을 받아(응답의 origin_x·origin_y·width·height로 기준 좌표 확인) 화면을 보고, POST /click {\"x\": …, \"y\": …} 등으로 조작해 줘. (/move·/double_click·/drag·/scroll·/type·/app/launch 사용 가능)\\n",
            "4. 403 window_blocked 가 오면 그 창은 건드리지 말고 알려 줘. 503 paused 이면 일시정지 상태니 내가 대시보드에서 재개할 때까지 기다려 줘.\\n",
            "5. 할 일: (여기에 원하는 작업을 적으세요)",
            "'Connect to the PC-Bridge v__PCBRIDGE_VERSION__ installed on my PC.\\n'",
            "'- Address: ' + enBase + '\\n'",
            "'  (Same PC: ' + addr + ')\\n'",
            "please ask for it with the secure input card.\\n",
            "- Emergency stop: Ctrl + Alt + Shift + X\\n",
            "How to connect:\\n",
            "1. Run GET ' + enBase + '/health to check that the server is alive. If it returns {\"ok\": true, \"paused\": false}, it\\'s normal.\\n",
            "2. With the token from the secure input card, add these headers to every request:\\n",
            "Authorization: Bearer <token from the secure card>\\n",
            "X-Timestamp: current Unix time in seconds (±60 seconds)\\n",
            "X-Nonce: a different random string for each request\\n",
            "3. Use GET /screenshot to get the full screen (confirm the base coordinates from origin_x·origin_y·width·height in the response), look at the screen, and act with POST /click {\"x\": …, \"y\": …}, etc. (/move, /double_click, /drag, /scroll, /type, and /app/launch are also available)\\n",
            "4. If 403 window_blocked comes back, don\\'t touch that window and let me know. If 503 paused comes back, it\\'s paused — wait until I resume it in the dashboard.\\n",
            "5. Task: (write the task you want here)",
        ):
            self.assertIn(phrase, block)
        # 5-step order in both languages
        for marker in ("'연결 방법:\\n'", "'How to connect:\\n'"):
            base_i = block.index(marker)
            idx = [block.index(s, base_i) for s in ("'1. ", "'2. ", "'3. ", "'4. ", "'5. ")]
            self.assertEqual(idx, sorted(idx))
        for old in ("내 PC(PC-Bridge)에 연결해 줘!", "Connect to my PC (PC-Bridge)!",
                    "[피클 참고용", "[For Pickle", "헤더 3개", "Headers (3)",
                    "확인 순서:", "Check order:", "v1.3.2", "v1.3.1"):
            self.assertNotIn(old, block)
        self.assertIsNone(re.search(r"Bearer (?!<)[A-Za-z0-9_\-]{20,}", block))
        self.assertIsNone(re.search(r"\b0\d{1,2}[- ]?\d{3,4}[- ]?\d{4}\b", block))
        self.assertIsNone(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", block))

    def test_served_page_has_v133_connect_copy(self):
        d = DashHarness()
        self.addCleanup(d.close)
        conn = http.client.HTTPConnection("127.0.0.1", d.port, timeout=10)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{d.port}"})
        resp = conn.getresponse()
        html = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn("v1.3.3", html)  # version comes from __PCBRIDGE_VERSION__
        self.assertIn("내 PC에 설치한 PC-Bridge v1.3.3에 연결해 줘.", html)
        self.assertIn("채팅에 쓰지 않을 테니까 보안 입력 카드로 요청해 줘.", html)
        self.assertNotIn("내 PC(PC-Bridge)에 연결해 줘!", html)
        self.assertIn("바탕화면 아이콘은 실행 가능 · 파일 탐색기 등 민감 창은 차단", html)
        self.assertIn("Desktop icons can be launched · File Explorer and sensitive windows stay blocked", html)


class TestDashboardUIv132(unittest.TestCase):
    def setUp(self):
        self.html = _read_pkg("ui/index.html")

    def test_apps_list_is_taller_to_show_five_rows(self):
        m = re.search(r"\.apps-list\s*\{([^}]*)\}", self.html)
        self.assertIsNotNone(m)
        block = m.group(1)
        mm = re.search(r"max-height:\s*(\d+)px", block)
        self.assertIsNotNone(mm)
        height = int(mm.group(1))
        self.assertGreaterEqual(height, 186)
        self.assertLessEqual(height, 210)
        self.assertIn("overflow-y: auto", block)
        # old 128px / faint scrollbar is gone from the allowed-apps list
        self.assertNotIn("max-height: 128px", self.html)
        self.assertNotIn("scrollbar-color: var(--border-strong)", block)

    def test_scrollbar_has_clear_contrast_in_both_themes(self):
        self.assertIn("scrollbar-color: var(--scroll-thumb) var(--scroll-track)", self.html)
        self.assertIn(".apps-list::-webkit-scrollbar { width: 10px; }", self.html)
        self.assertIn(".apps-list::-webkit-scrollbar-track", self.html)
        self.assertIn(".apps-list::-webkit-scrollbar-thumb", self.html)
        self.assertEqual(self.html.count("--scroll-thumb:"), 2)  # dark + light
        self.assertEqual(self.html.count("--scroll-track:"), 2)
        self.assertEqual(self.html.count("--scroll-thumb-hover:"), 2)
        # short app-window viewports (980x740 minus the title bar) shrink the list
        # so the live console keeps a readable height
        self.assertIn("@media (max-height: 720px)", self.html)
        mq = self.html[self.html.index("@media (max-height: 720px)"):]
        self.assertIn(".apps-list { max-height: 158px; }", mq[:300])

    def test_auto_scroll_to_new_app_after_add(self):
        self.assertIn("var pendingAppsScroll = false;", self.html)
        self.assertIn("pendingAppsScroll = true;", self.html)
        save_i = self.html.index("function doAppSave()")
        save_block = self.html[save_i:self.html.index("function openAppDelete", save_i)]
        self.assertIn("pendingAppsScroll = true;", save_block)
        self.assertIn("refresh();", save_block)
        render_i = self.html.index("function renderApps()")
        render_block = self.html[render_i:self.html.index("function showAppFormError", render_i)]
        append_i = render_block.index("list.appendChild(frag);")
        scroll_i = render_block.index("list.scrollTop = list.scrollHeight;")
        self.assertGreater(scroll_i, append_i)
        self.assertIn("if (pendingAppsScroll)", render_block)

    def test_apps_card_second_note_in_ko_and_en(self):
        self.assertIn('data-i18n="appsNote2"', self.html)
        self.assertIn("바탕화면 아이콘은 실행 가능 · 파일 탐색기 등 민감 창은 차단", self.html)
        self.assertIn("Desktop icons can be launched · File Explorer and sensitive windows stay blocked", self.html)
        self.assertIn("저장하면 서버 재시작 없이 바로 적용됩니다", self.html)
        self.assertIn("Saved changes apply immediately — no server restart", self.html)
        self.assertIn('data-i18n="appsNote"', self.html)
        self.assertIn("appsNote2:", self.html)

    def test_copy_tile_description_updated_in_ko_and_en(self):
        self.assertIn("채팅에 붙여넣을 연결 문구 (토큰 미포함)", self.html)
        self.assertIn("Ready-to-paste chat message (no token)", self.html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
