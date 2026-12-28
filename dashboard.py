#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC-Bridge v1.3.3 — Modern local dashboard (Python standard library only).

A browser-based control panel for the PC-Bridge local server, served from
this PC only:

  * serves ui/index.html on 127.0.0.1:8788 (the next free port is picked
    automatically when 8788 is busy) — never reachable from outside
  * opens the UI in an Edge / Chrome app-mode window (980x740, no address
    bar); falls back to the default browser when none is found
  * JSON API under /api/* — every POST is protected by Host + Origin checks
    and a per-run CSRF token that is embedded into the served page only
  * Start / Pause / Resume / Stop server.py, tail its stdout+stderr log and
    show token metadata (only the first 8 characters of the SHA-256 hash —
    the raw token is never read back or logged)
  * Reissue runs auth_setup.py and returns the brand-new token exactly once
    in that HTTP response (Cache-Control: no-store, never written to a log)
  * v1.3.1: manage config.json "allowed_apps" — list, add (+ .exe file picker
    on Windows), delete. Every save rewrites ONLY allowed_apps with an atomic
    temp-file + os.replace write; server.py picks the change up on the next
    POST /app/launch with no restart. Dangerous executables (cmd.exe,
    powershell.exe, ...), non-.exe paths and relative paths are refused.
  * v1.3.2: the allowed-apps card shows a taller list (5 rows, clearer
    scrollbar) that auto-scrolls to the newly added app, adds a plain-language
    note ("Desktop icons can be launched · File Explorer and sensitive windows
    stay blocked") and the "Copy connect info" text is now a ready-to-paste
    message for Pickle (token values are still never included).
  * v1.3.3: the "Copy connect info" message uses the same 5-step connect
    prompt as the Tkinter launcher and the guide mini-app generator (address
    placeholder + same-PC line, secure input card for the token, health check,
    headers, screenshot/click, blocked or paused handling, task line); token
    values and personal addresses are still never included.
  * closing the window (pagehide beacon) lets the dashboard exit quietly and
    keeps the server running in the background

No third-party packages are needed (Python 3.11+ standard library only).

Run:   pythonw dashboard.py          (or double-click start-ui.bat)
       python dashboard.py --no-browser    (serve only; print the URL)
Test:  python3 -m py_compile dashboard.py
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import hmac
import json
import math
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

APP_NAME = "PC-Bridge"
APP_VERSION = "1.3.3"
DASH_APP_ID = "pc-bridge-dashboard"

DEFAULT_PORT = 8788
HEALTH_INTERVAL_S = 2.0        # GET http://127.0.0.1:8787/health every 2 s
START_TIMEOUT_S = 8.0          # a freshly started server should answer by then
MAX_LOG_LINES = 300
MAX_BODY_BYTES = 64 * 1024
CLIENT_BYE_EXIT_S = 6.0        # after the page closes (pagehide beacon)
CLIENT_ABSENT_EXIT_S = 900.0   # no browser contact at all after first contact
EMERGENCY_HOTKEY = "Ctrl + Alt + Shift + X"

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
DETACHED_PROCESS = 0x00000008

# /health is unauthenticated and local: never send it through a system proxy.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

STATE_NAMES = {
    "running": ("실행 중", "Running"),
    "paused": ("일시정지", "Paused"),
    "stopped": ("중지됨", "Stopped"),
    "error": ("오류", "Error"),
}

CSP_POLICY = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


def _pick(lang: str, ko: str, en: str) -> str:
    return en if lang == "en" else ko


def python_exe() -> str:
    """The interpreter used for helper scripts (prefer python.exe over pythonw.exe)."""
    exe = sys.executable or "python"
    try:
        p = Path(exe)
        if p.name.lower() == "pythonw.exe":
            cand = p.with_name("python.exe")
            if cand.is_file():
                return str(cand)
    except Exception:
        pass
    return exe


# ============================================================================
#  Config / health / process helpers
# ============================================================================
def load_config(base_dir: Path) -> dict:
    """Read the few config values the dashboard needs (tolerates bad/missing)."""
    cfg = {
        "bind_host": "127.0.0.1",
        "port": 8787,
        "token_ttl_minutes": 10080,
        "sliding_token_ttl": True,
        "idle_timeout_minutes": 180,
        "allow_all_windows": True,
        "blocked_window_keywords": [],
        "blocked_hotkeys": [],
        "allowed_apps": {},
    }
    try:
        data = json.loads((base_dir / "config.json").read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            for key in cfg:
                if key in data:
                    cfg[key] = data[key]
    except Exception:
        pass
    host = str(cfg.get("bind_host") or "127.0.0.1").strip()
    if host not in ("127.0.0.1", "localhost", "::1"):
        host = "127.0.0.1"
    try:
        port = int(cfg.get("port", 8787))
        if not 1 <= port <= 65535:
            port = 8787
    except Exception:
        port = 8787
    try:
        cfg["token_ttl_minutes"] = float(cfg.get("token_ttl_minutes", 10080))
        if not (cfg["token_ttl_minutes"] > 0) or math.isnan(cfg["token_ttl_minutes"]):
            cfg["token_ttl_minutes"] = 10080.0
    except Exception:
        cfg["token_ttl_minutes"] = 10080.0
    try:
        cfg["idle_timeout_minutes"] = float(cfg.get("idle_timeout_minutes", 180))
    except Exception:
        cfg["idle_timeout_minutes"] = 180.0
    cfg["bind_host"] = host
    cfg["port"] = port
    cfg["sliding_token_ttl"] = bool(cfg.get("sliding_token_ttl", True))
    cfg["allow_all_windows"] = bool(cfg.get("allow_all_windows", True))
    bkw = cfg.get("blocked_window_keywords")
    bhk = cfg.get("blocked_hotkeys")
    cfg["blocked_window_keywords"] = len(bkw) if isinstance(bkw, list) else 0
    cfg["blocked_hotkeys"] = len(bhk) if isinstance(bhk, list) else 0
    aa = cfg.get("allowed_apps")
    cfg["allowed_apps"] = aa if isinstance(aa, dict) else {}
    return cfg


# ---- v1.3.1 allowed_apps management -----------------------------------------
APP_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_WIN_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/])")
# Dangerous Windows executables that can never be added to allowed_apps.
# Keep in sync with server.BLOCKED_APP_BASENAMES.
BLOCKED_APP_BASENAMES = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe", "windowsterminal.exe",
    "regedit.exe", "reg.exe", "taskmgr.exe", "explorer.exe", "mmc.exe",
    "control.exe", "rundll32.exe", "cscript.exe", "wscript.exe", "mshta.exe",
    "schtasks.exe", "net.exe", "sc.exe", "diskpart.exe", "bcdedit.exe",
    "certutil.exe", "bitsadmin.exe", "psexec.exe", "systemsettings.exe",
    "immersivecontrolpanel.exe",
})

APP_ERR_MESSAGES = {
    "app_name_invalid": (
        "앱 이름은 영문·숫자·밑줄·하이픈 1~40자로 입력하세요. (예: capcut)",
        "App name must be 1–40 characters of letters, digits, _ or - (e.g. capcut)."),
    "app_path_invalid": (
        "실행 파일 경로가 올바르지 않습니다. .exe 전체 경로를 입력하세요.",
        "Invalid executable path. Enter the full path to an .exe file."),
    "app_path_not_exe": (
        "실행 파일(.exe)만 허용할 수 있습니다.",
        "Only .exe executables can be allowed."),
    "app_path_relative": (
        "상대 경로는 허용되지 않습니다. 예: C:\\Program Files\\...\\app.exe",
        "Relative paths are not allowed. Example: C:\\Program Files\\...\\app.exe"),
    "app_blocked": (
        "보안상 이 실행 파일(명령 프롬프트·PowerShell·레지스트리 등)은 허용할 수 없습니다.",
        "This executable (Command Prompt, PowerShell, Registry, etc.) cannot be allowed."),
    "app_exists": (
        "같은 이름의 앱이 이미 있습니다. 다른 이름을 쓰거나 기존 항목을 삭제하세요.",
        "An app with this name already exists. Use another name or delete the existing entry."),
    "app_not_found": (
        "그 이름의 앱을 허용 목록에서 찾지 못했습니다.",
        "No allowed app with that name."),
    "config_unreadable": (
        "config.json을 읽지 못해 저장하지 않았습니다.",
        "Could not read config.json — nothing was saved."),
    "save_failed": (
        "config.json 저장에 실패했습니다. 원본은 그대로입니다.",
        "Failed to save config.json — the original file is unchanged."),
    "browse_unavailable": (
        "파일 찾기는 Windows에서만 열립니다. 아래 칸에 .exe 전체 경로를 직접 입력하세요.",
        "The file picker opens on Windows only. Type the full .exe path in the field below."),
}


def app_error_message(code: str, lang: str = "ko") -> str:
    pair = APP_ERR_MESSAGES.get(str(code))
    if not pair:
        return _pick(lang, "저장하지 못했습니다.", "Could not save.")
    return _pick(lang, pair[0], pair[1])


def app_name_error(name) -> "str | None":
    if not isinstance(name, str) or not APP_NAME_RE.match(name):
        return "app_name_invalid"
    return None


def app_path_error(path) -> "str | None":
    """v1.3.1: validate a .exe path for allowed_apps; error code or None."""
    if not isinstance(path, str):
        return "app_path_invalid"
    p = path.strip()
    if not p or "\x00" in p or "\r" in p or "\n" in p:
        return "app_path_invalid"
    segments = re.split(r"[\\/]", p)
    base = segments[-1].strip().lower()
    if not p.lower().endswith(".exe") or base == ".exe":
        return "app_path_not_exe"
    if base in BLOCKED_APP_BASENAMES:
        return "app_blocked"
    if not _WIN_ABS_PATH_RE.match(p):
        return "app_path_relative"
    if ".." in segments:
        return "app_path_invalid"
    return None


def _replace_file(src: str, dst: Path) -> None:
    """Atomic rename hook (tests replace this to simulate a failed save)."""
    os.replace(src, dst)


def check_health(host: str, port: int, timeout: float = 0.8):
    """GET /health (no auth). Returns (reachable, paused)."""
    url = f"http://{host}:{port}/health"
    try:
        with _NO_PROXY_OPENER.open(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        if isinstance(payload, dict) and payload.get("ok") is True:
            return True, bool(payload.get("paused"))
    except Exception:
        pass
    return False, False


def find_server_pids(base_dir: Path, host: str, port: int):
    """Best-effort list of running server.py PIDs that serve this folder/port."""
    pids = []
    if IS_WIN:
        try:
            out = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True, text=True, timeout=6,
                creationflags=CREATE_NO_WINDOW,
            ).stdout
        except Exception:
            return pids
        suffix = f":{port}"
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP":
                continue
            if parts[3].upper() != "LISTENING":
                continue
            local = parts[1]
            if not local.endswith(suffix):
                continue
            if not (local.startswith("127.0.0.1") or local.startswith("0.0.0.0") or local.startswith("[::1]")):
                continue
            try:
                pid = int(parts[4])
            except ValueError:
                continue
            if pid <= 0 or pid == os.getpid():
                continue
            try:
                tl = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                    capture_output=True, text=True, timeout=5,
                    creationflags=CREATE_NO_WINDOW,
                ).stdout
            except Exception:
                tl = ""
            if "python" in tl.lower() and pid not in pids:
                pids.append(pid)
        return pids

    # POSIX: scan /proc for a server.py started from (or pointing at) this folder.
    try:
        me = os.getpid()
        base = os.path.realpath(str(base_dir))
        target = os.path.realpath(str(base_dir / "server.py"))
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            pid = int(name)
            if pid == me:
                continue
            try:
                raw = Path(f"/proc/{pid}/cmdline").read_bytes()
                parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
                if not any(p.endswith("server.py") for p in parts):
                    continue
                try:
                    cwd = os.path.realpath(os.readlink(f"/proc/{pid}/cwd"))
                except OSError:
                    cwd = ""
                direct = any(os.path.realpath(p) == target for p in parts if p.endswith("server.py"))
                if cwd == base or direct:
                    pids.append(pid)
            except OSError:
                continue
    except OSError:
        pass
    return pids


def process_start_epoch(pid: int):
    """Best-effort epoch seconds when the process started (for uptime)."""
    try:
        if IS_WIN:
            from ctypes import wintypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                            ctypes.POINTER(wintypes.FILETIME),
                                            ctypes.POINTER(wintypes.FILETIME),
                                            ctypes.POINTER(wintypes.FILETIME)]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h:
                return None
            try:
                c, e, k, u = (wintypes.FILETIME(), wintypes.FILETIME(),
                              wintypes.FILETIME(), wintypes.FILETIME())
                if not k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e),
                                           ctypes.byref(k), ctypes.byref(u)):
                    return None
                ft = (c.dwHighDateTime << 32) | c.dwLowDateTime
                return ft / 1e7 - 11644473600.0
            finally:
                k32.CloseHandle(h)
        stat = Path(f"/proc/{int(pid)}/stat").read_text()
        rparen = stat.rfind(")")
        fields = stat[rparen + 2:].split()
        starttime = int(fields[19])
        btime = None
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                btime = int(line.split()[1])
                break
        if btime is None:
            return None
        hz = float(os.sysconf("SC_CLK_TCK"))
        return btime + starttime / hz
    except Exception:
        return None


# ============================================================================
#  Dashboard application state
# ============================================================================
class DashboardApp:
    def __init__(self, base_dir: Path, *, dry_run: bool = False):
        self.base_dir = base_dir
        self.config_path = base_dir / "config.json"
        self.ui_dir = base_dir / "ui"
        self.index_path = self.ui_dir / "index.html"
        self.state_dir = base_dir / "state"
        self.token_path = self.state_dir / "token.json"
        self.paused_flag = self.state_dir / "paused.flag"
        self.logs_dir = base_dir / "logs"
        self.server_log_path = self.logs_dir / "launcher-server.log"
        self.dash_log_path = self.logs_dir / "dashboard.log"

        self.dry_run = bool(dry_run) or not IS_WIN
        self.csrf_token = secrets.token_urlsafe(32)

        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self._kick = threading.Event()

        self.logs: "collections.deque[dict]" = collections.deque(maxlen=MAX_LOG_LINES)
        self._next_log_id = 1

        self.config = load_config(base_dir)
        self.proc: "subprocess.Popen | None" = None
        self.proc_started_mono: "float | None" = None
        self.expect_exit = False
        self.installing = False
        self.error_flag = False
        self.health_ok = False
        self.health_paused = False
        self.last_check = "--:--:--"
        self.ext_pid: "int | None" = None
        self._ext_start_epoch: "float | None" = None
        self._last_scan_mono = 0.0
        self._initialized = False
        self._prev_state = "stopped"

        self._log_pos = 0
        self._log_buf = ""
        try:
            if self.server_log_path.exists():
                self._log_pos = self.server_log_path.stat().st_size
        except OSError:
            self._log_pos = 0

        self._client_seen = False
        self._last_client_mono = 0.0
        self._bye_pending_since: "float | None" = None
        self._exiting = False

        self.port: "int | None" = None
        self.httpd: "DashboardHTTPServer | None" = None
        self._dash_log_file = None

    # ------------------------------------------------------------------ misc
    def dash_log(self, line: str) -> None:
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            if self._dash_log_file is None:
                self._dash_log_file = open(self.dash_log_path, "a", encoding="utf-8")
            self._dash_log_file.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")
            self._dash_log_file.flush()
        except OSError:
            pass

    # ------------------------------------------------------------------ logs
    def add_log(self, msg: str, msg_en: "str | None" = None, kind: str = "info",
                source: str = "launcher") -> None:
        if kind not in ("info", "ok", "warn", "err", "server"):
            kind = "info"
        if source not in ("launcher", "server"):
            source = "launcher"
        with self.lock:
            self.logs.append({
                "id": self._next_log_id,
                "ts": time.strftime("%H:%M:%S"),
                "kind": kind,
                "source": source,
                "msg": msg,
                "msg_en": msg_en,
            })
            self._next_log_id += 1

    @staticmethod
    def _classify_server_line(line: str) -> str:
        low = line.lower()
        for hint in ("error", "exception", "traceback", "실패", "오류", "못했습니다"):
            if hint in low:
                return "err"
        return "server"

    def _tail_server_log(self) -> None:
        try:
            if not self.server_log_path.exists():
                return
            size = self.server_log_path.stat().st_size
            with self.lock:
                if size < self._log_pos:
                    self._log_pos = 0
                    self._log_buf = ""
                if size == self._log_pos:
                    return
                with open(self.server_log_path, "rb") as fh:
                    fh.seek(self._log_pos)
                    chunk = fh.read(262144)
                    self._log_pos = fh.tell()
                if not chunk:
                    return
                text = self._log_buf + chunk.decode("utf-8", "replace")
                lines = text.split("\n")
                self._log_buf = lines.pop()
                new_lines = []
                for line in lines:
                    line = line.rstrip("\r").replace("\t", "    ")
                    if not line.strip():
                        continue
                    if len(line) > 600:
                        line = line[:600] + " …"
                    new_lines.append(line)
                for line in new_lines:
                    self.logs.append({
                        "id": self._next_log_id,
                        "ts": time.strftime("%H:%M:%S"),
                        "kind": self._classify_server_line(line),
                        "source": "server",
                        "msg": line,
                        "msg_en": None,
                    })
                    self._next_log_id += 1
        except OSError:
            pass

    def clear_logs(self) -> None:
        with self.lock:
            self.logs.clear()
            try:
                self._log_pos = self.server_log_path.stat().st_size if self.server_log_path.exists() else 0
            except OSError:
                self._log_pos = 0
            self._log_buf = ""

    # ------------------------------------------------------------------ token
    def token_meta(self) -> dict:
        rec = None
        try:
            rec = json.loads(self.token_path.read_text(encoding="utf-8"))
        except Exception:
            rec = None
        sliding = bool(self.config.get("sliding_token_ttl", True))
        now = time.time()
        empty = {
            "present": False, "valid": False, "expired": False, "invalid": False,
            "expires_at": None, "remaining_seconds": None, "created_at": None,
            "token_id": None, "hash_prefix": None, "sliding": sliding,
        }
        if not isinstance(rec, dict):
            return empty
        try:
            exp = float(rec.get("expires_at"))
            if math.isnan(exp) or math.isinf(exp):
                exp = None
        except Exception:
            exp = None
        try:
            created = float(rec.get("created_at"))
            if math.isnan(created) or math.isinf(created):
                created = None
        except Exception:
            created = None
        valid = exp is not None and now < exp
        expired = not valid
        th = str(rec.get("token_hash") or "")
        return {
            "present": True,
            "valid": bool(valid),
            "expired": bool(expired),
            "invalid": exp is None,
            "expires_at": exp,
            "remaining_seconds": max(0, int(exp - now)) if exp is not None else None,
            "created_at": created,
            "token_id": str(rec.get("token_id") or "") or None,
            "hash_prefix": th[:8] if th else None,
            "sliding": sliding,
        }

    # ------------------------------------------------------------------ state
    def _compute_state_locked(self) -> str:
        if self.installing:
            return "starting"
        if self.health_ok:
            return "paused" if self.health_paused else "running"
        proc = self.proc
        if proc is not None and proc.poll() is None:
            if (self.proc_started_mono is not None
                    and time.monotonic() - self.proc_started_mono < START_TIMEOUT_S):
                return "starting"
            return "error"
        if self.error_flag:
            return "error"
        return "stopped"

    def build_status(self) -> dict:
        with self.lock:
            state = self._compute_state_locked()
            now_mono = time.monotonic()
            pid = None
            owned = False
            external = False
            if self.proc is not None and self.proc.poll() is None:
                pid = self.proc.pid
                owned = True
            elif self.health_ok and self.ext_pid:
                pid = self.ext_pid
                external = True
            uptime = None
            if state in ("running", "paused", "starting"):
                if owned and self.proc_started_mono is not None:
                    uptime = max(0, int(now_mono - self.proc_started_mono))
                elif external:
                    if self._ext_start_epoch is not None:
                        uptime = max(0, int(time.time() - self._ext_start_epoch))
                    elif self._last_client_mono:
                        uptime = None
            cfg = self.config
            payload = {
                "ok": True,
                "app": {"name": APP_NAME, "version": APP_VERSION, "dashboard": DASH_APP_ID},
                "server": {
                    "state": state,
                    "reachable": bool(self.health_ok),
                    "paused": bool(self.health_paused) if self.health_ok else False,
                    "address": f"{cfg['bind_host']}:{cfg['port']}",
                    "url": f"http://{cfg['bind_host']}:{cfg['port']}",
                    "pid": pid,
                    "owned": owned,
                    "external": external,
                    "uptime_seconds": uptime,
                    "last_check": self.last_check,
                    "dry_run": bool(self.dry_run),
                },
                "config": {
                    "bind_host": cfg["bind_host"],
                    "port": cfg["port"],
                    "token_ttl_minutes": cfg["token_ttl_minutes"],
                    "sliding_token_ttl": cfg["sliding_token_ttl"],
                    "idle_timeout_minutes": cfg["idle_timeout_minutes"],
                    "allow_all_windows": cfg["allow_all_windows"],
                    "blocked_window_keywords": cfg["blocked_window_keywords"],
                    "blocked_hotkeys": cfg["blocked_hotkeys"],
                },
                "token": self.token_meta(),
                "allowed_apps": self.allowed_apps_snapshot(),
                "logs": list(self.logs),
                "meta": {
                    "max_logs": MAX_LOG_LINES,
                    "check_interval_ms": int(HEALTH_INTERVAL_S * 1000),
                    "emergency_hotkey": EMERGENCY_HOTKEY,
                    "dashboard_port": self.port,
                },
            }
        return payload

    # ------------------------------------------------------------------ allowed apps (v1.3.1)
    def _read_raw_config(self):
        """Return the whole config.json as a dict, or None when unreadable."""
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
        except Exception:
            return None
        return raw if isinstance(raw, dict) else None

    def allowed_apps_snapshot(self) -> list:
        """Normalised allowed_apps list for the UI / /api/status."""
        raw = self._read_raw_config()
        allowed = None
        if raw is not None:
            allowed = raw.get("allowed_apps")
        if not isinstance(allowed, dict):
            allowed = self.config.get("allowed_apps")
        out = []
        if isinstance(allowed, dict):
            for name, spec in allowed.items():
                if isinstance(spec, str):
                    path, args = spec, []
                elif isinstance(spec, dict):
                    path = spec.get("path") if isinstance(spec.get("path"), str) else ""
                    raw_args = spec.get("args")
                    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                else:
                    path, args = "", []
                issue = app_path_error(path)
                out.append({"name": str(name), "path": path, "args": args,
                            "blocked": issue is not None, "issue": issue})
        return out

    def _atomic_write_config(self, raw: dict):
        """Write config.json atomically (temp file in the same folder +
        os.replace). Returns (ok, error_code). The caller has already merged
        its change into raw; nothing else on disk is touched."""
        tmp = None
        try:
            mode = None
            try:
                mode = self.config_path.stat().st_mode & 0o777
            except OSError:
                pass
            self.base_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".config.", suffix=".tmp",
                                       dir=str(self.base_dir))
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(raw, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            if mode is not None:
                try:
                    os.chmod(tmp, mode)
                except OSError:
                    pass
            _replace_file(tmp, self.config_path)
            tmp = None
            return True, None
        except Exception:
            return False, "save_failed"
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def add_allowed_app(self, name, path, lang: str = "ko") -> dict:
        err = app_name_error(name)
        if err is None:
            err = app_path_error(path)
        if err is not None:
            return {"ok": False, "error": err, "message": app_error_message(err, lang)}
        path = path.strip()
        with self.lock:
            raw = self._read_raw_config()
            if raw is None:
                msg = app_error_message("config_unreadable", lang)
                return {"ok": False, "error": "config_unreadable", "message": msg}
            allowed = raw.get("allowed_apps")
            if not isinstance(allowed, dict):
                allowed = {}
            if name in allowed:
                msg = app_error_message("app_exists", lang)
                return {"ok": False, "error": "app_exists", "message": msg}
            new_allowed = dict(allowed)
            new_allowed[name] = path
            raw["allowed_apps"] = new_allowed
            ok, werr = self._atomic_write_config(raw)
            if not ok:
                msg = app_error_message(werr, lang)
                return {"ok": False, "error": werr, "message": msg}
            self.config["allowed_apps"] = new_allowed
        self.add_log(f"허용된 앱 추가: {name} → {path}",
                     f"Allowed app added: {name} → {path}", "ok")
        self.dash_log(f"allowed_app add name={name} path={path}")
        return {"ok": True, "allowed_apps": self.allowed_apps_snapshot()}

    def delete_allowed_app(self, name, lang: str = "ko") -> dict:
        if not isinstance(name, str) or not name:
            return {"ok": False, "error": "app_not_found",
                    "message": app_error_message("app_not_found", lang)}
        with self.lock:
            raw = self._read_raw_config()
            if raw is None:
                msg = app_error_message("config_unreadable", lang)
                return {"ok": False, "error": "config_unreadable", "message": msg}
            allowed = raw.get("allowed_apps")
            if not isinstance(allowed, dict) or name not in allowed:
                msg = app_error_message("app_not_found", lang)
                return {"ok": False, "error": "app_not_found", "message": msg}
            new_allowed = {k: v for k, v in allowed.items() if k != name}
            raw["allowed_apps"] = new_allowed
            ok, werr = self._atomic_write_config(raw)
            if not ok:
                msg = app_error_message(werr, lang)
                return {"ok": False, "error": werr, "message": msg}
            self.config["allowed_apps"] = new_allowed
        removed = allowed.get(name)
        if isinstance(removed, dict):
            removed = removed.get("path")
        self.add_log(f"허용된 앱 삭제: {name} ({removed or ''})",
                     f"Allowed app removed: {name} ({removed or ''})", "ok")
        self.dash_log(f"allowed_app delete name={name}")
        return {"ok": True, "allowed_apps": self.allowed_apps_snapshot()}

    def browse_exe(self, lang: str = "ko") -> dict:
        """v1.3.1: native Windows .exe picker (Tkinter filedialog)."""
        if not IS_WIN:
            return {"ok": False, "error": "browse_unavailable",
                    "message": app_error_message("browse_unavailable", lang)}
        try:
            import tkinter as tk
            from tkinter import filedialog
            root = tk.Tk()
            root.withdraw()
            try:
                root.attributes("-topmost", True)
            except Exception:
                pass
            root.update_idletasks()
            selected = filedialog.askopenfilename(
                parent=root,
                title=_pick(lang, "허용할 앱 실행 파일 선택 (.exe)", "Choose an app executable (.exe)"),
                filetypes=[(_pick(lang, "실행 파일", "Executable"), "*.exe"),
                           (_pick(lang, "모든 파일", "All files"), "*.*")])
            try:
                root.destroy()
            except Exception:
                pass
        except Exception:
            return {"ok": False, "error": "browse_unavailable",
                    "message": app_error_message("browse_unavailable", lang)}
        if not selected:
            return {"ok": False, "error": "cancelled"}
        return {"ok": True, "path": os.path.normpath(selected)}

    # ------------------------------------------------------------------ monitor
    def kick(self) -> None:
        self._kick.set()

    def _monitor_loop(self) -> None:
        next_health = 0.0
        while not self.stop_event.is_set():
            now = time.monotonic()
            if self._kick.is_set() or now >= next_health:
                self._kick.clear()
                next_health = now + HEALTH_INTERVAL_S
                try:
                    self._check_health_once()
                except Exception:
                    pass
            try:
                self._check_proc_exit()
                self._tail_server_log()
                self._check_client_exit()
            except Exception:
                pass
            self.stop_event.wait(0.15)

    def _check_health_once(self) -> None:
        cfg = self.config
        ok, paused = check_health(cfg["bind_host"], cfg["port"], timeout=0.8)
        now_mono = time.monotonic()
        with self.lock:
            self.health_ok = ok
            self.health_paused = bool(paused) if ok else False
            self.last_check = time.strftime("%H:%M:%S")
            if ok:
                self.error_flag = False
                if self.proc is None:
                    if (not self.ext_pid) or (now_mono - self._last_scan_mono) >= 5.0:
                        self._last_scan_mono = now_mono
                        pids = find_server_pids(self.base_dir, cfg["bind_host"], cfg["port"])
                        if pids:
                            self.ext_pid = pids[0]
                            self._ext_start_epoch = process_start_epoch(pids[0])
                        elif self.ext_pid is not None:
                            # the old process may have gone; re-scan next time
                            self.ext_pid = None
                            self._ext_start_epoch = None
            else:
                if self.proc is None:
                    self.ext_pid = None
                    self._ext_start_epoch = None
            new_state = self._compute_state_locked()

            if not self._initialized:
                self._initialized = True
                self._prev_state = new_state
                if ok:
                    pid = self.ext_pid if self.proc is None else self.proc.pid
                    pid_s = str(pid) if pid else "—"
                    self.add_log(
                        f"실행 중인 서버를 감지했습니다 (PID {pid_s}) — 대시보드에 연결됨",
                        f"Detected a running server (PID {pid_s}) — attached to dashboard",
                        "ok")
            elif new_state != self._prev_state:
                self._prev_state = new_state
                if new_state in STATE_NAMES:
                    ko, en = STATE_NAMES[new_state]
                    kind = {"running": "ok", "paused": "warn", "error": "err", "stopped": "info"}[new_state]
                    self.add_log(f"상태 → {ko}", f"State → {en}", kind)

    def _check_proc_exit(self) -> None:
        with self.lock:
            proc = self.proc
            if proc is None or proc.poll() is None:
                return
            code = proc.returncode
            self.proc = None
            self.proc_started_mono = None
            if self.installing:
                return
            if self.expect_exit:
                self.expect_exit = False
                return
            if code == 0:
                self.add_log("서버 프로세스가 종료되었습니다 (코드 0).",
                             "Server process exited (code 0).", "info")
            else:
                self.error_flag = True
                self.add_log(
                    f"서버 프로세스가 비정상 종료되었습니다 (코드 {code}). 위 [서버] 로그를 확인하세요.",
                    f"Server process exited unexpectedly (code {code}). Check the [Server] log above.",
                    "err")
        self.kick()

    # ------------------------------------------------------------------ client presence
    def note_client_seen(self) -> None:
        with self.lock:
            self._client_seen = True
            self._last_client_mono = time.monotonic()
            self._bye_pending_since = None

    def client_bye(self) -> None:
        with self.lock:
            self._bye_pending_since = time.monotonic()

    def _check_client_exit(self) -> None:
        if self._exiting:
            return
        now = time.monotonic()
        with self.lock:
            if not self._client_seen:
                return
            bye = self._bye_pending_since
            last = self._last_client_mono
            absent = now - last
        if bye is not None and (now - bye) >= CLIENT_BYE_EXIT_S and last <= bye:
            running = self._server_alive_quick()
            if running:
                self.add_log("창을 닫았습니다 — 서버는 백그라운드에서 계속 실행 중입니다.",
                             "Window closed — the server keeps running in the background.",
                             "info")
            self.request_shutdown(stop_server=False, lang="ko", reason="window_closed")
        elif absent >= CLIENT_ABSENT_EXIT_S:
            self.dash_log("dashboard exit: no browser client for a long time")
            self.request_shutdown(stop_server=False, lang="ko", reason="client_absent")

    def _server_alive_quick(self) -> bool:
        with self.lock:
            return bool(self.health_ok) or (self.proc is not None and self.proc.poll() is None)

    # ------------------------------------------------------------------ actions
    def _spawn_server(self, lang: str) -> dict:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        try:
            with open(self.server_log_path, "ab") as fh:
                stamp = time.strftime("%Y-%m-%d %H:%M:%S").encode("utf-8")
                fh.write(b"\n===== dashboard start " + stamp + b" =====\n")
                fh.flush()
                with self.lock:
                    self._log_pos = fh.tell()
                    self._log_buf = ""
        except OSError:
            with self.lock:
                self._log_pos = 0
                self._log_buf = ""

        cmd = [python_exe(), str(self.base_dir / "server.py")]
        if self.dry_run:
            cmd.append("--dry-run")

        kwargs = dict(cwd=str(self.base_dir), stdin=subprocess.DEVNULL)
        if IS_WIN:
            kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        try:
            logf = open(self.server_log_path, "ab")
        except OSError:
            logf = None
        try:
            kwargs["stdout"] = logf if logf is not None else subprocess.DEVNULL
            kwargs["stderr"] = subprocess.STDOUT
            proc = subprocess.Popen(cmd, **kwargs)
        except Exception as exc:
            msg = _pick(lang, f"서버 시작 실패 — {exc}", f"Failed to start server — {exc}")
            self.add_log(_pick(lang, f"서버 시작 실패 — {exc}", f"Failed to start server — {exc}"),
                         f"Failed to start server — {exc}", "err")
            with self.lock:
                self.proc = None
                self.error_flag = True
            return {"ok": False, "error": "spawn_failed", "message": msg}
        finally:
            if logf is not None:
                try:
                    logf.close()
                except Exception:
                    pass

        with self.lock:
            self.proc = proc
            self.proc_started_mono = time.monotonic()
            self.expect_exit = False
            self.error_flag = False
            self.health_ok = False
            self.health_paused = False
            self.ext_pid = None
            self._ext_start_epoch = None
            self._initialized = True
            self._prev_state = "starting"
            self.add_log("서버 시작 요청 — server.py 실행 (콘솔 창 숨김)",
                         "Start requested — running server.py (console hidden)", "info")
            self.add_log(f"서버 프로세스 시작됨 (PID {proc.pid}) — 상태 확인 중…",
                         f"Server process started (PID {proc.pid}) — checking status…", "ok")
        self.kick()
        return {"ok": True, "pid": proc.pid}

    def _deps_ok(self) -> bool:
        try:
            r = subprocess.run(
                [python_exe(), "-c", "import mss, pyautogui, pyperclip, PIL, pynput"],
                capture_output=True, timeout=40, creationflags=CREATE_NO_WINDOW)
            return r.returncode == 0
        except Exception:
            return True    # never block start just because the check failed

    def _pip_install_worker(self) -> None:
        ok = False
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            with open(self.server_log_path, "ab") as fh:
                fh.write(b"\n===== pip install -r requirements.txt =====\n")
                fh.flush()
                r = subprocess.run(
                    [python_exe(), "-m", "pip", "install", "--disable-pip-version-check",
                     "-r", str(self.base_dir / "requirements.txt")],
                    stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    cwd=str(self.base_dir), creationflags=CREATE_NO_WINDOW, timeout=600)
                ok = r.returncode == 0
        except Exception:
            ok = False
        with self.lock:
            self.installing = False
        if ok:
            self.add_log("필수 패키지 설치 완료 — 서버를 시작합니다.",
                         "Required packages installed — starting the server.", "ok")
            self._spawn_server("ko")
        else:
            self.add_log(
                "필수 패키지 설치 실패 — 인터넷 연결을 확인한 뒤 다시 [시작]을 누르세요 (또는 start.bat 1회 실행).",
                "Package installation failed — check your internet connection and press [Start] again (or run start.bat once).",
                "err")
            with self.lock:
                self.error_flag = True
            self.kick()

    def start_server(self, lang: str = "ko") -> dict:
        with self.lock:
            if self.installing:
                return {"ok": False, "error": "already_starting",
                        "message": _pick(lang, "이미 패키지를 설치하고 있습니다…",
                                         "Packages are already being installed…")}
            proc_running = self.proc is not None and self.proc.poll() is None
            if proc_running or self.health_ok:
                self.add_log("이미 서버가 실행 중입니다.", "The server is already running.", "info")
                return {"ok": False, "error": "already_running",
                        "message": _pick(lang, "이미 서버가 실행 중입니다.", "The server is already running.")}
            if not self.token_path.exists():
                self.add_log(
                    "인증 토큰(state/token.json)이 없습니다. [토큰 확인 · 재발급]에서 먼저 새 토큰을 만드세요.",
                    "No auth token (state/token.json). Create one first via [Token & reissue].",
                    "warn")
                return {"ok": False, "error": "no_token",
                        "message": _pick(lang, "인증 토큰이 없습니다. 먼저 토큰을 발급하세요.",
                                         "No auth token. Create a token first.")}

        if IS_WIN and not self.dry_run and not self._deps_ok():
            with self.lock:
                if self.installing:
                    return {"ok": False, "error": "already_starting"}
                self.installing = True
                self.error_flag = False
                self.add_log(
                    "필수 패키지를 확인하는 중 — 빠진 패키지는 최초 1회 자동 설치합니다 (인터넷 필요)…",
                    "Checking required packages — missing ones are installed once automatically (needs internet)…",
                    "warn")
            threading.Thread(target=self._pip_install_worker, daemon=True,
                             name="pcbridge-pip").start()
            self.kick()
            return {"ok": True, "installing": True}

        return self._spawn_server(lang)

    def pause_server(self, lang: str = "ko") -> dict:
        with self.lock:
            if not self.health_ok:
                self.add_log("실행 중인 서버가 없어 일시정지할 수 없습니다.",
                             "No running server to pause.", "warn")
                return {"ok": False, "error": "not_running",
                        "message": _pick(lang, "실행 중인 서버가 없습니다.", "No running server.")}
            if self.health_paused:
                self.add_log("이미 일시정지 상태입니다.", "Already paused.", "info")
                return {"ok": True, "already": True}
            try:
                self.state_dir.mkdir(parents=True, exist_ok=True)
                self.paused_flag.write_text(
                    f"paused by dashboard at {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
                    encoding="utf-8")
            except OSError as exc:
                self.add_log(f"일시정지 실패: {exc}", f"Pause failed: {exc}", "err")
                return {"ok": False, "error": "pause_failed",
                        "message": _pick(lang, f"일시정지하지 못했습니다: {exc}",
                                         f"Could not pause: {exc}")}
            self.health_paused = True
            self.add_log("일시정지 — state/paused.flag 생성 (토큰·인증은 유지)",
                         "Paused — created state/paused.flag (token kept)", "warn")
        # Confirm right away so the UI sees the change on the next poll.
        self._check_health_once()
        return {"ok": True}

    def resume_server(self, lang: str = "ko") -> dict:
        with self.lock:
            if not self.paused_flag.exists():
                self.add_log("일시정지 상태가 아닙니다.", "Not paused.", "info")
                self.kick()
                return {"ok": True, "already": True}
            try:
                self.paused_flag.unlink()
            except OSError as exc:
                self.add_log(f"재개 실패: {exc}", f"Resume failed: {exc}", "err")
                return {"ok": False, "error": "resume_failed",
                        "message": _pick(lang, f"재개하지 못했습니다: {exc}",
                                         f"Could not resume: {exc}")}
            if self.health_ok:
                self.health_paused = False
            self.add_log("재개 — state/paused.flag 삭제 (원격 제어 다시 허용)",
                         "Resumed — removed state/paused.flag (remote control allowed again)", "ok")
        self._check_health_once()
        return {"ok": True}

    def _terminate_proc(self, proc: "subprocess.Popen") -> None:
        try:
            if IS_WIN:
                try:
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                except Exception:
                    pass
            else:
                try:
                    os.kill(proc.pid, signal.SIGINT)
                except Exception:
                    pass
            deadline = time.monotonic() + 2.5
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if proc.poll() is None:
                proc.terminate()
                deadline = time.monotonic() + 1.5
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
        except Exception:
            pass

    def _terminate_external(self, pid: int) -> None:
        cfg = self.config
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                               capture_output=True, timeout=8,
                               creationflags=CREATE_NO_WINDOW)
            else:
                try:
                    os.kill(pid, signal.SIGINT)
                except Exception:
                    pass
                deadline = time.monotonic() + 2.5
                while time.monotonic() < deadline:
                    if not check_health(cfg["bind_host"], cfg["port"], 0.4)[0]:
                        break
                    time.sleep(0.1)
                if check_health(cfg["bind_host"], cfg["port"], 0.4)[0]:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except Exception:
                        pass
                    time.sleep(0.3)
        except Exception:
            pass

    def stop_server(self, lang: str = "ko") -> dict:
        with self.lock:
            proc = self.proc
            health_ok = self.health_ok
            ext_pid = self.ext_pid
        if proc is not None and proc.poll() is None:
            pid = proc.pid
            self.add_log(f"중지 요청 — 서버 프로세스(PID {pid}) 종료",
                         f"Stop requested — terminating server process (PID {pid})", "warn")
            self._terminate_proc(proc)
            with self.lock:
                self.proc = None
                self.proc_started_mono = None
                self.expect_exit = False
                self.error_flag = False
                self.health_ok = False
                self.health_paused = False
                self._prev_state = "stopped"
            self.add_log("서버가 중지되었습니다. (토큰·인증은 그대로 — 인증까지 끊으려면 revoke.bat)",
                         "Server stopped. (Token kept — run revoke.bat to revoke auth.)", "ok")
            self.kick()
            return {"ok": True, "stopped": True, "pid": pid}

        if health_ok:
            pids = find_server_pids(self.base_dir, self.config["bind_host"], self.config["port"])
            if pids or ext_pid:
                pid = pids[0] if pids else ext_pid
                self.add_log(f"런처 밖에서 시작된 서버(PID {pid})를 종료합니다.",
                             f"Stopping a server started outside the dashboard (PID {pid}).",
                             "warn")
                self._terminate_external(pid)
                with self.lock:
                    self.health_ok = False
                    self.health_paused = False
                    self.ext_pid = None
                    self._ext_start_epoch = None
                    self._prev_state = "stopped"
                self.add_log("서버가 중지되었습니다. (토큰·인증은 그대로 — 인증까지 끊으려면 revoke.bat)",
                             "Server stopped. (Token kept — run revoke.bat to revoke auth.)", "ok")
                self.kick()
                return {"ok": True, "stopped": True, "pid": pid}
            msg_ko = "실행 중인 서버 프로세스를 찾지 못했습니다. start.bat 창에서 Ctrl+C로 종료하세요."
            msg_en = "Could not find the server process. Press Ctrl+C in the start.bat window to stop it."
            self.add_log(msg_ko, msg_en, "err")
            return {"ok": False, "error": "pid_not_found", "message": _pick(lang, msg_ko, msg_en)}

        self.add_log("실행 중인 서버가 없습니다.", "No server is running.", "info")
        return {"ok": True, "stopped": False}

    def regenerate_token(self, lang: str = "ko") -> dict:
        kwargs = dict(cwd=str(self.base_dir), capture_output=True, text=True,
                      encoding="utf-8", errors="replace", timeout=25,
                      stdin=subprocess.DEVNULL)
        if IS_WIN:
            kwargs["creationflags"] = CREATE_NO_WINDOW
        try:
            res = subprocess.run(
                [python_exe(), str(self.base_dir / "auth_setup.py"), "--base-dir", str(self.base_dir)],
                **kwargs)
        except Exception as exc:
            msg = _pick(lang, f"토큰 발급 실패: {exc}", f"Token reissue failed: {exc}")
            self.add_log(_pick(lang, f"토큰 발급 실패: {exc}", f"Token reissue failed: {exc}"),
                         f"Token reissue failed: {exc}", "err")
            return {"ok": False, "error": "reissue_failed", "message": msg}
        m = re.search(r"^\s{3}([A-Za-z0-9_\-]{40,})\s*$", res.stdout or "", re.M)
        if res.returncode != 0 or not m:
            out_lines = [ln for ln in (res.stdout or "").strip().splitlines() if ln.strip()]
            tail = (out_lines[-1].strip()[:160] if out_lines else "") or f"exit {res.returncode}"
            # Never echo the token line; only the last message line is kept.
            self.add_log(_pick(lang, f"토큰 발급 실패: {tail}", f"Token reissue failed: {tail}"),
                         f"Token reissue failed: {tail}", "err")
            return {"ok": False, "error": "reissue_failed",
                    "message": _pick(lang, f"토큰 발급 실패: {tail}", f"Token reissue failed: {tail}")}
        token = m.group(1)
        # The raw token is returned only in this HTTP response (no-store header)
        # and is intentionally never written to any log.
        self.add_log("새 인증 토큰 발급 — 화면에 1회만 표시 (기존 토큰 즉시 무효화)",
                     "New auth token issued — shown once (previous token revoked immediately)",
                     "ok")
        self.kick()
        return {"ok": True, "token": token, "token_meta": self.token_meta()}

    def open_logs_folder(self, lang: str = "ko") -> dict:
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            if IS_WIN:
                os.startfile(str(self.logs_dir))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(self.logs_dir)])
            else:
                opener = shutil.which("xdg-open")
                if not opener:
                    raise RuntimeError("xdg-open not found")
                subprocess.Popen([opener, str(self.logs_dir)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            msg = _pick(lang, f"로그 폴더를 열지 못했습니다: {exc}",
                        f"Could not open the logs folder: {exc}")
            self.add_log(msg, f"Could not open the logs folder: {exc}", "err")
            return {"ok": False, "error": "open_failed", "message": msg}
        self.add_log("로그 폴더를 열었습니다 (logs).", "Opened the logs folder (logs).", "info")
        return {"ok": True}

    def log_connect_copied(self) -> None:
        self.add_log("연결 안내를 클립보드에 복사했습니다 (토큰 값은 포함하지 않음).",
                     "Connect info copied to the clipboard (no token value included).", "ok")

    # ------------------------------------------------------------------ shutdown
    def request_shutdown(self, *, stop_server: bool, lang: str = "ko",
                         reason: str = "api") -> None:
        """Stop (optionally) the server and shut this dashboard down — async."""
        with self.lock:
            if self._exiting:
                return
            self._exiting = True

        def worker():
            try:
                if stop_server:
                    self.stop_server(lang)
            except Exception:
                pass
            if reason not in ("window_closed", "client_absent"):
                self.dash_log(f"dashboard shutdown reason={reason} stop_server={bool(stop_server)}")
            self.stop_event.set()
            httpd = self.httpd
            if httpd is not None:
                try:
                    httpd.shutdown()
                except Exception:
                    pass

        threading.Thread(target=worker, daemon=True, name="pcbridge-shutdown").start()


# ============================================================================
#  HTTP server
# ============================================================================
class DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, app: DashboardApp):
        self.app = app
        super().__init__(addr, handler)


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "PC-Bridge-Dashboard/1.3.3"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> DashboardApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # keep stderr quiet (no console window)
        pass

    # -- security checks -------------------------------------------------------
    def _allowed_hosts(self):
        port = self.server.server_port  # type: ignore[attr-defined]
        return (f"127.0.0.1:{port}", f"localhost:{port}")

    def _allowed_origins(self):
        port = self.server.server_port  # type: ignore[attr-defined]
        return (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        return host in self._allowed_hosts()

    def _origin_ok(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        return origin in self._allowed_origins()

    def _sec_fetch_ok(self) -> bool:
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        return sfs in ("", "same-origin", "none")

    # -- responses -------------------------------------------------------------
    def _send(self, status: int, body: bytes, ctype: str, extra=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, status: int, obj: dict, extra=None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", extra)

    def _reject_json(self, status: int, obj: dict) -> None:
        """Early rejection before the body was read: close the connection too
        (an explicit Connection: close header lets keep-alive clients notice
        and reconnect cleanly)."""
        self.close_connection = True
        self._json(status, obj, {"Connection": "close"})

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("bad_length")
        if length < 0 or length > MAX_BODY_BYTES:
            raise OverflowError
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("bad_json")
        return data

    # -- GET -------------------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"ok": False, "error": "bad_host"})
        if not self._sec_fetch_ok():
            return self._json(403, {"ok": False, "error": "cross_site"})
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            return self._serve_index()
        if path == "/api/ping":
            return self._json(200, {"ok": True, "app": DASH_APP_ID, "version": APP_VERSION})
        if path == "/api/status":
            self.app.note_client_seen()
            return self._json(200, self.app.build_status())
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        return self._json(404, {"ok": False, "error": "not_found"})

    def _serve_index(self):
        try:
            html = self.app.index_path.read_text(encoding="utf-8")
        except OSError:
            return self._json(500, {"ok": False, "error": "ui_missing"})
        self.app.note_client_seen()
        html = html.replace("__PCBRIDGE_CSRF__", self.app.csrf_token)
        html = html.replace("__PCBRIDGE_VERSION__", APP_VERSION)
        body = html.encode("utf-8")
        self._send(200, body, "text/html; charset=utf-8",
                   {"Content-Security-Policy": CSP_POLICY})

    # -- POST ------------------------------------------------------------------
    def do_POST(self):
        app = self.app
        # Early rejections happen before the request body is read: close the
        # connection afterwards so the unread body can never be parsed as the
        # next request on this keep-alive socket (v1.3.1).
        if not self._host_ok():
            return self._reject_json(403, {"ok": False, "error": "bad_host"})
        if not self._origin_ok():
            return self._reject_json(403, {"ok": False, "error": "bad_origin"})
        if not self._sec_fetch_ok():
            return self._reject_json(403, {"ok": False, "error": "cross_site"})
        sent = self.headers.get("X-PC-Bridge-CSRF") or ""
        if not sent or not hmac.compare_digest(sent, app.csrf_token):
            return self._reject_json(403, {"ok": False, "error": "csrf_failed"})
        try:
            body = self._read_json_body()
        except OverflowError:
            return self._reject_json(413, {"ok": False, "error": "body_too_large"})
        except Exception:
            return self._reject_json(400, {"ok": False, "error": "bad_json"})

        lang = "en" if body.get("lang") == "en" else "ko"
        path = urlsplit(self.path).path

        if path == "/api/start":
            return self._json(200, app.start_server(lang))
        if path == "/api/pause":
            return self._json(200, app.pause_server(lang))
        if path == "/api/resume":
            return self._json(200, app.resume_server(lang))
        if path == "/api/stop":
            return self._json(200, app.stop_server(lang))
        if path == "/api/token/regenerate":
            if body.get("confirm") is not True:
                return self._json(400, {
                    "ok": False, "error": "confirm_required",
                    "message": _pick(lang, "재발급 확인이 필요합니다.",
                                     "Confirmation is required to reissue."),
                })
            return self._json(200, app.regenerate_token(lang))
        if path == "/api/logs/clear":
            app.clear_logs()
            return self._json(200, {"ok": True})
        if path == "/api/open-logs-folder":
            return self._json(200, app.open_logs_folder(lang))
        if path == "/api/connect/copied":
            app.log_connect_copied()
            return self._json(200, {"ok": True})
        if path == "/api/apps/add":
            return self._json(200, app.add_allowed_app(body.get("name"), body.get("path"), lang))
        if path == "/api/apps/delete":
            return self._json(200, app.delete_allowed_app(body.get("name"), lang))
        if path == "/api/apps/browse":
            return self._json(200, app.browse_exe(lang))
        if path == "/api/bye":
            app.client_bye()
            return self._json(200, {"ok": True})
        if path == "/api/shutdown":
            stop_server = bool(body.get("stop_server"))
            app.request_shutdown(stop_server=stop_server, lang=lang, reason="api")
            return self._json(200, {"ok": True, "stopping": True,
                                    "stop_server": stop_server})
        return self._json(404, {"ok": False, "error": "not_found"})

    # -- other verbs -----------------------------------------------------------
    def _method_not_allowed(self):
        self.close_connection = True
        self._json(405, {"ok": False, "error": "method_not_allowed"})

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed
    do_HEAD = _method_not_allowed
    do_TRACE = _method_not_allowed


# ============================================================================
#  Browser / app-mode window
# ============================================================================
def find_app_browser(base_dir: Path):
    """Locate Chrome / Edge (used for a frameless --app window)."""
    cands = []
    if IS_WIN:
        env = os.environ
        roots = [env.get("PROGRAMFILES"), env.get("PROGRAMFILES(X86)"), env.get("LOCALAPPDATA")]
        rel = [
            ("Google", "Chrome", "Application", "chrome.exe"),
            ("Microsoft", "Edge", "Application", "msedge.exe"),
        ]
        for root in roots:
            if not root:
                continue
            for parts in rel:
                cands.append(Path(root).joinpath(*parts))
        try:
            cfg = json.loads((base_dir / "config.json").read_text(encoding="utf-8-sig"))
            allowed = cfg.get("allowed_apps") or {}
            if isinstance(allowed, dict):
                for v in allowed.values():
                    if isinstance(v, str):
                        cands.append(Path(v))
        except Exception:
            pass
        for c in cands:
            try:
                if c.is_file() and c.name.lower() in ("chrome.exe", "msedge.exe", "brave.exe"):
                    return str(c)
            except OSError:
                continue
        return None
    if sys.platform == "darwin":
        for p in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"):
            if os.path.isfile(p):
                return p
        return None
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
                 "microsoft-edge", "brave-browser"):
        p = shutil.which(name)
        if p:
            return p
    return None


def open_app_window(url: str, base_dir: Path) -> bool:
    """Open the dashboard in a dedicated app-mode window (980x740), else browser."""
    exe = find_app_browser(base_dir)
    if exe:
        if IS_WIN:
            profile = (Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
                       / "PC-Bridge" / "DashboardBrowser")
        elif sys.platform == "darwin":
            profile = Path.home() / "Library" / "Application Support" / "PC-Bridge-Dashboard" / "browser"
        else:
            profile = Path.home() / ".local" / "share" / "pc-bridge-dashboard" / "browser"
        try:
            profile.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        args = [
            exe,
            f"--app={url}",
            "--window-size=980,740",
            "--no-first-run",
            "--no-default-browser-check",
            "--hide-crash-restore-bubble",
            "--disable-background-mode",
            "--disable-sync",
            "--disable-features=Translate,msEdgeTranslate",
            f"--user-data-dir={profile}",
        ]
        try:
            kwargs = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL)
            if IS_WIN:
                kwargs["creationflags"] = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True
            subprocess.Popen(args, **kwargs)
            return True
        except Exception:
            pass
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


# ============================================================================
#  Single-instance probe / bind / main
# ============================================================================
def probe_dashboard(port: int, timeout: float = 0.6):
    """Return the /api/ping payload if a PC-Bridge dashboard already listens."""
    url = f"http://127.0.0.1:{port}/api/ping"
    try:
        with _NO_PROXY_OPENER.open(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        if isinstance(data, dict) and data.get("app") == DASH_APP_ID and data.get("ok") is True:
            return data
    except Exception:
        pass
    return None


def bind_dashboard(app: DashboardApp, preferred: int):
    """Bind 127.0.0.1:<preferred>, then nearby ports, then an ephemeral port."""
    candidates = [preferred] + [p for p in range(preferred + 1, preferred + 11) if p <= 65535]
    last_err = None
    for p in candidates:
        try:
            srv = DashboardHTTPServer(("127.0.0.1", p), DashboardHandler, app)
            return srv, srv.server_address[1]
        except OSError as exc:
            last_err = exc
            continue
    try:
        srv = DashboardHTTPServer(("127.0.0.1", 0), DashboardHandler, app)
        return srv, srv.server_address[1]
    except OSError:
        raise last_err or OSError("no free port")


def main(argv=None) -> int:
    # pythonw.exe on Windows has no console: sys.stdout / stderr may be None.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    parser = argparse.ArgumentParser(description="PC-Bridge v1.3.3 — modern local dashboard")
    parser.add_argument("--base-dir", default=None, help="folder that contains server.py / ui/")
    parser.add_argument("--port", type=int, default=None, help=f"dashboard port (default {DEFAULT_PORT})")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    parser.add_argument("--dry-run", action="store_true",
                        help="start server.py with --dry-run (MockBackend; Linux/tests)")
    args = parser.parse_args(argv)

    base_dir = Path(args.base_dir).resolve() if args.base_dir else Path(__file__).resolve().parent
    preferred = args.port if (args.port and 1 <= args.port <= 65535) else DEFAULT_PORT

    # Already running? Reuse the open instance instead of starting a second one.
    existing = probe_dashboard(preferred)
    if existing:
        url = f"http://127.0.0.1:{preferred}/"
        print(f"[PC-Bridge] dashboard is already running: {url}")
        if not args.no_browser:
            open_app_window(url, base_dir)
        return 0

    app = DashboardApp(base_dir, dry_run=bool(args.dry_run))
    try:
        httpd, port = bind_dashboard(app, preferred)
    except OSError as exc:
        print(f"[PC-Bridge] dashboard bind failed: {exc}")
        return 1
    app.httpd = httpd
    app.port = port
    url = f"http://127.0.0.1:{port}/"

    cfg = app.config
    app.add_log(
        f"모던 대시보드 v{APP_VERSION} 시작 · 서버 {cfg['bind_host']}:{cfg['port']} · "
        f"{HEALTH_INTERVAL_S:g}초마다 상태 확인",
        f"Modern dashboard v{APP_VERSION} ready · server {cfg['bind_host']}:{cfg['port']} · "
        f"status checked every {HEALTH_INTERVAL_S:g} s",
        "info")
    app.dash_log(f"dashboard start port={port} pid={os.getpid()} dry_run={app.dry_run}")

    monitor = threading.Thread(target=app._monitor_loop, daemon=True, name="pcbridge-monitor")
    monitor.start()

    print(f"[PC-Bridge] dashboard ready: {url}")
    if not args.no_browser:
        if not open_app_window(url, base_dir):
            app.add_log(f"브라우저 창을 열지 못했습니다 — 주소를 직접 여세요: {url}",
                        f"Could not open a browser window — open this address: {url}", "warn")

    try:
        httpd.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        pass
    finally:
        app.stop_event.set()
        try:
            httpd.server_close()
        except Exception:
            pass
        app.dash_log("dashboard exit")
        try:
            if app._dash_log_file is not None:
                app._dash_log_file.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
