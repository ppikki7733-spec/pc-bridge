#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC-Bridge v1.3.3 — hardened local PC remote-control HTTP server.

Designed for Windows 10 (including Enterprise LTSC) and Windows 11.
Uses only the Python standard library for the HTTP layer plus a few minimal
packages (mss, pyautogui, pyperclip, Pillow, pynput) loaded lazily inside the
Windows backend. On Linux it runs with --dry-run (MockBackend) for tests.

v1.3.3 unifies the "Copy connect info" / guide prompt: the dashboard
(ui/index.html), the Tkinter launcher and the guide mini-app generator all
produce the same 5-step connect message (address placeholder, secure input
card for the token, then health check, headers, screenshot/click, blocked or
paused handling and the task line). HTTP behaviour and every security rule
are unchanged from v1.3.2.

v1.3.2 moves the topmost red REMOTE ON / PAUSED badge to the top centre of
the primary screen and sizes it from the label's own requested size plus
generous padding (minimum 160x30), so it is never clipped on a 4K display at
200% scaling or on a normal FHD screen and no longer sits on top of the
window close button. When the text switches between "● REMOTE ON" and
"● PAUSED", the geometry is re-fitted and stays centred. HTTP behaviour and
every security rule are unchanged from v1.3.1.

v1.3.1 lets the dashboard manage config.json "allowed_apps" (add / delete)
and the server applies the change on the very next POST /app/launch without a
restart: when config.json has changed on disk (mtime_ns / size / inode), ONLY
the "allowed_apps" map is re-read (a missing or malformed file keeps the last
known map, and no other security setting is ever reloaded). In addition, a
dangerous Windows executable (cmd.exe, powershell.exe, pwsh.exe, wt.exe,
windowsterminal.exe, regedit.exe, reg.exe, taskmgr.exe, explorer.exe, mmc.exe,
control.exe, rundll32.exe, cscript.exe, wscript.exe, mshta.exe, schtasks.exe,
net.exe, sc.exe, diskpart.exe, bcdedit.exe, certutil.exe, bitsadmin.exe,
psexec.exe, systemsettings.exe, immersivecontrolpanel.exe), a path that is
not an .exe, or a relative path is refused at launch time with
403 app_blocked even when it is listed in allowed_apps.

v1.3.0 adds a modern local web dashboard (dashboard.py + ui/index.html +
start-ui.bat, Python stdlib only), keeps the earlier Tkinter launcher
(launcher.py) as a backup, and adds bilingual README (README.md /
README_EN.md). The HTTP server behaviour is identical to v1.2.4.

v1.2.4 adds direct binary / image upload to POST /files/write: an optional
"content_base64" field (strict base64, validate=True) writes raw bytes up to
10 MB decoded inside work_dir (same path-traversal protection), but only for
an allow-listed extension (.jpg .jpeg .png .webp .gif .pdf .txt .csv .json
.html .mp3 .wav .mp4) — executables such as .exe .bat .ps1 .cmd .vbs .scr
.msi .dll are refused with 403 extension_not_allowed. Sending both "content"
and "content_base64" (400 conflicting_content) or neither (400 invalid_content)
is rejected. The binary response is {"ok": true, "path", "bytes", "sha256"}. The
existing UTF-8 "content" field (2 MB cap, {"ok": true, "path", "size"}) works
exactly as before. All v1.2.3 features are unchanged.

v1.2.3 fixes 4K / high-DPI full-screen capture. On Windows the process now
calls enable_dpi_awareness() once at startup (SetProcessDpiAwarenessContext
PER_MONITOR_AWARE_V2 -> shcore.SetProcessDpiAwareness(PER_MONITOR) ->
SetProcessDPIAware, silent fallback), so GetSystemMetrics / GetWindowRect /
pyautogui all work in real physical pixels (e.g. 3840x2160 at 200% scaling,
not the virtualised 1920x1080). capture_screen(scope="full") now prefers
mss's real primary-monitor bounds (sct.monitors[1]) and falls back to
get_screen_size() only when those are missing/invalid. scope="window", the
last_capture structure, sliding tokens, security rules and config.json stay
unchanged.

v1.2.2 adds SLIDING token expiry ("sliding_token_ttl": true, the default).
Every request that passes token authentication extends the token's expires_at
to now + token_ttl_minutes (7 days by default), so a token only expires after
7 days of no use. An already expired token, a wrong token, a locked-out or
rate-limited client, and a revoked token are NEVER extended. state/token.json
is rewritten atomically (tempfile + os.replace) at most once per 60 s (or
immediately when the new expiry is 60 s or more beyond what is on disk) and on
graceful shutdown; only expires_at/expires_iso change — token_hash and every
other field are preserved. With "sliding_token_ttl": false the v1.2.1 fixed
expiry applies unchanged.

v1.2.1 is a surgical fix for the "설정" / "Settings" blocked keyword. Those
keywords now block ONLY the real Windows Settings app (Windows Settings host
processes such as SystemSettings.exe, ImmersiveControlPanel.exe,
ApplicationFrameHost.exe, control.exe, rundll32.exe, mmc.exe), an empty or
unknown process, or a window whose title is "Windows 설정" / "Windows Settings"
(regardless of process, so a spoofed title cannot slip through). A normal
app's own Settings dialog (e.g. CapCut.exe with title "설정") is allowed.
Every other blocked keyword still wins, config.json and all other security
rules are unchanged.

v1.2 makes GET /screenshot capture the ENTIRE primary monitor by default
(scope="full", origin 0,0) and return origin/size metadata so click
coordinates map 1:1 onto the image; GET /screenshot?scope=window keeps the
v1.1 foreground-window crop. GET /window now also reports the foreground
window rect and the primary screen size. Security guardrails are unchanged.

v1.1 added full mouse control (move / double_click / drag / scroll and
click.clicks=2) plus an optional "allow_all_windows" mode so the user can
drive CapCut Desktop, Chrome, Edge, Notepad, Excel and the desktop/taskbar.
Security guardrails are unchanged and always win:

Security model (summary):
  * Binds to loopback (127.0.0.1 / ::1 / localhost) only.
  * Every protected endpoint needs three headers:
        Authorization: Bearer <token>   (token is stored only as SHA-256 hash)
        X-Timestamp: <unix seconds>     (must be within +/- 60 s of server clock)
        X-Nonce: <unique id>            (single use; replay cache in memory)
  * Rate limit per minute + brute-force lockout after N failed auth attempts.
  * state/paused.flag (pause.bat) blocks all control endpoints (HTTP 503)
    while keeping the token intact. revoke.bat removes state/token.json which
    invalidates every token immediately (HTTP 401) and stops the server.
  * blocked_window_keywords ALWAYS win: a foreground window matching any
    blocked keyword is refused (HTTP 403) for screenshot and every input
    action, even when allow_all_windows is true. "탐색기"/"Explorer" are
    matched so that the desktop/taskbar (explorer.exe with an empty or
    "Program Manager" title) stay usable while any real File Explorer
    window (and the Run dialog) stays blocked. "설정"/"Settings" block the
    Windows Settings host processes, an empty/unknown process, and any
    "Windows 설정"/"Windows Settings" title; other apps' own settings
    dialogs (e.g. CapCut.exe "설정") are allowed.
  * With allow_all_windows=true any other foreground window is operable;
    with false (strict v1.0 mode) the window must match
    allowed_window_keywords.
  * File endpoints are sandboxed inside work_dir (Path.resolve() +
    is_relative_to), max 2 MB for UTF-8 text "content", max 10 MB decoded for
    base64 "content_base64" (allow-listed extensions only), no delete endpoint.
  * No shell / command endpoint exists anywhere.
  * JSONL audit log in logs/audit.log never contains tokens, nonces, typed
    text or screenshot bytes.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

VERSION = "1.3.3"

# ---- hard limits (not configurable on purpose) -------------------------------
NONCE_WINDOW_SECONDS = 60          # allowed clock skew for X-Timestamp
NONCE_CACHE_TTL_SECONDS = 180      # how long a used nonce is remembered
LOCKOUT_WINDOW_SECONDS = 15 * 60   # failures counted within this window
LOCKOUT_DURATION_SECONDS = 15 * 60 # lockout length after max_auth_failures
RATE_WINDOW_SECONDS = 60
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
# v1.2.4: binary upload via "content_base64" in POST /files/write.
# Decoded size cap is 10 MB; the HTTP body carrying its base64 is ~13.3 MB,
# so only /files/write reads a body up to MAX_WRITE_BODY_BYTES.
MAX_BINARY_FILE_BYTES = 10 * 1024 * 1024
MAX_WRITE_BODY_BYTES = 15 * 1024 * 1024
# Only these extensions may be written through "content_base64".
# Executables/scripts (.exe .bat .ps1 .cmd .vbs .scr .msi .dll ...) are refused.
BINARY_UPLOAD_EXTENSIONS = frozenset({
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".pdf",
    ".txt", ".csv", ".json", ".html",
    ".mp3", ".wav", ".mp4",
})
# v1.3.1: dangerous executables that can never be launched through
# POST /app/launch, even if they appear in config.json allowed_apps.
# Compared against the lowercase basename (last \ or / path segment).
BLOCKED_APP_BASENAMES = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe", "windowsterminal.exe",
    "regedit.exe", "reg.exe", "taskmgr.exe", "explorer.exe", "mmc.exe",
    "control.exe", "rundll32.exe", "cscript.exe", "wscript.exe", "mshta.exe",
    "schtasks.exe", "net.exe", "sc.exe", "diskpart.exe", "bcdedit.exe",
    "certutil.exe", "bitsadmin.exe", "psexec.exe", "systemsettings.exe",
    "immersivecontrolpanel.exe",
})
MAX_TYPE_CHARS = 2000
MAX_HOTKEY_KEYS = 6
MAX_LIST_ENTRIES = 500
MAX_MOVE_DURATION = 2.0     # seconds, /move
MIN_DRAG_DURATION = 0.1     # seconds, /drag
MAX_DRAG_DURATION = 5.0     # seconds, /drag
DEFAULT_DRAG_DURATION = 0.5
MAX_SCROLL_CLICKS = 100     # |dx|, |dy| per /scroll request
# v1.2.2: sliding token expiry — state/token.json is rewritten at most once
# per this many seconds (or when the new expiry is this far beyond the value
# on disk). For TTLs shorter than 2x this, half the TTL is used instead.
SLIDING_TOKEN_PERSIST_INTERVAL_SECONDS = 60.0

# Keywords that must only be matched against the window TITLE (never the
# process name). Windows Explorer's desktop (Progman / WorkerW) and taskbar
# (Shell_TrayWnd) windows run in explorer.exe with an empty or "Program
# Manager" title, while real File Explorer windows carry "... - 파일 탐색기"
# / "... - File Explorer" in the title.
TITLE_ONLY_BLOCK_KEYWORDS = frozenset({"탐색기", "explorer", "file explorer", "파일 탐색기"})
# Titles of the explorer.exe shell surfaces that are NOT File Explorer windows.
EXPLORER_SHELL_SURFACE_TITLES = frozenset({"", "program manager", "프로그램 관리자"})

# v1.2.1: "설정" / "Settings" block only the real Windows Settings app (or an
# unknown/empty process, or a "Windows 설정" / "Windows Settings" title).
# Normal apps' own settings dialogs (e.g. CapCut.exe "설정") stay operable.
SETTINGS_BLOCK_KEYWORDS = frozenset({"설정", "settings"})
SETTINGS_HOST_PROCESSES = frozenset({
    "systemsettings.exe", "systemsettings",
    "immersivecontrolpanel.exe", "immersivecontrolpanel",
    "applicationframehost.exe", "applicationframehost",
    "control.exe", "control",
    "rundll32.exe", "rundll32",
    "mmc.exe", "mmc",
})
_WINDOWS_SETTINGS_TITLE_RE = re.compile(r"windows\s*(?:설정|settings)")

# ---- safe defaults (config.json overrides these) -----------------------------
DEFAULT_CONFIG = {
    "bind_host": "127.0.0.1",
    "port": 8787,
    "work_dir": "C:\\PC-Bridge-Work",
    "idle_timeout_minutes": 30,      # shipped config.json (v1.1): 180
    "token_ttl_minutes": 60,         # shipped config.json (v1.2): 10080 (7 days)
    # v1.2.2 sliding expiry: every authenticated request extends the token to
    # now + token_ttl_minutes; it expires only after a full TTL of no use.
    # False = v1.2.1 fixed expiry (the issued expires_at never changes).
    "sliding_token_ttl": True,
    # False = strict v1.0 allowlist behaviour (fail-closed fallback when the
    # key is missing). Shipped config.json sets true for v1.1 mouse control;
    # blocked_window_keywords still win in both modes.
    "allow_all_windows": False,
    "rate_limit_per_minute": 60,
    "max_auth_failures": 5,
    "allowed_window_keywords": ["Chrome", "Edge", "Excel", "Notepad", "메모장", "크롬"],
    "blocked_window_keywords": [
        "PowerShell", "cmd.exe", "Command Prompt", "명령 프롬프트", "Windows Terminal",
        "Task Manager", "작업 관리자", "Registry", "레지스트리", "Control Panel", "제어판",
        "설정", "Settings", "KakaoTalk", "카카오톡", "인증서", "공인인증", "보안", "은행",
        "Bank", "증권", "KeePass", "1Password", "Bitwarden", "탐색기", "Explorer",
    ],
    "blocked_hotkeys": [
        "win", "win+r", "win+x", "win+d", "win+l", "win+e", "ctrl+shift+esc",
        "ctrl+alt+del", "alt+f4", "alt+tab",
    ],
    "allowed_apps": {},
}

# Every route the server knows. Anything else -> 404. There is deliberately
# no shell / command endpoint in this table.
ALLOWED_ROUTE_KEYS = frozenset({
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
})

# ---- hotkey knowledge --------------------------------------------------------
KEY_ALIASES = {
    "control": "ctrl", "ctl": "ctrl", "escape": "esc", "return": "enter",
    "del": "delete", "winleft": "win", "winright": "win", "cmd": "win",
    "super": "win", "lwin": "win", "rwin": "win", "option": "alt",
    "pgup": "pageup", "pgdn": "pagedown", "ins": "insert", "caps_lock": "capslock",
    "num_lock": "numlock",
}
MODIFIER_ORDER = ["ctrl", "alt", "shift", "win"]
HARD_BLOCKED_KEYS = {"win"}  # always blocked, even if config list is edited
NAMED_KEYS = {
    "enter", "esc", "tab", "space", "backspace", "delete", "home", "end",
    "pageup", "pagedown", "up", "down", "left", "right", "insert", "capslock",
    "numlock", "printscreen", "scroll_lock", "minus", "plus", "comma", "period",
    "slash", "backslash", "semicolon", "quote", "bracketleft", "bracketright",
    "grave",
}
_FKEY_RE = re.compile(r"^f([1-9]|1[0-9]|2[0-4])$")


class ConfigError(ValueError):
    """Raised when config.json is invalid."""


class PathViolation(Exception):
    """Raised when a requested path escapes work_dir."""


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------------------
# Config
# ------------------------------------------------------------------------------
def load_config(path) -> dict:
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise ConfigError(f"config not found: {p}")
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"config unreadable: {exc}")
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a JSON object")

    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg.update(raw)

    if not isinstance(cfg["bind_host"], str) or not cfg["bind_host"].strip():
        raise ConfigError("bind_host must be a non-empty string")
    cfg["bind_host"] = cfg["bind_host"].strip()

    try:
        port = int(cfg["port"])
    except (TypeError, ValueError):
        raise ConfigError("port must be an integer")
    if not 1 <= port <= 65535:
        raise ConfigError("port must be between 1 and 65535")
    cfg["port"] = port

    if not isinstance(cfg["work_dir"], str) or not cfg["work_dir"].strip():
        raise ConfigError("work_dir must be a non-empty string")

    for key in ("idle_timeout_minutes", "token_ttl_minutes"):
        try:
            val = float(cfg[key])
        except (TypeError, ValueError):
            raise ConfigError(f"{key} must be a number")
        if val < 0:
            raise ConfigError(f"{key} must be >= 0")
        cfg[key] = val

    for key in ("rate_limit_per_minute", "max_auth_failures"):
        try:
            val = int(cfg[key])
        except (TypeError, ValueError):
            raise ConfigError(f"{key} must be an integer")
        if val < 1:
            raise ConfigError(f"{key} must be >= 1")
        cfg[key] = val

    for key in ("allowed_window_keywords", "blocked_window_keywords", "blocked_hotkeys"):
        if not isinstance(cfg[key], list) or not all(isinstance(x, str) for x in cfg[key]):
            raise ConfigError(f"{key} must be a list of strings")

    if not isinstance(cfg["allow_all_windows"], bool):
        raise ConfigError("allow_all_windows must be true or false")

    if not isinstance(cfg["sliding_token_ttl"], bool):
        raise ConfigError("sliding_token_ttl must be true or false")

    if not isinstance(cfg["allowed_apps"], dict):
        raise ConfigError("allowed_apps must be a JSON object")
    for name, spec in cfg["allowed_apps"].items():
        if not isinstance(name, str) or not name:
            raise ConfigError("allowed_apps keys must be non-empty strings")
        if isinstance(spec, str):
            if not spec.strip():
                raise ConfigError(f"allowed_apps[{name}] path is empty")
        elif isinstance(spec, dict):
            if not isinstance(spec.get("path"), str) or not spec.get("path").strip():
                raise ConfigError(f"allowed_apps[{name}].path is required")
            args = spec.get("args", [])
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                raise ConfigError(f"allowed_apps[{name}].args must be a list of strings")
        else:
            raise ConfigError(f"allowed_apps[{name}] must be a string or an object")
    return cfg


def validate_allowed_apps(value):
    """v1.3.1: validate an allowed_apps map; return a clean dict or None.

    Same shape rules as load_config(). Used for the live re-read of
    config.json during POST /app/launch: anything malformed returns None so
    the caller keeps the previously loaded map (fail-safe)."""
    if not isinstance(value, dict):
        return None
    out = {}
    for name, spec in value.items():
        if not isinstance(name, str) or not name.strip():
            return None
        if isinstance(spec, str):
            if not spec.strip():
                return None
            out[name] = spec
        elif isinstance(spec, dict):
            path = spec.get("path")
            if not isinstance(path, str) or not path.strip():
                return None
            args = spec.get("args", [])
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                return None
            clean = {"path": path}
            if "args" in spec:
                clean["args"] = list(args)
            out[name] = clean
        else:
            return None
    return out


_WIN_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/])")


def app_path_block_reason(path):
    """v1.3.1 runtime check for a path about to be launched via /app/launch.

    Returns None when launchable, else a short reason code:
      "invalid"      — not a usable string / contains a NUL byte
      "not_exe"      — does not end with .exe
      "not_absolute" — relative path (must be C:\\... or \\\\server\\...)
      "blocked_exe"  — dangerous Windows executable basename
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path \
            or "\r" in path or "\n" in path:
        return "invalid"
    p = path.strip()
    base = re.split(r"[\\/]", p)[-1].strip().lower()
    if not base.endswith(".exe") or base == ".exe":
        return "not_exe"
    if base in BLOCKED_APP_BASENAMES:
        return "blocked_exe"
    if not _WIN_ABS_PATH_RE.match(p):
        return "not_absolute"
    return None


def is_loopback_host(host: str) -> bool:
    if not isinstance(host, str) or not host.strip():
        return False
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_bind_host(host: str, allow_non_loopback: bool = False) -> bool:
    if is_loopback_host(host):
        return True
    return bool(allow_non_loopback)


# ------------------------------------------------------------------------------
# Hotkey helpers
# ------------------------------------------------------------------------------
def normalize_key(raw) -> str:
    k = str(raw).strip().lower()
    return KEY_ALIASES.get(k, k)


def is_valid_key(k: str) -> bool:
    if k in MODIFIER_ORDER or k in NAMED_KEYS:
        return True
    if len(k) == 1 and k.isalnum():
        return True
    return bool(_FKEY_RE.match(k))


def canonical_hotkey(keys) -> str:
    norm = [normalize_key(k) for k in keys]
    norm = [k for k in norm if k]
    if not norm:
        return ""
    mods = sorted({k for k in norm if k in MODIFIER_ORDER}, key=MODIFIER_ORDER.index)
    others = [k for k in norm if k not in MODIFIER_ORDER]
    out, seen = [], set()
    for k in mods + others:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return "+".join(out)


def is_blocked_hotkey(keys, blocked_list) -> bool:
    canon = canonical_hotkey(keys)
    if not canon:
        return True
    key_set = set(canon.split("+"))
    if key_set & HARD_BLOCKED_KEYS:
        return True
    for entry in blocked_list or []:
        bc = canonical_hotkey(str(entry).split("+"))
        if not bc:
            continue
        if canon == bc:
            return True
        bset = set(bc.split("+"))
        if len(bset) == 1 and bset <= key_set:
            return True
    return False


# ------------------------------------------------------------------------------
# Path sandbox
# ------------------------------------------------------------------------------
def resolve_safe_path(work_dir: Path, rel_path) -> Path:
    """Resolve rel_path inside work_dir or raise PathViolation."""
    if not isinstance(rel_path, str):
        raise PathViolation("invalid_path")
    if "\x00" in rel_path:
        raise PathViolation("invalid_path")
    wd = Path(work_dir).resolve()
    try:
        candidate = Path(rel_path) if os.path.isabs(rel_path) else (wd / rel_path)
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise PathViolation("invalid_path")
    if resolved != wd and not resolved.is_relative_to(wd):
        raise PathViolation("outside_work_dir")
    return resolved


# ------------------------------------------------------------------------------
# Window policy helpers
# ------------------------------------------------------------------------------
def is_explorer_shell_surface(title: str, process: str) -> bool:
    """True only for explorer.exe's desktop / taskbar windows (Progman, WorkerW,
    Shell_TrayWnd, Shell_SecondaryTrayWnd), never for a File Explorer window."""
    proc = (process or "").strip().lower()
    if proc not in ("explorer.exe", "explorer"):
        return False
    return (title or "").strip().lower() in EXPLORER_SHELL_SURFACE_TITLES


def is_windows_settings_title(title: str) -> bool:
    """True for a 'Windows 설정' / 'Windows Settings' title (any process)."""
    return bool(_WINDOWS_SETTINGS_TITLE_RE.search((title or "").lower()))


def is_settings_process_blocked(process: str) -> bool:
    """True when the process is a Windows Settings host or unknown/empty."""
    proc = (process or "").strip().strip('"').lower()
    if not proc:
        return True  # empty / unknown process -> fail closed
    return proc in SETTINGS_HOST_PROCESSES


def find_blocked_keywords(title: str, process: str, blocked_keywords) -> list:
    """Return the blocked_window_keywords that match this foreground window.

    Normal keywords match the title OR the process name. "탐색기" / "Explorer" /
    "File Explorer" are title-only EXCEPT that any non-shell explorer.exe window
    (e.g. a File Explorer window whose title shows only a path, or the Run
    dialog) still counts as an Explorer match. The desktop and taskbar are
    explorer.exe shell surfaces and are deliberately not matched, so they stay
    usable when allow_all_windows is true.

    v1.2.1: "설정" / "Settings" block only the real Windows Settings app
    (SETTINGS_HOST_PROCESSES), an empty/unknown process, or a title containing
    "Windows 설정" / "Windows Settings" (whatever the process). A normal app's
    own settings dialog (e.g. CapCut.exe with title "설정") is allowed, while
    every other blocked keyword is still evaluated and still wins.
    """
    title_l = (title or "").lower()
    proc_l = (process or "").lower()
    hay = title_l + "\n" + proc_l
    shell_surface = is_explorer_shell_surface(title, process)
    windows_settings_title = is_windows_settings_title(title)
    hits = []
    for raw_kw in blocked_keywords or []:
        kw = str(raw_kw).strip().lower()
        if not kw:
            continue
        if kw in TITLE_ONLY_BLOCK_KEYWORDS:
            if kw in title_l:
                hits.append(str(raw_kw))
            elif (kw == "explorer" and proc_l in ("explorer.exe", "explorer")
                  and not shell_surface):
                hits.append(str(raw_kw))
        elif kw in SETTINGS_BLOCK_KEYWORDS:
            if windows_settings_title or (
                    kw in hay and is_settings_process_blocked(process)):
                hits.append(str(raw_kw))
        elif kw in hay:
            hits.append(str(raw_kw))
    return hits


# ------------------------------------------------------------------------------
# Audit log (JSONL)
# ------------------------------------------------------------------------------
class AuditLog:
    """Append-only JSONL log. Callers pass only whitelisted scalar fields."""

    def __init__(self, logs_dir):
        self.logs_dir = Path(logs_dir)
        self.path = self.logs_dir / "audit.log"
        self._lock = threading.Lock()

    def write(self, event: str, **fields) -> None:
        entry = {
            "ts": round(time.time(), 3),
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": str(event),
        }
        for key, value in fields.items():
            if value is None:
                continue
            if isinstance(value, (str, int, float, bool)):
                entry[str(key)] = value
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            try:
                self.logs_dir.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass


# ------------------------------------------------------------------------------
# Platform backends
# ------------------------------------------------------------------------------
_TINY_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UH"
    "RofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QA"
    "FAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q=="
)


# ---- v1.2.3: Windows DPI awareness -------------------------------------------
DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
PROCESS_PER_MONITOR_DPI_AWARE = 2
DPI_AWARENESS_OK_MODES = ("per_monitor_v2", "per_monitor", "system_aware")


def enable_dpi_awareness(platform=None, ctypes_mod=None) -> str:
    """Make this process DPI aware on Windows (v1.2.3).

    Without this, Windows lies to a non-aware process on a 4K display at 200%
    scaling: GetSystemMetrics reports 1920x1080 instead of 3840x2160, so an
    mss grab of (0, 0, 1920, 1080) only captures the top-left quarter of the
    screen (and click coordinates drift).

    Tries in order:
      1. user32.SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2)  (Win 10 1703+)
      2. shcore.SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE) (Win 8.1+)
      3. user32.SetProcessDPIAware()                                  (Vista+)
    Never raises. Returns the mode that succeeded: "per_monitor_v2",
    "per_monitor", "system_aware", or "not_windows" / "unavailable" /
    "failed" (caller may log it).
    """
    platform = sys.platform if platform is None else platform
    if platform != "win32":
        return "not_windows"
    try:
        if ctypes_mod is None:
            import ctypes as ctypes_mod
        windll = getattr(ctypes_mod, "windll", None)
        if windll is None:
            return "unavailable"
        try:
            user32 = windll.user32
        except Exception:
            user32 = None
        try:
            shcore = windll.shcore
        except Exception:
            shcore = None

        # 1) Per-Monitor V2 (Windows 10 1703+)
        fn = getattr(user32, "SetProcessDpiAwarenessContext", None) if user32 is not None else None
        if fn is not None:
            try:
                if fn(ctypes_mod.c_void_p(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)):
                    return "per_monitor_v2"
            except Exception:
                pass

        # 2) Per-Monitor (Windows 8.1+; succeeds with S_OK == 0)
        fn = getattr(shcore, "SetProcessDpiAwareness", None) if shcore is not None else None
        if fn is not None:
            try:
                if int(fn(PROCESS_PER_MONITOR_DPI_AWARE)) == 0:
                    return "per_monitor"
            except Exception:
                pass

        # 3) System aware (Windows Vista+)
        fn = getattr(user32, "SetProcessDPIAware", None) if user32 is not None else None
        if fn is not None:
            try:
                if fn():
                    return "system_aware"
            except Exception:
                pass
    except Exception:
        return "failed"
    return "failed"


class MockBackend:
    """Dry-run / Linux backend. Never touches a real display or input device."""

    def __init__(self, window_title="Notepad - mock", process="notepad.exe",
                 screen_size=(1920, 1080), window_rect=(100, 100, 900, 700)):
        self.window_title = window_title
        self.process = process
        self.screen_size = tuple(screen_size)
        self.window_rect = tuple(window_rect) if window_rect is not None else None
        self.last_capture = None
        self.actions = []

    def get_active_window(self):
        return {"title": self.window_title, "process": self.process}

    def get_screen_size(self):
        return self.screen_size

    def get_window_rect(self):
        if self.window_rect is None:
            return None
        return [int(v) for v in self.window_rect]

    def capture_screen(self, scope="full"):
        """scope="full" (default): whole primary monitor; "window": foreground window crop."""
        sw, sh = int(self.screen_size[0]), int(self.screen_size[1])
        if scope == "window":
            rect = self.get_window_rect()
            if rect is None:
                left, top, right, bottom = 0, 0, sw, sh
            else:
                left, top, right, bottom = rect
            left = max(0, min(left, sw - 1))
            top = max(0, min(top, sh - 1))
            right = max(left + 1, min(right, sw))
            bottom = max(top + 1, min(bottom, sh))
            width, height = right - left, bottom - top
        else:
            scope = "full"
            left, top, width, height = 0, 0, sw, sh
        self.last_capture = {"scope": scope, "origin_x": int(left), "origin_y": int(top),
                             "width": int(width), "height": int(height)}
        return _TINY_JPEG

    def click(self, x, y, button, clicks=1):
        # 4-tuple for a single click keeps the v1.0 test contract intact.
        if int(clicks) == 1:
            self.actions.append(("click", x, y, button))
        else:
            self.actions.append(("click", x, y, button, int(clicks)))

    def move(self, x, y, duration=0.0):
        self.actions.append(("move", x, y, duration))

    def double_click(self, x, y, button="left"):
        self.actions.append(("double_click", x, y, button))

    def drag(self, x1, y1, x2, y2, duration=0.5, button="left"):
        self.actions.append(("drag", x1, y1, x2, y2, duration, button))

    def scroll(self, x, y, dx=0, dy=0):
        self.actions.append(("scroll", x, y, dx, dy))

    def type_text(self, text):
        self.actions.append(("type", text))

    def hotkey(self, keys):
        self.actions.append(("hotkey", tuple(keys)))

    def launch_app(self, path, args):
        self.actions.append(("launch", path, tuple(args)))
        return 4242


class WindowsBackend:
    """Native Windows 10 / 11 backend (Win32 via ctypes + optional packages)."""

    def __init__(self, work_dir):
        self.work_dir = Path(work_dir)
        self.last_capture = None

    # -- window info -----------------------------------------------------------
    def _process_name(self, hwnd) -> str:
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
            if not handle:
                return ""
            try:
                size = wintypes.DWORD(1024)
                buf = ctypes.create_unicode_buffer(1024)
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    return os.path.basename(buf.value)
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return ""
        return ""

    def get_active_window(self):
        try:
            import ctypes
            user32 = ctypes.windll.user32
            hwnd = user32.GetForegroundWindow()
            length = int(user32.GetWindowTextLengthW(hwnd))
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            return {"title": buf.value or "", "process": self._process_name(hwnd),
                    "hwnd": int(hwnd or 0)}
        except Exception:
            return {"title": "", "process": "", "hwnd": 0}

    def get_screen_size(self):
        import ctypes
        user32 = ctypes.windll.user32
        return int(user32.GetSystemMetrics(0)), int(user32.GetSystemMetrics(1))

    def _window_rect(self):
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        rect = wintypes.RECT()
        if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            return None
        return int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)

    def get_window_rect(self):
        rect = self._window_rect()
        if rect is None:
            return None
        return [int(v) for v in rect]

    # -- actions ---------------------------------------------------------------
    def capture_screen(self, scope="full") -> bytes:
        """scope="full" (default): entire primary monitor.
        scope="window": crop to the foreground window rect (v1.1 behaviour).

        v1.2.3: "full" takes the real pixel bounds from mss's primary monitor
        entry (sct.monitors[1]) when it is valid and only falls back to
        get_screen_size() otherwise, so a 4K screen at 200% scaling is captured
        whole (3840x2160) instead of the top-left 1920x1080 quarter."""
        import io

        import mss
        from PIL import Image

        with mss.mss() as sct:
            if scope == "window":
                sw, sh = self.get_screen_size()
                rect = self._window_rect()
                if rect is None:
                    left, top, right, bottom = 0, 0, sw, sh
                else:
                    left, top, right, bottom = rect
                left = max(0, int(left))
                top = max(0, int(top))
                right = min(sw, int(right))
                bottom = min(sh, int(bottom))
                width = max(1, right - left)
                height = max(1, bottom - top)
            else:
                scope = "full"
                left, top, width, height = 0, 0, 0, 0
                mon = None
                try:
                    monitors = getattr(sct, "monitors", None)
                    if monitors and len(monitors) > 1:
                        mon = monitors[1]
                except Exception:
                    mon = None
                if isinstance(mon, dict):
                    try:
                        ml, mt = int(mon["left"]), int(mon["top"])
                        mw, mh = int(mon["width"]), int(mon["height"])
                        if mw > 0 and mh > 0:
                            left, top, width, height = ml, mt, mw, mh
                    except (KeyError, TypeError, ValueError):
                        width = height = 0
                if width <= 0 or height <= 0:
                    sw, sh = self.get_screen_size()
                    left, top = 0, 0
                    width = max(1, int(sw))
                    height = max(1, int(sh))
            shot = sct.grab({"left": left, "top": top, "width": width, "height": height})
            img = Image.frombytes("RGB", shot.size, shot.rgb)
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=60)
        self.last_capture = {"scope": scope, "origin_x": int(left), "origin_y": int(top),
                             "width": int(width), "height": int(height)}
        return buf.getvalue()

    def click(self, x, y, button, clicks=1):
        import pyautogui
        clicks = int(clicks)
        if clicks > 1:
            pyautogui.click(x=int(x), y=int(y), button=button, clicks=clicks, interval=0.08)
        else:
            pyautogui.click(x=int(x), y=int(y), button=button)

    def move(self, x, y, duration=0.0):
        import pyautogui
        pyautogui.moveTo(int(x), int(y), duration=float(duration))

    def double_click(self, x, y, button="left"):
        self.click(x, y, button, clicks=2)

    def drag(self, x1, y1, x2, y2, duration=0.5, button="left"):
        """Press at (x1, y1), glide to (x2, y2), release (CapCut clip/timeline)."""
        import pyautogui
        pyautogui.moveTo(int(x1), int(y1), duration=0)
        pyautogui.dragTo(int(x2), int(y2), duration=float(duration), button=button)

    def scroll(self, x, y, dx=0, dy=0):
        """Wheel at (x, y). dy>0 up / dy<0 down, dx>0 right / dx<0 left."""
        import pyautogui
        pyautogui.moveTo(int(x), int(y), duration=0)
        if int(dx):
            pyautogui.hscroll(int(dx))
        if int(dy):
            pyautogui.scroll(int(dy))

    def type_text(self, text):
        """Korean-safe typing: clipboard save -> set text -> Ctrl+V -> restore."""
        import pyautogui
        import pyperclip

        try:
            previous = pyperclip.paste()
        except Exception:
            previous = None
        pyperclip.copy(text)
        time.sleep(0.05)
        try:
            pyautogui.hotkey("ctrl", "v")
            time.sleep(0.25)
        finally:
            if previous is not None:
                for _ in range(3):
                    try:
                        pyperclip.copy(previous)
                        break
                    except Exception:
                        time.sleep(0.05)

    def hotkey(self, keys):
        import pyautogui
        pyautogui.hotkey(*[normalize_key(k) for k in keys])

    def launch_app(self, path, args):
        import subprocess
        proc = subprocess.Popen([path, *args], shell=False, cwd=str(self.work_dir))
        return int(proc.pid)


# ------------------------------------------------------------------------------
# Security core (auth, nonce cache, rate limit, lockout, window policy, audit)
# ------------------------------------------------------------------------------
class SecurityCore:
    def __init__(self, base_dir, config, backend, now_fn=time.time, config_path=None):
        self.base_dir = Path(base_dir)
        self.config = config
        self.backend = backend
        self.now = now_fn
        # v1.3.1: when given, config.json is watched for changes so that ONLY
        # "allowed_apps" can be re-read live before every /app/launch.
        self.config_path = Path(config_path) if config_path else None
        self._allowed_apps_sig = self._config_signature()
        self.state_dir = self.base_dir / "state"
        self.logs_dir = self.base_dir / "logs"
        self.token_path = self.state_dir / "token.json"
        self.paused_flag = self.state_dir / "paused.flag"
        self.audit_log = AuditLog(self.logs_dir)
        self.work_dir = Path(config["work_dir"])
        self.server = None
        self._lock = threading.RLock()
        self._action_lock = threading.Lock()
        self._nonces = {}            # nonce -> expiry timestamp
        self._failures = deque()     # auth failure timestamps
        self._locked_until = 0.0
        self._rate = {}              # remote ip -> deque[timestamps]
        self._last_activity = self.now()
        # v1.2.2 sliding token expiry: the in-memory record may hold a newer
        # expires_at than state/token.json until the throttled flush writes it
        self._token_cache = None
        self._token_cache_id = None
        self._token_disk_expires_at = None

    # -- allowed_apps live reload (v1.3.1) -----------------------------------
    def _config_signature(self):
        """(mtime_ns, size, inode) of config.json, or None when unreadable."""
        if self.config_path is None:
            return None
        try:
            st = self.config_path.stat()
        except OSError:
            return None
        return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))

    def get_allowed_apps(self) -> dict:
        """Return the current allowed_apps map, re-reading config.json if it changed.

        v1.3.1: called by POST /app/launch. When this core was created with a
        config_path and the file's (mtime_ns, size, inode) differs from the
        last look, ONLY the "allowed_apps" key is re-read and validated:
          * file missing/unreadable   -> keep the last known map (fail-safe)
          * JSON error / bad shape    -> keep the last known map
          * every other config key    -> never touched (e.g. blocked_window_
            keywords, token_ttl_minutes, allow_all_windows stay as loaded)
        Without a config_path (unit tests that mutate core.config in memory)
        the in-memory map is returned unchanged.
        """
        with self._lock:
            if self.config_path is None:
                allowed = self.config.get("allowed_apps") or {}
                return dict(allowed) if isinstance(allowed, dict) else {}
            sig = self._config_signature()
            if sig is None:
                # missing right now: keep the previous value; remember that we
                # saw it missing so a file that reappears is re-read.
                self._allowed_apps_sig = None
            elif sig != self._allowed_apps_sig:
                reloaded = None
                try:
                    raw = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
                    if isinstance(raw, dict):
                        reloaded = validate_allowed_apps(raw.get("allowed_apps"))
                except (OSError, ValueError, UnicodeDecodeError):
                    reloaded = None
                self._allowed_apps_sig = sig
                if reloaded is not None:
                    self.config["allowed_apps"] = reloaded
            allowed = self.config.get("allowed_apps") or {}
            return dict(allowed) if isinstance(allowed, dict) else {}

    # -- pause / revoke state --------------------------------------------------
    def is_paused(self) -> bool:
        try:
            return self.paused_flag.exists()
        except OSError:
            return True  # fail closed

    def set_paused(self, reason: str = "api") -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            self.paused_flag.write_text(f"paused {stamp} reason={reason}\n", encoding="utf-8")
        except OSError:
            pass

    def clear_paused(self) -> None:
        try:
            self.paused_flag.unlink()
        except FileNotFoundError:
            pass

    def request_shutdown(self, reason: str) -> None:
        srv = self.server
        if srv is None:
            return

        def _do():
            try:
                srv.shutdown()
            except Exception:
                pass

        threading.Thread(target=_do, daemon=True, name="pc-bridge-shutdown").start()

    def emergency_stop(self, reason: str = "kill_switch") -> None:
        """Emergency hotkey: pause immediately (flag on disk) and stop server."""
        self.set_paused(reason=reason)
        try:
            self.flush_token_state()
        except Exception:
            pass
        self.audit_log.write("emergency_stop", reason=reason)
        self.request_shutdown(reason)

    # -- token -----------------------------------------------------------------
    def _load_token_record(self):
        try:
            raw = self.token_path.read_text(encoding="utf-8")
            record = json.loads(raw)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        return record if isinstance(record, dict) else None

    @staticmethod
    def _check_token(record, provided: str, now: float):
        """Return None if valid, else an error code string."""
        if not isinstance(record, dict):
            return "token_invalid"
        expires_at = record.get("expires_at")
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            return "token_invalid"
        if not math.isfinite(float(expires_at)):
            return "token_invalid"  # NaN / Infinity is a malformed expiry, never valid
        if now >= float(expires_at):
            return "token_expired"
        expected = record.get("token_hash")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            return "token_invalid"
        actual = hashlib.sha256(provided.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual, expected):
            return "bad_token"
        return None

    # -- sliding token expiry (v1.2.2) -----------------------------------------
    def _sliding_token_ttl_enabled(self) -> bool:
        return bool(self.config.get("sliding_token_ttl", True))

    def _token_ttl_seconds(self) -> float:
        try:
            ttl_minutes = float(self.config.get("token_ttl_minutes", 60))
        except (TypeError, ValueError):
            return 0.0
        if not math.isfinite(ttl_minutes):
            return 0.0
        return max(0.0, ttl_minutes) * 60.0

    @staticmethod
    def _token_identity(record):
        if not isinstance(record, dict):
            return None
        return (record.get("token_id"), record.get("token_hash"))

    @staticmethod
    def _as_timestamp(value):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        if not math.isfinite(float(value)):
            return None
        return float(value)

    def _adopt_disk_record(self, disk_record: dict) -> dict:
        """Return the authoritative record for this token.

        The file on disk is re-read on every request so a revoke or a newly
        issued token (auth_setup.py rotation) is noticed at once. For the SAME
        token, a newer in-memory sliding expires_at wins over the older value
        still on disk (until the throttled flush writes it out). A malformed
        disk record is always adopted as-is so it stays rejected.
        """
        ident = self._token_identity(disk_record)
        cached = self._token_cache
        disk_exp = self._as_timestamp(disk_record.get("expires_at"))
        if cached is not None and self._token_cache_id == ident:
            cached_exp = self._as_timestamp(cached.get("expires_at"))
            if (cached_exp is not None and disk_exp is not None
                    and cached_exp > disk_exp):
                merged = dict(disk_record)
                merged["expires_at"] = cached_exp
                if "expires_iso" in cached:
                    merged["expires_iso"] = cached["expires_iso"]
                self._token_cache = merged
                return merged
            self._token_cache = dict(disk_record)
            self._token_disk_expires_at = disk_exp
            return self._token_cache
        # first use, restart, or a token that was revoked / replaced / issued
        self._token_cache = dict(disk_record)
        self._token_cache_id = ident
        self._token_disk_expires_at = disk_exp
        return self._token_cache

    def _write_token_record_atomic(self, record: dict) -> bool:
        """tempfile + os.replace so a crash cannot leave a half-written file."""
        tmp_name = None
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".token.json.", suffix=".tmp",
                                            dir=str(self.state_dir))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(record, fh, indent=2)
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            os.replace(tmp_name, self.token_path)
            return True
        except OSError:
            if tmp_name:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            return False

    def _persist_token_record(self, record: dict) -> bool:
        """Atomically save an extended expires_at into state/token.json.

        Every other field of the on-disk record (token_hash, token_id,
        created_at ...) is kept. Refuses to write when the token was revoked or
        replaced in the meantime so a flush can never recreate a dead token.
        """
        disk = self._load_token_record()
        if disk is None or self._token_identity(disk) != self._token_identity(record):
            return False
        updated = dict(disk)
        updated["expires_at"] = record["expires_at"]
        if "expires_iso" in record:
            updated["expires_iso"] = record["expires_iso"]
        if not self._write_token_record_atomic(updated):
            return False
        self._token_cache = updated
        self._token_cache_id = self._token_identity(updated)
        self._token_disk_expires_at = self._as_timestamp(updated["expires_at"])
        return True

    def _extend_token_expiry(self, record: dict, now: float) -> bool:
        """Sliding expiry: extend a valid token to now + token_ttl_minutes.

        The in-memory record is updated immediately; state/token.json is
        written atomically only when the new expiry is at least one throttle
        interval (60 s, or half the TTL for shorter TTLs) beyond what is on
        disk, so busy use never rewrites the file on every request.
        """
        if not self._sliding_token_ttl_enabled():
            return False
        ttl_seconds = self._token_ttl_seconds()
        if ttl_seconds <= 0:
            return False
        current = self._as_timestamp(record.get("expires_at"))
        if current is None:
            return False
        new_expires = now + ttl_seconds
        if not math.isfinite(new_expires) or new_expires <= current:
            return False  # never shorten an expiry (clock skew / smaller TTL)
        record["expires_at"] = new_expires
        record["expires_iso"] = _iso_utc(new_expires)
        self._token_cache = record
        self._token_cache_id = self._token_identity(record)
        interval = min(SLIDING_TOKEN_PERSIST_INTERVAL_SECONDS, max(1.0, ttl_seconds / 2.0))
        persisted = self._token_disk_expires_at
        if persisted is None or (new_expires - persisted) >= interval:
            self._persist_token_record(record)
        return True

    def flush_token_state(self) -> None:
        """Persist a pending in-memory sliding expiry (graceful shutdown)."""
        with self._lock:
            if self._token_cache is None:
                return
            current = self._as_timestamp(self._token_cache.get("expires_at"))
            persisted = self._token_disk_expires_at
            if current is None:
                return
            if persisted is None or current > persisted:
                self._persist_token_record(self._token_cache)

    def token_expires_at(self):
        """Effective token expiry: in-memory sliding value for the current
        token if one is cached, otherwise the expires_at stored on disk."""
        with self._lock:
            record = self._load_token_record()
            if record is None:
                return None
            disk_exp = self._as_timestamp(record.get("expires_at"))
            if (self._token_cache is not None
                    and self._token_cache_id == self._token_identity(record)):
                cached_exp = self._as_timestamp(self._token_cache.get("expires_at"))
                if cached_exp is not None and (disk_exp is None or cached_exp > disk_exp):
                    return cached_exp
            return disk_exp

    # -- rate limit / lockout --------------------------------------------------
    def _rate_check(self, remote: str, now: float) -> bool:
        limit = int(self.config.get("rate_limit_per_minute", 60))
        q = self._rate.setdefault(remote, deque())
        while q and now - q[0] >= RATE_WINDOW_SECONDS:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    def _register_failure(self, now: float) -> bool:
        """Record one auth failure. Return True if this triggered a lockout."""
        max_failures = int(self.config.get("max_auth_failures", 5))
        while self._failures and now - self._failures[0] > LOCKOUT_WINDOW_SECONDS:
            self._failures.popleft()
        self._failures.append(now)
        if len(self._failures) >= max_failures:
            self._locked_until = now + LOCKOUT_DURATION_SECONDS
            self._failures.clear()
            return True
        return False

    def _prune_nonces(self, now: float) -> None:
        expired = [n for n, exp in self._nonces.items() if exp <= now]
        for n in expired:
            self._nonces.pop(n, None)

    # -- authentication --------------------------------------------------------
    def authenticate(self, headers, remote: str):
        """Return (ok, http_status, code)."""
        now = self.now()
        with self._lock:
            if now < self._locked_until:
                return False, 429, "locked_out"
            if not self._rate_check(remote, now):
                return False, 429, "rate_limited"

            auth = headers.get("Authorization") or ""
            ts_raw = (headers.get("X-Timestamp") or "").strip()
            nonce = (headers.get("X-Nonce") or "").strip()

            if not auth.startswith("Bearer "):
                self._register_failure(now)
                return False, 401, "missing_token"
            provided = auth[7:].strip()
            if not provided or len(provided) > 512:
                self._register_failure(now)
                return False, 401, "bad_token"
            if not ts_raw or not re.fullmatch(r"\d{1,12}", ts_raw):
                self._register_failure(now)
                return False, 401, "missing_timestamp"
            ts = int(ts_raw)
            if abs(now - ts) > NONCE_WINDOW_SECONDS:
                self._register_failure(now)
                return False, 401, "stale_timestamp"
            if not re.fullmatch(r"[A-Za-z0-9_\-.:]{8,128}", nonce):
                self._register_failure(now)
                return False, 401, "bad_nonce"

            self._prune_nonces(now)
            if nonce in self._nonces:
                self._register_failure(now)
                return False, 401, "replayed_nonce"

            record = self._load_token_record()
            if record is None:
                self._token_cache = None
                self._token_cache_id = None
                self._token_disk_expires_at = None
                self._register_failure(now)
                return False, 401, "no_token"
            record = self._adopt_disk_record(record)
            err = self._check_token(record, provided, now)
            if err is not None:
                # invalid / expired / wrong token: never extended
                lock_triggered = self._register_failure(now)
                if lock_triggered and err == "bad_token":
                    return False, 429, "locked_out"
                return False, 401, err

            # v1.2.2: the request passed authentication -> slide expiry to now + TTL
            self._extend_token_expiry(record, now)

            self._nonces[nonce] = now + NONCE_CACHE_TTL_SECONDS
            self._failures.clear()
            self._last_activity = now
            return True, 200, "ok"

    # -- foreground window policy ---------------------------------------------
    def window_status(self) -> dict:
        try:
            info = self.backend.get_active_window() or {}
        except Exception:
            info = {}
        title = str(info.get("title") or "")
        process = str(info.get("process") or "")
        hay = (title + "\n" + process).lower()
        allow_all = bool(self.config.get("allow_all_windows", False))
        allowed_kw = [str(k) for k in self.config.get("allowed_window_keywords", []) if str(k)]
        blocked_kw = [str(k) for k in self.config.get("blocked_window_keywords", []) if str(k)]
        matched_allowed = [k for k in allowed_kw if k.lower() in hay]
        matched_blocked = find_blocked_keywords(title, process, blocked_kw)
        has_window = bool(title or process)
        if matched_blocked:
            # blocked_window_keywords ALWAYS win — in both modes.
            allowed = False
        elif allow_all:
            # v1.1: any real foreground window (incl. desktop / taskbar where
            # only the explorer.exe process name is present) is operable.
            allowed = has_window
        else:
            # v1.0 strict allowlist behaviour.
            allowed = has_window and bool(matched_allowed)
        return {
            "title": title,
            "process": process,
            "allowed": allowed,
            "blocked": bool(matched_blocked),
            "allow_all_windows": allow_all,
            "paused": self.is_paused(),
        }

    # -- capture geometry helpers ---------------------------------------------
    def window_rect(self):
        """[left, top, right, bottom] of the foreground window, or None."""
        fn = getattr(self.backend, "get_window_rect", None)
        if not callable(fn):
            return None
        try:
            rect = fn()
        except Exception:
            return None
        if not isinstance(rect, (list, tuple)) or len(rect) != 4:
            return None
        try:
            return [int(v) for v in rect]
        except (TypeError, ValueError):
            return None

    def screen_size(self):
        """[width, height] of the primary monitor, or None."""
        try:
            w, h = self.backend.get_screen_size()
            w, h = int(w), int(h)
        except Exception:
            return None
        if w <= 0 or h <= 0:
            return None
        return [w, h]


# ------------------------------------------------------------------------------
# HTTP layer
# ------------------------------------------------------------------------------
class BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, core: SecurityCore):
        self.core = core
        super().__init__(server_address, handler_cls)


class BridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PC-Bridge"
    sys_version = ""

    # silence default stderr logging
    def log_message(self, fmt, *args):
        return

    # -- response helpers ------------------------------------------------------
    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _error(self, status: int, code: str) -> None:
        self._send_json(status, {"ok": False, "error": code})

    def _ok(self, core, remote, payload: dict, **audit) -> None:
        # Audit first, then respond: a logged action is never lost to a race.
        core.audit_log.write("request", method=self.command,
                             path=urlsplit(self.path).path, status=200,
                             remote=remote, **audit)
        body = {"ok": True}
        body.update(payload)
        self._send_json(200, body)

    def _fail(self, core, remote, status: int, code: str, **audit) -> None:
        core.audit_log.write("request", method=self.command,
                             path=urlsplit(self.path).path, status=status,
                             reason=code, remote=remote, **audit)
        self._error(status, code)

    def _read_body(self, core, remote, max_bytes=None):
        """Return parsed dict, or None if an error response was already sent."""
        limit = MAX_BODY_BYTES if max_bytes is None else max_bytes
        length_header = self.headers.get("Content-Length")
        try:
            length = int(length_header) if length_header else 0
        except ValueError:
            self._fail(core, remote, 400, "bad_content_length")
            return None
        if length < 0 or length > limit:
            self._fail(core, remote, 413, "payload_too_large")
            return None
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._fail(core, remote, 400, "invalid_json")
            return None
        if not isinstance(data, dict):
            self._fail(core, remote, 400, "invalid_body")
            return None
        return data

    # -- verbs -----------------------------------------------------------------
    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _method_not_allowed(self):
        self.close_connection = True
        self._send_json(405, {"ok": False, "error": "method_not_allowed"})

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed
    do_HEAD = _method_not_allowed
    do_TRACE = _method_not_allowed

    # -- dispatch --------------------------------------------------------------
    def _dispatch(self, method: str):
        core = self.server.core
        path = urlsplit(self.path).path
        remote = self.client_address[0] if self.client_address else "unknown"
        try:
            if method == "GET" and path == "/health":
                self._send_json(200, {"ok": True, "paused": core.is_paused()})
                return

            ok, status, code = core.authenticate(self.headers, remote)
            if not ok:
                core.audit_log.write("auth_failure", method=method, path=path,
                                     status=status, reason=code, remote=remote)
                self._error(status, code)
                return

            if core.is_paused() and not (method == "POST" and path == "/control/pause"):
                core.audit_log.write("request", method=method, path=path, status=503,
                                     reason="paused", remote=remote)
                self._error(503, "paused")
                return

            routes = {
                ("GET", "/window"): self._handle_window,
                ("GET", "/screenshot"): self._handle_screenshot,
                ("POST", "/click"): self._handle_click,
                ("POST", "/move"): self._handle_move,
                ("POST", "/double_click"): self._handle_double_click,
                ("POST", "/drag"): self._handle_drag,
                ("POST", "/scroll"): self._handle_scroll,
                ("POST", "/type"): self._handle_type,
                ("POST", "/hotkey"): self._handle_hotkey,
                ("POST", "/files/list"): self._handle_files_list,
                ("POST", "/files/read"): self._handle_files_read,
                ("POST", "/files/write"): self._handle_files_write,
                ("POST", "/app/launch"): self._handle_app_launch,
                ("POST", "/control/pause"): self._handle_pause,
            }
            handler = routes.get((method, path))
            if handler is None:
                core.audit_log.write("request", method=method, path=path, status=404,
                                     reason="not_found", remote=remote)
                self._error(404, "not_found")
                return
            handler(core, remote)
        except Exception:
            try:
                core.audit_log.write("server_error", method=method, path=path, remote=remote)
            except Exception:
                pass
            try:
                self._error(500, "internal_error")
            except Exception:
                pass

    # -- endpoint handlers -----------------------------------------------------
    def _handle_window(self, core, remote):
        st = core.window_status()
        st["rect"] = core.window_rect()
        st["screen"] = core.screen_size()
        self._ok(core, remote, st, action="window",
                 window_allowed=st["allowed"], window_blocked=st["blocked"])

    @staticmethod
    def _parse_screenshot_scope(path: str):
        """Return "full" (default) or "window", or None for an invalid scope."""
        query = urlsplit(path).query
        scope = "full"
        if query:
            params = parse_qs(query, keep_blank_values=True)
            if "scope" in params:
                values = params["scope"]
                if len(values) != 1 or values[0] not in ("full", "window"):
                    return None
                scope = values[0]
        return scope

    @staticmethod
    def _capture_geometry(core, scope, meta):
        """Return (origin_x, origin_y, width, height) for the captured image."""
        if isinstance(meta, dict) and meta.get("scope") == scope:
            try:
                return (int(meta["origin_x"]), int(meta["origin_y"]),
                        int(meta["width"]), int(meta["height"]))
            except (KeyError, TypeError, ValueError):
                pass
        size = core.screen_size() or [0, 0]
        if scope == "window":
            rect = core.window_rect()
            if rect is not None:
                left, top, right, bottom = rect
                left, right = max(0, left), min(size[0], right) if size[0] else right
                top, bottom = max(0, top), min(size[1], bottom) if size[1] else bottom
                return (int(left), int(top), max(1, int(right - left)), max(1, int(bottom - top)))
        return (0, 0, int(size[0]), int(size[1]))

    def _handle_screenshot(self, core, remote):
        scope = self._parse_screenshot_scope(self.path)
        if scope is None:
            self._fail(core, remote, 400, "invalid_scope", action="screenshot")
            return
        with core._action_lock:
            st = core.window_status()
            if not st["allowed"]:
                self._fail(core, remote, 403, "window_blocked", action="screenshot",
                           window_allowed=False, window_blocked=st["blocked"])
                return
            try:
                image = core.backend.capture_screen(scope=scope)
            except Exception:
                self._fail(core, remote, 500, "capture_failed", action="screenshot")
                return
            meta = getattr(core.backend, "last_capture", None)
        if not isinstance(image, (bytes, bytearray)) or not image:
            self._fail(core, remote, 500, "capture_failed", action="screenshot")
            return
        image_bytes = bytes(image)
        origin_x, origin_y, width, height = self._capture_geometry(core, scope, meta)
        encoded = base64.b64encode(image_bytes).decode("ascii")
        self._ok(core, remote,
                 {"format": "jpeg", "mime": "image/jpeg", "scope": scope,
                  "origin_x": origin_x, "origin_y": origin_y,
                  "width": width, "height": height,
                  "image_base64": encoded},
                 action="screenshot", image_bytes=len(image_bytes), scope=scope)

    # -- pointer validation helpers --------------------------------------------
    @staticmethod
    def _as_int(val):
        """Accept int or integral float (not bool). Return int or None."""
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return None
        if isinstance(val, float) and not val.is_integer():
            return None
        return int(val)

    @staticmethod
    def _as_duration(val):
        """Accept a finite number (not bool). Return float or None."""
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return None
        f = float(val)
        if not math.isfinite(f):
            return None
        return f

    def _parse_point(self, core, remote, data, xkey, ykey, action):
        x = self._as_int(data.get(xkey))
        y = self._as_int(data.get(ykey))
        if x is None or y is None:
            self._fail(core, remote, 400, "invalid_coordinates", action=action)
            return None
        return x, y

    def _authorize_pointer(self, core, remote, action, points):
        """Bounds check + foreground window check. Call inside core._action_lock.

        Returns True when the pointer action may proceed (an error response and
        audit entry are written otherwise)."""
        try:
            width, height = core.backend.get_screen_size()
        except Exception:
            self._fail(core, remote, 500, "screen_unavailable", action=action)
            return False
        for x, y in points:
            if not (0 <= x < int(width) and 0 <= y < int(height)):
                self._fail(core, remote, 400, "out_of_bounds", action=action, x=x, y=y)
                return False
        st = core.window_status()
        if not st["allowed"]:
            self._fail(core, remote, 403, "window_blocked", action=action,
                       window_allowed=False, window_blocked=st["blocked"])
            return False
        return True

    def _handle_click(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        button = str(data.get("button", "left")).lower()
        if button not in ("left", "right", "middle"):
            self._fail(core, remote, 400, "invalid_button", action="click")
            return
        clicks_raw = data.get("clicks", 1)
        if isinstance(clicks_raw, bool) or not isinstance(clicks_raw, int) or clicks_raw not in (1, 2):
            self._fail(core, remote, 400, "invalid_clicks", action="click")
            return
        clicks = int(clicks_raw)
        point = self._parse_point(core, remote, data, "x", "y", "click")
        if point is None:
            return
        x, y = point
        with core._action_lock:
            if not self._authorize_pointer(core, remote, "click", [(x, y)]):
                return
            try:
                core.backend.click(x, y, button, clicks=clicks)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="click")
                return
        self._ok(core, remote, {"clicked": [x, y], "button": button, "clicks": clicks},
                 action="click", x=x, y=y, button=button, clicks=clicks)

    def _handle_move(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        point = self._parse_point(core, remote, data, "x", "y", "move")
        if point is None:
            return
        x, y = point
        duration = self._as_duration(data.get("duration", 0.0))
        if duration is None or not (0.0 <= duration <= MAX_MOVE_DURATION):
            self._fail(core, remote, 400, "invalid_duration", action="move")
            return
        with core._action_lock:
            if not self._authorize_pointer(core, remote, "move", [(x, y)]):
                return
            try:
                core.backend.move(x, y, duration=duration)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="move")
                return
        self._ok(core, remote, {"moved": [x, y], "duration": duration},
                 action="move", x=x, y=y, duration=duration)

    def _handle_double_click(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        button = str(data.get("button", "left")).lower()
        if button not in ("left", "right", "middle"):
            self._fail(core, remote, 400, "invalid_button", action="double_click")
            return
        point = self._parse_point(core, remote, data, "x", "y", "double_click")
        if point is None:
            return
        x, y = point
        with core._action_lock:
            if not self._authorize_pointer(core, remote, "double_click", [(x, y)]):
                return
            try:
                core.backend.double_click(x, y, button=button)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="double_click")
                return
        self._ok(core, remote, {"double_clicked": [x, y], "button": button},
                 action="double_click", x=x, y=y, button=button)

    def _handle_drag(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        button = str(data.get("button", "left")).lower()
        if button not in ("left", "right", "middle"):
            self._fail(core, remote, 400, "invalid_button", action="drag")
            return
        x1, y1 = self._as_int(data.get("x1")), self._as_int(data.get("y1"))
        x2, y2 = self._as_int(data.get("x2")), self._as_int(data.get("y2"))
        if None in (x1, y1, x2, y2):
            self._fail(core, remote, 400, "invalid_coordinates", action="drag")
            return
        duration = self._as_duration(data.get("duration", DEFAULT_DRAG_DURATION))
        if duration is None or not (MIN_DRAG_DURATION <= duration <= MAX_DRAG_DURATION):
            self._fail(core, remote, 400, "invalid_duration", action="drag")
            return
        with core._action_lock:
            if not self._authorize_pointer(core, remote, "drag", [(x1, y1), (x2, y2)]):
                return
            try:
                core.backend.drag(x1, y1, x2, y2, duration=duration, button=button)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="drag")
                return
        self._ok(core, remote,
                 {"dragged": [x1, y1, x2, y2], "duration": duration, "button": button},
                 action="drag", x1=x1, y1=y1, x2=x2, y2=y2,
                 duration=duration, button=button)

    def _handle_scroll(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        point = self._parse_point(core, remote, data, "x", "y", "scroll")
        if point is None:
            return
        x, y = point
        dx = self._as_int(data.get("dx", 0))
        dy = self._as_int(data.get("dy", 0))
        if dx is None or dy is None or (dx == 0 and dy == 0):
            self._fail(core, remote, 400, "invalid_scroll", action="scroll")
            return
        if abs(dx) > MAX_SCROLL_CLICKS or abs(dy) > MAX_SCROLL_CLICKS:
            self._fail(core, remote, 400, "scroll_out_of_range", action="scroll")
            return
        with core._action_lock:
            if not self._authorize_pointer(core, remote, "scroll", [(x, y)]):
                return
            try:
                core.backend.scroll(x, y, dx=dx, dy=dy)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="scroll")
                return
        self._ok(core, remote, {"scrolled": [x, y], "dx": dx, "dy": dy},
                 action="scroll", x=x, y=y, dx=dx, dy=dy)

    def _handle_type(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        text = data.get("text")
        if not isinstance(text, str) or len(text) == 0:
            self._fail(core, remote, 400, "invalid_text", action="type")
            return
        if len(text) > MAX_TYPE_CHARS:
            self._fail(core, remote, 413, "text_too_long", action="type",
                       text_len=len(text))
            return
        with core._action_lock:
            st = core.window_status()
            if not st["allowed"]:
                self._fail(core, remote, 403, "window_blocked", action="type",
                           window_allowed=False, window_blocked=st["blocked"])
                return
            try:
                core.backend.type_text(text)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="type")
                return
        # never log the typed text itself — only its length
        self._ok(core, remote, {"typed_chars": len(text)},
                 action="type", text_len=len(text))

    def _handle_hotkey(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        keys = data.get("keys")
        if keys is None and isinstance(data.get("combo"), str):
            keys = data["combo"].split("+")
        if keys is None and isinstance(data.get("hotkey"), str):
            keys = data["hotkey"].split("+")
        if isinstance(keys, str):
            keys = keys.split("+")
        if not isinstance(keys, list) or not keys or len(keys) > MAX_HOTKEY_KEYS:
            self._fail(core, remote, 400, "invalid_hotkey", action="hotkey")
            return
        normalized = [normalize_key(k) for k in keys]
        if any((not isinstance(k, str)) or (not k) or (not is_valid_key(k)) for k in normalized):
            self._fail(core, remote, 400, "invalid_hotkey", action="hotkey")
            return
        combo = canonical_hotkey(normalized)
        if is_blocked_hotkey(normalized, core.config.get("blocked_hotkeys", [])):
            self._fail(core, remote, 403, "hotkey_blocked", action="hotkey", hotkey=combo[:64])
            return
        if not any(k not in MODIFIER_ORDER for k in normalized):
            # a combo of modifiers only (e.g. just "ctrl") is meaningless -> reject
            self._fail(core, remote, 400, "invalid_hotkey", action="hotkey")
            return
        with core._action_lock:
            st = core.window_status()
            if not st["allowed"]:
                self._fail(core, remote, 403, "window_blocked", action="hotkey",
                           window_allowed=False, window_blocked=st["blocked"])
                return
            try:
                core.backend.hotkey(normalized)
            except Exception:
                self._fail(core, remote, 500, "action_failed", action="hotkey")
                return
        self._ok(core, remote, {"hotkey": combo}, action="hotkey", hotkey=combo[:64])

    def _handle_files_list(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        rel = data.get("path", "")
        if rel is None:
            rel = ""
        try:
            target = resolve_safe_path(core.work_dir, rel)
        except PathViolation:
            self._fail(core, remote, 403, "path_not_allowed", action="files_list")
            return
        if not target.exists():
            self._fail(core, remote, 404, "not_found", action="files_list")
            return
        if not target.is_dir():
            self._fail(core, remote, 400, "not_a_directory", action="files_list")
            return
        entries = []
        try:
            children = sorted(target.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            self._fail(core, remote, 500, "list_failed", action="files_list")
            return
        for child in children[:MAX_LIST_ENTRIES]:
            try:
                info = child.lstat()
            except OSError:
                continue
            if child.is_symlink():
                kind = "symlink"
            elif child.is_dir():
                kind = "dir"
            else:
                kind = "file"
            entries.append({
                "name": child.name,
                "type": kind,
                "size": 0 if kind == "symlink" else int(info.st_size),
                "modified": int(info.st_mtime),
            })
        try:
            shown = target.relative_to(core.work_dir.resolve()).as_posix()
        except ValueError:
            shown = ""
        self._ok(core, remote, {"path": shown, "entries": entries},
                 action="files_list", entry_count=len(entries))

    def _handle_files_read(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        rel = data.get("path")
        if not isinstance(rel, str) or not rel:
            self._fail(core, remote, 400, "invalid_path", action="files_read")
            return
        try:
            target = resolve_safe_path(core.work_dir, rel)
        except PathViolation:
            self._fail(core, remote, 403, "path_not_allowed", action="files_read")
            return
        if not target.exists():
            self._fail(core, remote, 404, "not_found", action="files_read")
            return
        if target.is_dir():
            self._fail(core, remote, 400, "is_a_directory", action="files_read")
            return
        try:
            size = target.stat().st_size
        except OSError:
            self._fail(core, remote, 500, "read_failed", action="files_read")
            return
        if size > MAX_FILE_BYTES:
            self._fail(core, remote, 413, "file_too_large", action="files_read", size=size)
            return
        try:
            raw = target.read_bytes()
        except OSError:
            self._fail(core, remote, 500, "read_failed", action="files_read")
            return
        if len(raw) > MAX_FILE_BYTES:
            self._fail(core, remote, 413, "file_too_large", action="files_read")
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self._fail(core, remote, 415, "file_not_utf8", action="files_read")
            return
        shown = target.relative_to(core.work_dir.resolve()).as_posix()
        self._ok(core, remote, {"path": shown, "size": len(raw), "content": text},
                 action="files_read", file=shown, size=len(raw))

    def _handle_files_write(self, core, remote):
        # v1.2.4: this is the only endpoint allowed to read a body larger than
        # MAX_BODY_BYTES, because a 10 MB binary is ~13.3 MB as base64.
        data = self._read_body(core, remote, max_bytes=MAX_WRITE_BODY_BYTES)
        if data is None:
            return
        rel = data.get("path")
        has_content = "content" in data
        has_b64 = "content_base64" in data
        if not isinstance(rel, str) or not rel:
            self._fail(core, remote, 400, "invalid_path", action="files_write")
            return
        if has_content and has_b64:
            self._fail(core, remote, 400, "conflicting_content", action="files_write")
            return
        if not has_content and not has_b64:
            self._fail(core, remote, 400, "invalid_content", action="files_write")
            return
        binary = has_b64
        if binary:
            b64 = data.get("content_base64")
            if not isinstance(b64, str):
                self._fail(core, remote, 400, "invalid_content", action="files_write")
                return
            # Reject clearly oversized payloads before allocating the decode buffer.
            if len(b64) > ((MAX_BINARY_FILE_BYTES + 2) // 3) * 4:
                self._fail(core, remote, 413, "file_too_large", action="files_write",
                           mode="base64")
                return
            try:
                raw = base64.b64decode(b64.encode("ascii"), validate=True)
            except (binascii.Error, ValueError, UnicodeEncodeError):
                self._fail(core, remote, 400, "invalid_base64", action="files_write")
                return
            if len(raw) > MAX_BINARY_FILE_BYTES:
                self._fail(core, remote, 413, "file_too_large", action="files_write",
                           size=len(raw), mode="base64")
                return
        else:
            content = data.get("content")
            if not isinstance(content, str):
                self._fail(core, remote, 400, "invalid_content", action="files_write")
                return
            raw = content.encode("utf-8")
            if len(raw) > MAX_FILE_BYTES:
                self._fail(core, remote, 413, "file_too_large", action="files_write",
                           size=len(raw))
                return
        try:
            target = resolve_safe_path(core.work_dir, rel)
        except PathViolation:
            self._fail(core, remote, 403, "path_not_allowed", action="files_write")
            return
        wd = core.work_dir.resolve()
        if target == wd:
            self._fail(core, remote, 400, "invalid_path", action="files_write")
            return
        if binary and target.suffix.lower() not in BINARY_UPLOAD_EXTENSIONS:
            self._fail(core, remote, 403, "extension_not_allowed", action="files_write",
                       mode="base64", ext=target.suffix.lower()[:16] or "(none)")
            return
        if target.exists() and target.is_dir():
            self._fail(core, remote, 400, "is_a_directory", action="files_write")
            return
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            # re-resolve after mkdir so a freshly created symlink cannot slip through
            target = resolve_safe_path(core.work_dir, rel)
            with open(target, "wb") as fh:
                fh.write(raw)
        except PathViolation:
            self._fail(core, remote, 403, "path_not_allowed", action="files_write")
            return
        except OSError:
            self._fail(core, remote, 500, "write_failed", action="files_write")
            return
        shown = target.relative_to(wd).as_posix()
        if binary:
            digest = hashlib.sha256(raw).hexdigest()
            self._ok(core, remote, {"path": shown, "bytes": len(raw), "sha256": digest},
                     action="files_write", file=shown, size=len(raw),
                     sha256=digest[:16], mode="base64")
        else:
            self._ok(core, remote, {"path": shown, "size": len(raw)},
                     action="files_write", file=shown, size=len(raw))

    def _handle_app_launch(self, core, remote):
        data = self._read_body(core, remote)
        if data is None:
            return
        app = data.get("app")
        if not isinstance(app, str) or not app:
            self._fail(core, remote, 400, "invalid_app", action="app_launch")
            return
        allowed_apps = core.get_allowed_apps()
        if not isinstance(allowed_apps, dict) or app not in allowed_apps:
            self._fail(core, remote, 403, "app_not_allowed", action="app_launch")
            return
        spec = allowed_apps[app]
        if isinstance(spec, str):
            path, args = spec, []
        elif isinstance(spec, dict):
            path = spec.get("path")
            args = spec.get("args") or []
        else:
            self._fail(core, remote, 500, "invalid_config", action="app_launch")
            return
        if not isinstance(path, str) or not path or not isinstance(args, list):
            self._fail(core, remote, 500, "invalid_config", action="app_launch")
            return
        # v1.3.1: defence in depth at launch time — even a value that reached
        # allowed_apps is refused when it is a dangerous Windows executable,
        # not an .exe, or a relative path.
        blocked_reason = app_path_block_reason(path)
        if blocked_reason is not None:
            self._fail(core, remote, 403, "app_blocked", action="app_launch",
                       app=app[:64], blocked=blocked_reason)
            return
        try:
            pid = core.backend.launch_app(path, [str(a) for a in args])
        except Exception:
            self._fail(core, remote, 500, "launch_failed", action="app_launch", app=app[:64])
            return
        self._ok(core, remote, {"app": app, "pid": pid}, action="app_launch", app=app[:64])

    def _handle_pause(self, core, remote):
        # Reads body only to keep the connection tidy; body is ignored.
        if self._read_body(core, remote) is None:
            return
        core.set_paused(reason="api")
        core.audit_log.write("pause", reason="api", remote=remote)
        self._ok(core, remote, {"paused": True}, action="pause")


# ------------------------------------------------------------------------------
# Server factory + background helpers
# ------------------------------------------------------------------------------
def create_server(config: dict, core: SecurityCore, port=None) -> BridgeHTTPServer:
    host = config["bind_host"]
    bind_port = int(config["port"]) if port is None else int(port)
    server_cls = BridgeHTTPServer
    if ":" in host:
        class _BridgeHTTPServerV6(BridgeHTTPServer):
            address_family = socket.AF_INET6
        server_cls = _BridgeHTTPServerV6
    httpd = server_cls((host, bind_port), BridgeHandler, core)
    core.server = httpd
    return httpd


def start_watchdog(httpd, core: SecurityCore, interval: float = 1.0):
    """Auto-shutdown on idle timeout or when state/token.json disappears."""
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            if stop.wait(interval):
                return
            if not core.token_path.exists():
                core.audit_log.write("shutdown_trigger", reason="token_revoked_or_missing")
                threading.Thread(target=httpd.shutdown, daemon=True).start()
                return
            idle_minutes = float(core.config.get("idle_timeout_minutes", 30))
            idle_seconds = idle_minutes * 60.0
            if idle_seconds > 0 and (core.now() - core._last_activity) > idle_seconds:
                try:
                    core.flush_token_state()
                except Exception:
                    pass
                core.audit_log.write("shutdown_trigger", reason="idle_timeout")
                threading.Thread(target=httpd.shutdown, daemon=True).start()
                return
            if getattr(httpd, "_BaseServer__shutdown_request", False):
                return

    thread = threading.Thread(target=loop, daemon=True, name="pc-bridge-watchdog")
    thread.start()
    return thread, stop


# ---- v1.3.2: REMOTE ON overlay badge geometry --------------------------------
# The badge sits at the top centre of the primary screen with a small margin
# from the top edge. Its size comes from the label's own requested size plus
# padding (never a fixed 150x28 box), so the text is never clipped on a 4K
# display at 200% scaling or on a normal FHD screen, and the badge no longer
# covers the window close button in the top-right corner.
OVERLAY_PAD_X = 28
OVERLAY_PAD_Y = 10
OVERLAY_MIN_WIDTH = 160
OVERLAY_MIN_HEIGHT = 30
OVERLAY_TOP_MARGIN = 8
OVERLAY_BADGE_REMOTE = "● REMOTE ON"
OVERLAY_BADGE_PAUSED = "● PAUSED"


def overlay_badge_size(req_width, req_height, pad_x=OVERLAY_PAD_X, pad_y=OVERLAY_PAD_Y,
                       min_width=OVERLAY_MIN_WIDTH, min_height=OVERLAY_MIN_HEIGHT):
    """Return (width, height) for the badge from the label's requested size.

    Adds generous horizontal/vertical padding and never goes below the
    160x30 minimum. Bad or negative measurements fall back to the minimum.
    """
    try:
        w = float(req_width)
    except (TypeError, ValueError):
        w = 0.0
    try:
        h = float(req_height)
    except (TypeError, ValueError):
        h = 0.0
    if not math.isfinite(w) or w < 0:
        w = 0.0
    if not math.isfinite(h) or h < 0:
        h = 0.0
    width = max(int(min_width), int(math.ceil(w)) + int(pad_x))
    height = max(int(min_height), int(math.ceil(h)) + int(pad_y))
    return width, height


def overlay_badge_geometry(screen_width, width, height, top_margin=OVERLAY_TOP_MARGIN):
    """Return the Tk geometry string 'WxH+X+Y' at the top centre of the screen."""
    try:
        sw = int(screen_width)
    except (TypeError, ValueError):
        sw = 0
    w = max(1, int(width))
    h = max(1, int(height))
    x = max(0, (sw - w) // 2)
    y = max(0, int(top_margin))
    return f"{w}x{h}+{x}+{y}"


def fit_overlay_badge(root, label, last_geometry=None):
    """Measure the label, resize + recentre the badge and return its geometry.

    Only calls root.geometry() when the geometry actually changed, so a poll
    that did not change the text does not move the window. Safe to call with
    plain stub objects in unit tests.
    """
    try:
        root.update_idletasks()
        req_w = label.winfo_reqwidth()
        req_h = label.winfo_reqheight()
        sw = root.winfo_screenwidth()
    except Exception:
        return last_geometry
    width, height = overlay_badge_size(req_w, req_h)
    geom = overlay_badge_geometry(sw, width, height)
    if geom != last_geometry:
        try:
            root.geometry(geom)
        except Exception:
            return last_geometry
    return geom


def start_overlay_badge(core: SecurityCore):
    """Tiny topmost red 'REMOTE ON' badge, top-centre (Windows + tkinter, best effort)."""
    if sys.platform != "win32":
        return None

    def run():
        try:
            import tkinter as tk
            root = tk.Tk()
            root.overrideredirect(True)
            root.attributes("-topmost", True)
            root.configure(bg="#c00000")
            label = tk.Label(root, text=OVERLAY_BADGE_REMOTE, fg="white", bg="#c00000",
                             font=("Arial", 11, "bold"))
            label.pack(fill="both", expand=True)
            state = {"geom": None}

            def fit():
                state["geom"] = fit_overlay_badge(root, label, state["geom"])

            def poll():
                try:
                    text = OVERLAY_BADGE_PAUSED if core.is_paused() else OVERLAY_BADGE_REMOTE
                    if str(label.cget("text")) != text:
                        label.config(text=text)
                        # The two labels have different widths: re-fit and
                        # re-centre whenever the size changes.
                        fit()
                    root.after(1000, poll)
                except Exception:
                    pass

            fit()
            poll()
            root.mainloop()
        except Exception:
            return

    thread = threading.Thread(target=run, daemon=True, name="overlay-badge")
    thread.start()
    return thread


def install_kill_switch(callback):
    """Register global emergency hotkey Ctrl+Alt+Shift+X (Windows + pynput)."""
    if sys.platform != "win32":
        return None
    try:
        from pynput import keyboard
    except Exception:
        return None
    try:
        listener = keyboard.GlobalHotKeys({"<ctrl>+<alt>+<shift>+x": callback})
        listener.daemon = True
        listener.start()
        return listener
    except Exception:
        return None


# ------------------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------------------
def _print_banner(config: dict, dry_run: bool) -> None:
    print("=" * 62)
    print(f" PC-Bridge v{VERSION} 서버 시작")
    print("=" * 62)
    print(f"  주소        : http://{config['bind_host']}:{config['port']} (루프백 전용)")
    print(f"  작업 폴더    : {config['work_dir']}")
    if config.get("allow_all_windows"):
        print("  창 정책     : allow_all_windows=true — 모든 창 허용 (차단 키워드가 항상 우선)")
    else:
        print(f"  허용 창 키워드: {', '.join(config['allowed_window_keywords'])}")
    print(f"  차단 창 키워드: {len(config['blocked_window_keywords'])}개")
    print(f"  토큰 유효기간 : {config['token_ttl_minutes']:g}분")
    if config.get("sliding_token_ttl", True):
        print("  슬라이딩 만료: 켜짐(사용 시 자동 연장)")
    else:
        print("  슬라이딩 만료: 꺼짐(고정 만료)")
    print(f"  유휴 자동종료 : {config['idle_timeout_minutes']:g}분")
    print(f"  허용된 앱   : {len(config.get('allowed_apps') or {})}개 (config.json 변경 즉시 반영)")
    print(f"  모드        : {'dry-run (MockBackend)' if dry_run else 'Windows'}")
    print("  비상 정지 단축키: Ctrl+Alt+Shift+X")
    print("  일시 중지: pause.bat  /  재개: resume.bat  /  토큰 파기: revoke.bat")
    print("=" * 62)


def main(argv=None) -> int:
    # v1.2.3: must run before Tkinter (overlay badge) and before mss/pyautogui
    # are imported so every coordinate is in real physical pixels (4K @ 200%).
    dpi_mode = enable_dpi_awareness()
    if sys.platform == "win32" and dpi_mode not in DPI_AWARENESS_OK_MODES:
        print(f"[PC-Bridge] DPI 인식 설정 실패({dpi_mode}) — 고배율 화면에서 좌표·캡처가 어긋날 수 있습니다.")
    parser = argparse.ArgumentParser(description="PC-Bridge v1.3.3 로컬 보안 제어 서버")
    parser.add_argument("--config", default=None, help="config.json 경로")
    parser.add_argument("--base-dir", default=None, help="state/logs 기준 폴더 (기본: 이 파일 폴더)")
    parser.add_argument("--port", type=int, default=None, help="config 의 port 덮어쓰기")
    parser.add_argument("--dry-run", action="store_true",
                        help="Linux/테스트용 MockBackend로 실행 (실제 입력/화면 없음)")
    parser.add_argument("--allow-non-loopback", action="store_true",
                        help="(비권장) 루프백이 아닌 bind_host 허용")
    parser.add_argument("--no-overlay", action="store_true", help="REMOTE ON 배지 표시 안 함")
    args = parser.parse_args(argv)
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass

    base_dir = Path(args.base_dir).resolve() if args.base_dir else Path(__file__).resolve().parent
    config_path = Path(args.config).resolve() if args.config else (base_dir / "config.json")

    try:
        config = load_config(config_path)
    except ConfigError as exc:
        print(f"[PC-Bridge] 설정 오류: {exc}")
        return 2
    if args.port is not None:
        if not 1 <= args.port <= 65535:
            print("[PC-Bridge] 포트 범위가 올바르지 않습니다.")
            return 2
        config["port"] = args.port

    if not validate_bind_host(config["bind_host"], allow_non_loopback=args.allow_non_loopback):
        print(f"[PC-Bridge] 보안 오류: bind_host={config['bind_host']!r} 는 loopback(루프백) 주소가 아닙니다.")
        print("            config.json 의 bind_host 를 127.0.0.1 로 되돌리세요.")
        print("            (정말 필요할 때만 --allow-non-loopback 로 강제 실행)")
        return 2

    core_probe = SecurityCore(base_dir, config, MockBackend(), config_path=config_path)
    if not core_probe.token_path.exists():
        print("[PC-Bridge] 인증 토큰이 없습니다. 먼저 auth_setup.py 를 실행하세요.")
        print("            (start.bat 을 쓰면 자동으로 안내합니다)")
        return 3

    if args.dry_run:
        backend = MockBackend()
    elif sys.platform == "win32":
        backend = WindowsBackend(config["work_dir"])
    else:
        print("[PC-Bridge] 이 운영체제에서는 Windows 백엔드를 쓸 수 없습니다.")
        print("            테스트는 --dry-run 으로 실행하세요.")
        return 2

    try:
        core_probe.state_dir.mkdir(parents=True, exist_ok=True)
        core_probe.logs_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            Path(config["work_dir"]).mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[PC-Bridge] 폴더 준비 실패: {exc}")
        return 4

    core = SecurityCore(base_dir, config, backend, config_path=config_path)
    try:
        httpd = create_server(config, core)
    except OSError as exc:
        print(f"[PC-Bridge] 서버 바인드 실패 ({config['bind_host']}:{config['port']}): {exc}")
        return 5

    core.audit_log.write("startup", bind_host=config["bind_host"], port=config["port"],
                         dry_run=bool(args.dry_run), paused=core.is_paused(),
                         sliding_token_ttl=bool(config.get("sliding_token_ttl", True)),
                         dpi_awareness=dpi_mode)
    _print_banner(config, args.dry_run)
    if core.is_paused():
        print(" ※ 현재 일시 중지 상태입니다 (state/paused.flag). resume.bat 으로 재개하세요.")

    start_watchdog(httpd, core, interval=1.0)

    if not args.dry_run:
        if not args.no_overlay:
            start_overlay_badge(core)

        def _on_kill_switch():
            try:
                core.emergency_stop("kill_switch")
            except Exception:
                pass

        listener = install_kill_switch(_on_kill_switch)
        if listener is None:
            print(" ※ 비상 정지 단축키를 등록하지 못했습니다 (pynput 미설치 또는 제한 환경).")
        else:
            print(" ※ 비상 정지 단축키 활성: Ctrl+Alt+Shift+X")

    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n[PC-Bridge] Ctrl+C — 서버를 종료합니다.")
    finally:
        try:
            httpd.server_close()
        except Exception:
            pass
        try:
            core.flush_token_state()
        except Exception:
            pass
        core.audit_log.write("shutdown", reason="exit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
