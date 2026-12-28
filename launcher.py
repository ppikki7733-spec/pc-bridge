#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC-Bridge v1.3.3 — GUI launcher (Python standard library only, tkinter).

A friendly, console-free control panel for the PC-Bridge local server:

  * big one-click buttons: Start / Pause / Resume / Stop all / Token / Copy info
  * live status badge driven by GET http://127.0.0.1:8787/health (every 2 s)
    plus server-process detection:  running / paused / stopped / error
  * live log area: server stdout/stderr (logs/launcher-server.log) and every
    launcher action, with a Clear button and auto-scroll
  * KO / EN language toggle and dark / light theme toggle
  * always-visible emergency-stop hint (Ctrl+Alt+Shift+X)
  * closing the window while the server is running asks:
        stop together / keep in background / cancel
  * token dialog: expiry time, remaining time, token id and a MASKED hash
    prefix (the raw token is never stored — state/token.json holds only the
    SHA-256 hash). "Reissue" runs auth_setup.py and shows the brand-new token
    exactly once, in a dedicated one-time dialog (never written to the log).
  * Copy connect info: one ready-to-paste message for Pickle (same wording
    as the dashboard's "Copy connect info" tile); the real token value is
    never included.

No third-party packages are needed (Python 3.11+ with tkinter is enough).

Run:   pythonw launcher.py      (or double-click start-ui.bat)
Test:  python3 -m py_compile launcher.py
"""
from __future__ import annotations

import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
from datetime import datetime
from pathlib import Path
from tkinter import font as tkfont

APP_NAME = "PC-Bridge"
APP_VERSION = "1.3.3"

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
STATE_DIR = BASE_DIR / "state"
TOKEN_PATH = STATE_DIR / "token.json"
PAUSED_FLAG = STATE_DIR / "paused.flag"
LOGS_DIR = BASE_DIR / "logs"
SERVER_LOG_PATH = LOGS_DIR / "launcher-server.log"

HEALTH_INTERVAL_S = 2.0       # GET /health every 2 seconds (brief requirement)
START_TIMEOUT_S = 8.0         # a freshly started server should answer by then
MAX_LOG_LINES = 500
EMERGENCY_HOTKEY = "Ctrl + Alt + Shift + X"

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
IS_WIN = sys.platform == "win32"

# /health is unauthenticated and local: never send it through a system proxy.
_HEALTH_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_SCALE = 1.0


def px(n: float) -> int:
    """Scale a 96-dpi design pixel value for high-DPI displays."""
    return int(round(n * _SCALE))


# ============================================================================
#  Text resources (KO / EN)
# ============================================================================
TEXTS = {
    "ko": {
        "app_title": "🖥️  PC-Bridge",
        "app_sub": "로컬 원격 제어 런처 · v{ver}",
        "lang_ko": "KO", "lang_en": "EN",
        "theme_to_light": "☀️ 라이트", "theme_to_dark": "🌙 다크",

        "st_running": "● 실행 중 (정상)",
        "st_paused": "● 일시정지",
        "st_stopped": "● 중지됨",
        "st_error": "● 오류",
        "st_starting": "● 시작 중…",

        "detail_running": "{addr} · PID {pid} · 마지막 확인 {time}",
        "detail_paused": "{addr} · PID {pid} · 제어 일시정지 중 · 마지막 확인 {time}",
        "detail_starting": "{addr} · 서버를 시작하는 중… · 마지막 확인 {time}",
        "detail_stopped": "{addr} · 서버가 꺼져 있습니다 · 마지막 확인 {time}",
        "detail_error": "{addr} · 문제가 발생했습니다 — 아래 로그를 확인하세요 · 마지막 확인 {time}",
        "pid_none": "PID —",

        "b_start": "▶ 시작",
        "b_pause": "⏸ 일시정지",
        "b_resume": "▶ 재개",
        "b_stop": "⏹ 완전 중지",
        "b_token": "🔑 토큰 확인 / 재발급",
        "b_copy": "📋 연결 안내 복사",

        "log_title": "실시간 로그",
        "btn_clear": "지우기",
        "safety": "⚠  비상 정지:  Ctrl + Alt + Shift + X",
        "safety_right": "{addr} · v{ver}",
        "prefix_launcher": "런처",
        "prefix_server": "서버",

        "log_welcome": "GUI 런처 v{ver} 시작 · 서버 {addr} · 2초마다 상태 확인",
        "log_install_req": "필수 패키지를 확인하는 중 — 빠진 패키지는 최초 1회 자동 설치합니다 (인터넷 필요)…",
        "log_install_done": "필수 패키지 설치 완료 — 서버를 시작합니다.",
        "log_install_fail": "필수 패키지 설치 실패 — 인터넷 연결을 확인한 뒤 다시 [▶ 시작]을 누르세요 (또는 start.bat 1회 실행).",
        "log_start_req": "서버 시작 요청 — server.py 실행 (콘솔 창 숨김)",
        "log_started": "서버 프로세스 시작됨 (PID {pid}) — 상태 확인 중…",
        "log_start_fail": "서버 시작 실패 — {reason}",
        "log_start_no_token": "인증 토큰(state/token.json)이 없습니다. [🔑 토큰 확인 / 재발급]에서 먼저 새 토큰을 만드세요.",
        "log_already_running": "이미 서버가 실행 중입니다.",
        "log_proc_exit_ok": "서버 프로세스가 종료되었습니다 (코드 {code}).",
        "log_proc_exit_err": "서버 프로세스가 비정상 종료되었습니다 (코드 {code}). 위 [서버] 로그를 확인하세요.",
        "log_state": "상태 → {state}",
        "log_paused": "일시정지 — state/paused.flag 생성 (토큰·인증은 유지)",
        "log_paused_already": "이미 일시정지 상태입니다.",
        "log_pause_no_server": "실행 중인 서버가 없어 일시정지할 수 없습니다.",
        "log_pause_fail": "일시정지 실패: {reason}",
        "log_resumed": "재개 — state/paused.flag 삭제 (원격 제어 다시 허용)",
        "log_not_paused": "일시정지 상태가 아닙니다.",
        "log_resume_fail": "재개 실패: {reason}",
        "log_stop_req": "완전 중지 요청 — 서버 프로세스(PID {pid}) 종료",
        "log_stop_ext": "런처 밖에서 시작된 서버(PID {pid})를 종료합니다.",
        "log_stop_none": "실행 중인 서버가 없습니다.",
        "log_stop_notfound": "실행 중인 서버 프로세스를 찾지 못했습니다. start.bat 창에서 Ctrl+C로 종료하세요.",
        "log_stop_done": "서버가 중지되었습니다. (토큰·인증은 그대로 — 인증까지 끊으려면 revoke.bat)",
        "log_token_issued": "새 인증 토큰을 발급했습니다 — 화면에 1회만 표시 (기존 토큰 즉시 무효화)",
        "log_token_fail": "토큰 발급 실패: {reason}",
        "log_copy_ok": "연결 안내를 클립보드에 복사했습니다 (토큰 값은 포함하지 않음).",
        "log_copy_fail": "클립보드 복사 실패: {reason}",
        "log_bg_keep": "창을 닫았습니다 — 서버는 백그라운드에서 계속 실행 중입니다.",
        "log_close_stop": "같이 종료 — 서버를 중지하고 창을 닫습니다.",

        "toast_copied": "✓ 연결 안내 복사됨",
        "toast_token_copied": "✓ 토큰 복사됨",
        "toast_paused": "✓ 일시정지됨",
        "toast_resumed": "✓ 재개됨",

        "dlg_token_title": "🔑 인증 토큰 확인 / 재발급",
        "dlg_token_sub": "state/token.json · SHA-256 해시만 저장 (원문은 저장되지 않음)",
        "tk_status": "상태",
        "tk_expires": "만료 시각",
        "tk_remain": "남은 시간",
        "tk_created": "발급 시각",
        "tk_id": "토큰 ID",
        "tk_hash": "토큰 해시 (앞 8자만 표시)",
        "tk_sliding": "슬라이딩 만료",
        "v_valid": "✅ 유효",
        "v_expired": "⛔ 만료됨",
        "v_none": "— 토큰 없음 —",
        "v_remain": "{d}일 {h}시간 {m}분 남음",
        "v_remain_short": "1분 미만 남음",
        "v_remain_expired": "만료됨",
        "v_sliding_on": "켜짐 — 사용할 때마다 자동 연장",
        "v_sliding_off": "꺼짐 — 고정 만료",
        "v_hash_fmt": "{head}…  ••••••••••••••••••••••••",
        "dlg_token_note": "원문 토큰은 해시로만 저장되어 여기서 다시 볼 수 없습니다. 원문을 잃어버렸다면 [🔄 새 토큰 재발급]으로 새로 받으세요. 재발급하면 기존 토큰은 즉시 무효가 되고, 실행 중인 서버에도 바로 적용됩니다.",
        "dlg_token_reissue": "🔄 새 토큰 재발급",
        "dlg_close": "닫기",

        "dlg_confirm_title": "새 토큰 재발급",
        "dlg_confirm_msg": "기존 토큰은 즉시 무효화됩니다.\n지금 새 토큰을 발급할까요?",
        "dlg_confirm_yes": "재발급",
        "dlg_confirm_no": "취소",

        "dlg_new_title": "새 인증 토큰 — 지금 한 번만 표시",
        "dlg_new_msg": "아래 토큰을 지금 복사해 안전한 곳에 보관하세요.\n이 창을 닫으면 다시 표시되지 않습니다. (기존 토큰은 방금 무효화되었습니다.)",
        "dlg_new_copy": "📋 토큰 복사",
        "dlg_new_close": "✅ 복사했습니다 — 창 닫기",

        "dlg_close_title": "창 닫기",
        "dlg_close_msg": "PC-Bridge 서버가 아직 실행 중입니다.\n서버도 같이 종료할까요?",
        "dlg_close_stop": "⏹ 같이 종료",
        "dlg_close_keep": "💾 백그라운드 유지",
        "dlg_close_cancel": "취소",
        "dlg_close_note": "‘백그라운드 유지’를 고르면 서버는 계속 동작합니다. 나중에 끄려면 start-ui.bat을 다시 열어 [⏹ 완전 중지]를 누르세요.",
    },
    "en": {
        "app_title": "🖥️  PC-Bridge",
        "app_sub": "Local remote-control launcher · v{ver}",
        "lang_ko": "KO", "lang_en": "EN",
        "theme_to_light": "☀️ Light", "theme_to_dark": "🌙 Dark",

        "st_running": "● Running (OK)",
        "st_paused": "● Paused",
        "st_stopped": "● Stopped",
        "st_error": "● Error",
        "st_starting": "● Starting…",

        "detail_running": "{addr} · PID {pid} · last check {time}",
        "detail_paused": "{addr} · PID {pid} · control paused · last check {time}",
        "detail_starting": "{addr} · starting the server… · last check {time}",
        "detail_stopped": "{addr} · server is not running · last check {time}",
        "detail_error": "{addr} · something went wrong — check the log below · last check {time}",
        "pid_none": "PID —",

        "b_start": "▶ Start",
        "b_pause": "⏸ Pause",
        "b_resume": "▶ Resume",
        "b_stop": "⏹ Stop All",
        "b_token": "🔑 Token / Reissue",
        "b_copy": "📋 Copy Connect Info",

        "log_title": "Live log",
        "btn_clear": "Clear",
        "safety": "⚠  Emergency stop:  Ctrl + Alt + Shift + X",
        "safety_right": "{addr} · v{ver}",
        "prefix_launcher": "Launcher",
        "prefix_server": "Server",

        "log_welcome": "GUI launcher v{ver} ready · server {addr} · status checked every 2 s",
        "log_install_req": "Checking required packages — missing ones are installed once automatically (needs internet)…",
        "log_install_done": "Required packages installed — starting the server.",
        "log_install_fail": "Package installation failed — check your internet connection and press [▶ Start] again (or run start.bat once).",
        "log_start_req": "Start requested — running server.py (console hidden)",
        "log_started": "Server process started (PID {pid}) — checking status…",
        "log_start_fail": "Failed to start server — {reason}",
        "log_start_no_token": "No auth token (state/token.json). Create one first via [🔑 Token / Reissue].",
        "log_already_running": "The server is already running.",
        "log_proc_exit_ok": "Server process exited (code {code}).",
        "log_proc_exit_err": "Server process exited unexpectedly (code {code}). Check the [Server] log above.",
        "log_state": "State → {state}",
        "log_paused": "Paused — created state/paused.flag (token kept)",
        "log_paused_already": "Already paused.",
        "log_pause_no_server": "No running server to pause.",
        "log_pause_fail": "Pause failed: {reason}",
        "log_resumed": "Resumed — removed state/paused.flag (remote control allowed again)",
        "log_not_paused": "Not paused.",
        "log_resume_fail": "Resume failed: {reason}",
        "log_stop_req": "Stop requested — terminating server process (PID {pid})",
        "log_stop_ext": "Stopping a server started outside the launcher (PID {pid}).",
        "log_stop_none": "No server is running.",
        "log_stop_notfound": "Could not find the server process. Press Ctrl+C in the start.bat window to stop it.",
        "log_stop_done": "Server stopped. (Token kept — run revoke.bat to revoke auth.)",
        "log_token_issued": "New auth token issued — shown once (previous token revoked immediately)",
        "log_token_fail": "Token reissue failed: {reason}",
        "log_copy_ok": "Connect info copied to the clipboard (no token value included).",
        "log_copy_fail": "Clipboard copy failed: {reason}",
        "log_bg_keep": "Window closed — the server keeps running in the background.",
        "log_close_stop": "Stop together — stopping the server and closing.",

        "toast_copied": "✓ Connect info copied",
        "toast_token_copied": "✓ Token copied",
        "toast_paused": "✓ Paused",
        "toast_resumed": "✓ Resumed",

        "dlg_token_title": "🔑 Auth Token — Check / Reissue",
        "dlg_token_sub": "state/token.json · SHA-256 hash only (the raw token is never stored)",
        "tk_status": "Status",
        "tk_expires": "Expires",
        "tk_remain": "Time left",
        "tk_created": "Issued",
        "tk_id": "Token ID",
        "tk_hash": "Token hash (first 8 chars only)",
        "tk_sliding": "Sliding expiry",
        "v_valid": "✅ Valid",
        "v_expired": "⛔ Expired",
        "v_none": "— no token —",
        "v_remain": "{d}d {h}h {m}m left",
        "v_remain_short": "under 1 min left",
        "v_remain_expired": "Expired",
        "v_sliding_on": "On — extended on every use",
        "v_sliding_off": "Off — fixed expiry",
        "v_hash_fmt": "{head}…  ••••••••••••••••••••••••",
        "dlg_token_note": "The raw token is only kept as a hash, so it cannot be shown here. If you lost it, use [🔄 Reissue Token] to get a new one. Reissuing revokes the old token immediately and is applied to the running server at once.",
        "dlg_token_reissue": "🔄 Reissue Token",
        "dlg_close": "Close",

        "dlg_confirm_title": "Reissue token",
        "dlg_confirm_msg": "The existing token will be revoked immediately.\nIssue a new token now?",
        "dlg_confirm_yes": "Reissue",
        "dlg_confirm_no": "Cancel",

        "dlg_new_title": "New auth token — shown only once",
        "dlg_new_msg": "Copy the token below now and store it somewhere safe.\nIt will not be shown again after you close this window. (The previous token was just revoked.)",
        "dlg_new_copy": "📋 Copy token",
        "dlg_new_close": "✅ Copied — close window",

        "dlg_close_title": "Close the launcher",
        "dlg_close_msg": "The PC-Bridge server is still running.\nStop the server as well?",
        "dlg_close_stop": "⏹ Stop & Exit",
        "dlg_close_keep": "💾 Keep in Background",
        "dlg_close_cancel": "Cancel",
        "dlg_close_note": "‘Keep in Background’ leaves the server running. To stop it later, open start-ui.bat again and press [⏹ Stop All].",
    },
}

# ============================================================================
#  Palettes (dark / light)
# ============================================================================
PALETTES = {
    "dark": {
        "bg": "#0b1220",
        "panel": "#111a2e",
        "card": "#16213a",
        "border": "#26365c",
        "text": "#e8eefc",
        "muted": "#8ea2c6",
        "faint": "#5f7396",
        "log_bg": "#070c17",
        "log_border": "#22304f",
        "log_info": "#bfdbfe",
        "log_server": "#94a7c8",
        "log_ok": "#86efac",
        "log_warn": "#fcd34d",
        "log_err": "#fca5a5",
        "log_scroll_trough": "#070c17",
        "log_scroll_bg": "#2b3d61",
        "btn_slate": "#2b3a57",
        "btn_slate_hover": "#3b4e74",
        "btn_slate_press": "#223049",
        "btn_slate_fg": "#e8eefc",
        "disabled_bg": "#1a2438",
        "disabled_fg": "#566a8c",
        "toggle_off_bg": "#1a2438",
        "toggle_off_hover": "#243250",
        "toggle_off_press": "#141d30",
        "toggle_off_fg": "#a3b5d3",
        "safety_bg": "#2a1418",
        "safety_fg": "#fda4af",
        "safety_muted": "#c98a94",
        "dialog_border": "#33456e",
    },
    "light": {
        "bg": "#eef2f8",
        "panel": "#ffffff",
        "card": "#f4f7fc",
        "border": "#c9d5e6",
        "text": "#0f172a",
        "muted": "#51627d",
        "faint": "#7b8aa3",
        "log_bg": "#0f172a",
        "log_border": "#c9d5e6",
        "log_info": "#bfdbfe",
        "log_server": "#94a7c8",
        "log_ok": "#86efac",
        "log_warn": "#fcd34d",
        "log_err": "#fca5a5",
        "log_scroll_trough": "#0f172a",
        "log_scroll_bg": "#33456e",
        "btn_slate": "#dbe4f0",
        "btn_slate_hover": "#c9d6e8",
        "btn_slate_press": "#b7c7dd",
        "btn_slate_fg": "#0f172a",
        "disabled_bg": "#e2e8f1",
        "disabled_fg": "#94a3b8",
        "toggle_off_bg": "#e2e8f1",
        "toggle_off_hover": "#d2dcea",
        "toggle_off_press": "#c3d0e2",
        "toggle_off_fg": "#3b4c68",
        "safety_bg": "#fdecec",
        "safety_fg": "#b91c1c",
        "safety_muted": "#9f5a5a",
        "dialog_border": "#c9d5e6",
    },
}

# Semantic button colours (same in both themes; white label text)
BUTTON_COLORS = {
    "start": ("#16a34a", "#22c55e", "#15803d"),
    "pause": ("#d97706", "#f59e0b", "#b45309"),
    "resume": ("#2563eb", "#3b82f6", "#1d4ed8"),
    "stop": ("#dc2626", "#ef4444", "#b91c1c"),
    "token": ("#7c3aed", "#8b5cf6", "#6d28d9"),
    "copy": ("#0d9488", "#14b8a6", "#0f766e"),
}

BADGE_COLORS = {
    "running": "#16a34a",
    "paused": "#d97706",
    "stopped": "#64748b",
    "error": "#dc2626",
    "starting": "#2563eb",
}


# ============================================================================
#  Helpers
# ============================================================================
def load_config() -> dict:
    """Read the few config values the launcher needs (tolerates bad/missing)."""
    cfg = {
        "bind_host": "127.0.0.1",
        "port": 8787,
        "token_ttl_minutes": 10080,
        "sliding_token_ttl": True,
        "idle_timeout_minutes": 180,
    }
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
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
    cfg["bind_host"] = host
    cfg["port"] = port
    return cfg


def check_health(host: str, port: int, timeout: float = 0.8):
    """GET /health (no auth). Returns (reachable, paused)."""
    url = f"http://{host}:{port}/health"
    try:
        with _HEALTH_OPENER.open(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        if isinstance(payload, dict) and payload.get("ok") is True:
            return True, bool(payload.get("paused"))
    except Exception:
        pass
    return False, False


def find_server_pids(host: str, port: int):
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

    # POSIX: scan /proc for a server.py whose working directory is this folder.
    try:
        me = os.getpid()
        base = os.path.realpath(str(BASE_DIR))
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
                if cwd == base:
                    pids.append(pid)
            except OSError:
                continue
    except OSError:
        pass
    return pids


def round_rect(canvas: tk.Canvas, x1, y1, x2, y2, r, **kw):
    """Draw a rounded rectangle on a Canvas (smooth polygon)."""
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = [
        x1 + r, y1, x1 + r, y1, x2 - r, y1, x2 - r, y1,
        x2, y1, x2, y1 + r, x2, y1 + r, x2, y2 - r, x2, y2 - r,
        x2, y2, x2 - r, y2, x2 - r, y2, x1 + r, y2, x1 + r, y2,
        x1, y2, x1, y2 - r, x1, y2 - r, x1, y1 + r, x1, y1 + r, x1, y1,
    ]
    return canvas.create_polygon(pts, smooth=True, **kw)


def fmt_local_time(ts) -> str:
    """Format an epoch timestamp in local time, e.g. 2026-12-30 (수) 09:40."""
    try:
        dt = datetime.fromtimestamp(float(ts))
    except Exception:
        return "—"
    wd_ko = "월화수목금토일"[dt.weekday()]
    return f"{dt:%Y-%m-%d} ({wd_ko}) {dt:%H:%M}"


def enable_dpi_awareness() -> None:
    """Windows: make the launcher crisp on 4K / 200% displays (best effort)."""
    if not IS_WIN:
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
            return
        except Exception:
            pass
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    except Exception:
        pass


# ============================================================================
#  Widgets
# ============================================================================
class RoundButton(tk.Canvas):
    """Canvas-drawn rounded button: hover / press / disabled / keyboard focus."""

    def __init__(self, parent, text="", command=None, *,
                 width=220, height=56, radius=14, font=None,
                 base="#2563eb", hover="#3b82f6", press="#1d4ed8", fg="#ffffff",
                 disabled_bg="#1a2438", disabled_fg="#566a8c", outline="",
                 bg="#0b1220"):
        super().__init__(parent, width=width, height=height, bg=bg,
                         highlightthickness=0, bd=0, takefocus=1,
                         cursor="hand2")
        self._text = text
        self._command = command
        self._req_w = width
        self._req_h = height
        self._radius = radius
        self._font = font
        self._base = base
        self._hover_bg = hover
        self._press_bg = press
        self._fg = fg
        self._disabled_bg = disabled_bg
        self._disabled_fg = disabled_fg
        self._outline = outline
        self._bg = bg
        self._enabled = True
        self._hovering = False
        self._pressing = False
        self._focused = False
        self.bind("<Configure>", lambda e: self._draw())
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<Return>", self._on_key)
        self.bind("<space>", self._on_key)
        self.bind("<FocusIn>", self._on_focus_in)
        self.bind("<FocusOut>", self._on_focus_out)
        self._draw()

    # -- public ------------------------------------------------------------
    def set_text(self, text: str) -> None:
        if text != self._text:
            self._text = text
            self._draw()

    def set_enabled(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled != self._enabled:
            self._enabled = enabled
            self.configure(cursor="hand2" if enabled else "")
            if not enabled:
                self._hovering = False
                self._pressing = False
            self._draw()

    def is_enabled(self) -> bool:
        return self._enabled

    def set_colors(self, *, base, hover, press, fg, disabled_bg, disabled_fg,
                   bg=None, outline=None) -> None:
        self._base, self._hover_bg, self._press_bg = base, hover, press
        self._fg = fg
        self._disabled_bg, self._disabled_fg = disabled_bg, disabled_fg
        if bg is not None:
            self._bg = bg
            self.configure(bg=bg)
        if outline is not None:
            self._outline = outline
        self._draw()

    # -- events ------------------------------------------------------------
    def _on_enter(self, _e=None):
        self._hovering = True
        self._draw()

    def _on_leave(self, _e=None):
        self._hovering = False
        self._pressing = False
        self._draw()

    def _on_press(self, _e=None):
        self.focus_set()
        if not self._enabled:
            return
        self._pressing = True
        self._draw()

    def _on_release(self, e=None):
        if not self._pressing:
            return
        self._pressing = False
        self._draw()
        inside = True
        if e is not None:
            w = self.winfo_width() or self._req_w
            h = self.winfo_height() or self._req_h
            inside = 0 <= e.x <= w and 0 <= e.y <= h
        if self._enabled and inside and self._command is not None:
            self._command()

    def _on_key(self, _e=None):
        if self._enabled and self._command is not None:
            self._command()
        return "break"

    def _on_focus_in(self, _e=None):
        self._focused = True
        self._draw()

    def _on_focus_out(self, _e=None):
        self._focused = False
        self._draw()

    # -- drawing -----------------------------------------------------------
    def _draw(self):
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        self.delete("all")
        w = self.winfo_width()
        h = self.winfo_height()
        if w <= 1:
            w = self._req_w
        if h <= 1:
            h = self._req_h
        r = min(self._radius, h / 2 - 1, w / 2 - 1)
        if not self._enabled:
            fill, fg, outline = self._disabled_bg, self._disabled_fg, ""
        elif self._pressing:
            fill, fg, outline = self._press_bg, self._fg, self._outline
        elif self._hovering:
            fill, fg, outline = self._hover_bg, self._fg, self._outline
        else:
            fill, fg, outline = self._base, self._fg, self._outline
        round_rect(self, 1, 1, w - 1, h - 1, r, fill=fill, outline=outline or fill,
                   width=2 if outline else 1)
        self.create_text(w / 2, h / 2, text=self._text, fill=fg, font=self._font)
        if self._focused:
            round_rect(self, 4, 4, w - 4, h - 4, max(2, r - 3), fill="",
                       outline=self._fg, width=2)


class StatusBadge(tk.Canvas):
    """Rounded pill that shows the current server state with a coloured dot."""

    def __init__(self, parent, *, height=46, radius=23, padx=22, font=None, bg="#111a2e"):
        super().__init__(parent, width=220, height=height, bg=bg,
                         highlightthickness=0, bd=0)
        self._pill_h = height
        self._r = radius
        self._padx = padx
        self._font = font
        self._bg = bg
        self._text = ""
        self._color = "#64748b"

    def set(self, text: str, color: str, bg: str | None = None) -> None:
        changed = False
        if bg is not None and bg != self._bg:
            self._bg = bg
            self.configure(bg=bg)
            changed = True
        if text == self._text and color == self._color and not changed:
            return
        self._text = text
        self._color = color
        f = tkfont.Font(root=self, font=self._font)
        w = f.measure(text) + 2 * self._padx
        self.configure(width=w)
        self.delete("all")
        round_rect(self, 1, 1, w - 1, self._pill_h - 1, self._r, fill=color, outline=color)
        self.create_text(w / 2, self._pill_h / 2, text=text, fill="#ffffff", font=self._font)


# ============================================================================
#  Main application
# ============================================================================
class LauncherApp:
    def __init__(self, root: tk.Tk | None = None, lang: str = "ko", theme: str = "dark"):
        global _SCALE
        self.root = root or tk.Tk()
        try:
            _SCALE = max(1.0, float(self.root.winfo_fpixels("1i")) / 96.0)
        except Exception:
            _SCALE = 1.0

        self.lang = lang if lang in TEXTS else "ko"
        self.theme = theme if theme in PALETTES else "dark"
        self.config = load_config()

        # runtime state
        self.state = "stopped"          # stopped | starting | running | paused | error
        self.proc: subprocess.Popen | None = None
        self._started_at = 0.0
        self._expect_exit = False
        self._stopping = False
        self._installing = False
        self._error_flag = False
        self._health_ok = False
        self._health_paused = False
        self._ext_pid: int | None = None
        self._last_check_str = ""
        self._status_ready = False
        self._next_health_at = 0.0
        self._last_scan_at = 0.0
        self._stop_evt = threading.Event()
        self.q: "queue.Queue" = queue.Queue()

        # server log tailing
        self._log_pos = 0
        self._log_buf = ""
        try:
            if SERVER_LOG_PATH.exists():
                self._log_pos = SERVER_LOG_PATH.stat().st_size
        except OSError:
            self._log_pos = 0

        self._toast_after = None
        self._token_dlg = None

        self._pick_fonts()
        self._build_ui()
        self._apply_lang(initial=True)
        self._apply_theme()

        self.log(self.t("log_welcome", ver=APP_VERSION,
                        addr=f"{self.config['bind_host']}:{self.config['port']}"),
                 "info")

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._health_thread = threading.Thread(
            target=self._health_loop, daemon=True, name="pcbridge-health")
        self._health_thread.start()
        self.root.after(120, self._pump)

    # ------------------------------------------------------------------ text
    def t(self, key: str, **kw) -> str:
        s = TEXTS[self.lang].get(key)
        if s is None:
            s = TEXTS["ko"].get(key, key)
        if kw:
            try:
                s = s.format(**kw)
            except Exception:
                pass
        return s

    def pal(self) -> dict:
        return PALETTES[self.theme]

    # ------------------------------------------------------------------ fonts
    def _pick_fonts(self):
        try:
            fams = set(tkfont.families(self.root))
        except Exception:
            fams = set()
        if IS_WIN:
            ui_cands = ["Malgun Gothic", "Segoe UI", "Noto Sans CJK KR", "Arial"]
            # D2Coding and Malgun Gothic cover Hangul; Consolas lacks it.
            mono_cands = ["D2Coding", "Malgun Gothic", "Consolas", "Courier New"]
        else:
            ui_cands = ["Noto Sans CJK KR", "NanumGothic", "Noto Sans", "DejaVu Sans"]
            mono_cands = ["Noto Sans Mono CJK KR", "DejaVu Sans Mono", "Liberation Mono",
                          "Courier New"]
        self.fam = next((c for c in ui_cands if c in fams), "TkDefaultFont")
        self.mono = next((c for c in mono_cands if c in fams), "TkFixedFont")

    # ------------------------------------------------------------------ build
    def _build_ui(self):
        pal = self.pal()
        root = self.root
        root.title(f"{APP_NAME} v{APP_VERSION}")
        root.configure(bg=pal["bg"])
        root.minsize(px(900), px(680))

        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        w, h = px(1020), px(800)
        x = (sw - w) // 2 if sw > w else 0
        y = max(0, (sh - h) // 2 - px(10)) if sh > h else 0
        root.geometry(f"{w}x{h}+{x}+{y}")

        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(5, weight=1)

        # ---- row 0: header ------------------------------------------------
        self.header = tk.Frame(root, bg=pal["bg"])
        self.header.grid(row=0, column=0, sticky="ew", padx=px(28), pady=(px(18), px(4)))
        self.header.grid_columnconfigure(0, weight=1)

        left = tk.Frame(self.header, bg=pal["bg"])
        left.grid(row=0, column=0, sticky="w")
        self.title_lbl = tk.Label(left, text=self.t("app_title"),
                                  font=(self.fam, 25, "bold"), bg=pal["bg"], fg=pal["text"])
        self.title_lbl.pack(anchor="w")
        self.sub_lbl = tk.Label(left, text="", font=(self.fam, 11),
                                bg=pal["bg"], fg=pal["muted"])
        self.sub_lbl.pack(anchor="w", pady=(px(1), 0))

        self.top_right = tk.Frame(self.header, bg=pal["bg"])
        self.top_right.grid(row=0, column=1, sticky="e")

        small_font = (self.fam, 11, "bold")
        self.lang_ko = RoundButton(self.top_right, text=self.t("lang_ko"),
                                   command=lambda: self.set_lang("ko"),
                                   width=px(56), height=px(36), radius=px(10),
                                   font=small_font, bg=pal["bg"])
        self.lang_ko.pack(side="left", padx=(0, px(6)))
        self.lang_en = RoundButton(self.top_right, text=self.t("lang_en"),
                                   command=lambda: self.set_lang("en"),
                                   width=px(56), height=px(36), radius=px(10),
                                   font=small_font, bg=pal["bg"])
        self.lang_en.pack(side="left", padx=(0, px(14)))
        self.theme_btn = RoundButton(self.top_right, text="",
                                     command=self.toggle_theme,
                                     width=px(124), height=px(36), radius=px(10),
                                     font=(self.fam, 10, "bold"), bg=pal["bg"])
        self.theme_btn.pack(side="left")

        # ---- row 1: status badge + detail ----------------------------------
        self.badge_row = tk.Frame(root, bg=pal["bg"])
        self.badge_row.grid(row=1, column=0, sticky="ew", padx=px(28), pady=(px(10), px(6)))
        self.badge = StatusBadge(self.badge_row, height=px(46), radius=px(23),
                                 padx=px(22), font=(self.fam, 15, "bold"), bg=pal["bg"])
        self.badge.pack(side="left")
        self.detail_lbl = tk.Label(self.badge_row, text="", font=(self.fam, 11),
                                   bg=pal["bg"], fg=pal["muted"], anchor="w")
        self.detail_lbl.pack(side="left", padx=(px(16), 0))

        # ---- row 2: separator ---------------------------------------------
        self.sep1 = tk.Frame(root, height=1, bg=pal["border"])
        self.sep1.grid(row=2, column=0, sticky="ew", padx=px(28))

        # ---- row 3: the big button grid ------------------------------------
        self.btn_grid = tk.Frame(root, bg=pal["bg"])
        self.btn_grid.grid(row=3, column=0, sticky="ew", padx=px(28), pady=(px(16), px(6)))
        for c in range(3):
            self.btn_grid.grid_columnconfigure(c, weight=1, uniform="b")
        for r in range(2):
            self.btn_grid.grid_rowconfigure(r, weight=1)

        btn_font = (self.fam, 16, "bold")
        bh, br = px(80), px(18)
        gap = px(14)
        self.btn_start = RoundButton(self.btn_grid, text=self.t("b_start"),
                                     command=self.start_server, height=bh, radius=br,
                                     font=btn_font, bg=pal["bg"])
        self.btn_pause = RoundButton(self.btn_grid, text=self.t("b_pause"),
                                     command=self.pause_server, height=bh, radius=br,
                                     font=btn_font, bg=pal["bg"])
        self.btn_resume = RoundButton(self.btn_grid, text=self.t("b_resume"),
                                      command=self.resume_server, height=bh, radius=br,
                                      font=btn_font, bg=pal["bg"])
        self.btn_stop = RoundButton(self.btn_grid, text=self.t("b_stop"),
                                    command=self.stop_server, height=bh, radius=br,
                                    font=btn_font, bg=pal["bg"])
        self.btn_token = RoundButton(self.btn_grid, text=self.t("b_token"),
                                     command=self.open_token_dialog, height=bh, radius=br,
                                     font=btn_font, bg=pal["bg"])
        self.btn_copy = RoundButton(self.btn_grid, text=self.t("b_copy"),
                                    command=self.copy_connect_info, height=bh, radius=br,
                                    font=btn_font, bg=pal["bg"])
        grid = [
            (self.btn_start, 0, 0, (0, gap, gap, gap)),
            (self.btn_pause, 0, 1, (gap, gap, gap, gap)),
            (self.btn_resume, 0, 2, (gap, 0, gap, gap)),
            (self.btn_stop, 1, 0, (0, gap, 0, 0)),
            (self.btn_token, 1, 1, (gap, gap, 0, 0)),
            (self.btn_copy, 1, 2, (gap, 0, 0, 0)),
        ]
        for b, r, c, pad in grid:
            b.grid(row=r, column=c, sticky="nsew", padx=(pad[0], pad[1]), pady=(pad[2], pad[3]))

        # ---- row 4: log header ---------------------------------------------
        self.log_head = tk.Frame(root, bg=pal["bg"])
        self.log_head.grid(row=4, column=0, sticky="ew", padx=px(28), pady=(px(14), px(6)))
        self.log_head.grid_columnconfigure(0, weight=1)
        self.log_title = tk.Label(self.log_head, text=self.t("log_title"),
                                  font=(self.fam, 13, "bold"), bg=pal["bg"], fg=pal["text"])
        self.log_title.grid(row=0, column=0, sticky="w")
        self.btn_clear = RoundButton(self.log_head, text=self.t("btn_clear"),
                                     command=self.clear_log,
                                     width=px(84), height=px(32), radius=px(10),
                                     font=(self.fam, 10, "bold"), bg=pal["bg"])
        self.btn_clear.grid(row=0, column=1, sticky="e")

        # ---- row 5: log text box -------------------------------------------
        self.log_frame = tk.Frame(root, bg=pal["log_bg"], highlightthickness=1,
                                  highlightbackground=pal["log_border"])
        self.log_frame.grid(row=5, column=0, sticky="nsew", padx=px(28), pady=(0, px(2)))
        self.log_frame.grid_rowconfigure(0, weight=1)
        self.log_frame.grid_columnconfigure(0, weight=1)
        self.log_text = tk.Text(self.log_frame, wrap="word", state="disabled", height=8,
                                bg=pal["log_bg"], fg=pal["log_info"], relief="flat", bd=0,
                                padx=px(14), pady=px(10), insertbackground=pal["text"],
                                font=(self.mono, 11), spacing1=1, spacing3=2,
                                highlightthickness=0, selectbackground="#2f4a7a")
        self.log_text.grid(row=0, column=0, sticky="nsew")
        self.log_scroll = tk.Scrollbar(self.log_frame, orient="vertical",
                                       command=self.log_text.yview,
                                       troughcolor=pal["log_scroll_trough"],
                                       bg=pal["log_scroll_bg"],
                                       activebackground=pal["log_scroll_bg"],
                                       highlightthickness=0, bd=0, width=px(12))
        self.log_scroll.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=self.log_scroll.set)

        # ---- row 6: safety bar (always visible) -----------------------------
        self.safety = tk.Frame(root, bg=pal["safety_bg"])
        self.safety.grid(row=6, column=0, sticky="ew")
        self.safety.grid_columnconfigure(0, weight=1)
        self.safety_lbl = tk.Label(self.safety, text=self.t("safety"),
                                   font=(self.fam, 12, "bold"), bg=pal["safety_bg"],
                                   fg=pal["safety_fg"], anchor="w")
        self.safety_lbl.grid(row=0, column=0, sticky="w", padx=px(28), pady=px(12))
        self.safety_right = tk.Label(self.safety, text="", font=(self.fam, 11),
                                     bg=pal["safety_bg"], fg=pal["safety_muted"], anchor="e")
        self.safety_right.grid(row=0, column=1, sticky="e", padx=px(28), pady=px(12))

    # ------------------------------------------------------------------ i18n
    def set_lang(self, lang: str):
        if lang == self.lang or lang not in TEXTS:
            return
        self.lang = lang
        self._apply_lang()

    def _apply_lang(self, initial: bool = False):
        pal = self.pal()
        self.sub_lbl.configure(text=self.t("app_sub", ver=APP_VERSION))
        self.btn_start.set_text(self.t("b_start"))
        self.btn_pause.set_text(self.t("b_pause"))
        self.btn_resume.set_text(self.t("b_resume"))
        self.btn_stop.set_text(self.t("b_stop"))
        self.btn_token.set_text(self.t("b_token"))
        self.btn_copy.set_text(self.t("b_copy"))
        self.log_title.configure(text=self.t("log_title"))
        self.btn_clear.set_text(self.t("btn_clear"))
        self.safety_lbl.configure(text=self.t("safety"))
        self._style_lang_buttons()
        self.theme_btn.set_text(self.t("theme_to_light") if self.theme == "dark"
                                else self.t("theme_to_dark"))
        if self._toast_after is None:
            self.safety_right.configure(
                text=self.t("safety_right", addr=f"{self.config['bind_host']}:{self.config['port']}",
                            ver=APP_VERSION),
                fg=pal["safety_muted"])
        self._force_status = True

    def _style_lang_buttons(self):
        pal = self.pal()
        active = ("#2563eb", "#3b82f6", "#1d4ed8", "#ffffff")
        off = (pal["toggle_off_bg"], pal["toggle_off_hover"], pal["toggle_off_press"],
               pal["toggle_off_fg"])
        for btn, code in ((self.lang_ko, "ko"), (self.lang_en, "en")):
            c = active if self.lang == code else off
            btn.set_colors(base=c[0], hover=c[1], press=c[2], fg=c[3],
                           disabled_bg=c[0], disabled_fg=c[3], bg=pal["bg"])

    # ------------------------------------------------------------------ theme
    def toggle_theme(self):
        self.theme = "light" if self.theme == "dark" else "dark"
        self._apply_theme()

    def _apply_theme(self):
        pal = self.pal()
        bg = pal["bg"]
        self.root.configure(bg=bg)
        for w in (self.header, self.header.grid_slaves(row=0, column=0)[0], self.top_right,
                  self.badge_row, self.btn_grid, self.log_head):
            w.configure(bg=bg)
        self.title_lbl.configure(bg=bg, fg=pal["text"])
        self.sub_lbl.configure(bg=bg, fg=pal["muted"])
        self.detail_lbl.configure(bg=bg, fg=pal["muted"])
        for b in (self.lang_ko, self.lang_en):
            b.set_colors(base=pal["toggle_off_bg"], hover=pal["toggle_off_hover"],
                         press=pal["toggle_off_press"], fg=pal["toggle_off_fg"],
                         disabled_bg=pal["toggle_off_bg"], disabled_fg=pal["toggle_off_fg"],
                         bg=bg)
        self.theme_btn.set_colors(base=pal["btn_slate"], hover=pal["btn_slate_hover"],
                                  press=pal["btn_slate_press"], fg=pal["btn_slate_fg"],
                                  disabled_bg=pal["disabled_bg"], disabled_fg=pal["disabled_fg"],
                                  bg=bg)
        self.sep1.configure(bg=pal["border"])
        self.badge.set(self.badge._text, self.badge._color, bg=bg)

        for key, btn in (("start", self.btn_start), ("pause", self.btn_pause),
                         ("resume", self.btn_resume), ("stop", self.btn_stop),
                         ("token", self.btn_token), ("copy", self.btn_copy)):
            base, hover, press = BUTTON_COLORS[key]
            btn.set_colors(base=base, hover=hover, press=press, fg="#ffffff",
                           disabled_bg=pal["disabled_bg"], disabled_fg=pal["disabled_fg"],
                           bg=bg)

        self.log_title.configure(bg=bg, fg=pal["text"])
        self.btn_clear.set_colors(base=pal["btn_slate"], hover=pal["btn_slate_hover"],
                                  press=pal["btn_slate_press"], fg=pal["btn_slate_fg"],
                                  disabled_bg=pal["disabled_bg"], disabled_fg=pal["disabled_fg"],
                                  bg=bg)
        self.log_frame.configure(bg=pal["log_bg"], highlightbackground=pal["log_border"])
        self.log_text.configure(bg=pal["log_bg"], fg=pal["log_info"],
                                insertbackground=pal["text"])
        self.log_scroll.configure(troughcolor=pal["log_scroll_trough"],
                                  bg=pal["log_scroll_bg"],
                                  activebackground=pal["log_scroll_bg"])
        self._style_log_tags()
        self.safety.configure(bg=pal["safety_bg"])
        self.safety_lbl.configure(bg=pal["safety_bg"], fg=pal["safety_fg"])
        self.safety_right.configure(bg=pal["safety_bg"], fg=pal["safety_muted"])
        self.theme_btn.set_text(self.t("theme_to_light") if self.theme == "dark"
                                else self.t("theme_to_dark"))
        self._style_lang_buttons()
        self._force_status = True

    def _style_log_tags(self):
        pal = self.pal()
        for tag, key in (("info", "log_info"), ("server", "log_server"),
                         ("ok", "log_ok"), ("warn", "log_warn"), ("err", "log_err")):
            try:
                self.log_text.tag_configure(tag, foreground=pal[key])
            except Exception:
                pass

    # ------------------------------------------------------------------ log
    def log(self, msg: str, kind: str = "info"):
        if kind not in ("info", "server", "ok", "warn", "err"):
            kind = "info"
        ts = time.strftime("%H:%M:%S")
        prefix = self.t("prefix_server") if kind == "server" else self.t("prefix_launcher")
        line = f"{ts}  [{prefix}]  {msg}\n"
        try:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", line, (kind,))
            total = int(self.log_text.index("end-1c").split(".")[0])
            if total > MAX_LOG_LINES:
                self.log_text.delete("1.0", f"{total - MAX_LOG_LINES + 1}.0")
            self.log_text.configure(state="disabled")
            self.log_text.see("end")
        except tk.TclError:
            pass

    def clear_log(self):
        try:
            self.log_text.configure(state="normal")
            self.log_text.delete("1.0", "end")
            self.log_text.configure(state="disabled")
        except tk.TclError:
            pass

    # ------------------------------------------------------------------ toast
    def _toast(self, msg: str, color: str | None = None):
        pal = self.pal()
        if self._toast_after is not None:
            try:
                self.root.after_cancel(self._toast_after)
            except Exception:
                pass
        self.safety_right.configure(text=msg, fg=color or "#86efac")
        self._toast_after = self.root.after(2600, self._reset_toast)

    def _reset_toast(self):
        self._toast_after = None
        pal = self.pal()
        self.safety_right.configure(
            text=self.t("safety_right", addr=f"{self.config['bind_host']}:{self.config['port']}",
                        ver=APP_VERSION),
            fg=pal["safety_muted"])

    # ------------------------------------------------------------------ health thread
    def _health_loop(self):
        while not self._stop_evt.is_set():
            now = time.monotonic()
            if now >= self._next_health_at:
                self._next_health_at = now + HEALTH_INTERVAL_S
                ok, paused = check_health(self.config["bind_host"], self.config["port"])
                ext_pid = None
                if ok and self.proc is None and (now - self._last_scan_at) >= 5.0:
                    self._last_scan_at = now
                    pids = find_server_pids(self.config["bind_host"], self.config["port"])
                    ext_pid = pids[0] if pids else None
                self.q.put(("health", ok, paused, ext_pid))
            self._stop_evt.wait(0.2)

    def _kick_health(self):
        self._next_health_at = 0.0

    # ------------------------------------------------------------------ pump loop
    def _pump(self):
        try:
            while True:
                ev = self.q.get_nowait()
                self._handle_event(ev)
        except queue.Empty:
            pass
        self._check_proc()
        self._tail_server_log()
        self._refresh_status()
        try:
            self.root.after(120, self._pump)
        except tk.TclError:
            pass

    def _handle_event(self, ev):
        tag = ev[0]
        if tag == "health":
            _, ok, paused, ext_pid = ev
            self._last_check_str = time.strftime("%H:%M:%S")
            self._health_ok = ok
            self._health_paused = bool(paused) if ok else False
            if ok:
                self._error_flag = False
                if ext_pid:
                    self._ext_pid = ext_pid
            elif self.proc is None:
                self._ext_pid = None
            if not self._status_ready:
                self._status_ready = True
                self._force_status = True
        elif tag == "pip_done":
            self._installing = False
            if ev[1]:
                self.log(self.t("log_install_done"), "ok")
                self.start_server()
            else:
                self._error_flag = True
                self.log(self.t("log_install_fail"), "err")
        elif tag == "stopped":
            if self.proc is not None and self.proc.pid == ev[1] and self.proc.poll() is not None:
                self.proc = None
            self._stopping = False
            self._kick_health()
        elif tag == "ext_stopped":
            self._ext_pid = None
            self._stopping = False
            self.log(self.t("log_stop_done"), "ok")
            self._kick_health()

    def _check_proc(self):
        proc = self.proc
        if proc is not None and proc.poll() is not None:
            code = proc.returncode
            self.proc = None
            self._stopping = False
            if self._expect_exit:
                self._expect_exit = False
                self.log(self.t("log_stop_done"), "ok")
            elif code == 0:
                self.log(self.t("log_proc_exit_ok", code=code), "info")
            else:
                self._error_flag = True
                self.log(self.t("log_proc_exit_err", code=code), "err")
            self._kick_health()

    def _tail_server_log(self):
        if not SERVER_LOG_PATH.exists():
            return
        try:
            size = SERVER_LOG_PATH.stat().st_size
            if size < self._log_pos:
                self._log_pos = 0
                self._log_buf = ""
            if size == self._log_pos:
                return
            with open(SERVER_LOG_PATH, "rb") as fh:
                fh.seek(self._log_pos)
                chunk = fh.read(262144)
                self._log_pos = fh.tell()
            if not chunk:
                return
            text = self._log_buf + chunk.decode("utf-8", "replace")
            lines = text.split("\n")
            self._log_buf = lines.pop()          # keep the partial last line
            for line in lines:
                line = line.rstrip("\r")
                if line.strip():
                    self.log(line, "server")
        except OSError:
            pass

    # ------------------------------------------------------------------ state
    def _compute_state(self) -> str:
        if self._stopping:
            return self.state
        if self._installing:
            return "starting"
        if self._health_ok:
            return "paused" if self._health_paused else "running"
        proc = self.proc
        if proc is not None and proc.poll() is None:
            if time.monotonic() - self._started_at < START_TIMEOUT_S:
                return "starting"
            return "error"
        if self._error_flag:
            return "error"
        return "stopped"

    def _refresh_status(self):
        st = self._compute_state()
        if st != self.state:
            prev = self.state
            self.state = st
            if self._status_ready and prev != st and st in ("running", "paused", "stopped", "error"):
                kind = "ok" if st == "running" else ("warn" if st == "paused" else
                                                    ("err" if st == "error" else "info"))
                self.log(self.t("log_state", state=self.t("st_" + st)), kind)
            self._force_status = True
        pal = self.pal()
        self.badge.set(self.t("st_" + st), BADGE_COLORS[st], bg=pal["bg"])
        detail = self._detail_text()
        if getattr(self, "_last_detail", None) != detail or self._force_status:
            self._last_detail = detail
            self.detail_lbl.configure(text=detail)

        # button enable rules
        self.btn_start.set_enabled(st in ("stopped", "error") and
                                   not (self.proc is not None and self.proc.poll() is None))
        self.btn_pause.set_enabled(st == "running")
        self.btn_resume.set_enabled(st == "paused")
        self.btn_stop.set_enabled(st in ("running", "paused", "starting") or
                                  (self.proc is not None and self.proc.poll() is None))
        self._force_status = False

    def _detail_text(self) -> str:
        addr = f"{self.config['bind_host']}:{self.config['port']}"
        pid = None
        if self.proc is not None and self.proc.poll() is None:
            pid = self.proc.pid
        elif self._ext_pid:
            pid = self._ext_pid
        pid_s = str(pid) if pid else self.t("pid_none")
        tm = self._last_check_str or "--:--:--"
        key = {"running": "detail_running", "paused": "detail_paused",
               "starting": "detail_starting", "stopped": "detail_stopped",
               "error": "detail_error"}[self.state]
        return self.t(key, addr=addr, pid=pid_s, time=tm)

    # ------------------------------------------------------------------ actions
    def start_server(self):
        if self.proc is not None and self.proc.poll() is None:
            self.log(self.t("log_already_running"), "info")
            return
        if self._health_ok:
            self.log(self.t("log_already_running"), "info")
            return
        self.config = load_config()
        if not TOKEN_PATH.exists():
            self.log(self.t("log_start_no_token"), "warn")
            self.open_token_dialog()
            return

        if IS_WIN and os.environ.get("PCBRIDGE_LAUNCHER_DRY_RUN") != "1":
            if self._installing:
                return
            if not self._deps_ok():
                self._installing = True
                self._error_flag = False
                self._status_ready = True
                self.state = "starting"
                self._force_status = True
                self.log(self.t("log_install_req"), "warn")
                threading.Thread(target=self._pip_install_worker, daemon=True,
                                 name="pcbridge-pip").start()
                return

        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            with open(SERVER_LOG_PATH, "ab") as fh:
                stamp = time.strftime("%Y-%m-%d %H:%M:%S").encode("utf-8")
                fh.write(b"\n===== launcher start " + stamp + b" =====\n")
                fh.flush()
                try:
                    self._log_pos = fh.tell()
                except OSError:
                    self._log_pos = 0
        except OSError:
            pass
        self._log_buf = ""

        cmd = [sys.executable, str(BASE_DIR / "server.py")]
        if os.environ.get("PCBRIDGE_LAUNCHER_DRY_RUN") == "1":
            cmd.append("--dry-run")

        kwargs = dict(cwd=str(BASE_DIR), stdin=subprocess.DEVNULL)
        if IS_WIN:
            kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        try:
            logf = open(SERVER_LOG_PATH, "ab")
        except OSError:
            logf = None
        try:
            kwargs["stdout"] = logf if logf is not None else subprocess.DEVNULL
            kwargs["stderr"] = subprocess.STDOUT
            self.proc = subprocess.Popen(cmd, **kwargs)
        except Exception as exc:
            self.proc = None
            self._error_flag = True
            self.log(self.t("log_start_fail", reason=exc), "err")
            return
        finally:
            if logf is not None:
                try:
                    logf.close()
                except Exception:
                    pass

        self._started_at = time.monotonic()
        self._error_flag = False
        self._expect_exit = False
        self._stopping = False
        self._health_ok = False
        self._health_paused = False
        self._ext_pid = None
        self._status_ready = True
        self.state = "starting"
        self._force_status = True
        self.log(self.t("log_start_req"), "info")
        self.log(self.t("log_started", pid=self.proc.pid), "ok")
        self._kick_health()

    def _deps_ok(self) -> bool:
        """Windows: True if the server's third-party packages are importable."""
        try:
            r = subprocess.run(
                [sys.executable, "-c", "import mss, pyautogui, pyperclip, PIL, pynput"],
                capture_output=True, timeout=40, creationflags=CREATE_NO_WINDOW)
            return r.returncode == 0
        except Exception:
            return True    # never block start just because the check failed

    def _pip_install_worker(self):
        ok = False
        try:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            with open(SERVER_LOG_PATH, "ab") as fh:
                fh.write(b"\n===== pip install -r requirements.txt =====\n")
                fh.flush()
                r = subprocess.run(
                    [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                     "-r", str(BASE_DIR / "requirements.txt")],
                    stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    cwd=str(BASE_DIR), creationflags=CREATE_NO_WINDOW, timeout=600)
                ok = r.returncode == 0
        except Exception:
            ok = False
        self.q.put(("pip_done", ok))

    def pause_server(self):
        if not self._health_ok:
            self.log(self.t("log_pause_no_server"), "warn")
            return
        if self._health_paused:
            self.log(self.t("log_paused_already"), "info")
            return
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            PAUSED_FLAG.write_text(
                f"paused by launcher at {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
                encoding="utf-8")
        except OSError as exc:
            self.log(self.t("log_pause_fail", reason=exc), "err")
            return
        self._health_paused = True
        self._force_status = True
        self.log(self.t("log_paused"), "warn")
        self._toast(self.t("toast_paused"), "#fcd34d")
        self._kick_health()

    def resume_server(self):
        if not PAUSED_FLAG.exists():
            self.log(self.t("log_not_paused"), "info")
            self._kick_health()
            return
        try:
            PAUSED_FLAG.unlink()
        except OSError as exc:
            self.log(self.t("log_resume_fail", reason=exc), "err")
            return
        self._health_paused = False
        self._force_status = True
        self.log(self.t("log_resumed"), "ok")
        self._toast(self.t("toast_resumed"), "#86efac")
        self._kick_health()

    def stop_server(self):
        proc = self.proc
        if proc is not None and proc.poll() is None:
            pid = proc.pid
            self._expect_exit = True
            self._stopping = True
            self.log(self.t("log_stop_req", pid=pid), "warn")
            threading.Thread(target=self._stop_worker, args=(proc,),
                             daemon=True, name="pcbridge-stop").start()
            return
        if self._health_ok:
            pids = find_server_pids(self.config["bind_host"], self.config["port"])
            if pids:
                pid = pids[0]
                self._ext_pid = pid
                self._stopping = True
                self.log(self.t("log_stop_ext", pid=pid), "warn")
                threading.Thread(target=self._stop_external_worker, args=(pid,),
                                 daemon=True, name="pcbridge-stop-ext").start()
                return
            self.log(self.t("log_stop_notfound"), "err")
            return
        self.log(self.t("log_stop_none"), "info")

    def _stop_worker(self, proc: subprocess.Popen):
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
        except Exception:
            pass
        self.q.put(("stopped", proc.pid))

    def _stop_external_worker(self, pid: int):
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
                    ok, _ = check_health(self.config["bind_host"], self.config["port"], 0.4)
                    if not ok:
                        break
                    time.sleep(0.1)
                if check_health(self.config["bind_host"], self.config["port"], 0.4)[0]:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except Exception:
                        pass
        except Exception:
            pass
        self.q.put(("ext_stopped", pid))

    def _stop_blocking(self, timeout: float = 3.0):
        """Stop the server synchronously (used when closing the window)."""
        proc = self.proc
        if proc is not None and proc.poll() is None:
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
                deadline = time.monotonic() + timeout
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if proc.poll() is None:
                    proc.terminate()
                    deadline = time.monotonic() + 1.5
                    while proc.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.05)
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            self.proc = None
            return
        if self._health_ok:
            pids = find_server_pids(self.config["bind_host"], self.config["port"])
            for pid in pids:
                try:
                    if IS_WIN:
                        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                                       capture_output=True, timeout=8,
                                       creationflags=CREATE_NO_WINDOW)
                    else:
                        os.kill(pid, signal.SIGINT)
                except Exception:
                    pass
            deadline = time.monotonic() + len(pids) * 0.5 + 1.0
            while time.monotonic() < deadline:
                if not check_health(self.config["bind_host"], self.config["port"], 0.4)[0]:
                    break
                time.sleep(0.1)

    # ------------------------------------------------------------------ clipboard
    def _connect_text(self) -> str:
        """Ready-to-paste message for Pickle (same wording as ui/index.html).

        v1.3.3: the same 5-step connect prompt as the dashboard's
        "Copy connect info" tile and the guide mini-app's buildPcPrompt.
        The address placeholder is the generic Tailscale example plus a
        same-PC loopback line. The token value and any personal Tailscale
        address are never included.
        """
        addr = f"http://{self.config['bind_host']}:{self.config['port']}"
        base = "https://내PC이름.tailnet.ts.net"
        en_base = "https://my-pc-name.tailnet.ts.net"
        if self.lang == "en":
            return (
                f"Connect to the PC-Bridge v{APP_VERSION} installed on my PC.\n"
                "\n"
                f"- Address: {en_base}\n"
                f"  (Same PC: {addr})\n"
                "- Token: I won't put it in chat — please ask for it with the secure input card.\n"
                f"- Emergency stop: {EMERGENCY_HOTKEY}\n"
                "\n"
                "How to connect:\n"
                f"1. Run GET {en_base}/health to check that the server is alive. "
                "If it returns {\"ok\": true, \"paused\": false}, it's normal.\n"
                "2. With the token from the secure input card, add these headers to every request:\n"
                "   Authorization: Bearer <token from the secure card>\n"
                "   X-Timestamp: current Unix time in seconds (±60 seconds)\n"
                "   X-Nonce: a different random string for each request\n"
                "3. Use GET /screenshot to get the full screen "
                "(confirm the base coordinates from origin_x·origin_y·width·height in the response), "
                "look at the screen, and act with POST /click {\"x\": …, \"y\": …}, etc. "
                "(/move, /double_click, /drag, /scroll, /type, and /app/launch are also available)\n"
                "4. If 403 window_blocked comes back, don't touch that window and let me know. "
                "If 503 paused comes back, it's paused — wait until I resume it in the dashboard.\n"
                "5. Task: (write the task you want here)"
            )
        return (
            f"내 PC에 설치한 PC-Bridge v{APP_VERSION}에 연결해 줘.\n"
            "\n"
            f"- 주소: {base}\n"
            f"  (같은 PC: {addr})\n"
            "- 토큰: 채팅에 쓰지 않을 테니까 보안 입력 카드로 요청해 줘.\n"
            f"- 비상 정지: {EMERGENCY_HOTKEY}\n"
            "\n"
            "연결 방법:\n"
            f"1. GET {base}/health 로 서버가 살아 있는지 확인해. "
            "{\"ok\": true, \"paused\": false} 이면 정상이야.\n"
            "2. 보안 입력 카드로 받은 토큰으로 모든 요청에 헤더를 붙여:\n"
            "   Authorization: Bearer <보안 카드로 받은 토큰>\n"
            "   X-Timestamp: 현재 유닉스 시각(초, ±60초 이내)\n"
            "   X-Nonce: 매 요청마다 다른 임의 문자열\n"
            "3. GET /screenshot 으로 전체 화면을 받아(응답의 origin_x·origin_y·width·height로 기준 좌표 확인) 화면을 보고, "
            "POST /click {\"x\": …, \"y\": …} 등으로 조작해 줘. "
            "(/move·/double_click·/drag·/scroll·/type·/app/launch 사용 가능)\n"
            "4. 403 window_blocked 가 오면 그 창은 건드리지 말고 알려 줘. "
            "503 paused 이면 일시정지 상태니 내가 대시보드에서 재개할 때까지 기다려 줘.\n"
            "5. 할 일: (여기에 원하는 작업을 적으세요)"
        )

    def copy_connect_info(self):
        text = self._connect_text()
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update_idletasks()
            self.log(self.t("log_copy_ok"), "ok")
            self._toast(self.t("toast_copied"), "#86efac")
        except tk.TclError as exc:
            self.log(self.t("log_copy_fail", reason=exc), "err")

    # ------------------------------------------------------------------ dialogs
    def _dialog(self, title: str, w: int, h: int) -> tk.Toplevel:
        pal = self.pal()
        self.root.update_idletasks()
        top = tk.Toplevel(self.root)
        top.title(f"{APP_NAME} — {title}")
        top.configure(bg=pal["bg"])
        top.resizable(False, False)
        try:
            top.transient(self.root)
        except tk.TclError:
            pass
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        rw, rh = self.root.winfo_width(), self.root.winfo_height()
        x = rx + max(0, (rw - w) // 2)
        y = ry + max(0, (rh - h) // 2)
        top.geometry(f"{w}x{h}+{x}+{y}")
        top.bind("<Escape>", lambda e: top.destroy())
        return top

    def _dialog_button(self, parent, text, command, *, color="slate", width=None,
                       height=None, size=13):
        pal = self.pal()
        bg = parent["bg"] if isinstance(parent, tk.Misc) else pal["bg"]
        bw = width or px(200)
        bh = height or px(52)
        font = (self.fam, size, "bold")
        if color == "slate":
            btn = RoundButton(parent, text=text, command=command, width=bw, height=bh,
                              radius=px(14), font=font, base=pal["btn_slate"],
                              hover=pal["btn_slate_hover"], press=pal["btn_slate_press"],
                              fg=pal["btn_slate_fg"], disabled_bg=pal["disabled_bg"],
                              disabled_fg=pal["disabled_fg"], bg=bg)
        elif color == "danger":
            base, hover, press = BUTTON_COLORS["stop"]
            btn = RoundButton(parent, text=text, command=command, width=bw, height=bh,
                              radius=px(14), font=font, base=base, hover=hover, press=press,
                              fg="#ffffff", disabled_bg=pal["disabled_bg"],
                              disabled_fg=pal["disabled_fg"], bg=bg)
        elif color == "primary":
            base, hover, press = BUTTON_COLORS["resume"]
            btn = RoundButton(parent, text=text, command=command, width=bw, height=bh,
                              radius=px(14), font=font, base=base, hover=hover, press=press,
                              fg="#ffffff", disabled_bg=pal["disabled_bg"],
                              disabled_fg=pal["disabled_fg"], bg=bg)
        elif color == "green":
            base, hover, press = BUTTON_COLORS["start"]
            btn = RoundButton(parent, text=text, command=command, width=bw, height=bh,
                              radius=px(14), font=font, base=base, hover=hover, press=press,
                              fg="#ffffff", disabled_bg=pal["disabled_bg"],
                              disabled_fg=pal["disabled_fg"], bg=bg)
        else:  # violet (token)
            base, hover, press = BUTTON_COLORS["token"]
            btn = RoundButton(parent, text=text, command=command, width=bw, height=bh,
                              radius=px(14), font=font, base=base, hover=hover, press=press,
                              fg="#ffffff", disabled_bg=pal["disabled_bg"],
                              disabled_fg=pal["disabled_fg"], bg=bg)
        return btn

    # ---- token info --------------------------------------------------------
    def _read_token_record(self):
        try:
            rec = json.loads(TOKEN_PATH.read_text(encoding="utf-8"))
            return rec if isinstance(rec, dict) else None
        except Exception:
            return None

    def _token_rows(self):
        """Rows (label, value, colour-role) describing state/token.json."""
        pal = self.pal()
        now = time.time()
        rec = self._read_token_record()
        rows = []
        if rec is None:
            rows.append((self.t("tk_status"), self.t("v_none"), pal["muted"]))
        else:
            exp = rec.get("expires_at")
            exp_f = None
            try:
                exp_f = float(exp)
            except Exception:
                exp_f = None
            valid = exp_f is not None and now < exp_f
            rows.append((self.t("tk_status"), self.t("v_valid") if valid else self.t("v_expired"),
                         "#22c55e" if valid else "#ef4444"))
            rows.append((self.t("tk_expires"), fmt_local_time(exp_f) if exp_f else "—",
                         pal["text"]))
            if exp_f is None:
                remain = "—"
            elif exp_f <= now:
                remain = self.t("v_remain_expired")
            else:
                left = int(exp_f - now)
                d, rem = divmod(left, 86400)
                h_, rem = divmod(rem, 3600)
                m_ = rem // 60
                remain = self.t("v_remain_short") if left < 60 else self.t("v_remain", d=d, h=h_, m=m_)
            rows.append((self.t("tk_remain"), remain, pal["text"]))
            created = rec.get("created_at")
            try:
                created_s = fmt_local_time(created)
            except Exception:
                created_s = str(rec.get("created_iso") or "—")
            rows.append((self.t("tk_created"), created_s, pal["text"]))
            rows.append((self.t("tk_id"), str(rec.get("token_id") or "—"), pal["text"]))
            th = str(rec.get("token_hash") or "")
            head = th[:8] if th else "—"
            rows.append((self.t("tk_hash"), self.t("v_hash_fmt", head=head), pal["text"]))
            sliding = bool(self.config.get("sliding_token_ttl", True))
            rows.append((self.t("tk_sliding"),
                         self.t("v_sliding_on") if sliding else self.t("v_sliding_off"),
                         pal["text"]))
        return rows

    def open_token_dialog(self):
        if self._token_dlg is not None:
            try:
                if self._token_dlg.winfo_exists():
                    self._token_dlg.lift()
                    return
            except tk.TclError:
                pass
        pal = self.pal()
        t = self.t
        dlg = self._dialog(t("dlg_token_title"), px(640), px(520))
        self._token_dlg = dlg
        dborder = tk.Frame(dlg, bg=pal["dialog_border"])
        dborder.pack(fill="both", expand=True, padx=px(2), pady=px(2))
        outer = tk.Frame(dborder, bg=pal["bg"])
        outer.pack(fill="both", expand=True, padx=px(24), pady=px(20))

        tk.Label(outer, text=t("dlg_token_title"), font=(self.fam, 17, "bold"),
                 bg=pal["bg"], fg=pal["text"]).pack(anchor="w")
        tk.Label(outer, text=t("dlg_token_sub"), font=(self.fam, 10),
                 bg=pal["bg"], fg=pal["muted"]).pack(anchor="w", pady=(px(2), px(12)))

        card = tk.Frame(outer, bg=pal["card"], highlightthickness=1,
                        highlightbackground=pal["dialog_border"])
        card.pack(fill="x")
        card.grid_columnconfigure(1, weight=1)
        pad = px(14)
        for i, (label, value, color) in enumerate(self._token_rows()):
            tk.Label(card, text=label, font=(self.fam, 11), bg=pal["card"],
                     fg=pal["muted"], anchor="w").grid(row=i, column=0, sticky="w",
                                                       padx=(pad, px(12)), pady=px(7))
            tk.Label(card, text=value, font=(self.mono, 11, "bold"), bg=pal["card"],
                     fg=color, anchor="w").grid(row=i, column=1, sticky="w",
                                                padx=(0, pad), pady=px(7))

        note = tk.Label(outer, text=t("dlg_token_note"), font=(self.fam, 10),
                        bg=pal["bg"], fg=pal["muted"], justify="left",
                        wraplength=px(580), anchor="w")
        note.pack(anchor="w", pady=(px(14), px(0)))

        btn_row = tk.Frame(outer, bg=pal["bg"])
        btn_row.pack(side="bottom", fill="x")
        b_close = self._dialog_button(btn_row, t("dlg_close"), dlg.destroy,
                                      color="slate", width=px(150))
        b_close.pack(side="right")
        b_re = self._dialog_button(btn_row, t("dlg_token_reissue"),
                                   lambda: self._reissue_token(dlg),
                                   color="violet", width=px(250))
        b_re.pack(side="right", padx=(0, px(10)))

        dlg.protocol("WM_DELETE_WINDOW", dlg.destroy)
        try:
            dlg.grab_set()
        except tk.TclError:
            pass
        dlg.wait_window(dlg)
        if self._token_dlg is dlg:
            self._token_dlg = None

    def _confirm(self, title: str, message: str, yes_text: str, no_text: str,
                 danger: bool = False) -> bool:
        pal = self.pal()
        dlg = self._dialog(title, px(520), px(270))
        dborder = tk.Frame(dlg, bg=pal["dialog_border"])
        dborder.pack(fill="both", expand=True, padx=px(2), pady=px(2))
        outer = tk.Frame(dborder, bg=pal["bg"])
        outer.pack(fill="both", expand=True, padx=px(24), pady=px(20))
        tk.Label(outer, text=title, font=(self.fam, 16, "bold"), bg=pal["bg"],
                 fg=pal["text"]).pack(anchor="w")
        tk.Label(outer, text=message, font=(self.fam, 12), bg=pal["bg"], fg=pal["text"],
                 justify="left", wraplength=px(460)).pack(anchor="w", pady=(px(12), 0))
        result = {"ok": False}

        def do_yes():
            result["ok"] = True
            dlg.destroy()

        btn_row = tk.Frame(outer, bg=pal["bg"])
        btn_row.pack(side="bottom", fill="x")
        b_no = self._dialog_button(btn_row, no_text, dlg.destroy, color="slate",
                                   width=px(140), height=px(48), size=12)
        b_no.pack(side="right")
        b_yes = self._dialog_button(btn_row, yes_text, do_yes,
                                    color="danger" if danger else "primary",
                                    width=px(160), height=px(48), size=12)
        b_yes.pack(side="right", padx=(0, px(10)))
        dlg.protocol("WM_DELETE_WINDOW", dlg.destroy)
        try:
            dlg.grab_set()
        except tk.TclError:
            pass
        dlg.wait_window(dlg)
        return result["ok"]

    def _reissue_token(self, parent_dlg=None):
        t = self.t
        if not self._confirm(t("dlg_confirm_title"), t("dlg_confirm_msg"),
                             t("dlg_confirm_yes"), t("dlg_confirm_no")):
            return
        kwargs = dict(cwd=str(BASE_DIR), capture_output=True, text=True,
                      encoding="utf-8", errors="replace", timeout=25,
                      stdin=subprocess.DEVNULL)
        if IS_WIN:
            kwargs["creationflags"] = CREATE_NO_WINDOW
        try:
            res = subprocess.run(
                [sys.executable, str(BASE_DIR / "auth_setup.py"), "--base-dir", str(BASE_DIR)],
                **kwargs)
        except Exception as exc:
            self.log(t("log_token_fail", reason=exc), "err")
            return
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        m = re.search(r"^\s{3}([A-Za-z0-9_\-]{40,})\s*$", res.stdout or "", re.M)
        if res.returncode != 0 or not m:
            tail = " ".join(out.strip().splitlines()[-1:])[:160] or f"exit {res.returncode}"
            self.log(t("log_token_fail", reason=tail), "err")
            return
        token = m.group(1)
        self.log(t("log_token_issued"), "ok")
        if parent_dlg is not None:
            try:
                parent_dlg.destroy()
            except tk.TclError:
                pass
        if self._token_dlg is parent_dlg:
            self._token_dlg = None
        self._show_new_token_dialog(token)

    def _show_new_token_dialog(self, token: str):
        pal = self.pal()
        t = self.t
        dlg = self._dialog(t("dlg_new_title"), px(660), px(360))
        dborder = tk.Frame(dlg, bg=pal["dialog_border"])
        dborder.pack(fill="both", expand=True, padx=px(2), pady=px(2))
        outer = tk.Frame(dborder, bg=pal["bg"])
        outer.pack(fill="both", expand=True, padx=px(24), pady=px(20))
        tk.Label(outer, text=t("dlg_new_title"), font=(self.fam, 16, "bold"),
                 bg=pal["bg"], fg="#86efac").pack(anchor="w")
        tk.Label(outer, text=t("dlg_new_msg"), font=(self.fam, 11), bg=pal["bg"],
                 fg=pal["text"], justify="left").pack(anchor="w", pady=(px(8), px(12)))

        box = tk.Frame(outer, bg=pal["log_bg"], highlightthickness=1,
                       highlightbackground="#3b82f6")
        box.pack(fill="x")
        ent = tk.Entry(box, font=(self.mono, 15, "bold"), justify="center",
                       bg=pal["log_bg"], fg="#93c5fd", readonlybackground=pal["log_bg"],
                       relief="flat", bd=0, insertbackground="#93c5fd",
                       highlightthickness=0)
        ent.pack(fill="x", padx=px(12), pady=px(14))
        ent.insert(0, token)
        ent.configure(state="readonly")
        ent.select_range(0, "end")

        def copy_token():
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(token)
                self.root.update_idletasks()
                self._toast(t("toast_token_copied"), "#86efac")
                b_copy.set_text(t("dlg_new_copy") + "  ✓")
            except tk.TclError:
                pass

        btn_row = tk.Frame(outer, bg=pal["bg"])
        btn_row.pack(side="bottom", fill="x")
        b_done = self._dialog_button(btn_row, t("dlg_new_close"), dlg.destroy,
                                     color="green", width=px(270), height=px(50), size=12)
        b_done.pack(side="right")
        b_copy = self._dialog_button(btn_row, t("dlg_new_copy"), copy_token,
                                     color="primary", width=px(180), height=px(50), size=12)
        b_copy.pack(side="right", padx=(0, px(10)))

        dlg.bind("<Return>", lambda e: copy_token())
        dlg.protocol("WM_DELETE_WINDOW", dlg.destroy)
        try:
            dlg.grab_set()
        except tk.TclError:
            pass
        dlg.wait_window(dlg)
        self.open_token_dialog()

    # ---- close dialog ------------------------------------------------------
    def _close_choice(self) -> str:
        pal = self.pal()
        t = self.t
        dlg = self._dialog(t("dlg_close_title"), px(680), px(360))
        dborder = tk.Frame(dlg, bg=pal["dialog_border"])
        dborder.pack(fill="both", expand=True, padx=px(2), pady=px(2))
        outer = tk.Frame(dborder, bg=pal["bg"])
        outer.pack(fill="both", expand=True, padx=px(24), pady=px(20))
        tk.Label(outer, text=t("dlg_close_title"), font=(self.fam, 17, "bold"),
                 bg=pal["bg"], fg=pal["text"]).pack(anchor="w")
        tk.Label(outer, text=t("dlg_close_msg"), font=(self.fam, 13), bg=pal["bg"],
                 fg=pal["text"], justify="left").pack(anchor="w", pady=(px(10), 0))
        tk.Label(outer, text=t("dlg_close_note"), font=(self.fam, 10), bg=pal["bg"],
                 fg=pal["muted"], justify="left", wraplength=px(620),
                 anchor="w").pack(anchor="w", pady=(px(12), 0))
        choice = {"v": "cancel"}

        def pick(v):
            choice["v"] = v
            dlg.destroy()

        btn_row = tk.Frame(outer, bg=pal["bg"])
        btn_row.pack(side="bottom", fill="x")
        b_cancel = self._dialog_button(btn_row, t("dlg_close_cancel"),
                                       lambda: pick("cancel"), color="slate",
                                       width=px(120), height=px(52), size=12)
        b_cancel.pack(side="right")
        b_keep = self._dialog_button(btn_row, t("dlg_close_keep"),
                                     lambda: pick("keep"), color="primary",
                                     width=px(230), height=px(52), size=12)
        b_keep.pack(side="right", padx=(0, px(10)))
        b_stop = self._dialog_button(btn_row, t("dlg_close_stop"),
                                     lambda: pick("stop"), color="danger",
                                     width=px(190), height=px(52), size=12)
        b_stop.pack(side="right", padx=(0, px(10)))
        dlg.protocol("WM_DELETE_WINDOW", lambda: pick("cancel"))
        try:
            dlg.grab_set()
        except tk.TclError:
            pass
        dlg.wait_window(dlg)
        return choice["v"]

    # ---- window close ------------------------------------------------------
    def on_close(self):
        running = self._health_ok or (self.proc is not None and self.proc.poll() is None)
        if not running:
            self._shutdown_ui()
            return
        choice = self._close_choice()
        if choice == "cancel":
            return
        if choice == "keep":
            self.log(self.t("log_bg_keep"), "warn")
            self._shutdown_ui()
            return
        self.log(self.t("log_close_stop"), "warn")
        self._stop_blocking()
        self._shutdown_ui()

    def _shutdown_ui(self):
        self._stop_evt.set()
        try:
            self.root.destroy()
        except tk.TclError:
            pass


# ============================================================================
def main(argv=None) -> int:
    enable_dpi_awareness()
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        sys.stderr.write(f"PC-Bridge launcher: cannot open a window ({exc})\n")
        return 1
    LauncherApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
