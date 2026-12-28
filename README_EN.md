# PC-Bridge v1.3.3

[한국어](README.md) | **English**

A **local-only remote-control bridge** that lets an AI agent (Pickle and others) see a Windows 10/11 PC screen and operate its mouse and keyboard. There is no `.exe`: it is made only of Python `.py` scripts and `.bat` launchers, so anyone can open and read the code.

- **Repository**: <https://github.com/ppikki7733-spec/pc-bridge>
- **Latest release (download)**: <https://github.com/ppikki7733-spec/pc-bridge/releases/latest>
- **v1.3.3 zip (direct)**: <https://github.com/ppikki7733-spec/pc-bridge/releases/download/v1.3.3/pc-bridge-v1.3.3.zip>
- **License**: MIT ([LICENSE](LICENSE))

## 3-minute quick start

1. Install **Python 3.11 or newer** — <https://www.python.org/downloads/windows/> (tick **“Add python.exe to PATH”** on the first screen)
2. Download the **v1.3.3 zip** above and extract it to a folder of your choice (e.g. `C:\PC-Bridge`)
3. Double-click **`start-ui.bat` (recommended — modern local dashboard)** — with no black console, the **local dashboard (`dashboard.py` + `ui/index.html`)** opens in an Edge/Chrome app-mode window (980×740, no address bar). Press **`Start`**: missing packages are installed automatically (first run only) and the server starts. If there is no token yet, use the **`Token & reissue`** tile to show a **token once** — copy it now. (The classic console way via `start.bat` still works too.)
4. To connect from outside, install and sign in to **Tailscale** → in PowerShell run `tailscale serve --bg 8787` (recommended: visible only to your own Tailscale devices) or `tailscale funnel --bg 8787` (exposed to the whole internet — only when really needed)
5. Paste the dashboard's **`Copy connect info`** message into your Pickle chat to connect (the token is never written in chat — enter it only in the secure input card Pickle shows).

> The server listens only on `127.0.0.1:8787`, and every real request is refused without the token + `X-Timestamp` (±60 s) + `X-Nonce` signature. The detailed steps continue from [1. Install](#1-install-3-minutes) below.

## Security notes (please read)

- **This tool remote-controls your PC.** Connect it only to AI agents you trust, and run it on a **dedicated standard user account or a secondary PC**, not your main work PC. Do not run it as administrator.
- **The token is like a password. Never share it.** Keep the token out of chats, mail, screenshots, screen shares and public repositories, and store the address and token separately in a safe place (a password manager, etc.). If you think the token leaked, immediately revoke it with `revoke.bat` and issue a new one.
- **Turn Tailscale on only when you use it.** `tailscale serve` exposes the server only to your own Tailnet devices (safe). `tailscale funnel` exposes it to the whole internet, so use it only when necessary, keep the token lifetime short, and close it with `tailscale funnel reset` and `tailscale down` when done.
- **Keep it off when not in use.** **`pause.bat`** pauses (the token stays; every control request returns 503). **`revoke.bat`** disconnects completely (deletes `state\token.json`; the old token is invalid at once). Resume from the PC with `resume.bat`; emergency stop is **`Ctrl+Alt+Shift+X`**.
- **Sensitive windows cannot be controlled.** When a window matching a blocked keyword is in front — File Explorer, KakaoTalk, banking, securities, certificates, Windows Settings, PowerShell, Task Manager, etc. — every request is immediately refused with `403 window_blocked`. This is only a safety net: type passwords and certificates at the PC itself, and make sure nobody can see the PC screen while it is being controlled remotely.
- **File exchange works only inside `work_dir` (`C:\PC-Bridge-Work`)**, and there is no delete API. Executables (`.exe`, `.bat`, …) cannot be uploaded via `content_base64`.
- **If you do not set Lock screen and Sleep to “Never” in Windows Settings**, capture may fail when the display turns off. That setting cannot be changed remotely — set it at the PC.
- **Allowed apps (`allowed_apps`)**: only the apps listed there can be launched via `POST /app/launch`, and even when listed, dangerous executables (`cmd.exe`, `powershell.exe`, `regedit.exe`, …), non-`.exe` paths and relative paths are refused with `403 app_blocked`.
- No token, nonce, typed text or screenshot data is written to the logs (`logs\audit.log`).

## Changelog

**What's new in v1.3.3** — the **connect prompt is now unified**: the dashboard's `Copy connect info` tile (`ui/index.html`), the Tkinter launcher (`launcher.py`) and the guide mini-app generator (`buildPcPrompt`) all produce the same **5-step structure** — first line `Connect to the PC-Bridge v1.3.3 installed on my PC.` (KO: `내 PC에 설치한 PC-Bridge v1.3.3에 연결해 줘.`), an `- Address:` line (dashboard/launcher: the generic `https://my-pc-name.tailnet.ts.net` / `https://내PC이름.tailnet.ts.net` example plus a same-PC loopback line; guide generator: one `내 PC 주소` input), `- Token: ... secure input card`, `- Emergency stop: Ctrl + Alt + Shift + X`, then ① `GET <address>/health` → ② the three headers (`Authorization: Bearer <token from the secure card>` · `X-Timestamp` ±60 s · `X-Nonce`) → ③ `GET /screenshot` then `POST /click` etc. → ④ `403 window_blocked` / `503 paused` handling → ⑤ the task line. The guide generator's token input was removed. Real token values and personal Tailscale addresses are never included. Security rules and HTTP behaviour are the same as v1.3.2.

**What's new in v1.3.2** — four fixes from trying v1.3.1 on a real 4K (200% scaling) secondary PC. ① The top **`REMOTE ON` badge** was a fixed 150×28 box pinned to the top-right corner, so at 4K 200% it clipped to `REMOTE O` and covered the window close button. It now sits at the **top centre** of the primary screen and is sized from the label's own requested size (`reqwidth` · `reqheight`) plus padding (+28 · +10, minimum 160×30), so nothing clips on 4K or FHD; when the text switches between `● PAUSED` and `● REMOTE ON`, the geometry is re-fitted and stays centred (`overlay_badge_size` · `overlay_badge_geometry` · `fit_overlay_badge`). ② **`Copy connect info`** (dashboard tile and Tkinter launcher, KO/EN) is now a **ready-to-paste message in plain language** instead of developer terms, with the three headers and check order moved to a short `[For Pickle]` block at the bottom (never includes a token value or personal Tailscale address). ③ The **`Allowed apps` list** grew from 128 px (3 rows) to 196 px (5 rows) with a clearer scrollbar track and thumb, and **auto-scrolls to the bottom** right after an app is added so the new row is visible. ④ A second note line was added to the card: **`Desktop icons can be launched · File Explorer and sensitive windows stay blocked`**. `test_security.py` now has 157 tests, and the three previews were refreshed for v1.3.2. Security rules and HTTP behaviour are the same as v1.3.1.

**What's new in v1.3.1** — the dashboard can now **add and remove `allowed_apps` directly**, and a saved change is applied **without restarting the server**. The dashboard has a new **`Allowed apps` card** listing the current entries (name · `.exe` path): the trash button on each row deletes it (with a confirm modal) and applies at once; **`Add app`** opens a modal for a name (letters, digits, `_` or `-`, 1–40 chars, e.g. `capcut`) and a full `.exe` path, with a Windows **`Browse…`** file picker (`/api/apps/browse`, Tkinter `filedialog`; if unavailable the form asks you to type the path). Saving rewrites **only `allowed_apps`** in `config.json` **atomically** (temp file → `os.replace`), leaves every other key and setting untouched, and writes to the dashboard log (`logs\dashboard.log`). `server.py` checks `config.json` on every `POST /app/launch` (`mtime_ns`, size, inode), re-reads **only `allowed_apps`** and applies it immediately; a missing or malformed file keeps the last known map and no other security setting is ever reloaded. A runtime **dangerous-executable guard** also refuses `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wt.exe`, `windowsterminal.exe`, `regedit.exe`, `reg.exe`, `taskmgr.exe`, `explorer.exe`, `mmc.exe`, `control.exe`, `rundll32.exe`, `cscript.exe`, `wscript.exe`, `mshta.exe`, `schtasks.exe`, `net.exe`, `sc.exe`, `diskpart.exe`, `bcdedit.exe`, `certutil.exe`, `bitsadmin.exe`, `psexec.exe`, `systemsettings.exe`, `immersivecontrolpanel.exe` (case-insensitive, by basename), non-`.exe` paths and relative paths with `403 app_blocked`. New dashboard endpoints `POST /api/apps/add`, `POST /api/apps/delete` and `POST /api/apps/browse` go through the same `Host` · `Origin` · CSRF checks. `test_security.py` now has 143 tests (live reload, dangerous exe refusal, CSRF, atomic save); `README.md`, `README_EN.md` and the three previews were refreshed for v1.3.1. The `config.json` format and all other security rules are the same as v1.3.0.

**What's new in v1.3.0** — a **modern local dashboard GUI (`dashboard.py` + `ui/index.html` + `start-ui.bat`)** and **bilingual docs (`README.md` · `README_EN.md`)** were added. It is a **local-only web UI** built purely on Python's standard library (`http.server`, zero extra packages): a dark-by-default/light theme, `KO/EN` toggle, Lucide-style 1.75 px line SVG icons, a hero status card with an emerald pulse dot (address · PID · uptime · token time left, plus Start/Stop and Pause/Resume), quick-action tiles (Token & reissue / Copy connect info / Open logs folder), a protection-status checklist, a live console log with filter chips (`All · Server · Launcher · Errors`), and a blurred-backdrop token modal (2-step reissue confirmation → new token shown once and copyable). The dashboard listens only on `127.0.0.1:8788` (next free port if busy) and every `POST /api/*` is guarded by `Host` + `Origin` checks and a per-run CSRF token. Because only the SHA-256 hash is stored, the dashboard shows just the first 8 hash characters; a reissue returns the new token exactly once (`Cache-Control: no-store`) and never writes it to a log. The previous Tkinter launcher (`launcher.py`) remains as a backup. **The HTTP server (`server.py`) behaviour and security rules are identical to v1.2.4.**

**What's new in v1.2.4** — **direct photo/file upload** was added to `POST /files/write`. The existing UTF-8 text `content` (up to 2 MB, response `size`) is unchanged; sending a **`content_base64`** field stores the bytes verbatim. Strict base64 validation (`base64.b64decode(..., validate=True)`; rejects newlines, spaces and invalid characters), **max 10 MB after decoding**, the same `work_dir` sandbox (`../`, absolute paths and symlink escapes blocked), and an **extension allow-list** (`.jpg` `.jpeg` `.png` `.webp` `.gif` `.pdf` `.txt` `.csv` `.json` `.html` `.mp3` `.wav` `.mp4`). Anything else — especially executables such as `.exe` `.bat` `.ps1` `.cmd` `.vbs` `.scr` `.msi` `.dll` — is refused with `403 extension_not_allowed`. Sending **both** `content` and `content_base64` gives `400 conflicting_content`; neither gives `400 invalid_content`; bad base64 gives `400 invalid_base64`; more than 10 MB gives `413 file_too_large`. A successful response is `{"ok": true, "path": "...", "bytes": 12345, "sha256": "…"}`, and the audit log records only the path, byte count, the first 16 characters of the SHA-256 and `mode: "base64"` — never the body or base64. All v1.2.3 features (4K DPI awareness, sliding 7-day token, blocked window list, `.bat` files, `REMOTE ON` badge, HMAC verification) are unchanged.

**What's new in v1.2.3** — fixed full-screen capture being cut to the top-left quarter on 4K/high-scaling screens. On Windows the server now sets the process DPI awareness once at startup (`SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2)` → `shcore.SetProcessDpiAwareness(2)` → `SetProcessDPIAware`, in that order, silent fallback), so `GetSystemMetrics`, window positions and `pyautogui` coordinates work in real physical pixels (`3840×2160`) even at 200% scaling. `GET /screenshot` (`scope="full"`) now prefers the real primary-monitor pixel bounds from `mss` (`sct.monitors[1]`) and only falls back to the screen size when that value is missing or invalid. `scope="window"`, the response format (`origin_x` · `origin_y` · `width` · `height`), sliding tokens, blocking rules, `config.json` and `token.json` are exactly as in v1.2.2.

**What's new in v1.2.2** — token expiry is now **sliding (extended on use)**. With `"sliding_token_ttl": true` in `config.json` (the default, also on when the key is absent), **every request that passes token authentication** extends `expires_at` to **now + `token_ttl_minutes` (7 days)** — so a token expires only after **7 days of no use at all**. An expired token returns `401 token_expired`, a wrong token `401 bad_token`, a locked-out client `429 locked_out`, and after `revoke.bat` `401 no_token` — and **none of these are ever extended**. The unauthenticated `GET /health` does not extend either. `state\token.json` is not rewritten on every request: it is saved atomically (`tempfile` + `os.replace`) **at most once every 60 s** (or when the new expiry is 60 s or more ahead of the on-disk value), and on graceful shutdown / idle shutdown the pending extension is flushed. Only `expires_at` and `expires_iso` change; `token_hash`, `token_id`, `created_at` and the rest are preserved. **An existing 7-day token works as-is: overwrite `server.py` and restart with `start.bat`** (its expiry is extended to `now + 7 days` on the first valid request). Setting `"sliding_token_ttl": false` restores the v1.2.1 fixed expiry. The startup banner shows `슬라이딩 만료: 켜짐(사용 시 자동 연장)` / `꺼짐(고정 만료)`. All other security features (`/move` · `/double_click` · `/drag` · `/scroll`, full-screen capture, `allow_all_windows`, the `설정` keyword scope, `idle_timeout_minutes`, …) are identical to v1.2.1.

**What's new in v1.2.1** — the `설정` / `Settings` blocked keyword now applies **only to the real Windows Settings app**. Real Windows Settings windows (`SystemSettings.exe`, `ImmersiveControlPanel.exe`, `ApplicationFrameHost.exe`, `control.exe`, `rundll32.exe`, `mmc.exe`), windows whose process is unknown, and windows titled `Windows 설정` / `Windows Settings` are still blocked with `403 window_blocked`. On the other hand, **a normal app's own `설정` dialog — e.g. CapCut.exe — is now allowed** (e.g. `title="설정"`, `process="CapCut.exe"` → allowed). **Every other blocked keyword** (`PowerShell`, `cmd`, `KakaoTalk`, bank, securities, certificates, Task Manager, Control Panel, File Explorer, …) **still applies with the same priority**. All other security rules (`config.json`, `.bat` files, tokens, pause, hotkey restrictions) are identical to v1.2.

**What's new in v1.2** — `GET /screenshot` now captures **the whole primary monitor by default (from `(0, 0)`)**. The response includes `scope` · `origin_x` · `origin_y` · `width` · `height`, so coordinates on the captured image map 1:1 to click coordinates. Use `GET /screenshot?scope=window` for a window crop (any other value → `400 invalid_scope`). `GET /window` now also returns the window rectangle `rect` and screen size `screen`. **Security rules (blocked keywords, tokens, pause, hotkey limits, …) are identical to v1.1**, and a blocked window in front still gives `403 window_blocked` regardless of `scope`.

**What's new in v1.1** — full mouse support: move (`/move`) · double-click (`/double_click`, `/click clicks:2`) · drag (`/drag`, for the CapCut timeline and clips) · scroll (`/scroll`). With `allow_all_windows: true` every normal window can be controlled (desktop, taskbar, CapCut, Chrome, Edge, Notepad, Excel, …), and **blocked keywords (`blocked_window_keywords`) always take priority**. The token lifetime became 7 days (10080 min) and the idle timeout 3 hours (180 min), and `allowed_apps` gained chrome, edge and notepad.

## 0. Modern dashboard — local web UI (v1.3.3)

Double-clicking `start-ui.bat` opens the **local dashboard (`dashboard.py` + `ui/index.html`)** with no black console window. It uses only Python's standard library (`http.server`), so **there is nothing extra to install**, and on Windows it opens automatically in an **Edge/Chrome app-mode window (980×740, frameless single window)** — or the default browser if neither is found.

![Modern dashboard — Korean · dark · running](preview-modern-dark.png)

| Area | What it does |
|---|---|
| **Header** | PC-Bridge symbol · `v1.3.3` chip · `KO / EN` segment · dark/light icon toggle · emergency-stop shortcut badge (`Ctrl` `Alt` `Shift` `X`) |
| **Hero status card** | Pulsing status dot (emerald `#10B981` running · amber `#F59E0B` paused · rose `#F43F5E` stopped/error · sky starting) with a large state title, address (`127.0.0.1:8787`) · PID · uptime · token time left. On the right: the **main power button (Start/Stop)** and the **Pause/Resume** button |
| **Quick actions** | `Token & reissue` (modal) · `Copy connect info` (v1.3.3: the 5-step connect prompt; never includes the token value) · `Open logs folder` |
| **Protection status** | Checklist: local-only binding / Tailscale HTTPS advised / sensitive windows blocked (26 keywords) / 7-day sliding expiry |
| **Allowed apps (v1.3.1 → v1.3.2)** | Manage `allowed_apps` in `config.json` right from the card. Each row: name · `.exe` path · **delete** button (confirm modal → removed at once); **`Add app`** button (top right) → modal with name + full `.exe` path (Windows **`Browse…`** button; type it manually if unavailable). Save toast: `Saved — applied immediately, no server restart needed`. v1.3.2: the list shows 5 rows with a clearer scrollbar and auto-scrolls to a newly added app; two note lines — `Saved changes apply immediately — no server restart` · `Desktop icons can be launched · File Explorer and sensitive windows stay blocked` |
| **Live console** | Monospace log view, filter chips `All · Server · Launcher · Errors`, `Clear`, colour-coded time and tags, auto-scroll, status checked every 2 s |
| **Token modal** | On a blurred backdrop: expiry time · time left (ring gauge) · token ID · **first 8 hash characters only** (the rest is ••••) · sliding-expiry setting. `Reissue token` → 2-step confirmation → the new token is shown **exactly once**, with copy and close |
| **Close dashboard** | Bottom-right `Close dashboard` — if the server is running it asks `Stop & exit / Keep in background / Cancel` |

- **Start / Pause / Resume / Stop** follow the same rules as `start.bat` · `pause.bat` · `resume.bat`: **Stop** only ends the server process (token and auth stay — use `revoke.bat` to revoke completely), **Pause** creates `state\paused.flag` (every control request returns 503; token kept) and **Resume** deletes it. On first start, missing packages (`requirements.txt`) are installed automatically.
- **Closing the window (X)** — when the app window is closed, the dashboard notices and exits quietly while **the server keeps running in the background**. Opening `start-ui.bat` again detects the running server and attaches to it (use the dashboard's `Stop` to shut the server down).
- **Local-only security** — the dashboard listens only on `127.0.0.1:8788` (the next free port if busy) and is unreachable from outside. Every `POST /api/*` must pass `Host` · `Origin` checks and a **CSRF token** that is recreated each run and embedded only in the served page (`X-PC-Bridge-CSRF`). The raw token is never returned or logged; only the reissue response carries the new token once (`Cache-Control: no-store`).
- **Dashboard API** — `GET /api/status` · `POST /api/start` · `POST /api/pause` · `POST /api/resume` · `POST /api/stop` · `POST /api/token/regenerate` (`{"confirm": true}`) · `POST /api/logs/clear` · `POST /api/open-logs-folder` · `POST /api/connect/copied` · `POST /api/shutdown` (`{"stop_server": true|false}`) · (v1.3.1) `POST /api/apps/add` (`{"name", "path"}`) · `POST /api/apps/delete` (`{"name"}`) · `POST /api/apps/browse`. These are local dashboard endpoints, not remote-control endpoints.
- **Live allowed-apps changes (v1.3.1)** — adding or removing an app in the dashboard rewrites only `allowed_apps` in `config.json` atomically, and the running `server.py` applies it on the next `POST /app/launch` (no restart). Hand edits to `config.json` are picked up the same way.
- **Copy connect info (v1.3.3)** — the `Copy connect info` tile (and the same button in the Tkinter launcher) copies the **same 5-step connect prompt** as the guide mini-app generator: `Connect to the PC-Bridge v1.3.3 installed on my PC.` · `- Address: https://my-pc-name.tailnet.ts.net` (below it `(Same PC: http://127.0.0.1:8787)`) · `- Token: ... secure input card` · `- Emergency stop: Ctrl + Alt + Shift + X`, then ① `GET <address>/health` → ② the three headers (`Authorization: Bearer <token from the secure card>` · `X-Timestamp` ±60 s · `X-Nonce`) → ③ `GET /screenshot` then `POST /click` etc. → ④ `403 window_blocked` / `503 paused` handling → ⑤ the task line. The Korean prompt has the same structure. The token value and any personal Tailscale address are never included.
- **Top `REMOTE ON` badge (v1.3.2)** — while the server runs on Windows, a red `● REMOTE ON` badge sits at the **top centre** of the primary screen (`● PAUSED` while paused). Its size is computed from the label plus padding, so it never clips on 4K 200% and no longer covers the window close button.
- **Preview images**: [preview-modern-dark.png](preview-modern-dark.png) (Korean · dark · running + allowed-apps management · real logs) · [preview-modern-light.png](preview-modern-light.png) (Korean · light · paused) · [preview-modern-en.png](preview-modern-en.png) (English · dark · running)
- Because only the **SHA-256 hash** is stored in `state\token.json`, the dashboard cannot show the raw token again. If you lost it, get a new one with `Reissue token` (the old token is revoked immediately and the running server picks up the new one at once).
- The old `.bat` files (`start.bat` · `pause.bat` · `resume.bat` · `revoke.bat`) remain and share the same `state\` folder.
- To start it from a console: `python dashboard.py --no-browser` (prints the URL only) · `python dashboard.py` (also opens the window) · syntax check `python3 -m py_compile dashboard.py`
- **The previous Tkinter launcher (`launcher.py`) also remains as a backup** — run it with `pythonw launcher.py`. (`start-ui.bat` now launches the new dashboard `dashboard.py`.)

## 1. Install (3 minutes)

1. Install **Python 3.11 or newer** — <https://www.python.org/downloads/windows/>
   On the first install screen, be sure to tick **"Add python.exe to PATH"**.
2. Extract this folder (`pc-bridge-v1.3.3`) to a path of your choice, e.g. `C:\PC-Bridge`.
3. Double-click **`start-ui.bat` (recommended — modern dashboard)**. It proceeds as follows.
   - Python 3.11+ check → dashboard window opens (Edge/Chrome app mode 980×740) → **[Start]** → missing packages (`requirements.txt`) are installed automatically (first run only)
   - If `state\token.json` is missing → **`Token & reissue`** → **the token is shown once**; copy it now (only a hash is stored). Default lifetime 7 days.
   - Server start: `http://127.0.0.1:8787` (loopback only) · dashboard: `http://127.0.0.1:8788` (local only)

   If you prefer the console, **double-clicking `start.bat`** still works the same way — it runs the same steps automatically in a console window.

> **Recommended:** run it on a **dedicated standard user account** or **secondary PC**, not an administrator account. Do not run as administrator.

### v1.3.2 → v1.3.3 upgrade notes

**Only `server.py` · `dashboard.py` · `ui\index.html` · `launcher.py` · `start.bat` · `start-ui.bat` · `auth_setup.py` · `README*.md` · `test_security.py` and the three previews changed. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` · `state\` are the same.**

1. Extract the new zip (`pc-bridge-v1.3.3.zip`) to a new folder, or copy the files above over your v1.3.2 folder.
2. Keep your `state` folder (`state\token.json`) as-is — no token reissue needed.
3. Reopen the dashboard (`start-ui.bat`): the header shows **`v1.3.3`**, and `Copy connect info` copies the new 5-step connect prompt.
4. If the dashboard or server is already running, close and reopen once so the new code loads.

### v1.3.1 → v1.3.2 upgrade notes

**Only `server.py` · `dashboard.py` · `ui\index.html` · `launcher.py` · `README*.md` · `test_security.py` and the three previews changed. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` · `state\` are the same.**

1. Extract the new zip (`pc-bridge-v1.3.2.zip`) to a new folder, or copy the files above over your v1.3.1 folder.
2. Keep your `state` folder (`state\token.json`) as-is — no token reissue needed.
3. Reopen the dashboard (`start-ui.bat`): the header shows **`v1.3.2`**, the allowed-apps card shows 5 rows with two note lines, and `Copy connect info` copies the new plain-language message.
4. If the dashboard or server is already running, close and reopen once so the new code loads.

### v1.3.0 → v1.3.1 upgrade notes

**Only `server.py` · `dashboard.py` · `ui\index.html` · `start-ui.bat` · `start.bat` · `auth_setup.py` · `launcher.py` · `README*.md` · `test_security.py` and the three previews changed. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` · `state\` are the same.**

1. Extract the new zip (`pc-bridge-v1.3.1.zip`) to a new folder, or copy the files above over your v1.3.0 folder.
2. Keep your `state` folder (`state\token.json`) as-is — no token reissue needed.
3. Reopen the dashboard (`start-ui.bat`): the header shows **`v1.3.1`** and the **`Allowed apps`** card is at the top right. Try `Add app` — the new app can be launched via `/app/launch` without restarting the server.
4. If the dashboard or server is already running, close and reopen once so the new code loads.

### v1.2.4 → v1.3.0 upgrade notes

**Extract to a new folder and copy the `state` folder over — that's it.**

1. Extract `pc-bridge-v1.3.0.zip` into a **new folder**, e.g. `C:\PC-Bridge-v1.3.0`.
2. Copy the old folder's **`state` folder** as-is into the new folder (same `state\token.json` → no reissue, sliding expiry kept). Copy `logs` too if you like.
3. Double-click **`start-ui.bat`** in the new folder → press **[Start]** in the dashboard window. Or keep using `start.bat`.

- **New files**: `dashboard.py` · `ui/index.html` · `start-ui.bat` · `launcher.py` (previous Tkinter launcher, backup) · `README_EN.md` · previews `preview-modern-*.png`
- `server.py` · `auth_setup.py` · `test_security.py` · `start.bat` · `README.md` changed only in version strings (v1.3.0); **behaviour is identical to v1.2.4**. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` are exactly the same as v1.2.4.
- **Do not delete the `state\` folder (especially `state\token.json`).**
- You can also just copy the new files over your existing folder (especially `dashboard.py`, the `ui` folder and `start-ui.bat`).

### v1.2.3 → v1.2.4 upgrade notes

**Three steps.**

1. Extract `pc-bridge-v1.2.4.zip` into a **new folder**, e.g. `C:\PC-Bridge-v1.2.4`.
2. Copy the old folder's **`state` folder** as-is into the new folder (same `state\token.json` → no reissue, sliding expiry kept). Copy `logs` too if you like.
3. Double-click **`start.bat`** in the new folder — if the banner shows `PC-Bridge v1.2.4`, you are done.

- The only functionally changed file is `server.py` (`start.bat` · `auth_setup.py` · `requirements.txt` · `test_security.py` · `README.md` got version/description updates). `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` are identical to v1.2.3.
- Once the new folder works, you may delete the old v1.2.3 folder. **Do not delete `state\` (especially `state\token.json`).**
- Overwriting only `server.py` in the old folder and restarting with `start.bat` works too.

### v1.2.2 → v1.2.3 upgrade notes

If you already use `pc-bridge-v1.2.1` (or `v1.2.2`), **overwrite only `server.py` in that folder and restart with `start.bat`**. The token (`state\token.json`) is kept; no reissue needed.

- The only functionally changed file is `server.py` (the other files got version/description updates). `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` are identical to v1.2.2.
- After restarting, the banner shows `PC-Bridge v1.2.3`, and on a 4K (200% scaling) secondary PC `GET /screenshot` returns `width` · `height` as `3840`×`2160`.
- **Do not delete the `state\` folder (especially `state\token.json`) or the `logs\` folder.**

### v1.2.1 → v1.2.2 upgrade notes

If you already use a `v1.2.1` folder, overwrite it with the `v1.2.2` files. **The simplest way is to overwrite just `server.py` and restart with `start.bat`.**

- The only functionally changed file is `server.py` (other files got version/description updates). `config.json` gained `"sliding_token_ttl": true`, but **an existing v1.2.1 `config.json` without the key still runs with sliding expiry on by default**, so you do not have to change it.
- **Do not delete the `state\` folder (especially `state\token.json`) or the `logs\` folder.** Your 7-day token keeps working, and its expiry extends to `now + 7 days` on the first valid request.
- `pause.bat` · `resume.bat` · `revoke.bat` are identical to v1.2.1.

### v1.2 → v1.2.1 upgrade notes

If you already use a `v1.2` folder, overwrite it with the `v1.2.1` files.

- Changed files: `server.py` · `start.bat` · `auth_setup.py` · `requirements.txt` · `test_security.py` · `README.md`. **`config.json` and `pause.bat` · `resume.bat` · `revoke.bat` are identical to v1.2** (same security rules).
- **Do not delete the `state\` folder (especially `state\token.json`) or the `logs\` folder.** Your token keeps working.

### v1.1 → v1.2 upgrade notes

If you already use a `v1.1` folder, overwrite it with the `v1.2` files.

- Only `server.py` · `auth_setup.py` · `start.bat` · `test_security.py` · `README.md` · `requirements.txt` changed. **`config.json` is identical to v1.1** (same security rules).
- **Do not delete the `state\` folder (especially `state\token.json`).** Your token keeps working — no reissue needed.
- Keep the `logs\` folder too.

### v1.0 → v1.1 upgrade notes

When overwriting an existing `v1.0` folder:

- **To keep your token**, do not delete the `state\` folder (especially `state\token.json`). Nothing to re-enter. (Its expiry is still the one issued in v1.0, so you will reissue sooner or later.)
- **To get a new 7-day token**, run `revoke.bat` → run `start.bat`. The new token is shown once.
- Overwrite `config.json` with the new file to apply the v1.1 settings (`token_ttl_minutes: 10080`, `idle_timeout_minutes: 180`, `allow_all_windows: true`, `allowed_apps`). The `state\` and `logs\` folders are untouched.

## 2. Remote access — Tailscale (OFF by default, ON only when used)

The server listens only on `127.0.0.1`. To use it from outside, relay it with Tailscale on the same PC.

```powershell
winget install Tailscale.Tailscale      # or install from tailscale.com/download
tailscale up                            # only when needed: reachable from your Tailnet devices only
tailscale serve --bg 8787               # https://<my-pc>.<tailnet>.ts.net → 127.0.0.1:8787
```

- `tailscale serve` = **exposed only to your Tailscale devices** (recommended).
- `tailscale funnel --bg 8787` = exposed to the whole internet. Only when really needed; keep the token expiry short and turn it off with `tailscale funnel reset` afterwards.
- When not in use, run `tailscale down` (or turn it off from the tray).

## 3. Pause vs. revoke — know the difference

| File | What it does | Token |
|---|---|---|
| **`pause.bat`** | **Pauses** control — every control request is blocked with 503 (creates `state\paused.flag`) | **kept** |
| **`resume.bat`** | **Resumes** pause (deletes `paused.flag`) | **kept** |
| **`revoke.bat`** | **Revokes auth completely** — deletes `state\token.json`; a running server shuts down shortly | **destroyed at once (401)** |
| **`Ctrl+Alt+Shift+X`** | **Emergency stop hotkey** — pause immediately + shut the server down | kept (use `revoke.bat` to destroy) |

- **Resuming is impossible remotely.** Resume and revoke must be done at that PC.
- The server shuts down automatically after 3 hours (`idle_timeout_minutes: 180`) of no use, and the token expires only after **7 days** with no use at all (`sliding_token_ttl: true` — every valid request extends it to now + `token_ttl_minutes`). After expiry, run `auth_setup.py` again to issue a new token (the old one becomes invalid immediately). With `sliding_token_ttl: false` the token expires a fixed 7 days after issue.
- In the dashboard, **Pause** = `pause.bat`, **Resume** = `resume.bat`, and **Stop** only ends the server process (token kept). **Revoking auth (destroying the token)** is still done with `revoke.bat`.

## 4. `config.json` tuning points

```jsonc
{
  "bind_host": "127.0.0.1",          // never change to 0.0.0.0 (the server refuses to start on a non-loopback bind)
  "port": 8787,
  "work_dir": "C:\\PC-Bridge-Work",   // the only folder allowed for file read/write (subfolders only, no delete)
  "idle_timeout_minutes": 180,        // shut the server down after 3 hours of no use
  "token_ttl_minutes": 10080,         // 7 days
  "sliding_token_ttl": true,          // v1.2.2: every use extends expiry to now + token_ttl_minutes (false: fixed expiry)
  "allow_all_windows": true,          // true: control every window except blocked keywords / false: allowed-window-keywords mode (v1.0)
  "rate_limit_per_minute": 60,
  "max_auth_failures": 5,             // 5 failures → 15-minute lockout
  "allowed_window_keywords": ["Chrome", "Edge", "Excel", "Notepad", "메모장", "크롬"], // only used when allow_all_windows=false
  "blocked_window_keywords": ["PowerShell", "은행", "카카오톡", "설정", ...],            // any match blocks at once (wins over allow)
  "blocked_hotkeys": ["win", "win+r", "ctrl+shift+esc", "alt+f4", "alt+tab", ...],
  "allowed_apps": {
    "chrome":  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "edge":    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "notepad": "C:\\Windows\\System32\\notepad.exe"
  }
}
```

- **The 26 blocked keywords are the same as v1.0**: `PowerShell`, `cmd.exe`, `Command Prompt`, `명령 프롬프트`, `Windows Terminal`, `Task Manager`, `작업 관리자`, `Registry`, `레지스트리`, `Control Panel`, `제어판`, `설정`, `Settings`, `KakaoTalk`, `카카오톡`, `인증서`, `공인인증`, `보안`, `은행`, `Bank`, `증권`, `KeePass`, `1Password`, `Bitwarden`, `탐색기`, `Explorer`.
- **`설정` / `Settings` handling (v1.2.1)**: even if a window title or process name contains `설정`/`Settings`, it is blocked **only** when (1) the process is a Windows Settings host (`SystemSettings.exe`, `ImmersiveControlPanel.exe`, `ApplicationFrameHost.exe`, `control.exe`, `rundll32.exe`, `mmc.exe`), (2) the process is empty or unknown, or (3) the title contains `Windows 설정` / `Windows Settings` (regardless of process). Any other normal app window (e.g. CapCut.exe's `설정` dialog, Chrome's Settings tab) is allowed. If any other blocked keyword matches, the window is still blocked.
- **`탐색기` / `Explorer` handling**: a window whose **title** contains `탐색기`/`File Explorer` is blocked, and normal windows of the `explorer.exe` process (File Explorer windows, titles showing only a path, the `Run` dialog) are blocked too. However, the **desktop (`Program Manager`, empty title) and the taskbar (empty title) are treated as explorer.exe shell surfaces and allowed**, so with `allow_all_windows: true` you can click desktop icons and the taskbar.
- **Adding an allowed app** — in the dashboard's **`Allowed apps` → `Add app`** (v1.3.1), enter a name and a full `.exe` path; it is saved to `allowed_apps` in `config.json` and takes effect **without a restart**. E.g. `"allowed_apps": { "capcut": "C:\\\\Users\\\\...\\\\CapCut\\\\CapCut.exe" }` → the request takes only `{"app": "capcut"}` (arbitrary paths cannot be run). Dangerous executables (`cmd.exe`, `powershell.exe`, …), non-`.exe` paths and relative paths cannot be added. Controlling an already-open CapCut or Excel window works directly through `allow_all_windows: true`.
- Setting `allow_all_windows` to `false` restores the v1.0 strict allow-list (`allowed_window_keywords`).
- Only files inside `work_dir` can be read or written (`../`, absolute-path and symlink escapes are blocked). Text `content` is limited to 2 MB; v1.2.4's `content_base64` is limited to 10 MB after decoding (allowed extensions only). **There is no delete API.**

## 5. v1.1 mouse endpoints (all go through auth, pause, window policy and screen-range checks)

Coordinates are integers on the screen: `0 ≤ x < width`, `0 ≤ y < height` (for 1920×1080, up to 1919 and 1079). Out of range → `400 out_of_bounds`.

| Endpoint | Body | Response | Notes |
|---|---|---|---|
| `POST /move` | `{"x": int, "y": int, "duration": 0..2}` | `{"moved": [x, y], "duration": d}` | `duration` omitted → `0.0` (instant). Non int/float → `400 invalid_duration` |
| `POST /double_click` | `{"x": int, "y": int, "button": "left"\|"right"\|"middle"}` | `{"double_clicked": [x, y], "button": b}` | `button` omitted → `left` |
| `POST /drag` | `{"x1", "y1", "x2", "y2": int, "duration": 0.1..5, "button": ...}` | `{"dragged": [x1, y1, x2, y2], "duration": d, "button": b}` | `duration` omitted → `0.5`. Both start and end are range-checked (CapCut timeline / clip drag) |
| `POST /scroll` | `{"x": int, "y": int, "dx": int, "dy": int}` | `{"scrolled": [x, y], "dx": dx, "dy": dy}` | `dy` > 0 up / < 0 down, `dx` > 0 right / < 0 left. Each `|value| ≤ 100`; both 0 → `400 invalid_scroll` |
| `POST /click` | `{"x": int, "y": int, "button": "left", "clicks": 1\|2}` | `{"clicked": [x, y], "button": b, "clicks": c}` | `clicks` omitted → `1` (v1.0 compatible). Other values → `400 invalid_clicks` |

- `GET /window` now also returns `"allow_all_windows": true|false`.
- `POST /type` · `POST /hotkey` · `POST /files/*` · `POST /app/launch` · `POST /control/pause` are unchanged. `GET /screenshot` became full-screen by default with coordinate metadata in v1.2 (→ 5b).
- In a blocked window (PowerShell, KakaoTalk, bank, Settings, Task Manager, File Explorer, …) every mouse request, screenshot, typing and hotkey is refused with `403 window_blocked`.
- While paused (`paused.flag`), every control request returns `503 paused`.

## 5b. v1.2 screenshot scope and window rectangle

| Request | Area captured | `scope` · `origin_x` · `origin_y` · `width` · `height` in the response |
|---|---|---|
| `GET /screenshot` or `GET /screenshot?scope=full` (default) | **Whole primary monitor** `(0, 0)` ~ `(sw, sh)` | `"full"`, `0`, `0`, `sw`, `sh` |
| `GET /screenshot?scope=window` | The foreground window area (clipped to the screen, v1.1 behaviour) | `"window"`, window left `left`, top `top`, `right-left`, `bottom-top` |
| `GET /screenshot?scope=<anything else>` | Nothing is captured | `400 invalid_scope` |

- Example response: `{"ok": true, "format": "jpeg", "mime": "image/jpeg", "scope": "full", "origin_x": 0, "origin_y": 0, "width": 1920, "height": 1080, "image_base64": "..."}`. Use click coordinates as `(x in image + origin_x, y in image + origin_y)`.
- `GET /window` gained `"rect": [left, top, right, bottom]` (`null` if the window position cannot be read) and `"screen": [sw, sh]`.
- A window matching `blocked_window_keywords` in front gives `403 window_blocked` regardless of `scope`, and nothing is captured.

## 5c. v1.2.4 direct photo/file upload (`content_base64`)

Sending `content_base64` instead of `content` to `POST /files/write` stores **binary files such as photos, PDFs and audio byte-for-byte** inside `work_dir`. Authentication, pause and body-limit rules are the same as other endpoints (`Authorization: Bearer …`, `X-Timestamp`, `X-Nonce`).

```json
{
  "path": "photos/2026-12-24.jpg",
  "content_base64": "/9j/4AAQSkZJRgABAQ..."
}
```

Success response:

```json
{"ok": true, "path": "photos/2026-12-24.jpg", "bytes": 1234567, "sha256": "e3b0c442…"}
```

| Item | Rule |
|---|---|
| Decoded size | Max **10 MB** (above → `413 file_too_large`) |
| base64 validation | `base64.b64decode(..., validate=True)` — newlines, spaces, invalid characters or bad padding → `400 invalid_base64` |
| Fields | Sending **both** `content` and `content_base64` → `400 conflicting_content`; **neither** → `400 invalid_content` |
| Allowed extensions | `.jpg` `.jpeg` `.png` `.webp` `.gif` `.pdf` `.txt` `.csv` `.json` `.html` `.mp3` `.wav` `.mp4` (case-insensitive) |
| Refused extensions | Everything else — `.exe` `.bat` `.ps1` `.cmd` `.vbs` `.scr` `.msi` `.dll` etc. → `403 extension_not_allowed` |
| Path protection | `../`, absolute-path escapes and symlink escapes → `403 path_not_allowed` (same as before) |
| Request body limit | Only `/files/write` accepts up to 15 MB (10 MB of base64 ≈ 13.3 MB); other endpoints keep the 4 MB limit |
| Text `content` | Unchanged — UTF-8, max 2 MB, response `{"path", "size"}` |

- The audit log (`logs\audit.log`) never records the base64 body or file content — only `file`, `size`, the first 16 characters of `sha256`, and `mode: "base64"`.
- Reading the received file back with `GET /files/read` is unchanged (the 2 MB UTF-8 text limit stays).

## 5d. v1.3.1 allowed-apps management and live reload (`allowed_apps`)

Changing `allowed_apps` — from the dashboard **`Allowed apps`** card or by editing `config.json` — takes effect on the next `POST /app/launch` **without restarting the server**.

| Item | Rule |
|---|---|
| Dashboard API | `POST /api/apps/add` `{"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"}` · `POST /api/apps/delete` `{"name": "capcut"}` · `POST /api/apps/browse` (Windows file picker) — all require `Host` · `Origin` · `X-PC-Bridge-CSRF` checks |
| Name validation | `^[A-Za-z0-9_-]{1,40}$` (e.g. `capcut`, `my_app-2`); a duplicate name → `app_exists` |
| Path validation | Must be a **full path ending in `.exe`** (`C:\...` or `\\server\share\...`). Relative paths, NUL/newline characters, `..` and non-`.exe` paths are refused |
| Dangerous executables | `cmd.exe` · `powershell.exe` · `pwsh.exe` · `wt.exe` · `windowsterminal.exe` · `regedit.exe` · `reg.exe` · `taskmgr.exe` · `explorer.exe` · `mmc.exe` · `control.exe` · `rundll32.exe` · `cscript.exe` · `wscript.exe` · `mshta.exe` · `schtasks.exe` · `net.exe` · `sc.exe` · `diskpart.exe` · `bcdedit.exe` · `certutil.exe` · `bitsadmin.exe` · `psexec.exe` · `systemsettings.exe` · `immersivecontrolpanel.exe` (basename, case-insensitive) → refused in the dashboard, and **`403 app_blocked` at `/app/launch` even if present in the config** |
| Atomic save | Reads the whole `config.json`, changes **only `allowed_apps`**, writes a temp file in the same folder and swaps it with `os.replace`. Other keys, formatting and line endings stay; on failure the original file is unchanged |
| Live reload | On every `POST /app/launch`, `server.py` compares `config.json`'s `(mtime_ns, size, inode)` and re-reads **only `allowed_apps`** when it changed. A malformed or missing file keeps the last known map (fail-safe); other security settings (`blocked_window_keywords`, `token_ttl_minutes`, `allow_all_windows`, …) are **never** reloaded |
| Runtime re-check | Even when configured, dangerous executables, non-`.exe` paths and relative paths return `403 app_blocked` (distinct from `app_not_allowed`) |

- A successful save writes `allowed_app add/delete` to the dashboard log (`logs\dashboard.log`, live console list).
- On success the dashboard shows **`Saved — applied immediately, no server restart needed`** / `Removed — applied immediately, no server restart needed` (KO: `저장 완료 — 서버 재시작 없이 바로 적용됩니다`) and refreshes the list.

## 6. Security summary

- **Authentication**: every request except the public `/health` requires `Authorization: Bearer <token>` + `X-Timestamp` (±60 s) + `X-Nonce` (no reuse). Only the SHA-256 hash of the token is stored, compared in constant time (`hmac.compare_digest`). With `sliding_token_ttl: true`, every request that passes auth extends the expiry to now + `token_ttl_minutes` (7 days) (disk writes throttled to 60 s + atomic replace, flushed on exit). Expired, wrong, locked-out, revoked tokens and `/health` are never extended. A record without a numeric, finite `expires_at` returns `401 token_invalid`.
- **Brute force**: 5 failures → 15-minute lockout. More than 60 per minute → 429.
- **Screen and input**: if any `blocked_window_keywords` matches, the request is always blocked. With `allow_all_windows: true`, every other window (including the desktop and taskbar) allows screenshot (JPEG in memory, never written to disk), mouse, typing and hotkeys. Korean text is typed by temporarily copying to the clipboard → `Ctrl+V` → restoring the original clipboard.
- **Allowed app launch (v1.3.1)**: `POST /app/launch` accepts only keys in `allowed_apps` (no arbitrary path), and the configured path is refused with `403 app_blocked` when it is a dangerous executable, not an `.exe`, or relative. `allowed_apps` is re-read only when `config.json` changes; a malformed file keeps the last value.
- **Not provided**: no shell/command execution, no file deletion, no remote resume, no arbitrary app-launch endpoint. `blocked_hotkeys` (win, win+r, win+x, win+d, win+l, win+e, ctrl+shift+esc, ctrl+alt+del, alt+f4, alt+tab) stay blocked.
- **Audit log**: `logs\audit.log` (JSONL) — no token, nonce, typed text or screenshot data. Coordinates, buttons and scroll amounts are recorded.

### Endpoints

`GET /health` · `GET /window` · `GET /screenshot` · `POST /click` · `POST /move` · `POST /double_click` · `POST /drag` · `POST /scroll` · `POST /type` · `POST /hotkey` · `POST /files/list` · `POST /files/read` · `POST /files/write` · `POST /app/launch` · `POST /control/pause`

## 7. Tests

```bash
python test_security.py            # Windows  (157 tests)
python3 test_security.py           # Linux, full security test suite (no real input/screen)
python server.py --dry-run         # Linux: start with MockBackend to verify boot
python3 -m py_compile dashboard.py # modern dashboard (local web UI) syntax check — standard library only
python3 -m py_compile launcher.py  # previous Tkinter launcher syntax check (works without tkinter too)
python3 dashboard.py --no-browser  # serve the dashboard only; open http://127.0.0.1:8788 in a browser
```

File list: `server.py` · `auth_setup.py` · `config.json` · `requirements.txt` · `start.bat` · `start-ui.bat` · `dashboard.py` · `ui/index.html` · `launcher.py` (previous Tkinter launcher) · `pause.bat` · `resume.bat` · `revoke.bat` · `test_security.py` · `README.md` · `README_EN.md` · `LICENSE` · `.gitignore` (previews `preview-modern-dark.png` · `preview-modern-light.png` · `preview-modern-en.png`)

## 8. License

This project is released under the **MIT License**. See the [LICENSE](LICENSE) file. You may use, modify and redistribute it freely as long as you keep the original copyright notice and this permission notice. The software is provided “as is”, without warranty of any kind.

## 9. Security reports

If you find a security issue, do not describe detailed abuse steps in a public issue — report it privately via the repository's **Security → Report a vulnerability**.
