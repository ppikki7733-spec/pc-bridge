# PC-Bridge v1.3.3

**한국어** | [English](README_EN.md)

Windows 10·11 PC의 화면을 AI 에이전트(피클 등)가 보고, 마우스·키보드로 조작할 수 있게 해 주는 **로컬 전용 원격 제어 브리지**입니다. `.exe` 없이 Python `.py` 스크립트와 `.bat` 실행 파일만으로 구성되어 누구나 코드를 그대로 열어 확인할 수 있습니다.

- **저장소**: <https://github.com/ppikki7733-spec/pc-bridge>
- **최신 릴리스(다운로드)**: <https://github.com/ppikki7733-spec/pc-bridge/releases/latest>
- **v1.3.3 zip 직접 받기**: <https://github.com/ppikki7733-spec/pc-bridge/releases/download/v1.3.3/pc-bridge-v1.3.3.zip>
- **라이선스**: MIT ([LICENSE](LICENSE))

## 3분 빠른 시작

1. **Python 3.11 이상** 설치 — <https://www.python.org/downloads/windows/> (첫 화면에서 **“Add python.exe to PATH”** 체크)
2. 위 **v1.3.3 zip**을 받아 원하는 폴더(예: `C:\PC-Bridge`)에 압축 해제
3. **`start-ui.bat` 더블클릭 (권장 — 모던 로컬 대시보드)** — 검은 콘솔 창 없이 **로컬 대시보드(`dashboard.py` + `ui/index.html`)** 가 Edge/Chrome 앱 모드 창(980×740, 주소창 없음)으로 열립니다. **`시작`** 을 누르면 필요한 패키지를 자동 설치(최초 1회)하고 서버를 켭니다. 토큰이 없으면 **`토큰 확인 · 재발급`** 타일로 **토큰을 화면에 한 번만** 보여 줍니다 — 지금 복사해 두세요. (콘솔이 편하시면 기존 `start.bat` 그대로도 됩니다.)
4. 밖에서 접속하려면 **Tailscale** 설치·로그인 → PowerShell에서 `tailscale serve --bg 8787` (권장: 내 Tailscale 기기에만 노출) 또는 `tailscale funnel --bg 8787`(인터넷 전체 노출 — 꼭 필요할 때만)
5. 대시보드의 **`연결 안내 복사`** 문구를 피클 채팅에 붙여넣으면 연결됩니다(토큰은 채팅에 쓰지 않고, 피클이 띄우는 보안 입력 카드에만 입력).

> 서버는 `127.0.0.1:8787` 에서만 열리고, 실제 접근은 토큰 + `X-Timestamp`(±60초) + `X-Nonce` 서명 없이는 거부됩니다. 자세한 절차는 아래 [1. 설치](#1-설치-3분)부터 이어집니다.

## 보안 주의사항 (꼭 읽어 주세요)

- **개인 PC를 원격으로 조종하는 도구입니다.** 믿을 수 있는 AI 에이전트에만 연결하고, 업무용 주 PC가 아닌 **전용 일반 사용자 계정 또는 보조 PC**에서 실행하세요. 관리자 권한으로 실행하지 마세요.
- **토큰은 비밀번호와 같습니다. 타인과 공유하지 마세요.** 채팅·메일·스크린샷·화면 공유·공개 저장소 등에 토큰이 남지 않게 하고, 주소와 토큰은 따로 안전한 곳(비밀번호 관리자 등)에 보관하세요. 토큰이 샜다고 생각되면 즉시 `revoke.bat` 으로 파기하고 새로 발급받으세요.
- **Tailscale 은 쓸 때만 켭니다.** `tailscale serve` 는 내 Tailnet 기기에만 노출되어 안전합니다. `tailscale funnel` 은 인터넷 전체에 노출되므로 꼭 필요할 때만, 토큰 유효기간을 짧게 두고, 다 쓰면 `tailscale funnel reset` 과 `tailscale down` 으로 닫으세요.
- **안 쓸 때는 꺼 두세요.** 잠시 멈추기는 **`pause.bat`**(토큰은 유지, 모든 조종 요청 503), 완전히 끊기는 **`revoke.bat`**(`state\token.json` 삭제, 기존 토큰 즉시 무효)입니다. 재개는 PC 앞에서 `resume.bat`, 비상 정지는 **`Ctrl+Alt+Shift+X`**.
- **민감한 창은 조작되지 않습니다.** 파일 탐색기·카카오톡·은행·증권·인증서·Windows 설정·PowerShell·작업 관리자 등 차단 키워드 창이 앞에 있으면 `403 window_blocked` 로 즉시 거부합니다. 다만 이는 안전장치일 뿐이므로 비밀번호·인증서 입력은 PC 앞에서 직접 하고, 원격 조종 중에는 PC 화면을 볼 수 있는 사람이 없는지도 확인하세요.
- **파일 주고받기는 `work_dir`(`C:\PC-Bridge-Work`) 안에서만** 가능하며 삭제 API는 없습니다. 실행 파일(`.exe`·`.bat` 등)은 `content_base64` 로 받을 수 없습니다.
- **Windows 설정에서 잠금 화면·절전을 “안 함”으로 해 두지 않으면** 화면이 꺼질 때 캡처가 실패할 수 있습니다. 이 설정은 원격으로 바꿀 수 없으니 PC에서 직접 해 두세요.
- 로그(`logs\audit.log`)에는 토큰·nonce·입력 문구·스크린샷 데이터가 기록되지 않습니다.

## 변경 이력

**v1.3.3의 변경점** — 피클에게 붙여넣는 **연결 문구를 하나로 통일**했습니다. 대시보드의 `연결 안내 복사` 타일(`ui/index.html`) · Tkinter 런처(`launcher.py`) · 가이드 미니앱 생성기(`buildPcPrompt`)가 모두 **같은 1~5번 단계 구조**의 문구를 만듭니다 — 첫 줄 `내 PC에 설치한 PC-Bridge v1.3.3에 연결해 줘.`, `- 주소:`(대시보드·런처는 `https://내PC이름.tailnet.ts.net` 예시와 `같은 PC: http://127.0.0.1:8787` 한 줄, 가이드 생성기는 `내 PC 주소` 입력 칸 하나로 치환), `- 토큰: 채팅에 쓰지 않을 테니까 보안 입력 카드로 요청해 줘.`, `- 비상 정지: Ctrl + Alt + Shift + X`, 이어서 **① `GET <주소>/health` 확인 → ② 헤더 3개(`Authorization: Bearer <보안 카드로 받은 토큰>` · `X-Timestamp` ±60초 · `X-Nonce`) → ③ `GET /screenshot` 후 `POST /click` 등으로 조작 → ④ `403 window_blocked`는 건드리지 말고 알림, `503 paused`는 대시보드에서 재개할 때까지 대기 → ⑤ 할 일** 순서입니다. 가이드 생성기에서는 **토큰 입력 칸을 없앴고**(토큰은 피클이 띄우는 보안 입력 카드에만 입력), EN 문구도 같은 1~5번 구조로 맞췄습니다. 실제 토큰 값과 개인 Tailscale 주소는 넣지 않습니다. 보안 규칙과 HTTP 동작은 v1.3.2와 같습니다.

**v1.3.2의 변경점** — 4K(배율 200%) 보조 PC에서 v1.3.1을 직접 써 보고 찾은 4가지를 고쳤습니다. ① 상단 **`REMOTE ON` 배지**가 오른쪽 위 고정 150×28 상자라 4K 200%에서 `REMOTE O`로 잘리고 창 닫기 버튼을 가리던 문제를 고쳐, **화면 상단 가운데**에 놓고 라벨의 실제 크기(`reqwidth`·`reqheight`)에 여백(+28·+10, 최소 160×30)을 더해 자동 계산하므로 4K·FHD 모두 잘리지 않습니다. `● PAUSED` ↔ `● REMOTE ON` 전환 때 크기가 달라지면 위치를 다시 가운데로 맞춥니다(`overlay_badge_size`·`overlay_badge_geometry`·`fit_overlay_badge`). ② **`연결 안내 복사`**(대시보드 타일·Tkinter 런처 모두, KO/EN)를 개발자 용어 대신 **피클 채팅창에 그대로 붙여넣는 쉬운 문장**으로 바꾸고, 헤더 3개·확인 순서는 맨 아래 `[피클 참고용]`에 짧게 분리했습니다(실제 토큰·개인 Tailscale 주소는 넣지 않음). ③ **`허용된 앱` 목록**의 `max-height`를 128px(3개) → 196px(5개)로 늘리고 스크롤바 트랙·손잡이 대비를 높였으며, 앱을 추가하면 목록이 맨 아래로 자동 스크롤해 방금 추가한 앱이 바로 보입니다. ④ 카드 안내에 **`바탕화면 아이콘은 실행 가능 · 파일 탐색기 등 민감 창은 차단`** 줄을 추가했습니다(EN: `Desktop icons can be launched · File Explorer and sensitive windows stay blocked`). `test_security.py` 는 157개 테스트로 늘었고, 미리보기 3장을 v1.3.2 화면으로 갱신했습니다. 보안 규칙과 HTTP 동작은 v1.3.1과 같습니다.

**v1.3.1의 변경점** — 대시보드에서 **`allowed_apps`(허용된 앱)를 직접 추가·삭제**할 수 있고, 저장한 내용이 **서버를 재시작하지 않아도 바로** 적용됩니다. 대시보드의 **`허용된 앱` 카드**에 현재 목록(이름 · `.exe` 경로)이 보이고, 각 행의 휴지통 버튼으로 삭제(확인 모달) → 즉시 반영, **`+ 앱 추가`** 버튼으로 이름(영문·숫자·밑줄·하이픈 1~40자, 예: `capcut`) + `.exe` 전체 경로를 입력하거나 Windows에서는 **`파일 찾기`**(Tkinter 파일 대화상자 `/api/apps/browse`; 불가 시 직접 입력 안내)로 추가합니다. 저장은 `config.json`의 **`allowed_apps`만** 임시 파일 → `os.replace` 로 **원자적**으로 다시 쓰고 다른 설정은 건드리지 않으며, 저장 즉시 대시보드 로그(`logs\dashboard.log`)에 남습니다. 서버는 `POST /app/launch` 마다 `config.json`의 변경 여부(`mtime_ns`·크기·inode)를 확인해 **`allowed_apps`만** 다시 읽어 **재시작 없이 즉시 반영**하고, 파일이 깨졌거나 없으면 직전 값을 유지합니다(다른 보안 설정은 절대 다시 읽지 않음). 실행 시 **위험 실행 파일 차단**이 한 번 더 적용되어 `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wt.exe`, `windowsterminal.exe`, `regedit.exe`, `reg.exe`, `taskmgr.exe`, `explorer.exe`, `mmc.exe`, `control.exe`, `rundll32.exe`, `cscript.exe`, `wscript.exe`, `mshta.exe`, `schtasks.exe`, `net.exe`, `sc.exe`, `diskpart.exe`, `bcdedit.exe`, `certutil.exe`, `bitsadmin.exe`, `psexec.exe`, `systemsettings.exe`, `immersivecontrolpanel.exe`(대소문자 무시, 파일 이름 기준), `.exe`가 아닌 경로, 상대 경로는 설정에 적혀 있어도 `403 app_blocked` 입니다. 새 대시보드 API `POST /api/apps/add` · `POST /api/apps/delete` · `POST /api/apps/browse` 도 기존 `Host` · `Origin` · CSRF 검증을 그대로 거칩니다. `test_security.py` 는 143개 테스트로 늘었고(실시간 리로드·위험 파일 거부·CSRF·원자적 저장), `README.md` · `README_EN.md` · 미리보기 3장을 v1.3.1 화면으로 갱신했습니다. `config.json` 형식과 나머지 보안 규칙은 v1.3.0과 같습니다.

**v1.3.0의 변경점** — **모던 로컬 대시보드 GUI(`dashboard.py` + `ui/index.html` + `start-ui.bat`)** 와 **한/영 문서(`README.md` · `README_EN.md`)** 가 추가되었습니다. Python 표준 라이브러리(`http.server`)만 쓰는(추가 패키지 0) **로컬 전용 웹 UI**로, 다크(기본)/라이트 테마, `KO/EN` 전환, Lucide 스타일 1.75px 라인 SVG 아이콘, 에메랄드 펄스 상태 점이 있는 히어로 상태 카드(주소 · PID · 업타임 · 토큰 남은 기간 + 시작/중지 · 일시정지/재개), 빠른 제어 타일(토큰 확인·재발급 / 연결 안내 복사 / 로그 폴더 열기), 보안 보호 상태 체크리스트, 필터 칩(`전체 · 서버 · 런처 · 오류`)이 있는 실시간 콘솔 로그, 블러 백드롭 토큰 모달(2단계 재발급 확인 → 새 토큰 1회 표시·복사)을 제공합니다. 대시보드는 `127.0.0.1:8788`(사용 중이면 자동 빈 포트)에만 열리고, 모든 `POST /api/*` 는 `Host` · `Origin` 검증 + 실행마다 새로 만드는 CSRF 토큰으로 보호됩니다. 토큰 원문은 해시만 저장되므로 대시보드에는 해시 앞 8자만 표시하고, 재발급 응답에서만 새 토큰을 1회(`Cache-Control: no-store`) 돌려주며 로그에는 남기지 않습니다. 이전 Tkinter 런처(`launcher.py`)는 보조로 그대로 남아 있습니다. **HTTP 서버(`server.py`)의 동작·보안 규칙은 v1.2.4 와 같습니다.**

**v1.2.4의 변경점** — `POST /files/write` 에 **사진·파일 직접 전송**이 추가되었습니다. 기존 UTF-8 텍스트 `content`(최대 2MB, 응답 `size`)는 그대로이고, **`content_base64`** 필드를 보내면 바이트 그대로 저장합니다. 엄격한 base64 검사(`base64.b64decode(..., validate=True)`, 줄바꿈·공백·잘못된 문자 거부), **디코딩 후 최대 10MB**, 같은 `work_dir` 샌드박스(`../`·절대경로·심볼릭 링크 탈출 차단) 안에서만 쓰며, **허용 확장자 목록**(`.jpg` `.jpeg` `.png` `.webp` `.gif` `.pdf` `.txt` `.csv` `.json` `.html` `.mp3` `.wav` `.mp4`)에 없는 파일 — 특히 `.exe` `.bat` `.ps1` `.cmd` `.vbs` `.scr` `.msi` `.dll` 같은 실행 파일 — 은 `403 extension_not_allowed` 로 거부합니다. `content` 와 `content_base64` 를 **둘 다 보내면 `400 conflicting_content`**, 아무것도 없으면 `400 invalid_content`, 잘못된 base64 는 `400 invalid_base64`, 10MB 초과는 `413 file_too_large` 입니다. 성공 응답은 `{"ok": true, "path": "...", "bytes": 12345, "sha256": "…"}` 이며, 감사 로그에는 본문·base64 대신 경로·바이트 수·SHA-256 앞 16자·`mode: "base64"` 만 남습니다. v1.2.3 기능(4K DPI 인식, 슬라이딩 7일 토큰, 차단 창 목록, `.bat` 파일들, `REMOTE ON` 배지, HMAC 검증)은 모두 그대로입니다.

**v1.2.3의 변경점** — 4K·고배율 화면에서 화면 캡처가 왼쪽 위 1/4만 잘리던 문제를 고쳤습니다. Windows에서 서버가 시작될 때 프로세스의 DPI 인식을 한 번 설정(`SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2)` → `shcore.SetProcessDpiAwareness(2)` → `SetProcessDPIAware` 순서, 실패해도 무시)하므로, `GetSystemMetrics`·창 위치·`pyautogui` 좌표가 배율 200%에서도 실제 픽셀(`3840×2160`) 기준으로 동작합니다. 또한 `GET /screenshot`(`scope="full"`)은 `mss`가 알려 주는 주 모니터의 실제 픽셀 경계(`sct.monitors[1]`)를 우선 사용하고, 그 값이 없거나 잘못됐을 때만 화면 크기로 폴백합니다. `scope="window"`, 응답 형식(`origin_x`·`origin_y`·`width`·`height`), 슬라이딩 토큰·차단 규칙·`config.json`·`token.json` 형식은 v1.2.2와 완전히 같습니다.

**v1.2.2의 변경점** — 토큰 만료가 **슬라이딩(사용 시 자동 연장)** 방식이 되었습니다. `config.json`의 `"sliding_token_ttl": true`(기본값, 키가 없어도 켜짐)일 때 **유효한 토큰으로 인증을 통과한 요청이 올 때마다** 토큰의 `expires_at`을 **지금 + `token_ttl_minutes`(7일)** 로 자동 연장합니다. 즉 **7일 동안 한 번도 쓰지 않았을 때만** 만료됩니다. 이미 만료된 토큰은 `401 token_expired`, 틀린 토큰은 `401 bad_token`, 잠금 상태는 `429 locked_out`, `revoke.bat` 이후는 `401 no_token` 으로 거부되며 이런 경우에는 **절대 연장되지 않습니다**. 무인증 공개 엔드포인트 `GET /health` 도 연장하지 않습니다. `state\token.json` 디스크 저장은 요청마다 하지 않고 **최대 60초에 한 번**(또는 새 만료시각이 디스크 값보다 60초 이상 앞설 때) `tempfile` + `os.replace` 로 원자적으로 저장하며, 서버 정상 종료·유휴 종료 때 남은 연장분을 반영합니다. 저장 시 `expires_at`·`expires_iso` 만 바꾸고 `token_hash`·`token_id`·`created_at` 등 기존 필드는 그대로 보존합니다. **기존에 발급된 7일 토큰은 `server.py` 만 덮어쓰고 `start.bat` 으로 재시작하면 그대로 적용**됩니다(첫 정상 요청 시 `now + 7일`로 연장). `"sliding_token_ttl": false` 로 바꾸면 v1.2.1 의 고정 만료 방식으로 돌아갑니다. 시작 배너에 `슬라이딩 만료: 켜짐(사용 시 자동 연장)` / `꺼짐(고정 만료)` 가 표시됩니다. 이외 보안 기능(`/move`·`/double_click`·`/drag`·`/scroll`, 전체 화면 캡처, `allow_all_windows`, `설정` 키워드 범위, `idle_timeout_minutes` 등)은 v1.2.1 과 완전히 동일합니다.

**v1.2.1의 변경점** — `설정` / `Settings` 차단 키워드를 **Windows 설정 앱에만** 적용하도록 고쳤습니다. 실제 Windows 설정 창(`SystemSettings.exe`, `ImmersiveControlPanel.exe`, `ApplicationFrameHost.exe`, `control.exe`, `rundll32.exe`, `mmc.exe`)과 프로세스를 알 수 없는 경우, 그리고 제목이 `Windows 설정` / `Windows Settings` 인 창은 지금처럼 `403 window_blocked` 로 차단합니다. 반면 **CapCut.exe 같은 일반 앱의 자체 `설정` 대화상자는 이제 허용**됩니다(예: `title="설정"`, `process="CapCut.exe"` → 통과). `PowerShell`·`cmd`·`카카오톡`·`은행`·`증권`·`인증서`·`작업 관리자`·`제어판`·`파일 탐색기` 등 **다른 차단 키워드는 하나도 바뀌지 않고 그대로 우선 적용**됩니다. `config.json`·`.bat` 파일·토큰·일시 중지·핫키 제한 등 다른 보안 규칙은 v1.2와 완전히 동일합니다.

**v1.2의 변경점** — `GET /screenshot` 이 **기본으로 전체 주 화면(primary monitor, `(0, 0)` 기준)** 을 캡처합니다. 응답에 `scope`·`origin_x`·`origin_y`·`width`·`height` 가 함께 오므로, 캡처 이미지 위의 좌표와 클릭 좌표가 1:1로 맞습니다. 창 잘라내기가 필요하면 `GET /screenshot?scope=window` 를 쓰면 됩니다(그 외 값은 `400 invalid_scope`). `GET /window` 응답에 창 위치·크기 `rect` 와 화면 크기 `screen` 이 추가되었습니다. **보안 규칙(차단 키워드·토큰·일시 중지·핫키 제한 등)은 v1.1과 동일**하며, 차단 창이 앞에 있으면 `scope` 와 관계없이 `403 window_blocked` 입니다.

**v1.1의 변경점** — 마우스 조작을 전면 지원합니다: 이동(`/move`) · 더블클릭(`/double_click`, `/click clicks:2`) · 드래그(`/drag`, CapCut 타임라인·클립 이동용) · 스크롤(`/scroll`). `allow_all_windows: true`로 데스크톱·작업 표시줄·CapCut·Chrome·Edge·메모장·Excel 등 모든 일반 창을 조작할 수 있으며, **차단 키워드(`blocked_window_keywords`)는 언제나 우선**합니다. 토큰 유효기간은 7일(10080분), 무사용 자동 종료는 3시간(180분)으로 늘었고 `allowed_apps`에 chrome·edge·notepad가 들어갔습니다.

## 0. 모던 대시보드 — 로컬 웹 UI (v1.3.3)

`start-ui.bat` 을 더블클릭하면 검은 콘솔 창 없이 **로컬 대시보드(`dashboard.py` + `ui/index.html`)** 가 열립니다. Python 표준 라이브러리(`http.server`)만 쓰므로 **추가 설치가 0**이고, Windows에서는 **Edge/Chrome 앱 모드 창(980×740, 주소창 없는 단독 창)** 으로 자동 실행됩니다(브라우저가 없으면 기본 브라우저).

![모던 대시보드 — 한국어 · 다크 · 실행 중](preview-modern-dark.png)

| 영역 | 하는 일 |
|---|---|
| **헤더** | PC-Bridge 심볼 · `v1.3.3` 칩 · `KO / EN` 세그먼트 · 다크/라이트 아이콘 토글 · 비상 정지 단축키 배지(`Ctrl` `Alt` `Shift` `X`) |
| **히어로 상태 카드** | 펄스 상태 점(에메랄드 `#10B981` 실행 중 · 앰버 `#F59E0B` 일시정지 · 로즈 `#F43F5E` 중지/오류 · 스카이 시작 중)과 큰 상태 타이틀, 주소(`127.0.0.1:8787`) · PID · 업타임 · 토큰 남은 기간. 오른쪽에 **주 전원 버튼(시작/중지)** 과 **일시정지/재개** 버튼 |
| **빠른 제어** | `토큰 확인 · 재발급`(모달) · `연결 안내 복사`(v1.3.3: 피클 채팅에 그대로 붙여넣는 1~5번 단계 연결 문구, 토큰 값 미포함) · `로그 폴더 열기` |
| **보안 보호 상태** | 로컬 전용 바인딩 / Tailscale HTTPS 권장 / 민감 창 자동 차단(26개 키워드) / 7일 슬라이딩 만료 체크리스트 |
| **허용된 앱 (v1.3.1 → v1.3.2)** | `config.json`의 `allowed_apps` 목록을 카드에서 바로 관리. 각 행에 이름 · `.exe` 경로 · **삭제** 버튼(확인 모달 → 즉시 제거), 오른쪽 위 **`+ 앱 추가`** → 모달에서 이름 + `.exe` 전체 경로 입력(Windows는 **`파일 찾기`** 버튼, 불가 시 직접 입력 안내). 저장 토스트 `저장 완료 — 서버 재시작 없이 바로 적용됩니다`. v1.3.2: 목록을 5행까지 키우고 선명한 스크롤바를 넣었으며, 추가 직후 맨 아래로 자동 스크롤. 안내 두 줄 — `저장하면 서버 재시작 없이 바로 적용됩니다` · `바탕화면 아이콘은 실행 가능 · 파일 탐색기 등 민감 창은 차단` |
| **실시간 로그** | 고정폭 모노스페이스 콘솔, 필터 칩 `전체 · 서버 · 런처 · 오류`, `지우기`, 시간·태그 색 구분, 자동 스크롤, 2초마다 상태 확인 |
| **토큰 모달** | 블러 백드롭 위에 만료 시각 · 남은 시간(링 게이지) · 토큰 ID · **해시 앞 8자만**(나머지는 ••••) · 슬라이딩 만료 설정. `새 토큰 재발급` → 2단계 확인 → 새 토큰을 **딱 한 번** 표시하고 복사·닫기 |
| **대시보드 종료** | 오른쪽 아래 `대시보드 종료` — 서버가 실행 중이면 `같이 종료 / 백그라운드 유지 / 취소` 를 묻습니다 |

- **시작 / 일시정지 / 재개 / 중지** 는 기존 `start.bat` · `pause.bat` · `resume.bat` 과 같은 규칙입니다: **중지**는 서버 프로세스만 종료(토큰·인증 유지, 완전 해제는 `revoke.bat`), **일시정지**는 `state\paused.flag` 생성(모든 조종 요청 503, 토큰 유지), **재개**는 `paused.flag` 삭제. 서버 시작 시 처음 한 번은 빠진 패키지(`requirements.txt`)를 자동 설치합니다.
- **창 닫기(X)** — 앱 창을 그냥 닫으면 창이 닫힌 것을 대시보드가 감지해 조용히 종료되고 **서버는 백그라운드에서 계속 실행**됩니다. 다시 `start-ui.bat` 을 열면 실행 중인 서버를 자동으로 감지해 연결합니다(서버를 끄려면 대시보드의 `중지`).
- **로컬 전용 보안** — 대시보드는 `127.0.0.1:8788`(사용 중이면 자동으로 다음 빈 포트)에만 열리며 외부에서는 접속할 수 없습니다. 모든 `POST /api/*` 요청은 `Host` · `Origin` 검증과, 실행할 때마다 새로 만들어 페이지에만 심는 **CSRF 토큰**(`X-PC-Bridge-CSRF`)을 통과해야 실행됩니다. 토큰 원문은 응답·로그 어디에도 남지 않고, 재발급 응답만 `Cache-Control: no-store` 로 새 토큰을 1회 돌려줍니다.
- **대시보드 API** — `GET /api/status` · `POST /api/start` · `POST /api/pause` · `POST /api/resume` · `POST /api/stop` · `POST /api/token/regenerate`(`{"confirm": true}`) · `POST /api/logs/clear` · `POST /api/open-logs-folder` · `POST /api/connect/copied` · `POST /api/shutdown`(`{"stop_server": true|false}`) · (v1.3.1) `POST /api/apps/add`(`{"name", "path"}`) · `POST /api/apps/delete`(`{"name"}`) · `POST /api/apps/browse`. 모두 로컬 대시보드 전용이며 원격 조종 엔드포인트가 아닙니다.
- **허용된 앱 실시간 반영(v1.3.1)** — 대시보드에서 앱을 추가·삭제하면 `config.json`의 `allowed_apps`만 원자적으로 바뀌고, 실행 중인 `server.py`가 다음 `POST /app/launch` 에서 바로 반영합니다(재시작 불필요). `config.json`을 손으로 고쳐도 같은 방식으로 반영됩니다.
- **연결 안내 복사(v1.3.3)** — `연결 안내 복사` 타일(과 Tkinter 런처의 같은 버튼)은 가이드 미니앱 생성기와 **같은 1~5번 단계 구조**의 연결 문구를 복사합니다. 첫 줄 `내 PC에 설치한 PC-Bridge v1.3.3에 연결해 줘.` · `- 주소: https://내PC이름.tailnet.ts.net`(아래 `(같은 PC: http://127.0.0.1:8787)`) · `- 토큰: 채팅에 쓰지 않을 테니까 보안 입력 카드로 요청해 줘.` · `- 비상 정지: Ctrl + Alt + Shift + X`, 이어서 **① `GET <주소>/health` 확인 → ② 헤더 3개(`Authorization: Bearer <보안 카드로 받은 토큰>` · `X-Timestamp` ±60초 · `X-Nonce`) → ③ `GET /screenshot` 후 `POST /click` 등으로 조작 → ④ `403 window_blocked` / `503 paused` 처리 → ⑤ 할 일** 순서입니다. EN 문구도 같은 구조입니다. 실제 토큰 값과 개인 Tailscale 주소는 포함되지 않습니다.
- **상단 `REMOTE ON` 배지(v1.3.2)** — Windows에서 서버가 실행 중이면 주 화면 **상단 가운데**에 빨간 `● REMOTE ON` 배지가 뜨고(일시정지 시 `● PAUSED`), 라벨 크기에 여백을 더해 자동 크기 계산하므로 4K 200%에서도 잘리지 않으며 창 닫기 버튼을 가리지 않습니다.
- **미리보기 이미지**: [preview-modern-dark.png](preview-modern-dark.png) (한국어 · 다크 · 실행 중 + 허용된 앱 관리 · 실제 로그) · [preview-modern-light.png](preview-modern-light.png) (한국어 · 라이트 · 일시정지) · [preview-modern-en.png](preview-modern-en.png) (English · 다크 · 실행 중)
- 원문 토큰은 `state\token.json` 에 **해시(SHA-256)만** 저장되므로 대시보드도 원문을 다시 보여 주지 못합니다. 원문을 잃어버렸다면 `새 토큰 재발급`으로 새로 받으세요(기존 토큰 즉시 무효, 실행 중인 서버에도 바로 적용).
- 기존 `.bat` 파일(`start.bat` · `pause.bat` · `resume.bat` · `revoke.bat`)은 그대로 남아 있고, 같은 `state\` 폴더를 씁니다.
- 콘솔에서 직접 띄우려면: `python dashboard.py --no-browser` (주소만 출력) · 창까지 띄우려면 `python dashboard.py` · 문법 검사 `python3 -m py_compile dashboard.py`
- **이전 Tkinter 런처(`launcher.py`)도 보조로 남아 있습니다** — `pythonw launcher.py` 로 실행합니다. (`start-ui.bat` 은 이제 새 대시보드 `dashboard.py` 를 실행합니다.)

## 1. 설치 (3분)

1. **Python 3.11 이상 설치** — <https://www.python.org/downloads/windows/>
   설치 첫 화면에서 **"Add python.exe to PATH"** 를 반드시 체크합니다.
2. 이 폴더(`pc-bridge-v1.3.3`)를 원하는 경로에 압축 해제합니다. 예: `C:\PC-Bridge`
3. **`start-ui.bat` 더블클릭 (권장 — 모던 대시보드)** — 아래 순서로 진행됩니다.
   - Python 3.11+ 확인 → 대시보드 창(Edge/Chrome 앱 모드 980×740) 열림 → **[시작]** → 빠진 패키지(`requirements.txt`) 자동 설치(최초 1회)
   - `state\token.json` 이 없으면 **`토큰 확인 · 재발급`** → **토큰이 화면에 한 번만 표시**됩니다. 지금 복사해 두세요(서버에는 해시만 저장). 기본 유효기간 7일.
   - 서버 시작: `http://127.0.0.1:8787` (루프백 전용) · 대시보드: `http://127.0.0.1:8788` (로컬 전용)

   콘솔 방식이 편하면 기존처럼 **`start.bat` 더블클릭** 도 그대로 됩니다 — 같은 순서를 콘솔 창에서 자동 진행합니다.

> **권장:** 관리자 계정이 아닌 **전용 일반 사용자 계정** 또는 **보조 PC**에서 실행하세요. 관리자 권한으로 실행하지 마세요.

### v1.3.2 → v1.3.3 업그레이드 메모

**`server.py` · `dashboard.py` · `ui\index.html` · `launcher.py` · `start.bat` · `start-ui.bat` · `auth_setup.py` · `README*.md` · `test_security.py` 와 미리보기 3장만 바뀌었습니다. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` · `state\` 는 그대로입니다.**

1. 새 zip(`pc-bridge-v1.3.3.zip`)을 새 폴더에 풀거나, 기존 v1.3.2 폴더에 위 파일들을 덮어씁니다.
2. 기존 `state` 폴더(`state\token.json`)를 그대로 둡니다 — 토큰 재발급은 필요 없습니다.
3. `start-ui.bat` 을 다시 열면 헤더에 **`v1.3.3`** 이 보이고, `연결 안내 복사`를 누르면 새 1~5번 단계 연결 문구가 복사됩니다.
4. 대시보드나 서버가 실행 중이면 한 번은 껐다가 다시 열어 새 코드를 불러옵니다.

### v1.3.1 → v1.3.2 업그레이드 메모

**`server.py` · `dashboard.py` · `ui\index.html` · `launcher.py` · `README*.md` · `test_security.py` · 미리보기 3장만 바뀌었습니다. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` · `state\` 는 그대로입니다.**

1. 새 zip(`pc-bridge-v1.3.2.zip`)을 새 폴더에 풀거나, 기존 v1.3.1 폴더에 위 파일들을 덮어씁니다.
2. 기존 `state` 폴더(`state\token.json`)를 그대로 둡니다 — 토큰 재발급은 필요 없습니다.
3. `start-ui.bat` 을 다시 열면 헤더에 **`v1.3.2`** 가 보이고, 허용된 앱 카드가 5행까지 보이며 안내가 두 줄로 늘었습니다. `연결 안내 복사`를 누르면 쉬운 문장의 새 연결 문구가 복사됩니다.
4. 대시보드나 서버가 실행 중이면 한 번은 껐다가 다시 열어 새 코드를 불러옵니다.

### v1.3.0 → v1.3.1 업그레이드 메모

**`server.py` · `dashboard.py` · `ui\index.html` · `start-ui.bat` · `start.bat` · `auth_setup.py` · `launcher.py` · `README*.md` · `test_security.py` · 미리보기 3장만 바뀌었습니다. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` · `state\` 는 그대로입니다.**

1. 새 zip(`pc-bridge-v1.3.1.zip`)을 새 폴더에 풀거나, 기존 v1.3.0 폴더에 위 파일들을 덮어씁니다.
2. 기존 `state` 폴더(`state\token.json`)를 그대로 둡니다 — 토큰 재발급은 필요 없습니다.
3. 대시보드를 다시 열면(`start-ui.bat`) 헤더에 **`v1.3.1`** 이 보이고, 오른쪽 위에 **`허용된 앱`** 카드가 생겼습니다. `+ 앱 추가`로 앱을 넣어 보세요 — 서버를 다시 시작하지 않아도 바로 `/app/launch` 할 수 있습니다.
4. 대시보드나 서버가 실행 중이면 한 번은 껐다가 다시 열어 새 코드를 불러옵니다.

### v1.2.4 → v1.3.0 업그레이드 메모

**새 폴더에 풀고 `state` 폴더만 복사하면 끝입니다.**

1. `pc-bridge-v1.3.0.zip` 을 **새 폴더**에 압축 해제합니다. 예: `C:\PC-Bridge-v1.3.0`
2. 기존 폴더의 **`state` 폴더를 통째로 복사**해 새 폴더 안에 넣습니다(`state\token.json` 그대로 → 토큰 재발급 불필요, 슬라이딩 만료 유지). `logs` 폴더도 원하면 함께 복사합니다.
3. 새 폴더의 **`start-ui.bat` 더블클릭** → 대시보드 창에서 **[시작]**. 콘솔을 쓰시려면 기존처럼 `start.bat`.

- **새로 생긴 파일**: `dashboard.py` · `ui/index.html` · `start-ui.bat` · `launcher.py`(이전 Tkinter 런처, 보조) · `README_EN.md` · 미리보기 `preview-modern-*.png`
- `server.py` · `auth_setup.py` · `test_security.py` · `start.bat` · `README.md` 는 버전 표기(v1.3.0)만 바뀌었고 **동작은 v1.2.4 와 같습니다**. `config.json` · `pause.bat` · `resume.bat` · `revoke.bat` 은 v1.2.4와 완전히 동일합니다.
- **`state\` 폴더(특히 `state\token.json`)는 지우지 마세요.**
- 기존 폴더에 새 파일들만 덮어써도 됩니다(특히 `dashboard.py` · `ui` 폴더 · `start-ui.bat` · `launcher.py`).

### v1.2.3 → v1.2.4 업그레이드 메모

**3단계면 끝납니다.**

1. `pc-bridge-v1.2.4.zip` 을 **새 폴더**에 압축 해제합니다. 예: `C:\PC-Bridge-v1.2.4`
2. 기존 폴더의 **`state` 폴더를 통째로 복사**해 새 폴더 안에 넣습니다(`state\token.json` 그대로 → 토큰 재발급 불필요, 슬라이딩 만료 유지). `logs` 폴더도 원하면 함께 복사합니다.
3. 새 폴더의 **`start.bat` 더블클릭** — 배너에 `PC-Bridge v1.2.4` 가 표시되면 적용 완료입니다.

- 기능상 바뀐 파일은 `server.py` 하나입니다(`start.bat`·`auth_setup.py`·`requirements.txt`·`test_security.py`·`README.md` 는 버전 표기·설명 갱신). `config.json`·`pause.bat`·`resume.bat`·`revoke.bat` 은 v1.2.3과 완전히 동일합니다.
- 새 폴더에서 실행한 뒤 이상이 없으면 기존 v1.2.3 폴더는 지워도 됩니다. **`state\` 폴더(특히 `state\token.json`)는 지우지 마세요.**
- 기존 폴더에 `server.py` 만 덮어쓰고 `start.bat` 으로 재시작하는 방법도 똑같이 됩니다.

### v1.2.2 → v1.2.3 업그레이드 메모

이미 `pc-bridge-v1.2.1`(또는 `v1.2.2`) 폴더를 쓰고 있다면 **그 폴더에 `server.py` 하나만 덮어쓰고 `start.bat` 으로 재시작**하면 됩니다. 토큰(`state\token.json`)은 그대로 유지되어 새로 발급받을 필요가 없습니다.

- 기능상 바뀐 파일은 `server.py` 하나입니다(`start.bat`·`auth_setup.py`·`requirements.txt`·`test_security.py`·`README.md` 는 버전 표기·설명 갱신). `config.json`·`pause.bat`·`resume.bat`·`revoke.bat` 은 v1.2.2와 완전히 동일합니다.
- 재시작 뒤 시작 배너에 `PC-Bridge v1.2.3` 이 표시되고, 4K(배율 200%) 보조 PC에서 `GET /screenshot` 응답의 `width`·`height` 가 `3840`×`2160` 으로 오면 적용된 것입니다.
- **`state\` 폴더(특히 `state\token.json`)와 `logs\` 폴더는 지우지 말고 그대로 두세요.**

### v1.2.1 → v1.2.2 업그레이드 메모

이미 `v1.2.1` 폴더를 쓰고 있다면 그 폴더 위에 `v1.2.2` 파일들을 덮어쓰세요. **가장 간단한 방법은 `server.py` 하나만 덮어쓰고 `start.bat` 으로 재시작하는 것**입니다.

- 기능상 바뀐 파일은 `server.py` 하나입니다(`start.bat`·`auth_setup.py`·`requirements.txt`·`test_security.py`·`README.md` 는 버전 표기·설명 갱신). `config.json` 에 `"sliding_token_ttl": true` 가 추가되었지만 **키가 없는 기존 v1.2.1 `config.json` 그대로도 슬라이딩 만료가 기본 켜짐으로 동작**하므로 꼭 바꿀 필요는 없습니다.
- **`state\` 폴더(특히 `state\token.json`)와 `logs\` 폴더는 지우지 말고 그대로 두세요.** 쓰던 7일 토큰을 그대로 쓸 수 있고, 첫 정상 요청부터 만료시각이 `지금 + 7일`로 자동 연장됩니다.
- `pause.bat` · `resume.bat` · `revoke.bat` 은 v1.2.1 과 완전히 동일합니다.

### v1.2 → v1.2.1 업그레이드 메모

이미 `v1.2` 폴더를 쓰고 있다면 그 폴더 위에 `v1.2.1` 파일들을 덮어쓰세요.

- 바뀐 파일은 `server.py` · `start.bat` · `auth_setup.py` · `requirements.txt` · `test_security.py` · `README.md` 입니다. **`config.json` 과 `pause.bat` · `resume.bat` · `revoke.bat` 은 v1.2와 완전히 동일**합니다(보안 규칙 그대로).
- **`state\` 폴더(특히 `state\token.json`)와 `logs\` 폴더는 지우지 말고 그대로 두세요.** 쓰던 토큰을 그대로 쓸 수 있습니다.

### v1.1 → v1.2 업그레이드 메모

이미 `v1.1` 폴더를 쓰고 있다면 그 폴더 위에 `v1.2` 파일들을 덮어쓰세요.

- `server.py` · `auth_setup.py` · `start.bat` · `test_security.py` · `README.md` · `requirements.txt` 만 바뀌었습니다. **`config.json` 은 v1.1과 완전히 동일**합니다(보안 규칙 그대로).
- **`state\` 폴더(특히 `state\token.json`)는 지우지 말고 그대로 두세요.** 쓰던 토큰을 그대로 쓸 수 있어 새 토큰을 발급받을 필요가 없습니다.
- `logs\` 폴더도 그대로 둡니다.

### v1.0 → v1.1 업그레이드 메모

기존 `v1.0` 폴더 위에 덮어쓰는 경우:

- **쓰던 토큰을 그대로 두려면** `state\` 폴더(특히 `state\token.json`)를 **지우지 말고 그대로 두세요**. 다시 입력할 필요가 없습니다. (단, 기존 토큰의 만료 시각은 v1.0에서 발급된 그대로이므로 언젠가 다시 발급받아야 합니다.)
- **새 7일 토큰을 받으려면** `revoke.bat` 실행 → `start.bat` 실행. 새 토큰이 화면에 한 번 표시됩니다.
- `config.json` 은 새 파일로 덮어써야 v1.1 설정(`token_ttl_minutes: 10080`, `idle_timeout_minutes: 180`, `allow_all_windows: true`, `allowed_apps`)이 적용됩니다. `state\`·`logs\` 폴더는 건드리지 않습니다.

## 2. 외부 연결 — Tailscale (평소 OFF, 쓸 때만 ON)

서버는 `127.0.0.1` 에만 열립니다. 밖에서 쓰려면 같은 PC에서 Tailscale로 중계합니다.

```powershell
winget install Tailscale.Tailscale      # 또는 tailscale.com/download 설치
tailscale up                            # 쓸 때만: 내 테일넷 기기들에서만 접속 가능
tailscale serve --bg 8787               # https://<내-PC>.<tailnet>.ts.net → 127.0.0.1:8787
```

- `tailscale serve` = **내 Tailscale 기기에만** 노출(권장).
- `tailscale funnel --bg 8787` = 인터넷 전체 노출. 꼭 필요할 때만, 토큰 만료를 짧게 두고 사용 후 `tailscale funnel reset` 으로 끄세요.
- 안 쓸 때는 `tailscale down` (또는 트레이에서 끄기).

## 3. 중지 vs 해제 — 꼭 구분하세요

| 파일 | 하는 일 | 토큰 |
|---|---|---|
| **`pause.bat`** | 제어 **일시 중지** — 모든 조종 요청이 503으로 차단(`state\paused.flag` 생성) | **유지** |
| **`resume.bat`** | 일시 중지 **재개** (`paused.flag` 삭제) | **유지** |
| **`revoke.bat`** | **완전 인증 해제** — `state\token.json` 삭제, 실행 중 서버는 곧 자동 종료 | **즉시 파기(401)** |
| **`Ctrl+Alt+Shift+X`** | **비상 정지 단축키** — 즉시 일시 중지 + 서버 종료 | 유지(폐기하려면 `revoke.bat`) |

- 원격에서는 **재개가 불가능**합니다. 재개·해제는 반드시 그 PC에서 직접 실행합니다.
- 대시보드에서는 **일시정지** = `pause.bat`, **재개** = `resume.bat`, **중지** = 서버 프로세스만 종료(토큰 유지)입니다. **인증 해제(토큰 파기)** 는 기존처럼 `revoke.bat` 로 합니다.
- 서버는 3시간(`idle_timeout_minutes: 180`) 무사용 시 자동 종료되고, 토큰은 **마지막 사용 후 7일** 동안 한 번도 쓰지 않았을 때만 만료됩니다(`sliding_token_ttl: true` — 유효한 요청마다 `지금 + token_ttl_minutes`로 자동 연장). 만료 후 `auth_setup.py` 를 다시 실행하면 새 토큰이 발급됩니다(기존 토큰 즉시 무효). `sliding_token_ttl: false` 면 발급 시점부터 고정 7일 뒤 만료됩니다.

## 4. `config.json` 수정 포인트

```jsonc
{
  "bind_host": "127.0.0.1",          // 절대 0.0.0.0 으로 바꾸지 마세요 (루프백 아니면 서버가 시작 거부)
  "port": 8787,
  "work_dir": "C:\\PC-Bridge-Work",   // 파일 읽기/쓰기 허용 폴더 (하위 폴더만, 삭제 기능 없음)
  "idle_timeout_minutes": 180,        // 3시간 무사용 시 서버 자동 종료
  "token_ttl_minutes": 10080,         // 7일
  "sliding_token_ttl": true,          // v1.2.2: 사용할 때마다 만료시각을 지금 + token_ttl_minutes로 자동 연장 (false: 고정 만료)
  "allow_all_windows": true,          // true: 차단 키워드만 빼고 모든 창 조작 가능 / false: 아래 허용 키워드 방식(v1.0)
  "rate_limit_per_minute": 60,
  "max_auth_failures": 5,             // 5회 실패 시 15분 잠금
  "allowed_window_keywords": ["Chrome", "Edge", "Excel", "Notepad", "메모장", "크롬"], // allow_all_windows=false 일 때만 사용
  "blocked_window_keywords": ["PowerShell", "은행", "카카오톡", "설정", ...],            // 하나라도 걸리면 무조건 차단 (허용보다 우선)
  "blocked_hotkeys": ["win", "win+r", "ctrl+shift+esc", "alt+f4", "alt+tab", ...],
  "allowed_apps": {
    "chrome":  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "edge":    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "notepad": "C:\\Windows\\System32\\notepad.exe"
  }
}
```

- **차단 키워드 26개는 v1.0과 동일**합니다: `PowerShell`, `cmd.exe`, `Command Prompt`, `명령 프롬프트`, `Windows Terminal`, `Task Manager`, `작업 관리자`, `Registry`, `레지스트리`, `Control Panel`, `제어판`, `설정`, `Settings`, `KakaoTalk`, `카카오톡`, `인증서`, `공인인증`, `보안`, `은행`, `Bank`, `증권`, `KeePass`, `1Password`, `Bitwarden`, `탐색기`, `Explorer`.
- **`설정` / `Settings` 처리(v1.2.1)**: 창 제목이나 프로세스 이름에 `설정`/`Settings` 가 있어도 **다음 경우에만 차단**합니다. ① 프로세스가 Windows 설정 호스트(`SystemSettings.exe`, `ImmersiveControlPanel.exe`, `ApplicationFrameHost.exe`, `control.exe`, `rundll32.exe`, `mmc.exe`), ② 프로세스가 비어 있거나 알 수 없음, ③ 제목에 `Windows 설정` / `Windows Settings` 가 포함됨(프로세스와 무관). 그 밖의 일반 앱 창(예: `CapCut.exe` 의 `설정` 대화상자, `Chrome` 의 Settings 탭)은 허용됩니다. 다른 차단 키워드가 하나라도 걸리면 그 창은 그대로 차단됩니다.
- **`탐색기` / `Explorer` 처리**: 창 **제목**에 `탐색기`/`File Explorer` 가 있으면 차단하고, `explorer.exe` 프로세스의 일반 창(파일 탐색기 창, 전체 경로만 보이는 제목, `실행` 대화상자 포함)도 차단합니다. 다만 **바탕화면(`Program Manager`, 빈 제목)과 작업 표시줄(빈 제목)은 explorer.exe 셸 표면으로 보고 허용**하므로 `allow_all_windows: true` 에서 바탕화면 아이콘·작업 표시줄을 클릭할 수 있습니다.
- **허용 앱 추가** — 대시보드의 **`허용된 앱` → `+ 앱 추가`**(v1.3.1)에서 이름과 `.exe` 전체 경로를 넣으면 `config.json`의 `allowed_apps`에 저장되고 **재시작 없이 바로** 적용됩니다. 예: `"allowed_apps": { "capcut": "C:\\\\Users\\\\...\\\\CapCut\\\\CapCut.exe" }` → 요청은 `{"app": "capcut"}` 키만 받습니다(임의 경로 실행 불가). 위험 실행 파일(`cmd.exe`·`powershell.exe` 등)과 `.exe` 아닌 경로·상대 경로는 추가할 수 없습니다. CapCut·Excel 은 이미 열려 있는 창을 조작하는 것은 `allow_all_windows: true` 로 바로 됩니다.
- `allow_all_windows` 를 `false` 로 바꾸면 v1.0의 엄격 허용 목록(`allowed_window_keywords`) 방식으로 돌아갑니다.
- `work_dir` 안의 파일만 읽고 쓸 수 있으며(`../`·절대경로·심볼릭 링크 탈출 차단). 텍스트 `content` 는 최대 2MB, v1.2.4의 `content_base64` 는 디코딩 후 최대 10MB(허용 확장자만). **삭제 API는 없습니다**.

## 5. v1.1 마우스 엔드포인트 (모두 인증·일시중지·창정책·화면범위 검사 적용)

좌표는 화면 기준 정수 `0 ≤ x < 가로`, `0 ≤ y < 세로` (1920×1080 이면 1919, 1079 까지). 범위 밖은 `400 out_of_bounds`.

| 엔드포인트 | 본문 | 응답 | 비고 |
|---|---|---|---|
| `POST /move` | `{"x": int, "y": int, "duration": 0..2}` | `{"moved": [x, y], "duration": d}` | `duration` 생략 시 `0.0`(즉시). `int`/`float` 아닌 값 → `400 invalid_duration` |
| `POST /double_click` | `{"x": int, "y": int, "button": "left"\|"right"\|"middle"}` | `{"double_clicked": [x, y], "button": b}` | `button` 생략 시 `left` |
| `POST /drag` | `{"x1", "y1", "x2", "y2": int, "duration": 0.1..5, "button": ...}` | `{"dragged": [x1, y1, x2, y2], "duration": d, "button": b}` | `duration` 생략 시 `0.5`. 시작·끝 좌표 모두 범위 검사 (CapCut 타임라인·클립 드래그) |
| `POST /scroll` | `{"x": int, "y": int, "dx": int, "dy": int}` | `{"scrolled": [x, y], "dx": dx, "dy": dy}` | `dy` > 0 위 / < 0 아래, `dx` > 0 오른쪽 / < 0 왼쪽. 각 `|값| ≤ 100`, 둘 다 0이면 `400 invalid_scroll` |
| `POST /click` | `{"x": int, "y": int, "button": "left", "clicks": 1\|2}` | `{"clicked": [x, y], "button": b, "clicks": c}` | `clicks` 생략 시 `1` (v1.0 호환). 그 외 값 → `400 invalid_clicks` |

- 기존 `GET /window` 응답에 `"allow_all_windows": true|false` 가 추가되었습니다.
- 기존 `POST /type` · `POST /hotkey` · `POST /files/*` · `POST /app/launch` · `POST /control/pause` 는 그대로입니다. `GET /screenshot` 은 v1.2에서 전체 화면 기본 + 좌표 메타데이터가 붙었습니다(→ 5b).
- 차단 창(예: PowerShell·카카오톡·은행·설정·작업 관리자·파일 탐색기)에서는 위 모든 마우스 요청과 스크린샷·입력·단축키가 `403 window_blocked` 로 거부됩니다.
- 일시 중지(`paused.flag`) 중에는 모든 조종 요청이 `503 paused` 입니다.

## 5b. v1.2 스크린샷 범위와 창 좌표

| 요청 | 캡처 영역 | 응답의 `scope`·`origin_x`·`origin_y`·`width`·`height` |
|---|---|---|
| `GET /screenshot` 또는 `GET /screenshot?scope=full` (기본) | **주 화면 전체** `(0, 0)` ~ `(sw, sh)` | `"full"`, `0`, `0`, `sw`, `sh` |
| `GET /screenshot?scope=window` | 앞에 있는 창 영역(화면 밖은 화면 안으로 잘림, v1.1 동작) | `"window"`, 창 왼쪽 `left`, 위 `top`, `right-left`, `bottom-top` |
| `GET /screenshot?scope=<그 외>` | 캡처하지 않음 | `400 invalid_scope` |

- 응답 예: `{"ok": true, "format": "jpeg", "mime": "image/jpeg", "scope": "full", "origin_x": 0, "origin_y": 0, "width": 1920, "height": 1080, "image_base64": "..."}`. 클릭 좌표는 `(이미지 내 x + origin_x, 이미지 내 y + origin_y)` 그대로 쓰면 됩니다.
- `GET /window` 응답에 `"rect": [left, top, right, bottom]`(창 위치를 읽지 못하면 `null`)와 `"screen": [sw, sh]` 가 추가되었습니다.
- `blocked_window_keywords` 차단 창이 앞에 있으면 `scope` 와 관계없이 `403 window_blocked` 이며 캡처하지 않습니다.

## 5c. v1.2.4 사진·파일 직접 전송 (`content_base64`)

`POST /files/write` 에 `content` 대신 `content_base64` 를 보내면 사진·PDF·오디오 같은 **바이너리 파일을 바이트 그대로** `work_dir` 안에 저장합니다. 인증·일시중지·본문 한도 규칙은 다른 엔드포인트와 같습니다(`Authorization: Bearer …`, `X-Timestamp`, `X-Nonce`).

```json
{
  "path": "photos/2026-12-24.jpg",
  "content_base64": "/9j/4AAQSkZJRgABAQ..."
}
```

성공 응답:

```json
{"ok": true, "path": "photos/2026-12-24.jpg", "bytes": 1234567, "sha256": "e3b0c442…"}
```

| 항목 | 규칙 |
|---|---|
| 디코딩 크기 | 최대 **10MB** (초과 시 `413 file_too_large`) |
| base64 검사 | `base64.b64decode(..., validate=True)` — 줄바꿈·공백·잘못된 문자·잘못된 패딩이면 `400 invalid_base64` |
| 필드 | `content` 와 `content_base64` 를 **둘 다** 보내면 `400 conflicting_content`, **둘 다 없으면** `400 invalid_content` |
| 허용 확장자 | `.jpg` `.jpeg` `.png` `.webp` `.gif` `.pdf` `.txt` `.csv` `.json` `.html` `.mp3` `.wav` `.mp4` (대소문자 무시) |
| 거부 확장자 | 그 외 전부 — `.exe` `.bat` `.ps1` `.cmd` `.vbs` `.scr` `.msi` `.dll` 등은 `403 extension_not_allowed` |
| 경로 보호 | `../`·절대경로 탈출·심볼릭 링크 탈출은 `403 path_not_allowed` (기존과 동일) |
| 요청 본문 한도 | `/files/write` 만 최대 15MB(10MB의 base64 ≈ 13.3MB)까지 수신, 다른 엔드포인트는 기존 4MB |
| 텍스트 `content` | 기존 그대로 — UTF-8, 최대 2MB, 응답 `{"path", "size"}` |

- 감사 로그(`logs\audit.log`)에는 base64 본문·파일 내용을 남기지 않고 `file`·`size`·`sha256`(앞 16자)·`mode: "base64"` 만 기록합니다.
- 받은 파일을 `GET /files/read` 로 읽는 것은 기존과 같습니다(텍스트 UTF-8 2MB 제한은 그대로).

## 5d. v1.3.1 허용된 앱 관리·실시간 반영 (`allowed_apps`)

대시보드의 **`허용된 앱`** 카드나 `config.json` 으로 `allowed_apps` 를 바꾸면 **서버를 재시작하지 않아도** 다음 `POST /app/launch` 에서 바로 적용됩니다.

| 항목 | 규칙 |
|---|---|
| 대시보드 API | `POST /api/apps/add` `{"name": "capcut", "path": "C:\\Program Files\\CapCut\\CapCut.exe"}` · `POST /api/apps/delete` `{"name": "capcut"}` · `POST /api/apps/browse` (Windows 파일 찾기) — 모두 `Host` · `Origin` · `X-PC-Bridge-CSRF` 검증 필요 |
| 이름 검증 | `^[A-Za-z0-9_-]{1,40}$` (예: `capcut`, `my_app-2`), 같은 이름이 이미 있으면 `app_exists` |
| 경로 검증 | `.exe` 로 끝나는 **전체 경로**(`C:\...` 또는 `\\서버\공유\...`). 상대 경로 · 널문자/개행 · `..` · `.exe` 아님 → 거부 |
| 위험 실행 파일 차단 | `cmd.exe` · `powershell.exe` · `pwsh.exe` · `wt.exe` · `windowsterminal.exe` · `regedit.exe` · `reg.exe` · `taskmgr.exe` · `explorer.exe` · `mmc.exe` · `control.exe` · `rundll32.exe` · `cscript.exe` · `wscript.exe` · `mshta.exe` · `schtasks.exe` · `net.exe` · `sc.exe` · `diskpart.exe` · `bcdedit.exe` · `certutil.exe` · `bitsadmin.exe` · `psexec.exe` · `systemsettings.exe` · `immersivecontrolpanel.exe` (파일 이름 대소문자 무시) → 대시보드에서 거부, **설정에 적혀 있어도 `/app/launch` 에서 `403 app_blocked`** |
| 원자적 저장 | `config.json` 전체를 읽어 **`allowed_apps` 만** 바꾼 뒤 같은 폴더의 임시 파일에 쓰고 `os.replace` 로 교체. 다른 키·형식·줄바꿈은 그대로. 실패해도 원본 유지 |
| 실시간 리로드 | `server.py` 는 `POST /app/launch` 마다 `config.json` 의 `(mtime_ns, 크기, inode)` 를 확인해 바뀌었을 때만 **`allowed_apps` 만** 다시 읽음. 파일이 깨졌거나 없으면 직전 값 유지(안전 폴백), 다른 보안 설정(`blocked_window_keywords` · `token_ttl_minutes` · `allow_all_windows` 등)은 **절대** 다시 읽지 않음 |
| 실행 시 재검사 | 설정에 있어도 위험 실행 파일 · `.exe` 아님 · 상대 경로는 `403 app_blocked` (`app_not_allowed` 와 구분) |

- 저장하면 대시보드 로그(`logs\dashboard.log`, 실시간 로그 목록)에 `allowed_app add/delete` 가 남습니다.
- 대시보드에서 추가·삭제 성공 시 토스트 **`저장 완료 — 서버 재시작 없이 바로 적용됩니다`** / `삭제 완료 — 서버 재시작 없이 바로 적용됩니다` (EN: `Saved — applied immediately, no server restart needed`)가 뜨고 목록이 바로 갱신됩니다.

## 6. 보안 요약

- **인증**: 모든 요청(공개 `/health` 제외)에 `Authorization: Bearer <토큰>` + `X-Timestamp`(±60초) + `X-Nonce`(재사용 금지) 필요. 토큰은 SHA-256 해시만 저장, 비교는 상수시간(`hmac.compare_digest`). `sliding_token_ttl: true` 면 인증을 통과한 요청마다 만료시각을 `지금 + token_ttl_minutes`(7일)로 연장(디스크 쓰기는 60초 스로틀 + 원자적 교체, 종료 시 반영). 만료·틀린 토큰·잠금·파기된 토큰·`/health` 는 절대 연장하지 않음. `expires_at` 이 없거나 숫자가 아니거나 NaN/Infinity인 레코드는 `401 token_invalid`.
- **브루트포스**: 5회 실패 → 15분 잠금. 분당 60회 초과 → 429.
- **화면·입력**: `blocked_window_keywords` 가 하나라도 걸리면 무조건 차단. `allow_all_windows: true` 면 그 외의 모든 창(바탕화면·작업 표시줄 포함)에서 스크린샷(메모리 내 JPEG, 디스크 저장 없음)·마우스·입력·단축키 실행. 한글 입력은 클립보드 임시 복사 → `Ctrl+V` → 원래 클립보드 복원.
- **허용 앱 실행(v1.3.1)**: `POST /app/launch` 는 `allowed_apps` 에 있는 키만 받고(임의 경로 실행 불가), 그 경로가 위험 실행 파일 · `.exe` 아님 · 상대 경로면 `403 app_blocked`. `allowed_apps` 는 `config.json` 변경 시에만 다시 읽으며, 깨진 파일은 직전 값을 유지합니다.
- **금지 기능**: 셸/명령 실행, 파일 삭제, 원격 재개, 임의 앱 실행 엔드포인트 없음. `blocked_hotkeys`(win, win+r, win+x, win+d, win+l, win+e, ctrl+shift+esc, ctrl+alt+del, alt+f4, alt+tab)는 계속 차단.
- **감사 로그**: `logs\audit.log` (JSONL) — 토큰·nonce·입력 문구·스크린샷 데이터는 기록하지 않음. 좌표·버튼·스크롤 양은 기록.

### 엔드포인트

`GET /health` · `GET /window` · `GET /screenshot` · `POST /click` · `POST /move` · `POST /double_click` · `POST /drag` · `POST /scroll` · `POST /type` · `POST /hotkey` · `POST /files/list` · `POST /files/read` · `POST /files/write` · `POST /app/launch` · `POST /control/pause`

## 7. 테스트

```bash
python test_security.py            # Windows  (157개 테스트)
python3 test_security.py           # Linux, 보안 테스트 전체 실행 (실제 입력/화면 없음)
python server.py --dry-run         # Linux에서 MockBackend로 서버 기동 확인
python3 -m py_compile dashboard.py # 모던 대시보드(로컬 웹 UI) 문법 검사 — 표준 라이브러리만 사용
python3 -m py_compile launcher.py  # 이전 Tkinter 런처 문법 검사 (tkinter 없이도 OK)
python3 dashboard.py --no-browser  # 대시보드만 띄워 브라우저에서 http://127.0.0.1:8788 열기
```

파일 목록: `server.py` · `auth_setup.py` · `config.json` · `requirements.txt` · `start.bat` · `start-ui.bat` · `dashboard.py` · `ui/index.html` · `launcher.py`(이전 Tkinter 런처) · `pause.bat` · `resume.bat` · `revoke.bat` · `test_security.py` · `README.md` · `README_EN.md` · `LICENSE` · `.gitignore` (미리보기 `preview-modern-dark.png` · `preview-modern-light.png` · `preview-modern-en.png`)

## 8. 라이선스

이 프로젝트는 **MIT 라이선스**로 공개됩니다. 자세한 내용은 [LICENSE](LICENSE) 파일을 보세요. 자유롭게 쓰고, 고치고, 다시 배포할 수 있으며, 원본 저작권 표시와 이 허가 문구를 포함하면 됩니다. 소프트웨어는 있는 그대로 제공되며 어떠한 보증도 하지 않습니다.

## 9. 보안 신고

보안 문제를 찾으셨다면 공개 이슈에 자세한 악용 방법을 적지 마시고, 저장소의 **Security → Report a vulnerability** 로 비공개로 알려 주세요.
