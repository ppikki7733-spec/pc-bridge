@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title PC-Bridge v1.3.2
echo ============================================================
echo  PC-Bridge v1.3.2  -  로컬 전용 보안 원격 제어 서버
echo ============================================================
echo.

rem --- 1) Python 3.11+ 확인 -----------------------------------
set "PY="
where py >nul 2>nul
if not errorlevel 1 (
  py -3 -c "import sys; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>nul
  if not errorlevel 1 set "PY=py -3"
)
if not defined PY (
  where python >nul 2>nul
  if not errorlevel 1 (
    python -c "import sys; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>nul
    if not errorlevel 1 set "PY=python"
  )
)
if not defined PY (
  echo [오류] Python 3.11 이상이 필요합니다.
  echo        https://www.python.org/downloads/windows/ 에서 설치하세요.
  echo        설치 시 "Add python.exe to PATH" 를 반드시 체크하세요.
  pause
  exit /b 1
)
echo [단계 1/4] Python 확인 완료: %PY%

rem --- 2) 필수 패키지 확인 및 설치 -----------------------------
%PY% -c "import mss, pyautogui, pyperclip, PIL, pynput" >nul 2>nul
if errorlevel 1 (
  echo [단계 2/4] 필수 패키지를 설치합니다 ^(최초 1회, 인터넷 필요^)...
  %PY% -m pip install --disable-pip-version-check -r requirements.txt
  if errorlevel 1 (
    echo [오류] 패키지 설치에 실패했습니다. 인터넷 연결을 확인하세요.
    pause
    exit /b 1
  )
) else (
  echo [단계 2/4] 필수 패키지 확인 완료
)

rem --- 3) 토큰 확인 (없으면 1회 발급) --------------------------
if not exist "state\token.json" (
  echo [단계 3/4] 인증 토큰이 없어 새로 생성합니다...
  %PY% auth_setup.py
  echo.
  echo  ★ 위 토큰을 지금 복사해 두세요. 다시 표시되지 않습니다.
  pause
) else (
  echo [단계 3/4] 인증 토큰 확인 완료 ^(state\token.json^)
)

rem --- 4) 보안 안내 및 서버 시작 -------------------------------
echo.
echo [단계 4/4] 서버를 시작합니다...
echo.
echo  * 전용 일반 사용자 계정 또는 보조 PC에서 실행하세요 ^(관리자 권한 금지^).
echo  * 평소에는 꺼 두고, 쓸 때만 Tailscale ^(tailscale up^) 을 켜세요.
echo  * 토큰 7일(사용 시 자동 연장) / 3시간 무사용 시 자동 종료 (config.json)
echo  * GUI 런처(버튼형 창): start-ui.bat  /  일시 중지: pause.bat  /  재개: resume.bat
echo  * 토큰 파기: revoke.bat
echo  * 비상 정지: Ctrl+Alt+Shift+X  /  종료: 이 창에서 Ctrl+C
echo.
%PY% server.py %*
echo.
echo 서버가 종료되었습니다.
pause
endlocal
