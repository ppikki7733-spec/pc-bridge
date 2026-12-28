@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title PC-Bridge v1.3.3 - Dashboard

rem ============================================================
rem  PC-Bridge v1.3.3 - 모던 대시보드 실행 (검은 콘솔 창 없이)
rem  1) pythonw dashboard.py : 창 없는 파이썬으로 로컬 대시보드 서버 실행
rem                            -> Edge/Chrome 앱 모드 창(980x740)이 자동으로 열림
rem  2) pyw -3 dashboard.py  : py 런처가 있으면 그것의 창 없는 파이썬
rem  3) python dashboard.py  : pythonw 가 없을 때만 (콘솔 창이 함께 뜸)
rem  ※ 이전 Tkinter 런처를 쓰려면: pythonw launcher.py
rem ============================================================

set "PY="
where python >nul 2>nul
if not errorlevel 1 (
  python -c "import sys; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>nul
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  where py >nul 2>nul
  if not errorlevel 1 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>nul
    if not errorlevel 1 set "PY=py -3"
  )
)
if not defined PY (
  echo [오류] Python 3.11 이상이 필요합니다.
  echo        https://www.python.org/downloads/windows/ 에서 설치하세요.
  echo        설치 시 "Add python.exe to PATH" 를 반드시 체크하세요.
  pause
  exit /b 1
)

rem --- pythonw (창 없는 파이썬) 가 있으면 그것으로 대시보드를 띄운다 -------
set "PYW="
if "%PY%"=="python" (
  where pythonw >nul 2>nul
  if not errorlevel 1 set "PYW=pythonw"
)
if not defined PYW (
  if "%PY%"=="py -3" (
    where pyw >nul 2>nul
    if not errorlevel 1 set "PYW=pyw -3"
  )
)
if defined PYW (
  start "" %PYW% "%~dp0dashboard.py" %*
  exit /b 0
)

rem --- pythonw 가 없으면 python 으로 실행 (콘솔 창이 함께 뜸) -----------
%PY% "%~dp0dashboard.py" %*
if errorlevel 1 pause
endlocal
