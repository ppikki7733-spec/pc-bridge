@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "state\paused.flag" del /f /q "state\paused.flag"
echo [PC-Bridge] 제어를 재개했습니다.  ^(인증 토큰은 그대로 유지됨^)
timeout /t 2 >nul
