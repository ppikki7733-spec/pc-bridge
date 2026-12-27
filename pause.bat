@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist "state" mkdir "state"
> "state\paused.flag" echo paused by user at %date% %time%
echo [PC-Bridge] 제어를 일시 중지했습니다.  ^(state\paused.flag 생성^)
echo  - 인증 토큰은 그대로 유지됩니다. ^(제어 중지 / 인증 유지^)
echo  - 재개하려면 resume.bat 을 실행하세요.
echo  - 완전히 끊으려면 revoke.bat 을 실행하세요.
timeout /t 3 >nul
