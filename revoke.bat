@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "state\token.json" del /f /q "state\token.json"
if exist "state\paused.flag" del /f /q "state\paused.flag"
echo [PC-Bridge] 인증을 완전히 해제했습니다.  ^(완전 인증 해제 / 토큰 파기^)
echo  - state\token.json 삭제 완료. 기존 토큰은 즉시 무효가 됩니다.
echo  - 실행 중인 서버는 토큰이 사라진 것을 감지해 곧 자동 종료됩니다.
echo  - 다시 쓰려면 start.bat 을 실행해 새 토큰을 발급받으세요.
timeout /t 3 >nul
