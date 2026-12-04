@echo off
setlocal
cd /d "%~dp0"
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
  py -3 -m venv .venv || goto :fail
)
"%PY%" -c "import fastapi,playwright,yaml,websocket" >nul 2>nul || "%PY%" -m pip install -r requirements.txt || goto :fail
"%PY%" -m playwright install chromium || goto :fail
echo muse2api: http://127.0.0.1:18610/admin
"%PY%" -m uvicorn app:app --host 127.0.0.1 --port 18610
goto :eof
:fail
echo.
echo Startup failed. See the error above.
pause
exit /b 1
