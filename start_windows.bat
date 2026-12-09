@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" py -3 -m venv .venv
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo Could not install dependencies. Check your internet connection.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" app.py
pause
