@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r server\requirements.txt -r dashboard\requirements.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" tools\shortcuts.py
if errorlevel 1 goto failed
echo LSA Guard is ready. Launch it from the Desktop or Start menu.
pause
exit /b 0
:failed
echo Setup failed. Check your Python installation and access to the package index.
pause
exit /b 1
