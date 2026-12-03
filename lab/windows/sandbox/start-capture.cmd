@echo off
rem Double-click to start the FENGARDE Windows Sandbox capture (see README.md in this folder).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0New-SandboxCapture.ps1"
echo.
pause
