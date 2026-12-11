@echo off
rem Windows launcher for scripts\setup.ps1, which starts LitePulse and lighthouse-pulse
rem in Docker Desktop. Double-click it, or run
rem   setup.cmd [-Lan] [-Proxy] [-Build] [-NoWait] [-WaitMinutes N]
rem from a command prompt (setup.cmd -Go runs the Go service instead).
rem Bypasses the PowerShell execution policy for this
rem script only (no system setting is changed).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup.ps1" %*
set RC=%ERRORLEVEL%
echo %cmdcmdline% | find /i "%~0" >nul && pause
exit /b %RC%
