@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Repair-HubEndpoints.ps1" -Interactive %*
set "repair_exit=%errorlevel%"
pause
exit /b %repair_exit%
