@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Build-AdminConsolePackage.ps1" %*
exit /b %ERRORLEVEL%
