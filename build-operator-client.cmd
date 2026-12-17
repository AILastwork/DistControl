@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Build-OperatorClientPackage.ps1" %*
exit /b %ERRORLEVEL%
