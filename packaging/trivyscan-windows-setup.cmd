@echo off
setlocal
if not exist "%~dp0install-windows.ps1" (
    echo Place this launcher beside the trusted local install-windows.ps1. No files were downloaded.
    exit /b 1
)
powershell.exe -NoProfile -File "%~dp0install-windows.ps1" %*
exit /b %ERRORLEVEL%
