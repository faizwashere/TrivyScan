@echo off
setlocal
set "TRIVYSCAN_CMD_DIR=%~dp0"
set "TRIVYSCAN_PS1="
for /f "usebackq delims=" %%I in (`powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; function Get-Sha256([string]$p) { $s=[Security.Cryptography.SHA256]::Create(); try { $f=[IO.File]::OpenRead($p); try { return [BitConverter]::ToString($s.ComputeHash($f)).Replace('-','').ToLowerInvariant() } finally { $f.Dispose() } } finally { $s.Dispose() } }; $expected='4d7ec359b2574cfeb9f8d799aaa252ebd2dcbd88e6183756ae634db6fa9e77e2'; $local=Join-Path $env:TRIVYSCAN_CMD_DIR 'install-windows.ps1'; if ((Test-Path -LiteralPath $local -PathType Leaf) -and ((Get-Sha256 $local) -ceq $expected)) { [Console]::Out.WriteLine($local); exit 0 }; $tmp=Join-Path ([IO.Path]::GetTempPath()) ('trivyscan-win-' + [guid]::NewGuid().ToString('N') + '.ps1'); $ProgressPreference='SilentlyContinue'; try { try { Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/faizwashere/TrivyScan/releases/download/v0.1.3/install-windows.ps1' -OutFile $tmp } catch { Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/faizwashere/TrivyScan/main/packaging/install-windows.ps1' -OutFile $tmp }; if ((Get-Sha256 $tmp) -cne $expected) { throw 'Installer SHA-256 verification failed.' }; [Console]::Out.WriteLine($tmp) } catch { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }; throw }"`) do set "TRIVYSCAN_PS1=%%I"
if not defined TRIVYSCAN_PS1 (
    set "RC=1"
    goto :finish
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%TRIVYSCAN_PS1%" %*
set "RC=%ERRORLEVEL%"
if /i not "%TRIVYSCAN_PS1%"=="%~dp0install-windows.ps1" del /f /q "%TRIVYSCAN_PS1%" >nul 2>&1
:finish
echo %CMDCMDLINE% | findstr /i /c:" /c " >nul && (
    echo.
    if not "%RC%"=="0" (echo Setup failed with exit code %RC%.) else (echo Setup complete. Open PowerShell anywhere and run: trivyscan)
    pause
)
exit /b %RC%
