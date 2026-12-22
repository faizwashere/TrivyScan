# Run as a normal Windows user from PowerShell (either standalone or from a TrivyScan checkout).
[CmdletBinding(DefaultParameterSetName = 'Automatic')]
param(
    [Parameter(ParameterSetName = 'Local')][string]$TrivyExe,
    [Parameter(ParameterSetName = 'Offline')][switch]$SkipTrivy
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or [Environment]::OSVersion.Platform -ne 'Win32NT') {
    throw 'This installer is for Windows only.'
}

function Find-ExecutableOnPath {
    param(
        [string]$FileName,
        [string[]]$PathEntries
    )

    foreach ($raw in $PathEntries) {
        if (!$raw) { continue }
        $dir = $raw.Trim().Trim('"')
        if ($dir -and [IO.Path]::IsPathRooted($dir)) {
            $candidate = Join-Path $dir $FileName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                return $candidate
            }
        }
    }
    return $null
}

function Install-OfficialTrivy {
    param([string]$Destination)

    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($arch -ne 'AMD64') {
        throw 'Automatic Trivy downloads require Windows x64. Supply -TrivyExe or use -SkipTrivy.'
    }
    $ProgressPreference = 'SilentlyContinue'
    if ([Net.ServicePointManager]::SecurityProtocol -ne 0) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    $headers = @{
        'Accept'     = 'application/vnd.github+json'
        'User-Agent' = 'TrivyScan-Windows-Installer'
    }
    $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/aquasecurity/trivy/releases/latest' -Headers $headers
    if ($release.tag_name -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+$' -or $release.draft -or $release.prerelease) {
        throw 'Cannot identify a stable Trivy release.'
    }
    $name = "trivy_$($release.tag_name.Substring(1))_windows-64bit.zip"
    $assets = @($release.assets | Where-Object { $_.name -ceq $name })
    if ($assets.Count -ne 1 -or $assets[0].digest -notmatch '^sha256:[0-9a-f]{64}$') {
        throw 'Missing official Windows release or SHA-256 digest. No Trivy installed.'
    }

    $url = "https://github.com/aquasecurity/trivy/releases/download/$($release.tag_name)/$name"
    Write-Host "Downloading official Trivy $($release.tag_name) for Windows x64..."
    $archive = [IO.Path]::GetTempFileName()
    $staged = "$Destination.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -Headers @{ 'User-Agent' = 'TrivyScan-Windows-Installer' } -OutFile $archive
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            $stream = [IO.File]::OpenRead($archive)
            try {
                $digest = [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
            } finally {
                $stream.Dispose()
            }
        } finally {
            $sha256.Dispose()
        }
        if ("sha256:$digest" -cne $assets[0].digest) {
            throw 'Trivy download failed SHA-256 verification.'
        }
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.GetEntry('trivy.exe')
            if (!$entry -or !$entry.Length) { throw 'Missing trivy.exe in release archive.' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $staged, $false)
        } finally {
            $zip.Dispose()
        }
        # Move only the verified executable. Fail if another installer got here first.
        [IO.File]::Move($staged, $Destination)
    } finally {
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
    }
}

$sessionPath = @($env:Path -split ';')
$savedPath = @(
    ([Environment]::GetEnvironmentVariable('Path', 'User') -split ';')
    ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';')
)
$uv = Find-ExecutableOnPath -FileName 'uv.exe' -PathEntries $sessionPath
if (!$uv) {
    $uv = Find-ExecutableOnPath -FileName 'uv.exe' -PathEntries $savedPath
}
if (!$uv) {
    $winget = Find-ExecutableOnPath -FileName 'winget.exe' -PathEntries @($sessionPath + $savedPath + @("$env:LOCALAPPDATA\Microsoft\WindowsApps"))
    if ($winget) {
        Write-Host 'Installing uv via winget...'
        & $winget install --id astral-sh.uv -e --source winget --accept-source-agreements --accept-package-agreements
        if ($LASTEXITCODE -eq 0) {
            $postWingetPaths = @(
                ([Environment]::GetEnvironmentVariable('Path', 'User') -split ';')
                ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';')
                "$HOME\.local\bin"
                "$env:LOCALAPPDATA\Microsoft\WinGet\Links"
            )
            $uv = Find-ExecutableOnPath -FileName 'uv.exe' -PathEntries $postWingetPaths
        }
    }
}
if (!$uv) {
    throw 'Install uv first with winget install --id astral-sh.uv -e and rerun this installer.'
}

$binOut = & $uv tool dir --bin
if ($LASTEXITCODE -ne 0 -or !$binOut) {
    throw 'Could not determine the uv tool directory.'
}
$bin = "$($binOut | Select-Object -First 1)".Trim()
if (![IO.Path]::IsPathRooted($bin)) {
    throw 'Could not determine the uv tool directory.'
}

$project = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { '' }
$packageSource = if ($project -and (Test-Path -LiteralPath (Join-Path $project 'pyproject.toml') -PathType Leaf)) {
    $project
} else {
    'https://github.com/faizwashere/TrivyScan/archive/refs/heads/main.zip'
}

$destination = Join-Path $bin 'trivy.exe'
if (!$SkipTrivy) {
    $existing = Find-ExecutableOnPath -FileName 'trivy.exe' -PathEntries $sessionPath
    if ($existing -or (Test-Path -LiteralPath $destination -PathType Leaf)) {
        Write-Host 'Keeping the existing trivy.exe.'
    } else {
        [IO.Directory]::CreateDirectory($bin) | Out-Null
        if ($TrivyExe) {
            $source = Get-Item -LiteralPath $TrivyExe
            if ($source.PSIsContainer -or $source.Name -ne 'trivy.exe') {
                throw 'Provide the full path to the extracted official trivy.exe.'
            }
            [IO.File]::Copy($source.FullName, $destination, $false)
        } else {
            Install-OfficialTrivy -Destination $destination
        }
        Write-Host "Installed $destination"
    }
}

$targetExe = Join-Path $bin 'trivyscan.exe'
$running = @(Get-Process -Name 'trivyscan' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and ([IO.Path]::GetFullPath($_.Path) -ieq [IO.Path]::GetFullPath($targetExe)) })
if ($running.Count -gt 0) {
    throw 'Close any running TrivyScan window before installing or updating.'
}

& $uv tool install --reinstall-package trivyscan $packageSource
if ($LASTEXITCODE -ne 0) { throw 'TrivyScan installation failed.' }

# Keep Python and pip isolated. Only the user tool directory belongs on PATH.
$normBin = $bin.TrimEnd('\')
$userEntries = @(([Environment]::GetEnvironmentVariable('Path', 'User') -split ';') |
    Where-Object { $_ } | ForEach-Object { $_.Trim().Trim('"').TrimEnd('\') })
if ($userEntries -notcontains $normBin) {
    $env:Path = @($env:Path -split ';' | Where-Object { $_ -and $_.Trim().Trim('"').TrimEnd('\') -ne $normBin }) -join ';'
    & $uv tool update-shell
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure the user PATH.' }
}
$currentEntries = @(($env:Path -split ';') |
    Where-Object { $_ } | ForEach-Object { $_.Trim().Trim('"').TrimEnd('\') })
if ($currentEntries -notcontains $normBin) {
    $env:Path = if ($env:Path) { "$env:Path;$bin" } else { $bin }
}
& (Join-Path $bin 'trivyscan.exe') doctor
if ($LASTEXITCODE -ne 0) { throw 'Review the Trivy compatibility check above.' }
