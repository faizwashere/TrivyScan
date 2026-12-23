# Installs Windows offline-report support from a trusted local source as a normal user.
[CmdletBinding(DefaultParameterSetName = 'Checkout')]
param(
    [Parameter(ParameterSetName = 'Checkout')][string]$Checkout,
    [Parameter(Mandatory = $true, ParameterSetName = 'Artifact')][string]$Artifact,
    [Parameter(Mandatory = $true, ParameterSetName = 'Artifact')]
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or [Environment]::OSVersion.Platform -ne 'Win32NT') {
    throw 'This installer is for Windows only.'
}

function Find-ExecutableOnPath {
    param([string]$FileName)
    foreach ($raw in ($env:Path -split ';')) {
        if (!$raw) { continue }
        $dir = $raw.Trim().Trim('"')
        if ($dir -and [IO.Path]::IsPathRooted($dir)) {
            $candidate = Join-Path $dir $FileName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
        }
    }
    return $null
}

function Get-ArtifactSha256 {
    param([string]$Path)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($Path)
        try {
            return [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '')
        } finally { $stream.Dispose() }
    } finally { $sha256.Dispose() }
}

# Resolve and validate the source before invoking any package tool.
$stage = $null
try {
    if ($PSCmdlet.ParameterSetName -eq 'Artifact') {
        $source = Get-Item -LiteralPath $Artifact
        if ($source.PSIsContainer -or $source.Name -notmatch '^trivyscan-[A-Za-z0-9_.+!-]+\.whl$') {
            throw 'Provide a local TrivyScan release wheel (.whl) and its independently obtained SHA-256.'
        }
        $stage = Join-Path ([IO.Path]::GetTempPath()) ('trivyscan-install-' + [guid]::NewGuid().ToString('N'))
        [IO.Directory]::CreateDirectory($stage) | Out-Null
        $packageSource = Join-Path $stage $source.Name
        [IO.File]::Copy($source.FullName, $packageSource, $false)
        if ((Get-ArtifactSha256 -Path $packageSource) -ine $ExpectedSha256) {
            throw 'TrivyScan artifact SHA-256 verification failed. Nothing installed.'
        }
    } else {
        if (!$Checkout) {
            $Checkout = Split-Path -Parent $PSScriptRoot
        }
        $project = Get-Item -LiteralPath $Checkout
        if (!$project.PSIsContainer -or
            !(Test-Path -LiteralPath (Join-Path $project.FullName 'pyproject.toml') -PathType Leaf) -or
            !(Test-Path -LiteralPath (Join-Path $project.FullName 'src\trivyscan') -PathType Container)) {
            throw 'Provide a trusted local TrivyScan checkout with -Checkout, or use -Artifact and -ExpectedSha256.'
        }
        $packageSource = $project.FullName
    }

    $uv = Find-ExecutableOnPath -FileName 'uv.exe'
    if (!$uv) {
        throw 'Install uv separately, then rerun from a shell with uv.exe on PATH. No dependencies were installed.'
    }
    $binOut = & $uv tool dir --bin
    if ($LASTEXITCODE -ne 0 -or !$binOut) { throw 'Could not determine the uv tool directory.' }
    $bin = "$($binOut | Select-Object -First 1)".Trim()
    if (![IO.Path]::IsPathRooted($bin)) { throw 'Could not determine the uv tool directory.' }
    $targetExe = Join-Path $bin 'trivyscan.exe'
    $running = @(Get-Process -Name 'trivyscan' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and ([IO.Path]::GetFullPath($_.Path) -ieq [IO.Path]::GetFullPath($targetExe)) })
    if ($running.Count -gt 0) { throw 'Close any running TrivyScan window before installing or updating.' }

    & $uv tool install --reinstall-package trivyscan $packageSource
    if ($LASTEXITCODE -ne 0) { throw 'TrivyScan installation failed.' }
    Write-Host 'Windows supports existing report import, review, comparison, history and export only.'
    Write-Host 'Live scans and APT actions require a supported Linux host. Trivy and PATH were not changed.'
    Write-Host "Launch: & `"$targetExe`""
} finally {
    if ($stage -and (Test-Path -LiteralPath $stage -PathType Container)) {
        # This exact directory was created above; never remove the user's source artifact.
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
