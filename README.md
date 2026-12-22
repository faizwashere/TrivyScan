# TrivyScan (`trivyscan`)

TrivyScan is a terminal app for reviewing Trivy reports on Windows and Linux. Ubuntu and Debian also support local APT remediation planning. TrivyScan is independent of Aqua Security.

## Core Principles & Boundaries
- **Thin read-only wrapper over upstream Trivy:** Detects and reuses an installed `trivy` executable (`>= 0.45.0`). TrivyScan **never** bundles, forks, maintains, or automatically upgrades Trivy or its vulnerability database, and **excludes `trivy` itself from all host remediation plans**.
- **Offline-capable:** Works without Trivy installed for offline report import (`trivyscan import`) and synthetic demo (`trivyscan demo`).
- **Conservative remediation planning:** Verifies local `dpkg-query` ownership, native Debian Policy §5.6.12 version comparison, `apt-cache policy` repository origin, protected-package rules, and unprivileged `apt-get -s --only-upgrade` dry-run simulation before permitting plan approval.
- **Package changes:** The TUI and `trivyscan fix --interactive` can upgrade system packages via sudo after approval. For simulation only, use `trivyscan fix --dry-run` without `--interactive`.

## Releases & Direct Downloads

Prebuilt installers and packages are available on [**GitHub Releases**](https://github.com/faizwashere/TrivyScan/releases/latest):

| Platform | Asset | Usage |
|---|---|---|
| **Windows 10 / 11 (x64)** | `trivyscan-windows-setup.cmd` / `install-windows.ps1` | Double-click `trivyscan-windows-setup.cmd` (or run `install-windows.ps1` in PowerShell). Automatically installs `uv` if needed, downloads & SHA-256-verifies official `trivy.exe` if missing, installs `trivyscan`, and configures your user `PATH`. |
| **Ubuntu 24.04 LTS (`.deb`)** | `trivyscan_0.1.3-1_all.deb` | Direct Debian package (`sudo apt install ./trivyscan_0.1.3-1_all.deb`), or use the signed APT repository below for automatic updates and one-transaction Trivy setup. |
| **All platforms** | `SHA256SUMS` | SHA-256 digests for every release asset. |

## Install on Windows 10 and 11

No WSL, pre-installed Python, or administrator privileges are required. If [uv](https://docs.astral.sh/uv/) is not installed yet, the installer automatically installs it via `winget` (`winget install --id astral-sh.uv -e`) and sets up an isolated Python 3.11+ runtime.

### Automatic install from GitHub (sets PATH and installs Trivy if missing)

Download and run `trivyscan-windows-setup.cmd` from [GitHub Releases](https://github.com/faizwashere/TrivyScan/releases/latest), or run the following directly in PowerShell as your normal Windows user. It downloads the [Windows installer](packaging/install-windows.ps1), verifies its SHA-256 checksum, detects Windows x64, automatically downloads and SHA-256-verifies the official Windows `trivy.exe` release if `trivy.exe` is not already on `PATH`, installs `trivyscan` into your isolated user tool environment, and configures your Windows user `PATH` (plus the current PowerShell session) so both commands work from any directory.

```powershell
$ErrorActionPreference = 'Stop'
$setup = Join-Path ([IO.Path]::GetTempPath()) "install-windows-$([guid]::NewGuid().ToString('N')).ps1"
try {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/faizwashere/TrivyScan/main/packaging/install-windows.ps1' -OutFile $setup
    if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant() -cne '4d7ec359b2574cfeb9f8d799aaa252ebd2dcbd88e6183756ae634db6fa9e77e2') {
        throw 'Installer SHA-256 checksum mismatch.'
    }
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
    & $setup
} finally {
    Remove-Item -LiteralPath $setup -Force -ErrorAction SilentlyContinue
}
```

If you already cloned or extracted this repository, you can also run the installer directly from the checkout:

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\install-windows.ps1
```

Optional installer flags:
- `-TrivyExe "C:\path\to\trivy.exe"` — Copy an already-downloaded official `trivy.exe` into your user tool directory instead of downloading it.
- `-SkipTrivy` — Install `trivyscan` and configure `PATH` without installing Trivy (for offline report import and demo mode).

Existing `trivy.exe` installations on `PATH` are left untouched, and future Trivy updates remain user-managed. Verify and launch from any directory:

```powershell
trivy --version
trivyscan doctor
trivyscan
```

### Windows alternative without uv

For a private installation without changing PATH, run the following from the folder containing `pyproject.toml`. No WSL or administrator privileges are needed.

```powershell
py -3 -m venv "$env:LOCALAPPDATA\TrivyScan\venv"
$scripts = "$env:LOCALAPPDATA\TrivyScan\venv\Scripts"
& "$scripts\python.exe" -m pip install .
& "$scripts\trivyscan.exe" doctor
& "$scripts\trivyscan.exe" demo
```

To open TrivyScan again, run `& "$env:LOCALAPPDATA\TrivyScan\venv\Scripts\trivyscan.exe"`. The **Import** action accepts existing Trivy JSON reports. You can review findings, compare reports, browse history and export results. The Windows Plan tab is read-only. APT simulation and package upgrades require Ubuntu or Debian.

The doctor command checks an existing `trivy.exe` on your Windows PATH. Import and demo also work without it. Native testing covered Windows 11 x64, Trivy version detection and report workflows. Live Windows scans are unverified.

New histories use `%LOCALAPPDATA%\TrivyScan\trivyscan.db`. TrivyScan continues using an existing `%USERPROFILE%\.local\share\trivyscan\trivyscan.db`. An explicit `--db` or `XDG_DATA_HOME` takes precedence.

## Install on Ubuntu 24.04 LTS

The [project APT repository](https://github.com/faizwashere/TrivyScan/tree/main/apt) publishes **trivyscan 0.1.3-1** for Ubuntu 24.04 (Noble). You can also download `trivyscan_0.1.3-1_all.deb` directly from [GitHub Releases](https://github.com/faizwashere/TrivyScan/releases/latest) and install it with `sudo apt install ./trivyscan_0.1.3-1_all.deb`. Tested in a clean amd64 Ubuntu container on WSL 2. Native Ubuntu testing is pending.

The package includes private Python libraries under `/usr/lib/trivyscan`. It leaves system Python libraries and existing Trivy installations alone. If you used the earlier pipx instructions, run `pipx uninstall trivyscan` first so the old command does not shadow `/usr/bin/trivyscan`.

### Move an existing installation to the new URL

If you set up the old `apt` branch using this guide, replace the dedicated source file once. The signing key is unchanged. New installations can skip to the next section.

```bash
echo 'deb [signed-by=/etc/apt/keyrings/trivyscan.gpg] https://raw.githubusercontent.com/faizwashere/TrivyScan/main/apt/noble/ ./' |
  sudo tee /etc/apt/sources.list.d/trivyscan.list >/dev/null
sudo apt update
apt policy trivyscan
```

### Add the signed repository once

Install the download tools if needed.

```bash
sudo apt update
sudo apt install ca-certificates curl
```

The publisher signs the repository. You do not need a personal signing key or a manual signing step. The following commands download the public key, check its SHA-256 digest, and limit that key to this APT source. They run no downloaded installer. The signing key fingerprint is `BA51 DEBF B889 6EED 30DC D536 5E3F C324 608D CC66`.

```bash
(
  set -eu
  base=https://raw.githubusercontent.com/faizwashere/TrivyScan/main/apt
  key=$(mktemp)
  trap 'rm -f "$key"' EXIT
  curl -fsSL --retry 3 "$base/trivyscan.gpg" -o "$key"
  echo "51cc87f3dd155483b46c7a79079a6421ad2fd44985c2025cb7358e42f4376cff  $key" | sha256sum -c -
  sudo install -D -m 0644 "$key" /etc/apt/keyrings/trivyscan.gpg
  echo "deb [signed-by=/etc/apt/keyrings/trivyscan.gpg] $base/noble/ ./" |
    sudo tee /etc/apt/sources.list.d/trivyscan.list >/dev/null
)
```

### Install TrivyScan and any missing Trivy dependency

If verification fails, stop. Once the repository is configured, run the following as your normal user. The [Ubuntu installer](packaging/install-ubuntu.sh) checks your PATH and dpkg first. If Trivy is missing, it downloads the official package using [Aqua's signed APT repository](https://www.trivy.dev/docs/latest/getting-started/installation/) and installs both packages in one APT transaction. There is no separate Trivy confirmation. You may still need to enter your sudo password.

```bash
(
  set -eu
  setup=$(mktemp)
  trap 'rm -f "$setup"' EXIT
  curl -fsSL --retry 3 https://raw.githubusercontent.com/faizwashere/TrivyScan/main/packaging/install-ubuntu.sh -o "$setup"
  echo "509d8b01ae9b4d103d4d2e646e25828eb6af051e5c6406b80e4ae270e5fc0cbd  $setup" | sha256sum -c -
  bash "$setup"
)
trivyscan --version
```

The installer uses a temporary Aqua key and package index. It leaves existing Trivy installations and repositories alone. If you have no permanent Aqua repository, maintain Trivy separately. If either checksum fails, check this guide for an updated installer before retrying.

For **TrivyScan only**, including offline demo and import use, skip the installer and run these commands instead. A plain APT install cannot detect a manual Trivy installation.

```bash
sudo apt update
sudo apt install trivyscan
trivyscan --version
```

The CLI reports the application version (`0.1.3`). Use `apt policy trivyscan` to see the Debian revision and package source.

## First run

```bash
trivyscan --version
trivyscan doctor
trivyscan demo
```

The demo uses built-in sample data. Use **1–5** or **←/→** to switch views, **↑/↓** to move through rows, **Enter** for details, **Esc** to go back and **Q** to quit. Run `trivyscan` without arguments to open your local workspace.

To review an existing Trivy JSON report, replace `report.json` with its path.

```bash
trivyscan import report.json
trivyscan history
trivyscan findings
```

Demo and import work without Trivy. Run `trivyscan setup` for read-only dependency guidance. The application does not install or upgrade Trivy.

### Folder picker and timing

Use **/** to filter folders or paste a full path. Press **Enter** to open a folder, **←** to go up, **Space** to select and **.** to show hidden folders. Check the displayed target before starting. Cancel has focus by default.

The timer shows elapsed time immediately. The estimate uses up to five recent local runs with the same target and options. It shows `unknown` when no matching history exists, a database download is expected, or the estimate has expired. Failed runs do not count toward the estimate.

TrivyScan accepts up to 256 MiB of locally generated JSON and 50 MiB for manually imported files. Larger reports fail validation without partial results. Failed reports have no valid finding count.

## CLI Commands
- `trivyscan` — Open full-screen interactive Textual TUI (`1 Overview`, `2 Findings`, `3 Plan`, `4 Compare`, `5 History`).
- `trivyscan demo` — Launch TUI with built-in synthetic `demo-before` / `demo-after` fixtures.
- `trivyscan doctor` / `trivyscan setup` — Read-only OS, Python, and upstream Trivy readiness check.
- `trivyscan scan --target <dir> --mode filesystem` — Disclose scope and run a read-only local vulnerability scan with existing upstream Trivy.
- `trivyscan import <report.json>` — Validate and store a local Trivy JSON report by SHA-256.
- `trivyscan findings [--severity CRITICAL,HIGH]` — Display normalized findings table.
- `trivyscan plan [--simulate]` / `trivyscan fix --dry-run` — Evaluate conservative policy and run unprivileged `apt-get -s` dry-run simulation.
- `trivyscan compare --before <id> --after <id>` — Compare two stored reports with scope/DB provenance qualification.
- `trivyscan history` — List stored reports and status (`COMPLETE`, `PARTIAL`, `ERROR`, `DEMO`).
- `trivyscan report --format json|csv --output <file>` — Export sanitized local JSON or formula-safe CSV.

## Select fixes in Plan

Open **Plan** with **3** and press **D** for a dry-run. Press **Enter** on a row to see why it is available or blocked. A single eligible upgrade starts selected.

- **Space** toggles a fix. TrivyScan marks required companion upgrades with `[+]`. Clearing a requirement also clears fixes that depend on it. Shared requirements stay selected while another selected fix needs them.
- **Ctrl+A** selects or clears all eligible fixes in the current plan. Protected packages and dependencies outside the eligible set require manual review.
- **A** rechecks the selected versions together and opens the approval dialog. Review the package list before approving. Related upgrades run in one APT transaction.

“Awaiting vendor fix” means the report lists no fixed version. Check the vendor advisory for current availability. Use **Compare** with a comparable follow-up report to verify remediation.

## Update or remove

On Ubuntu, run `sudo apt update` and then `sudo apt install --only-upgrade trivyscan` to update TrivyScan. On Windows, rerun the Windows installer above to update TrivyScan, or run `uv tool uninstall trivyscan` to remove it.

To uninstall the Ubuntu package and stop receiving repository updates, run the commands below. Your local report history remains in place.

```bash
sudo apt remove trivyscan
sudo rm -f /etc/apt/sources.list.d/trivyscan.list /etc/apt/keyrings/trivyscan.gpg
sudo apt update
```

## Development

From a source checkout with Python 3.11 or later and venv support, run the tests as a regular user.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest -q
```

See the [Ubuntu packaging guide](packaging/README.md) for the offline build, release checks and signing process.

## Known Limitations
- **Distro scope:** APT inventory and dry-run simulation target Ubuntu and Debian only (`os-pkgs`); language/container artifacts and other Linux families are classified `UNSUPPORTED` in MVP.
- **Unprivileged scan visibility:** Running `trivyscan scan` as an ordinary user marks unreadable system paths as `PARTIAL` rather than clean.

## License

Created by [faizwashere](https://github.com/faizwashere). Distributed under the [MIT License](LICENSE). Keep the copyright and permission notice in copies or substantial portions of the software.
