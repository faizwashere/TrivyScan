# TrivyScan (`trivyscan`)

TrivyScan is a terminal app for reviewing Trivy reports on Windows and Linux. Ubuntu and Debian also support local APT remediation planning. TrivyScan is independent of Aqua Security.

## Core Principles & Boundaries
- **Thin read-only wrapper over upstream Trivy:** Detects and reuses an installed `trivy` executable (`>= 0.45.0`). TrivyScan **never** bundles, forks, maintains, or automatically upgrades Trivy or its vulnerability database, and **excludes `trivy` itself from all host remediation plans**.
- **Offline-capable:** Works without Trivy installed for offline report import (`trivyscan import`) and synthetic demo (`trivyscan demo`).
- **Conservative remediation planning:** Verifies local `dpkg-query` ownership, native Debian Policy §5.6.12 version comparison, `apt-cache policy` repository origin, protected-package rules, and unprivileged `apt-get -s --only-upgrade` dry-run simulation before permitting plan approval.
- **Package changes:** The TUI and `trivyscan fix --interactive` can upgrade system packages via sudo after approval. For simulation only, use `trivyscan fix --dry-run` without `--interactive`.

## Install on Windows for offline review

Windows supports existing JSON reports, comparison, history, export and demo. The Plan tab is read-only. Live scanning requires Linux. APT simulation and upgrades require Ubuntu or Debian.

With `uv.exe` already on PATH, run the installer from a trusted checkout as a normal user. It prints the full launch path. It leaves Trivy and PATH alone. The installer uses local TrivyScan source, although uv may download Python and dependencies.

```powershell
.\packaging\install-windows.ps1 -Checkout .
```

For a local release wheel, obtain the expected SHA-256 separately from a trusted release manifest. Substitute the actual path and digest below. The installer rejects a missing or mismatched digest.

```powershell
.\packaging\install-windows.ps1 -Artifact .\trivyscan-0.1.5-py3-none-any.whl -ExpectedSha256 '<64 hex characters>'
```

Use the scripts from this checkout. Older published Windows launchers may download mutable source or install additional software.

New histories use `%LOCALAPPDATA%\TrivyScan\trivyscan.db`. TrivyScan continues using an existing `%USERPROFILE%\.local\share\trivyscan\trivyscan.db`. An explicit `--db` or `XDG_DATA_HOME` takes precedence.

## Install on Ubuntu 24.04 LTS

The [project APT repository](https://github.com/faizwashere/TrivyScan/tree/main/apt) publishes **trivyscan 0.1.5-1** for Ubuntu 24.04 (Noble). You can also download `trivyscan_0.1.5-1_all.deb` directly from [GitHub Releases](https://github.com/faizwashere/TrivyScan/releases/latest) and install it with `sudo apt install ./trivyscan_0.1.5-1_all.deb`. Tested in a clean amd64 Ubuntu container on WSL 2. Native Ubuntu testing is pending.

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

The CLI reports the application version (`0.1.5`). Use `apt policy trivyscan` to see the Debian revision and package source.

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

## Local retention

Raw JSON can contain sensitive paths. Reports stay in the local SQLite database until you remove them. Preview raw reports older than 30 days with `trivyscan prune --older-than-days 30`. Add `--apply` to clear their stored bytes. The age is measured from the first stored copy of each digest. Normalized findings, hashes, plans, approvals and action history remain. SQLite may reuse the freed space internally. This operation does not securely erase backups or guarantee a smaller database file.

## Select fixes in Plan

Open **Plan** with **3** and press **D** for a dry-run. Press **Enter** on a row to see why it is available or blocked, affected file paths, and manual remediation commands for protected, kernel, or language packages. A single eligible upgrade starts selected.

- **Space** toggles a fix. TrivyScan marks required companion upgrades with `[+]`. Clearing a requirement also clears fixes that depend on it. Shared requirements stay selected while another selected fix needs them.
- **Ctrl+A** selects or clears all eligible fixes in the current plan. Protected packages and dependencies outside the eligible set require manual review.
- **A** rechecks the selected versions together and opens the approval dialog. Review the package list before approving. Related upgrades run in one APT transaction.

For an attended CLI review, use `trivyscan fix --interactive --scan <id>`. In either interface, check the versions and type the first 12 characters of the displayed plan hash. The executor reloads the saved plan and checks its full hash, the latest decision, inventory and simulation. Approval expires after 15 minutes or at plan expiry, whichever comes first. After an interrupted execution, inspect package state and rescan. SQLite guards against accidental changes to audit rows. Anyone with direct write access to the database file can still tamper with it.

“Awaiting vendor fix” means the report lists no fixed version. Check the vendor advisory for current availability. Use **Compare** with a comparable follow-up report to verify remediation.

## Update or remove

On Ubuntu, run `sudo apt update` and then `sudo apt install --only-upgrade trivyscan` (or `sudo apt upgrade`) to update TrivyScan. On Windows, rerun the Windows installer above to update TrivyScan, or run `uv tool uninstall trivyscan` to remove it.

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
.venv/bin/python -m ruff check src tests packaging
.venv/bin/python -m mypy src
.venv/bin/python -m pytest -q
```

See the [Ubuntu packaging guide](packaging/README.md) for the offline build, release checks and signing process.

## Known Limitations
- **Distro scope:** APT inventory and dry-run simulation target Ubuntu and Debian only (`os-pkgs`); language/container artifacts and other Linux families are classified `UNSUPPORTED` in MVP.
- **Unprivileged scan visibility:** Running `trivyscan scan` as an ordinary user marks unreadable system paths as `PARTIAL` rather than clean.

## License

Created by [faizwashere](https://github.com/faizwashere). Distributed under the [MIT License](LICENSE). Keep the copyright and permission notice in copies or substantial portions of the software.
