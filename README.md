# TrivyScan (`trivyscan`)

Independent, terminal-native CLI/TUI wrapper over an existing upstream Trivy installation for authorized local Ubuntu/Debian administration over SSH. Not affiliated with Aqua Security.

## Core Principles & Boundaries
- **Thin read-only wrapper over upstream Trivy:** Detects and reuses an installed `trivy` executable (`>= 0.45.0`). TrivyScan **never** bundles, forks, maintains, or automatically upgrades Trivy or its vulnerability database, and **excludes `trivy` itself from all host remediation plans**.
- **Offline-capable:** Works without Trivy installed for offline report import (`trivyscan import`) and synthetic demo (`trivyscan demo`).
- **Conservative remediation planning:** Verifies local `dpkg-query` ownership, native Debian Policy §5.6.12 version comparison, `apt-cache policy` repository origin, protected-package rules, and unprivileged `apt-get -s --only-upgrade` dry-run simulation before permitting plan approval.
- **Package changes:** The TUI and `trivyscan fix --interactive` can upgrade system packages via sudo after approval. For simulation only, use `trivyscan fix --dry-run` without `--interactive`.

## Install on Ubuntu 24.04 LTS

Use a regular user account. Only the Ubuntu prerequisite packages need sudo.
The following commands install [commit 8af3451](https://github.com/faizwashere/TrivyScan/commit/8af3451c903c470400b2daf43307e2c471764cc6) in an isolated Python environment. Tested on Ubuntu 24.04 under WSL 2. Native Ubuntu testing is pending.

```bash
sudo apt update
sudo apt install curl pipx
pipx ensurepath
export PATH="$HOME/.local/bin:$PATH"

curl -fL --retry 2 https://github.com/faizwashere/TrivyScan/archive/8af3451c903c470400b2daf43307e2c471764cc6.tar.gz -o trivyscan.tar.gz &&
  echo '5152d16e8f6b7889b73c7b90cef4b85aaac744a2cde644c043c51aeb20e3dfe5  trivyscan.tar.gz' | sha256sum -c - &&
  pipx install ./trivyscan.tar.gz
```

If the checksum fails, stop and check the download against this README. To remove the application later, run `pipx uninstall trivyscan`.

### Can I use APT directly?

This project has no published APT repository yet. **`sudo apt install trivyscan` requires a configured repository that provides the package.** Ubuntu 24.04's default Textual and Typer packages are older than the current Debian package requires. Use the installation above on Ubuntu 24.04.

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

The progress view shows elapsed time and an estimated range. If the estimate expires, the remaining time becomes unknown. The estimate is approximate and does not measure completion.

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

## Development and local Debian builds

From a source checkout on Ubuntu with Python 3.11+, `python3-venv` and `dpkg-deb` available, run the tests and build a local package without sudo.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/python packaging/stage_deb.py
apt-get -s install ./dist/trivyscan_0.1.0-1_all.deb
```

The last command simulates dependency resolution. Only on a compatible test system where the simulation succeeds, install the verified local build with `sudo apt install ./dist/trivyscan_0.1.0-1_all.deb`. Use one installation method per system. Trivy is optional and remains user-managed.

## Known Limitations
- **Distro scope:** APT inventory and dry-run simulation target Ubuntu and Debian only (`os-pkgs`); language/container artifacts and other Linux families are classified `UNSUPPORTED` in MVP.
- **Unprivileged scan visibility:** Running `trivyscan scan` as an ordinary user marks unreadable system paths as `PARTIAL` rather than clean.

## License

Created by [faizwashere](https://github.com/faizwashere). Distributed under the [MIT License](LICENSE). Keep the copyright and permission notice in copies or substantial portions of the software.
