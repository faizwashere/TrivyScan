# TrivyScan (`trivyscan`)

Independent, terminal-native CLI/TUI wrapper over an existing upstream Trivy installation for authorized local Ubuntu/Debian administration over SSH. Not affiliated with Aqua Security.

## Core Principles & Boundaries
- **Thin read-only wrapper over upstream Trivy:** Detects and reuses an installed `trivy` executable (`>= 0.45.0`). TrivyScan **never** bundles, forks, maintains, or automatically upgrades Trivy or its vulnerability database, and **excludes `trivy` itself from all host remediation plans**.
- **Offline-capable:** Works without Trivy installed for offline report import (`trivyscan import`) and synthetic demo (`trivyscan demo`).
- **Conservative remediation planning:** Verifies local `dpkg-query` ownership, native Debian Policy §5.6.12 version comparison, `apt-cache policy` repository origin, protected-package rules, and unprivileged `apt-get -s --only-upgrade` dry-run simulation before permitting plan approval.
- **Package changes:** The TUI and `trivyscan fix --interactive` can upgrade system packages via sudo after approval. For simulation only, use `trivyscan fix --dry-run` without `--interactive`.

## Quick Start (WSL Ubuntu / Ubuntu 24.04 / Debian 12+)

```bash
python3 -m venv ~/.cache/trivyscan-venv
~/.cache/trivyscan-venv/bin/pip install -e ".[dev]"

# Verify environment and upstream Trivy detection
~/.cache/trivyscan-venv/bin/trivyscan doctor

# Launch the five-view TUI with synthetic fixtures (no Trivy or privileges needed)
~/.cache/trivyscan-venv/bin/trivyscan demo

# Import an existing Trivy JSON report and inspect
~/.cache/trivyscan-venv/bin/trivyscan import fixtures/before.synthetic.json
~/.cache/trivyscan-venv/bin/trivyscan plan --simulate
```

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

## Debian Package Preparation (`.deb`)
Source packaging metadata is prepared under `packaging/debian/` (`control`, `rules`, `changelog`, `copyright`, `postinst`, `postrm`).
- Uses `Suggests: trivy (>= 0.45.0)` rather than a strict `Depends` so offline report-import installations succeed without a Trivy APT repository.
- Maintainer scripts perform **zero** network calls, repository/key edits, vulnerability scans, or deletions of user-owned `~/.local/share/trivyscan` data.
- Build a local rootless `.deb` artifact for disposable VM testing:
  ```bash
  python3 packaging/stage_deb.py
  # Produces dist/trivyscan_0.1.0-1_all.deb
  # Future end-state after signed repository publication: sudo apt install trivyscan
  ```

## Known Limitations
- **Distro scope:** APT inventory and dry-run simulation target Ubuntu and Debian only (`os-pkgs`); language/container artifacts and other Linux families are classified `UNSUPPORTED` in MVP.
- **Unprivileged scan visibility:** Running `trivyscan scan` as an ordinary user marks unreadable system paths as `PARTIAL` rather than clean.

## License

Created by [faizwashere](https://github.com/faizwashere). Distributed under the [MIT License](LICENSE). Keep the copyright and permission notice in copies or substantial portions of the software.
