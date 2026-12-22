"""Rootless Debian (.deb) staging and dpkg-deb build helper for local verification.

Packaging requirements
- No network access, no nested APT calls, no vulnerability scans in maintainer scripts.
- Suggests (does not hard-Depend on) trivy so offline import/demo works without Trivy.
- Installs /usr/bin/trivyscan and /usr/lib/python3/dist-packages/trivyscan.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from trivyscan import __version__

LAUNCHER_SCRIPT = """#!/usr/bin/python3
import sys
from trivyscan.cli import app

if __name__ == "__main__":
    sys.exit(app())
"""


def _write_lf(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = content.replace("\r\n", "\n")
    path.write_bytes(normalized.encode("utf-8"))
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def stage_debian_tree(repo_root: Path, staging_dir: Path, *, deb_revision: str = "1") -> Path:
    """Populate a clean Debian binary package staging tree ready for `dpkg-deb --build`."""
    pkg_version = f"{__version__}-{deb_revision}"
    src_pkg = repo_root / "src" / "trivyscan"
    deb_meta = repo_root / "packaging" / "debian"
    if not src_pkg.is_dir():
        raise FileNotFoundError(f"Missing package directory: {src_pkg}")

    # 1. /usr/bin/trivyscan
    _write_lf(staging_dir / "usr" / "bin" / "trivyscan", LAUNCHER_SCRIPT, mode=0o755)

    # 2. /usr/lib/python3/dist-packages/trivyscan
    dist_pkg = staging_dir / "usr" / "lib" / "python3" / "dist-packages" / "trivyscan"
    for file_path in sorted(src_pkg.rglob("*")):
        if "__pycache__" in file_path.parts or file_path.suffix in (".pyc", ".pyo"):
            continue
        if file_path.is_file():
            rel = file_path.relative_to(src_pkg)
            dest = dist_pkg / rel
            _write_lf(dest, file_path.read_text(encoding="utf-8"), mode=0o644)

    # 3. /usr/share/doc/trivyscan
    doc_dir = staging_dir / "usr" / "share" / "doc" / "trivyscan"
    _write_lf(doc_dir / "copyright", (deb_meta / "copyright").read_text(encoding="utf-8"), mode=0o644)
    _write_lf(doc_dir / "changelog.Debian", (deb_meta / "changelog").read_text(encoding="utf-8"), mode=0o644)

    # 4. DEBIAN/control, postinst, postrm
    installed_kb = max(
        1,
        sum(p.stat().st_size for p in staging_dir.rglob("*") if p.is_file()) // 1024,
    )
    binary_control = "\n".join(
        [
            "Package: trivyscan",
            f"Version: {pkg_version}",
            "Section: admin",
            "Priority: optional",
            "Architecture: all",
            f"Installed-Size: {installed_kb}",
            "Depends: python3 (>= 3.11), python3-rich (>= 13.7), python3-textual (>= 1.0), python3-typer (>= 0.12)",
            "Suggests: trivy (>= 0.45.0)",
            "Maintainer: faizwashere <16235007+faizwashere@users.noreply.github.com>",
            "Description: Local terminal frontend and remediation planner for upstream Trivy",
            " TrivyScan is an independent, terminal-native CLI/TUI wrapper over an existing",
            " upstream Trivy installation for authorized Ubuntu and Debian administration",
            " over SSH. Supports offline report import, read-only local scanning, APT",
            " dry-run upgrade simulation, and before/after comparison without modifying",
            " or automatically upgrading Trivy.",
            "",
        ]
    )
    debian_dir = staging_dir / "DEBIAN"
    _write_lf(debian_dir / "control", binary_control, mode=0o644)

    for script_name in ("postinst", "postrm"):
        raw_script = (deb_meta / script_name).read_text(encoding="utf-8")
        cleaned = "\n".join(line for line in raw_script.splitlines() if line.strip() != "#DEBHELPER#") + "\n"
        _write_lf(debian_dir / script_name, cleaned, mode=0o755)

    return staging_dir


def build_deb_artifact(repo_root: Path, output_dir: Path, *, deb_revision: str = "1") -> Path:
    """Build `trivyscan_<version>-<rev>_all.deb` rootlessly via `dpkg-deb --root-owner-group`."""
    dpkg_deb = shutil.which("dpkg-deb")
    if not dpkg_deb:
        raise RuntimeError("dpkg-deb executable not found (run inside Ubuntu/Debian).")

    output_dir.mkdir(parents=True, exist_ok=True)
    pkg_version = f"{__version__}-{deb_revision}"
    deb_path = output_dir / f"trivyscan_{pkg_version}_all.deb"

    # Stage inside /tmp (native Linux ext4) so Unix permissions (0755 on DEBIAN/scripts) are exact
    # even when the repository resides on a Windows-mounted /mnt/c filesystem under WSL.
    with tempfile.TemporaryDirectory(prefix="trivyscan-deb-") as tmp:
        stage = Path(tmp) / "stage"
        stage.mkdir(mode=0o755)
        stage_debian_tree(repo_root, stage, deb_revision=deb_revision)
        try:
            os.chmod(stage / "DEBIAN", 0o755)
        except OSError:
            pass
        proc = subprocess.run(
            [dpkg_deb, "--root-owner-group", "--build", str(stage), str(deb_path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            shell=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"dpkg-deb failed ({proc.returncode}): {proc.stderr or proc.stdout}")
    return deb_path
