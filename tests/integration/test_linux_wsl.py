"""Native Linux (Ubuntu/Debian) read-only integration and Debian packaging hygiene tests."""

from __future__ import annotations

import hashlib
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from trivyscan.setup.deb_builder import build_deb_artifact, stage_debian_tree
from trivyscan.inventory import InventoryAdapter, compare_debian_versions, detect_distro
from trivyscan.planner import is_protected_package
from trivyscan.setup import detect_trivy

REPO_ROOT = Path(__file__).resolve().parents[2]
IS_LINUX = platform.system() == "Linux"
INSTALLER = REPO_ROOT / "packaging/install-ubuntu.sh"


def test_documented_installer_checksum() -> None:
    digest = hashlib.sha256(INSTALLER.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert f"{digest}  $setup" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")


@pytest.mark.skipif(not IS_LINUX, reason="Ubuntu installer requires bash")
@pytest.mark.parametrize("scenario", ["missing", "manual", "installed", "bad-key"])
def test_ubuntu_installer_one_transaction(tmp_path: Path, scenario: str) -> None:
    # Isolate the absolute-path check from Trivy on the development machine.
    script = tmp_path / "installer.sh"
    script.write_text(INSTALLER.read_text().replace("/usr/bin/trivy", '"$PATH/trivy"'))

    def stub(name: str, body: str) -> None:
        exe = tmp_path / name
        exe.write_text("#!/bin/bash\n" + body + "\n", encoding="utf-8")
        exe.chmod(0o755)

    for name in ("mktemp", "mkdir", "rm"):
        (tmp_path / name).symlink_to(shutil.which(name))
    stub("sudo", 'echo "$@" >> "$LOG"')
    stub("dpkg-query", "echo installed" if scenario == "installed" else "exit 1")
    stub("curl", "exit 0" if scenario in ("missing", "bad-key") else "exit 1")
    stub("sha256sum", "exit 1" if scenario == "bad-key" else "exit 0")
    stub("apt-get", 'if [[ $* == *"download trivy" ]]; then : > trivy_1_amd64.deb; fi')
    stub("dpkg-deb", "echo trivy")
    if scenario == "manual":
        stub("trivy", "exit 1")
    log = tmp_path / "calls"
    result = subprocess.run(
        ["/bin/bash", str(script)], env={"PATH": str(tmp_path), "LOG": str(log)},
        capture_output=True, text=True, timeout=10,
    )
    assert (result.returncode == 0) == (scenario != "bad-key"), result.stderr
    calls = log.read_text().splitlines()
    assert calls[0].startswith("apt-get update ")
    if scenario == "bad-key":
        assert len(calls) == 1
    elif scenario == "missing":
        assert len(calls) == 2
        assert calls[1].startswith("apt install trivyscan /tmp/trivyscan-install.")
        assert calls[1].endswith("/trivy_1_amd64.deb")
    else:
        assert calls[1:] == ["apt install trivyscan"]


def test_debian_packaging_metadata_and_maintainer_script_hygiene(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage_debian_tree(REPO_ROOT, stage)

    control_text = (stage / "DEBIAN" / "control").read_text(encoding="utf-8")
    assert "Package: trivyscan" in control_text
    assert "Suggests: trivy" in control_text
    # Must NOT have a strict Depends on trivy (offline import/demo must install without trivy)
    for line in control_text.splitlines():
        if line.startswith("Depends:"):
            assert "trivy" not in line

    assert (stage / "usr" / "bin" / "trivyscan").is_file()
    assert (stage / "usr" / "lib" / "python3" / "dist-packages" / "trivyscan" / "cli.py").is_file()

    # Maintainer scripts must NEVER touch network, apt/dpkg, keys, or user reports
    forbidden_tokens = ("curl", "wget", "apt-get", "apt ", "dpkg ", "gpg", "trivy ", "rm -rf")
    for script_name in ("postinst", "postrm"):
        script_text = (stage / "DEBIAN" / script_name).read_text(encoding="utf-8")
        code_lines = [
            ln.strip().lower()
            for ln in script_text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        joined = "\n".join(code_lines)
        for tok in forbidden_tokens:
            assert tok not in joined, f"Forbidden operation '{tok}' found in {script_name}"


@pytest.mark.skipif(not IS_LINUX, reason="Linux-only dpkg/apt/dpkg-deb read-only integration checks")
def test_native_linux_dpkg_apt_trivy_and_deb_build(tmp_path: Path) -> None:
    distro = detect_distro()
    assert distro.supported is True
    assert distro.distro_id in ("ubuntu", "debian")

    # Cross-check pure-Python Debian version comparator against real `dpkg --compare-versions`
    pairs = [
        ("1.0~beta1-1", "1.0-1", "lt"),
        ("1:1.0-1", "2.9-9", "gt"),
        ("3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.4", "lt"),
        ("2.6.1-2build1", "2.6.1-2build1", "eq"),
    ]
    for a, b, op in pairs:
        rc = subprocess.run(["dpkg", "--compare-versions", a, op, b], check=False).returncode
        assert rc == 0
        py_cmp = compare_debian_versions(a, b)
        assert (op == "lt" and py_cmp == -1) or (op == "gt" and py_cmp == 1) or (op == "eq" and py_cmp == 0)

    # Read-only dpkg-query and apt-cache policy on base package `bash`
    inv = InventoryAdapter(distro=distro)
    bash_pkg = inv.get_installed_package("bash")
    assert bash_pkg is not None
    assert bash_pkg.version != ""
    bash_cand = inv.get_apt_candidate("bash")
    assert bash_cand.installed_version == bash_pkg.version

    # Read-only unprivileged `apt-get -s -o Debug::NoLocking=true --only-upgrade` dry-run check
    sim = inv.simulate_upgrade(["bash"], is_protected_fn=is_protected_package)
    assert sim.simulation_digest != "not-run"

    # Read-only Trivy detection if trivy is installed
    if shutil.which("trivy"):
        st = detect_trivy(inventory=inv)
        assert st.kind.value == "INSTALLED"
        assert st.version != ""

    # Rootless .deb build and inspection via dpkg-deb
    if shutil.which("dpkg-deb"):
        deb_file = build_deb_artifact(REPO_ROOT, tmp_path)
        assert deb_file.is_file()
        info = subprocess.run(
            ["dpkg-deb", "--info", str(deb_file)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "Package: trivyscan" in info
        contents = subprocess.run(
            ["dpkg-deb", "--contents", str(deb_file)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "./usr/bin/trivyscan" in contents
