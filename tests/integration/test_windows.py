"""Native Windows compatibility and installer checks using existing reports and local stubs."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from textual.widgets import Static

from trivyscan.inventory import InventoryAdapter, detect_distro
from trivyscan.models import TrivyStatus, TrivyStatusKind
from trivyscan.scanner import import_trivy_bytes
from trivyscan.setup import detect_trivy, run_doctor
from trivyscan.storage import Storage, default_db_path
from trivyscan.tui import TrivyScanApp

REPO_ROOT = Path(__file__).resolve().parents[2]
IS_WINDOWS = platform.system() == "Windows"
WINDOWS_INSTALLER = REPO_ROOT / "packaging/install-windows.ps1"
WINDOWS_CMD_LAUNCHER = REPO_ROOT / "packaging/trivyscan-windows-setup.cmd"


def test_windows_installer_has_no_remote_bootstrap_or_path_mutation() -> None:
    installer = WINDOWS_INSTALLER.read_text(encoding="utf-8")
    launcher = WINDOWS_CMD_LAUNCHER.read_text(encoding="utf-8")
    for forbidden in (
        "Invoke-WebRequest", "Invoke-RestMethod", "https://", "winget",
        "update-shell", "SetEnvironmentVariable", "$env:Path =", "-TrivyExe", "-SkipTrivy",
    ):
        assert forbidden not in installer
    for forbidden in ("https://", "Invoke-WebRequest", "ExecutionPolicy Bypass"):
        assert forbidden not in launcher
    assert "-ExpectedSha256" in installer
    assert "Get-ArtifactSha256" in installer


def test_windows_path_lookup_and_readiness(tmp_path, monkeypatch):
    monkeypatch.setattr("platform.system", lambda: "Windows")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "trivy.exe").touch()
    directory = tmp_path / "Program Files" / "Trivy"
    directory.mkdir(parents=True)
    (directory / "trivy.cmd").touch()
    monkeypatch.setenv("PATH", f'"{directory}"')
    check = Mock(return_value=(0, "Version: 0.77.0\r\n"))
    missing = detect_trivy(run_version_fn=check)
    assert missing.kind == TrivyStatusKind.MISSING
    check.assert_not_called()
    assert "trivy.exe" in run_doctor(trivy_status=missing).guidance
    exe = directory / "trivy.exe"
    exe.touch()
    status = detect_trivy(run_version_fn=check)
    check.assert_called_once_with(str(exe))
    report = run_doctor(trivy_status=status)
    assert report.trivy.version == "0.77.0"
    assert report.distro_name == "Windows"
    assert "Windows trivy.exe detected" in report.guidance
    assert "APT dry-run planning" not in report.guidance


def test_windows_history_retains_existing_database(tmp_path, monkeypatch):
    monkeypatch.setattr("platform.system", lambda: "Windows")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local Data"))
    assert default_db_path() == tmp_path / "Local Data/TrivyScan/trivyscan.db"
    legacy = tmp_path / ".local/share/trivyscan/trivyscan.db"
    legacy.parent.mkdir(parents=True)
    legacy.touch()
    assert default_db_path() == legacy
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "override"))
    assert default_db_path() == tmp_path / "override/trivyscan/trivyscan.db"


async def test_windows_plan_is_read_only():
    report = import_trivy_bytes(b"""{"SchemaVersion":2,"Results":[{"Target":"demo","Class":"os-pkgs",
        "Type":"ubuntu","Vulnerabilities":[{"VulnerabilityID":"DEMO-1","PkgName":"example",
        "InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}""")
    inventory = InventoryAdapter(distro=detect_distro(system_name="Windows"), cmd_runner=Mock())
    with Storage(":memory:") as storage:
        storage.save_scan(report.run, report.findings, report.raw_content)
        app = TrivyScanApp(storage, inventory=inventory, baseline_id=report.run.id,
                           trivy_status=TrivyStatus(TrivyStatusKind.MISSING))
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.press("3")
            await pilot.pause()
            assert "Windows report review only" in str(app.query_one("#plan-header", Static).render())
            screen = app.screen
            await pilot.press("d", "ctrl+a", "space", "a")
            await pilot.pause()
            assert app.screen is screen
            assert not app.fix_selection.selected
            inventory._run.assert_not_called()


@pytest.fixture(scope="session")
def windows_installer_stubs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    csc = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    if not IS_WINDOWS or not csc.is_file():
        pytest.skip("Windows csc.exe required for PowerShell installer shim")
    directory = tmp_path_factory.mktemp("win_stubs")
    source = directory / "uv.cs"
    executable = directory / "uv.exe"
    source.write_text(
        r'''
using System;
using System.IO;
class Program {
    static int Main(string[] args) {
        string log = Environment.GetEnvironmentVariable("MOCK_UV_LOG");
        string joined = string.Join(" ", args);
        File.AppendAllText(log, "uv " + joined + "\n");
        if (joined == "tool dir --bin") {
            Console.WriteLine(Environment.GetEnvironmentVariable("MOCK_UV_BIN"));
            return 0;
        }
        if (args.Length == 5 && args[0] == "tool" && args[1] == "install") {
            string source = args[4];
            if (!File.Exists(source) && !Directory.Exists(source)) return 3;
            File.AppendAllText(log, "PATH=" + Environment.GetEnvironmentVariable("PATH") + "\n");
            return Environment.GetEnvironmentVariable("MOCK_INSTALL_FAIL") == "1" ? 9 : 0;
        }
        return 1;
    }
}
''',
        encoding="utf-8",
    )
    subprocess.run([str(csc), "/nologo", f"/out:{executable}", str(source)], check=True, capture_output=True)
    return executable


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows installer requires Windows PowerShell")
@pytest.mark.parametrize("scenario", [
    "artifact", "bad-digest", "missing-digest", "invalid-digest", "missing-source",
    "install-failure", "checkout", "default-checkout", "no-uv", "cmd", "cmd-missing-script",
])
def test_windows_installer_local_sources_only(
    tmp_path: Path, windows_installer_stubs: Path, scenario: str,
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    if scenario != "no-uv":
        shutil.copy2(windows_installer_stubs, tools / "uv.exe")
    # A pre-existing Trivy must remain untouched, and no Trivy should be added to uv's bin.
    trivy = tools / "trivy.exe"
    trivy.write_bytes(b"existing-trivy")
    bin_dir = tmp_path / "tool bin"
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    checkout = tmp_path / "trusted checkout"
    (checkout / "packaging").mkdir(parents=True)
    (checkout / "src/trivyscan").mkdir(parents=True)
    (checkout / "pyproject.toml").write_text("[project]\nname='trivyscan'\n", encoding="utf-8")
    script = checkout / "packaging/install-windows.ps1"
    shutil.copy2(WINDOWS_INSTALLER, script)
    artifact = tmp_path / "trivyscan-0.1.3-py3-none-any.whl"
    artifact.write_bytes(b"local release artifact handled by stub only")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    pwsh = shutil.which("powershell") or shutil.which("pwsh")
    assert pwsh
    args = [pwsh, "-NoProfile", "-File", str(script)]
    if scenario.startswith("cmd"):
        launcher = script.with_name("trivyscan-windows-setup.cmd")
        shutil.copy2(WINDOWS_CMD_LAUNCHER, launcher)
        args = [str(launcher)]
        if scenario == "cmd-missing-script":
            script.unlink()
    if scenario in ("checkout", "no-uv"):
        args.extend(["-Checkout", str(checkout)])
    elif scenario != "default-checkout" and not scenario.startswith("cmd"):
        args.extend(["-Artifact", str(artifact)])
        if scenario != "missing-digest":
            expected = "0" * 64 if scenario == "bad-digest" else "invalid" if scenario == "invalid-digest" else digest
            args.extend(["-ExpectedSha256", expected])
        if scenario == "missing-source":
            artifact.unlink()
    env = os.environ.copy()
    system_root = env.get("SystemRoot", r"C:\Windows")
    env["PATH"] = f"{tools};{system_root}\\System32;{system_root}\\System32\\WindowsPowerShell\\v1.0"
    env["MOCK_UV_LOG"] = str(log)
    env["MOCK_UV_BIN"] = str(bin_dir)
    env["MOCK_INSTALL_FAIL"] = "1" if scenario == "install-failure" else "0"
    temp = tmp_path / "temp"
    temp.mkdir()
    env["TEMP"] = env["TMP"] = str(temp)
    result = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25)
    calls = log.read_text(encoding="utf-8").splitlines()
    success = scenario in ("artifact", "checkout", "default-checkout", "cmd")
    assert (result.returncode == 0) is success, result.stdout + result.stderr
    assert trivy.read_bytes() == b"existing-trivy"
    assert not (bin_dir / "trivy.exe").exists()
    assert not list(temp.glob("trivyscan-install-*"))
    if artifact.exists():
        assert artifact.read_bytes() == b"local release artifact handled by stub only"
    if success or scenario == "install-failure":
        assert calls[0] == "uv tool dir --bin"
        assert calls[1].startswith("uv tool install --reinstall-package trivyscan ")
        assert calls[2] == f"PATH={env['PATH']}"
        assert len(calls) == 3
        if scenario == "artifact":
            assert str(artifact) not in calls[1]  # Install the verified private copy.
        else:
            if scenario != "install-failure":
                assert calls[1].endswith(str(checkout))
    else:
        assert calls == []
    if success:
        assert "Windows supports existing report import" in result.stdout
        assert str(bin_dir / "trivyscan.exe") in result.stdout
    if scenario == "bad-digest":
        assert "SHA-256 verification failed" in result.stdout + result.stderr
