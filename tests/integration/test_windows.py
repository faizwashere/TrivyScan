"""Native Windows compatibility and installer checks using existing reports and local stubs."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


def test_documented_windows_installer_checksum() -> None:
    digest = hashlib.sha256(WINDOWS_INSTALLER.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert f"-cne '{digest}'" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")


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
def windows_installer_stubs(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    csc = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    if not IS_WINDOWS or not csc.is_file():
        pytest.skip("Windows csc.exe required for PowerShell installer shim")
    out_dir = tmp_path_factory.mktemp("win_stubs")
    uv_cs = out_dir / "uv.cs"
    uv_exe = out_dir / "uv.exe"
    ts_cs = out_dir / "trivyscan.cs"
    ts_exe = out_dir / "trivyscan-template.exe"

    uv_cs.write_text(
        """
using System;
using System.IO;
class Program {
    static int Main(string[] args) {
        string log = Environment.GetEnvironmentVariable("MOCK_UV_LOG");
        string bin = Environment.GetEnvironmentVariable("MOCK_UV_BIN");
        string tpl = Environment.GetEnvironmentVariable("MOCK_TRIVYSCAN_TPL");
        string joined = string.Join(" ", args);
        File.AppendAllText(log, "uv " + joined + "\\n");
        if (joined == "tool dir --bin") {
            Console.WriteLine(bin);
            return 0;
        }
        if (args.Length >= 4 && args[0] == "tool" && args[1] == "install") {
            Directory.CreateDirectory(bin);
            File.Copy(tpl, Path.Combine(bin, "trivyscan.exe"), true);
            return 0;
        }
        if (joined == "tool update-shell") {
            return 0;
        }
        return 1;
    }
}
""",
        encoding="utf-8",
    )
    ts_cs.write_text(
        """
using System;
using System.IO;
class Program {
    static int Main(string[] args) {
        string log = Environment.GetEnvironmentVariable("MOCK_UV_LOG");
        string path = Environment.GetEnvironmentVariable("PATH") ?? "";
        File.AppendAllText(log, "trivyscan " + string.Join(" ", args) + " | PATH=" + path + "\\n");
        return 0;
    }
}
""",
        encoding="utf-8",
    )
    subprocess.run([str(csc), "/nologo", f"/out:{uv_exe}", str(uv_cs)], check=True, capture_output=True)
    subprocess.run([str(csc), "/nologo", f"/out:{ts_exe}", str(ts_cs)], check=True, capture_output=True)
    return uv_exe, ts_exe


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows installer requires Windows PowerShell")
@pytest.mark.parametrize("scenario", ["auto-standalone", "existing-checkout", "local-exe", "skip-trivy", "bad-digest"])
def test_windows_installer_auto_trivy_and_path(
    tmp_path: Path,
    windows_installer_stubs: tuple[Path, Path],
    scenario: str,
) -> None:
    uv_stub, ts_tpl = windows_installer_stubs
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    shutil.copy2(uv_stub, tools_dir / "uv.exe")
    bin_dir = tmp_path / "uv-bin"
    log_file = tmp_path / "calls.log"
    log_file.write_text("", encoding="utf-8")

    buf = io.BytesIO()
    trivy_payload = b"MZ-OFFICIAL-TRIVY-0.77.0"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("trivy.exe", trivy_payload)
    good_zip = buf.getvalue()
    good_digest = hashlib.sha256(good_zip).hexdigest()
    served_zip = b"TAMPERED-ZIP" if scenario == "bad-digest" else good_zip
    requests_seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            requests_seen.append(self.path)
            if self.path == "/releases/latest":
                body = json.dumps(
                    {
                        "tag_name": "v0.77.0",
                        "draft": False,
                        "prerelease": False,
                        "assets": [
                            {
                                "name": "trivy_0.77.0_windows-64bit.zip",
                                "digest": f"sha256:{good_digest}",
                            }
                        ],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/download/v0.77.0/trivy_0.77.0_windows-64bit.zip":
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(len(served_zip)))
                self.end_headers()
                self.wfile.write(served_zip)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        patched = (
            WINDOWS_INSTALLER.read_text(encoding="utf-8")
            .replace(
                "https://api.github.com/repos/aquasecurity/trivy/releases/latest",
                f"http://127.0.0.1:{port}/releases/latest",
            )
            .replace(
                "https://github.com/aquasecurity/trivy/releases/download/",
                f"http://127.0.0.1:{port}/download/",
            )
        )

        if scenario == "existing-checkout":
            checkout = tmp_path / "checkout"
            (checkout / "packaging").mkdir(parents=True)
            (checkout / "pyproject.toml").write_text("[project]\nname='trivyscan'\n", encoding="utf-8")
            script_path = checkout / "packaging" / "install-windows.ps1"
            (tools_dir / "trivy.exe").write_bytes(b"EXISTING-TRIVY")
        else:
            script_path = tmp_path / "install-windows.ps1"
        script_path.write_text(patched, encoding="utf-8")

        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        assert pwsh is not None
        cmd = [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)]
        if scenario == "local-exe":
            local_trivy = tmp_path / "downloaded" / "trivy.exe"
            local_trivy.parent.mkdir()
            local_trivy.write_bytes(b"LOCAL-TRIVY-COPY")
            cmd.extend(["-TrivyExe", str(local_trivy)])
        elif scenario == "skip-trivy":
            cmd.append("-SkipTrivy")

        env = os.environ.copy()
        env["PATH"] = str(tools_dir)
        env["MOCK_UV_LOG"] = str(log_file)
        env["MOCK_UV_BIN"] = str(bin_dir)
        env["MOCK_TRIVYSCAN_TPL"] = str(ts_tpl)

        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)
        calls = log_file.read_text(encoding="utf-8").splitlines()

        if scenario == "bad-digest":
            assert res.returncode != 0
            assert "SHA-256 verification" in (res.stderr + res.stdout)
            assert not (bin_dir / "trivy.exe").exists()
            assert calls == ["uv tool dir --bin"]
            return

        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
        assert calls[0] == "uv tool dir --bin"
        assert "uv tool update-shell" in calls
        assert any(c.startswith("trivyscan doctor | PATH=") and str(bin_dir) in c for c in calls)

        if scenario == "auto-standalone":
            assert (bin_dir / "trivy.exe").read_bytes() == trivy_payload
            assert "uv tool install --reinstall-package trivyscan https://github.com/faizwashere/TrivyScan/archive/refs/heads/main.zip" in calls
            assert "/releases/latest" in requests_seen
        elif scenario == "existing-checkout":
            assert not (bin_dir / "trivy.exe").exists()
            assert (tools_dir / "trivy.exe").read_bytes() == b"EXISTING-TRIVY"
            assert not requests_seen
            assert f"uv tool install --reinstall-package trivyscan {tmp_path / 'checkout'}" in calls
        elif scenario == "local-exe":
            assert (bin_dir / "trivy.exe").read_bytes() == b"LOCAL-TRIVY-COPY"
            assert not requests_seen
        elif scenario == "skip-trivy":
            assert not (bin_dir / "trivy.exe").exists()
            assert not requests_seen
    finally:
        server.shutdown()
        server.server_close()
