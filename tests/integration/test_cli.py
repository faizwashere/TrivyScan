from pathlib import Path

import pytest
from typer.testing import CliRunner

from trivyscan.cli import app
from trivyscan.demo import load_demo_dataset
from trivyscan.storage import Storage


@pytest.mark.parametrize("fmt,comparison,expected", [("json", False, 0), ("csv", False, 2), ("json", True, 0), ("csv", True, 0)])
def test_report(tmp_path: Path, fmt: str, comparison: bool, expected: int) -> None:
    db = tmp_path / "demo.db"
    with Storage(db) as storage:
        load_demo_dataset(storage)
    output = tmp_path / f"report.{fmt}"
    args = ["report", "--db", str(db), "--output", str(output), "--format", fmt]
    if comparison:
        args.extend(["--before", "demo-before", "--after", "demo-after"])
    result = CliRunner().invoke(app, args)
    assert result.exit_code == expected, (result.output, result.exception)
    if expected == 0:
        assert output.read_text(encoding="utf-8").strip()
    else:
        assert not output.exists()


def test_cli_timer_refreshes_without_new_log_lines(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from trivyscan import cli
    from trivyscan.scanner import LocalScanRequest, ScanExecutionError

    request = LocalScanRequest("rootfs", "/", "/mock/trivy", "0.77.0")
    monkeypatch.setattr(cli, "prepare_local_scan", lambda *args, **kwargs: request)
    clock = iter([100.0, 101.0, 160.0])
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    labels = []

    class TestLive:
        def __init__(self, *, get_renderable, **kwargs):
            self.render_timer = get_renderable

        def __enter__(self):
            labels.extend(self.render_timer().plain for _ in range(2))

        def __exit__(self, *args):
            return False

    async def mock_result(*args, **kwargs):
        raise ScanExecutionError("Synthetic failure")

    monkeypatch.setattr(cli, "Live", TestLive)
    monkeypatch.setattr(cli, "execute_local_scan_async", mock_result)
    db = tmp_path / "unused.db"
    result = CliRunner().invoke(app, ["scan", "--confirm-scope", "--db", str(db)])
    assert result.exit_code == 4, result.exception
    assert labels[0].startswith("Elapsed 1s | Est. left: unknown")
    assert labels[1].startswith("Elapsed 60s | Est. left: unknown")
    assert not db.exists()


@pytest.mark.parametrize("args", [["scan", "--confirm-scope"], ["plan", "--simulate"], ["fix", "--interactive"]])
def test_windows_report_only(args, monkeypatch, tmp_path):
    monkeypatch.setattr("platform.system", lambda: "Windows")
    db = tmp_path / "unused.db"
    result = CliRunner().invoke(app, [*args, "--db", str(db)])
    assert result.exit_code == 3, result.exception
    assert not db.exists()


def test_dry_run_never_combines_with_execution():
    assert CliRunner().invoke(app, ["fix", "--dry-run", "--interactive"]).exit_code == 2
