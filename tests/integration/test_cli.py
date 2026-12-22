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
