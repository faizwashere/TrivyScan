"""Unit tests for importer, storage, comparison, policy, sanitize, doctor, and export."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from trivyscan.compare import compare_scans
from trivyscan.demo import load_demo_dataset
from trivyscan.export import export_comparison_csv, export_comparison_json
from trivyscan.models import ComparabilityStatus, Eligibility, MatchOutcome, ScanStatus, Severity, TrivyStatusKind
from trivyscan.planner import build_plan, is_protected_package
from trivyscan.sanitize import sanitize_csv_cell, sanitize_text, sanitize_url
from trivyscan.scanner import ImportErrorDetail, import_trivy_bytes
from trivyscan.setup import detect_trivy, parse_version_tuple
from trivyscan.storage import Storage

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def test_import_synthetic_fixtures_and_storage_roundtrip() -> None:
    before_bytes = (FIXTURES / "before.synthetic.json").read_bytes()
    res = import_trivy_bytes(before_bytes, scan_id="test-before", is_synthetic=True)
    assert res.run.finding_count == 2
    assert res.run.unique_vuln_count == 2
    assert res.run.severity_counts["CRITICAL"] == 1
    assert res.run.severity_counts["HIGH"] == 1
    assert res.run.status == ScanStatus.DEMO

    with Storage(":memory:") as storage:
        storage.save_scan(res.run, res.findings, res.raw_content)
        assert storage.get_scan("test-before") is not None
        loaded = storage.get_findings("test-before")
        assert len(loaded) == 2
        assert loaded[0].severity == Severity.CRITICAL
        assert storage.get_raw_report(res.run.input_digest) == before_bytes


def test_import_fails_closed_on_malformed_and_missing_results() -> None:
    with pytest.raises(ImportErrorDetail):
        import_trivy_bytes(b"")
    with pytest.raises(ImportErrorDetail):
        import_trivy_bytes(b"{not-json")
    with pytest.raises(ImportErrorDetail):
        import_trivy_bytes(b'{"SchemaVersion": 2}')
    with pytest.raises(ImportErrorDetail):
        import_trivy_bytes(b'{"SchemaVersion": 99, "Results": []}')


def test_compare_synthetic_fixtures_conservative() -> None:
    with Storage(":memory:") as storage:
        before, after = load_demo_dataset(storage)
        comp = compare_scans(before.run, before.findings, after.run, after.findings)

    assert comp.total_before == 2
    assert comp.total_after == 2
    assert comp.total_diff == 0
    assert comp.reduction_pct == 0.0
    assert comp.comparability_status == ComparabilityStatus.QUALIFIED
    assert comp.outcome_counts[MatchOutcome.VERIFIED_REMEDIATED.value] == 0
    assert comp.outcome_counts[MatchOutcome.STILL_PRESENT.value] == 1
    assert comp.outcome_counts[MatchOutcome.CANDIDATE_RESOLVED.value] == 1
    assert comp.outcome_counts[MatchOutcome.NEW.value] == 1


def test_compare_handles_zero_and_negative_reduction() -> None:
    empty_payload = json.dumps({"SchemaVersion": 2, "ArtifactName": "host", "Results": []}).encode()
    one_payload = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "host",
            "Results": [
                {
                    "Target": "host",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "libfoo",
                            "InstalledVersion": "1.0",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    ).encode()
    r0 = import_trivy_bytes(empty_payload, scan_id="r0", scanner_version="0.50.0", vulnerability_db_metadata="v2")
    r1 = import_trivy_bytes(one_payload, scan_id="r1", scanner_version="0.50.0", vulnerability_db_metadata="v2")
    comp = compare_scans(r0.run, r0.findings, r1.run, r1.findings)
    assert comp.reduction_pct is None
    assert comp.total_diff == 1


def test_compare_marks_partial_or_scope_drift_unknown() -> None:
    a = import_trivy_bytes(
        json.dumps({"SchemaVersion": 2, "ArtifactName": "scope-a", "Results": []}).encode(),
        scan_id="a",
        scanner_version="0.50.0",
        vulnerability_db_metadata="v2",
    )
    b = import_trivy_bytes(
        json.dumps({"SchemaVersion": 2, "ArtifactName": "scope-b", "Results": []}).encode(),
        scan_id="b",
        scanner_version="0.50.0",
        vulnerability_db_metadata="v2",
    )
    comp = compare_scans(a.run, a.findings, b.run, b.findings)
    assert comp.comparability_status == ComparabilityStatus.UNKNOWN


def test_protected_packages_and_plan_hash() -> None:
    assert is_protected_package("trivy")
    assert is_protected_package("openssh-server")
    assert is_protected_package("linux-image-6.8.0-generic")
    assert is_protected_package("nvidia-driver-550")
    assert not is_protected_package("demo-lib")

    with Storage(":memory:") as storage:
        before, _ = load_demo_dataset(storage)
        p1 = build_plan(before.run, before.findings, created_at="2026-12-22T12:00:00Z")
        p2 = build_plan(before.run, before.findings, created_at="2026-12-22T12:00:00Z")
        assert p1.plan_hash == p2.plan_hash
        assert all(i.eligibility != Eligibility.ELIGIBLE for i in p1.items)


def test_plan_explains_protected_systemd_packages() -> None:
    report = import_trivy_bytes((FIXTURES / "before.synthetic.json").read_bytes())
    for package in ("systemd", "systemd-resolved", "systemd-sysv", "systemd-cryptsetup"):
        finding = replace(report.findings[0], package_name=package, package_identity=package)
        plan = build_plan(report.run, [finding])
        item, = plan.items
        assert item.eligibility == Eligibility.REVIEW
        assert "Protected systemd component" in item.reason
        assert item.action == "None"


def test_sanitization_and_csv_formula_protection() -> None:
    dirty = "ok\x1b[31mRED\x1b[0m\x00bad\nline"
    clean = sanitize_text(dirty)
    assert "\x1b" not in clean
    assert "\x00" not in clean
    assert sanitize_url("javascript:alert(1)") == ""
    assert sanitize_url("https://avd.aquasec.com/nvd/cve-1") == "https://avd.aquasec.com/nvd/cve-1"
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'=CMD")


def test_detect_trivy_states() -> None:
    assert parse_version_tuple("Version: 0.58.1\n") == (0, 58, 1)

    missing = detect_trivy(which_fn=lambda _: None)
    assert missing.kind == TrivyStatusKind.MISSING

    old = detect_trivy(
        which_fn=lambda _: "/usr/bin/trivy",
        run_version_fn=lambda _: (0, "Version: 0.30.0\n"),
    )
    assert old.kind == TrivyStatusKind.INCOMPATIBLE

    ok = detect_trivy(
        which_fn=lambda _: "/usr/bin/trivy",
        run_version_fn=lambda _: (0, "Version: 0.58.1\nVulnerability DB:\n  UpdatedAt: 2026-12-20\n"),
    )
    assert ok.kind == TrivyStatusKind.INSTALLED
    assert ok.version == "0.58.1"


def test_export_comparison_json_and_csv(tmp_path: Path) -> None:
    with Storage(":memory:") as storage:
        before, after = load_demo_dataset(storage)
        comp = compare_scans(before.run, before.findings, after.run, after.findings)
    j = export_comparison_json(comp, tmp_path / "comp.json")
    c = export_comparison_csv(comp, tmp_path / "comp.csv")
    assert json.loads(j.read_text(encoding="utf-8"))["before_id"] == "demo-before"
    assert "CANDIDATE_RESOLVED" in c.read_text(encoding="utf-8")


def test_large_local_json_and_import_boundary(tmp_path: Path) -> None:
    from trivyscan.scanner import import_trivy_file
    from trivyscan.scanner.importer import MAX_LOCAL_OUTPUT_BYTES, MAX_REPORT_BYTES, read_report_bytes

    path = tmp_path / "large.json"
    with path.open("wb") as stream:
        stream.write((FIXTURES / "before.synthetic.json").read_bytes())
        for _ in range(51):
            stream.write(b" " * (1024 * 1024))
    with pytest.raises(ImportErrorDetail, match="50 MiB"):
        import_trivy_file(path)
    raw = read_report_bytes(path, limit=MAX_LOCAL_OUTPUT_BYTES)
    result = import_trivy_bytes(raw, source="scan")
    assert len(raw) > MAX_REPORT_BYTES
    assert result.raw_content == raw
    assert result.run.finding_count == 2
    with pytest.raises(ImportErrorDetail, match="50 MiB"):
        import_trivy_bytes(raw)
    path.write_bytes(b"1234")
    assert read_report_bytes(path, limit=4) == b"1234"
    with pytest.raises(ImportErrorDetail, match="too large"):
        read_report_bytes(path, limit=3)
