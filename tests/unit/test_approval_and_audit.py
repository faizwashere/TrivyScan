"""Hash-bound approvals, single clock, append-only audit and raw report pruning."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import Mock

import pytest

from trivyscan.executor import (
    ExecutionBlockedError,
    confirmation_code,
    execute_approved_plan,
    record_plan_approval,
    record_plan_decision,
    require_valid_approval,
)
from trivyscan.models import Approval, Eligibility, Plan, PlanItem, PlanStatus, RemediationAction, Severity
from trivyscan.planner.policy import POLICY_VERSION, compute_plan_hash
from trivyscan.scanner import import_trivy_bytes
from trivyscan.storage import Storage
from trivyscan.storage.db import _MIGRATIONS, PlanConflictError

REPORT = (
    b'{"SchemaVersion": 2, "ArtifactName": "/", "ArtifactType": "rootfs",'
    b' "Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04"}}, "Results": []}'
)


def _plan(scan_id: str = "scan-1", proposed: str = "2.0-1") -> Plan:
    item = PlanItem(
        id="item-1", plan_id="", package_identity="ubuntu:libfoo:amd64", package_name="libfoo",
        installed_version="1.0-1", proposed_version=proposed, finding_ids=("f1",), vuln_ids=("CVE-1",),
        highest_severity=Severity.HIGH, eligibility=Eligibility.ELIGIBLE, reason="ok", evidence="", impact="",
        action="Upgrade",
    )
    digest = compute_plan_hash(
        baseline_scan_id=scan_id, policy_version=POLICY_VERSION, is_synthetic=False,
        inventory_digest="inv", simulation_digest="sim", items=(item,),
    )
    plan_id = f"plan-{digest[:10]}"
    item = PlanItem(**{**item.__dict__, "plan_id": plan_id})
    return Plan(
        id=plan_id, baseline_scan_id=scan_id, created_at="2026-12-22T10:00:00Z",
        expires_at="2026-12-22T11:00:00Z", policy_version=POLICY_VERSION, inventory_digest="inv",
        simulation_digest="sim", plan_hash=digest, status=PlanStatus.REVIEWED, items=(item,),
    )


def _storage_with_scan(path: str | Path = ":memory:") -> Storage:
    storage = Storage(path)
    imp = import_trivy_bytes(REPORT, scan_id="scan-1", timestamp="2026-12-22T09:00:00Z", scanner_version="0.71.2")
    storage.save_scan(imp.run, imp.findings, imp.raw_content)
    return storage


def _approval(plan: Plan, at: str, decision: str = "APPROVED", digest: str | None = None) -> Approval:
    return Approval(plan.id, digest or plan.plan_hash, at, "tester", decision)


def test_require_valid_approval_fails_closed() -> None:
    plan = _plan()
    now = "2026-12-22T10:10:00Z"
    require_valid_approval(plan, _approval(plan, "2026-12-22T10:05:00Z"), now_iso=now)
    bad = [
        None,
        _approval(plan, "2026-12-22T10:05:00Z", decision="CANCELLED"),
        _approval(plan, "2026-12-22T10:05:00Z", digest="0" * 64),
        _approval(plan, "2026-12-22T09:40:00Z"),  # older than the TTL
        _approval(plan, "2026-12-22T10:20:00Z"),  # in the future
        _approval(plan, "not-a-time"),
    ]
    for approval in bad:
        with pytest.raises(ExecutionBlockedError):
            require_valid_approval(plan, approval, now_iso=now)


def test_approval_requires_typed_hash_and_is_persisted() -> None:
    plan = _plan()
    with _storage_with_scan() as storage:
        with pytest.raises(ExecutionBlockedError):
            record_plan_approval(plan, storage=storage, typed_confirmation=plan.id, now_iso="2026-12-22T10:05:00Z")
        assert storage.get_latest_approval(plan.id) is None
        record_plan_approval(
            plan, storage=storage, typed_confirmation=confirmation_code(plan).upper(),
            now_iso="2026-12-22T10:05:00Z",
        )
        stored = storage.get_plan(plan.id)
        assert stored == plan
        latest = storage.get_latest_approval(plan.id)
        assert latest is not None and latest.decision == "APPROVED" and latest.plan_hash == plan.plan_hash

        # A later cancellation supersedes the approval.
        record_plan_decision(plan, storage=storage, decision="CANCELLED", now_iso="2026-12-22T10:06:00Z")
        never = Mock(side_effect=AssertionError("apt must not run"))
        with pytest.raises(ExecutionBlockedError, match="CANCELLED"):
            execute_approved_plan(plan.id, inventory=Mock(), storage=storage, priv_runner=never,
                                  now_iso="2026-12-22T10:07:00Z")
        never.assert_not_called()


def test_executor_refuses_unknown_and_already_executed_plans() -> None:
    plan = _plan()
    with _storage_with_scan() as storage:
        with pytest.raises(ExecutionBlockedError, match="not stored"):
            execute_approved_plan("plan-missing", inventory=Mock(), storage=storage, now_iso="2026-12-22T10:07:00Z")
        record_plan_approval(plan, storage=storage, typed_confirmation=confirmation_code(plan),
                             now_iso="2026-12-22T10:05:00Z")
        storage.save_remediation_action(RemediationAction(
            id="a1", plan_id=plan.id, plan_item_id="item-1", package_name="libfoo",
            started_at="2026-12-22T10:06:00Z", finished_at="2026-12-22T10:06:00Z", exit_status=0,
            result="COMPLETED", before_version="1.0-1", after_version="2.0-1",
        ))
        with pytest.raises(ExecutionBlockedError, match="already been executed"):
            execute_approved_plan(plan.id, inventory=Mock(), storage=storage, now_iso="2026-12-22T10:07:00Z")


def test_save_plan_is_idempotent_and_rejects_conflicts() -> None:
    plan = _plan()
    with _storage_with_scan() as storage:
        storage.save_plan(plan)
        refreshed = Plan(**{**plan.__dict__, "expires_at": "2026-12-22T12:00:00Z"})
        storage.save_plan(refreshed)
        stored = storage.get_plan(plan.id)
        assert stored is not None and stored.expires_at == "2026-12-22T12:00:00Z"
        forged = Plan(**{**plan.__dict__, "plan_hash": "f" * 64})
        with pytest.raises(PlanConflictError):
            storage.save_plan(forged)


def test_audit_tables_are_append_only() -> None:
    plan = _plan()
    with _storage_with_scan() as storage:
        record_plan_approval(plan, storage=storage, typed_confirmation=confirmation_code(plan),
                             now_iso="2026-12-22T10:05:00Z")
        conn = storage._conn
        for stmt in (
            "DELETE FROM audit_events",
            "INSERT OR REPLACE INTO audit_events SELECT * FROM audit_events",
            "UPDATE audit_events SET detail = 'x'",
            "DELETE FROM plan_approvals",
            "UPDATE plan_approvals SET decision = 'DENIED'",
            "DELETE FROM plans",  # approvals reference it (ON DELETE RESTRICT)
            "DELETE FROM scan_runs",  # would cascade into the approved plan
        ):
            with pytest.raises(sqlite3.DatabaseError):
                with conn:
                    conn.execute(stmt)
        assert storage.get_latest_approval(plan.id) is not None


def test_migration_from_v2_keeps_evidence(tmp_path: Path) -> None:
    db = tmp_path / "v2.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA foreign_keys = ON;")
    for version in (1, 2):
        for stmt in _MIGRATIONS[version]:
            conn.execute(stmt)
    conn.execute("INSERT INTO schema_meta VALUES ('schema_version', '2')")
    conn.execute("INSERT INTO raw_reports VALUES ('d', x'7b7d', 2, '2026-01-01T00:00:00Z')")
    conn.execute(
        "INSERT INTO scan_runs (id, host_local_id, started_at, finished_at, scanner_version, "
        "vulnerability_db_metadata, source, scan_type, normalized_scope, normalized_options, input_digest, status) "
        "VALUES ('s', 'h', 't', 't', 'v', 'db', 'import', 'rootfs', '/', '', 'd', 'COMPLETE')"
    )
    conn.execute(
        "INSERT INTO plans VALUES ('p', 's', 't', 't', 'pv', 'i', 'sim', 'h', 'REVIEWED', 'ok', 'ok', 0)"
    )
    conn.execute("INSERT INTO plan_approvals (plan_id, plan_hash, approved_at, operator_local_identifier, "
                 "decision) VALUES ('p', 'h', 't', 'op', 'APPROVED')")
    conn.execute("INSERT INTO remediation_actions VALUES ('a', 'p', 'i', 'pkg', 't', 't', 0, 'COMPLETED', "
                 "'1', '2', '')")
    conn.commit()
    conn.close()

    with Storage(db) as storage:
        assert storage.schema_version() == 3
        assert storage.get_latest_approval("p") is not None
        assert storage.has_remediation_actions("p")
        with pytest.raises(sqlite3.DatabaseError):
            with storage._conn:
                storage._conn.execute("DELETE FROM plans WHERE id = 'p'")


def test_prune_drops_raw_bytes_but_keeps_findings_and_audit() -> None:
    with _storage_with_scan() as storage:
        run = storage.get_scan("scan-1")
        assert run is not None
        assert storage.list_prunable_raw_reports("2026-12-22T08:00:00Z") == []
        candidates = storage.list_prunable_raw_reports("2026-12-23T00:00:00Z")
        assert [d for d, _, _ in candidates] == [run.input_digest]
        assert storage.prune_raw_reports([run.input_digest], now_iso="2026-12-23T00:00:00Z") == 1
        assert storage.get_raw_report(run.input_digest) is None
        assert storage.get_scan("scan-1") is not None
        assert storage.list_prunable_raw_reports("2026-12-24T00:00:00Z") == []
        events = storage._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type = 'RAW_REPORT_PRUNED'"
        ).fetchall()
        assert len(events) == 1


def test_execution_start_is_exclusive_and_checks_latest_decision(tmp_path: Path) -> None:
    plan = _plan()
    now = "2026-12-22T10:05:00Z"
    db = tmp_path / "claim.db"
    with _storage_with_scan(db) as first, Storage(db) as second:
        approval = record_plan_approval(plan, storage=first, typed_confirmation=confirmation_code(plan), now_iso=now)
        record_plan_decision(plan, storage=second, decision="CANCELLED", now_iso=now)
        with pytest.raises(PlanConflictError, match="decision changed"):
            first.claim_execution(plan, approval, now)
        fresh = record_plan_approval(plan, storage=first, typed_confirmation=confirmation_code(plan), now_iso=now)
        first.claim_execution(plan, fresh, now)
        with pytest.raises(PlanConflictError, match="already started"):
            second.claim_execution(plan, fresh, now)


def test_plan_and_approval_write_failures_block_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    plan = _plan()
    with _storage_with_scan() as storage:
        for method in ("save_plan", "save_approval"):
            with monkeypatch.context() as patch:
                patch.setattr(storage, method, Mock(side_effect=sqlite3.OperationalError("disk full")))
                with pytest.raises(ExecutionBlockedError, match="disk full"):
                    record_plan_approval(plan, storage=storage, typed_confirmation=confirmation_code(plan),
                                         now_iso="2026-12-22T10:05:00Z")
                assert storage.get_latest_approval(plan.id) is None


def test_prune_cli_requires_apply(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from trivyscan.cli import app

    db = tmp_path / "prune.db"
    report = import_trivy_bytes(REPORT, timestamp="2001-01-01T00:00:00Z")
    with Storage(db) as storage:
        storage.save_scan(report.run, report.findings, report.raw_content)
    args = ["prune", "--older-than-days", "30", "--db", str(db)]
    for apply in (False, True):
        result = CliRunner().invoke(app, args + (["--apply"] if apply else []))
        assert result.exit_code == 0, result.exception
        with Storage(db) as storage:
            assert storage.get_raw_report(report.run.input_digest) == (None if apply else REPORT)
            assert storage.get_scan(report.run.id) == report.run
