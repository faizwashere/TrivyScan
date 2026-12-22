"""SQLite storage layer with versioned migrations and parameterized queries."""

from __future__ import annotations

import json
import os
import platform
import sqlite3
from pathlib import Path
from typing import Iterable

from trivyscan.models import (
    Approval,
    Eligibility,
    Finding,
    Plan,
    PlanItem,
    PlanStatus,
    RemediationAction,
    ScanRun,
    ScanStatus,
    Severity,
)

SCHEMA_VERSION = 2

_MIGRATIONS: dict[int, list[str]] = {
    1: [
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS raw_reports (
            digest TEXT PRIMARY KEY,
            content BLOB NOT NULL,
            size_bytes INTEGER NOT NULL,
            imported_at TEXT NOT NULL
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS scan_runs (
            id TEXT PRIMARY KEY,
            host_local_id TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            scanner_version TEXT NOT NULL,
            vulnerability_db_metadata TEXT NOT NULL,
            source TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            normalized_scope TEXT NOT NULL,
            normalized_options TEXT NOT NULL,
            input_digest TEXT NOT NULL,
            status TEXT NOT NULL,
            report_path TEXT NOT NULL DEFAULT '',
            label TEXT NOT NULL DEFAULT '',
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            error_detail TEXT NOT NULL DEFAULT '',
            finding_count INTEGER NOT NULL DEFAULT 0,
            unique_vuln_count INTEGER NOT NULL DEFAULT 0,
            severity_counts_json TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (input_digest) REFERENCES raw_reports (digest)
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            target TEXT NOT NULL,
            result_class TEXT NOT NULL,
            package_type TEXT NOT NULL,
            vulnerability_id TEXT NOT NULL,
            package_name TEXT NOT NULL,
            package_identity TEXT NOT NULL,
            installed_version TEXT NOT NULL,
            fixed_version TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            advisory_uri TEXT NOT NULL,
            location TEXT NOT NULL,
            source TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            eligibility TEXT NOT NULL DEFAULT 'REVIEW',
            eligibility_reason TEXT NOT NULL DEFAULT '',
            verified_candidate TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (scan_id) REFERENCES scan_runs (id) ON DELETE CASCADE
        );
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings (scan_id);
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings (fingerprint);
        """,
        """
        CREATE TABLE IF NOT EXISTS plans (
            id TEXT PRIMARY KEY,
            baseline_scan_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            inventory_digest TEXT NOT NULL,
            simulation_digest TEXT NOT NULL,
            plan_hash TEXT NOT NULL,
            status TEXT NOT NULL,
            simulation_status TEXT NOT NULL,
            simulation_summary TEXT NOT NULL,
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (baseline_scan_id) REFERENCES scan_runs (id) ON DELETE CASCADE
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS plan_items (
            id TEXT PRIMARY KEY,
            plan_id TEXT NOT NULL,
            package_identity TEXT NOT NULL,
            package_name TEXT NOT NULL,
            installed_version TEXT NOT NULL,
            proposed_version TEXT NOT NULL,
            finding_ids_json TEXT NOT NULL,
            vuln_ids_json TEXT NOT NULL,
            highest_severity TEXT NOT NULL,
            eligibility TEXT NOT NULL,
            reason TEXT NOT NULL,
            evidence TEXT NOT NULL,
            impact TEXT NOT NULL,
            action TEXT NOT NULL,
            FOREIGN KEY (plan_id) REFERENCES plans (id) ON DELETE CASCADE
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            detail TEXT NOT NULL
        );
        """,
    ],
    2: [
        """
        CREATE TABLE IF NOT EXISTS plan_approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plan_id TEXT NOT NULL,
            plan_hash TEXT NOT NULL,
            approved_at TEXT NOT NULL,
            operator_local_identifier TEXT NOT NULL,
            decision TEXT NOT NULL,
            FOREIGN KEY (plan_id) REFERENCES plans (id) ON DELETE CASCADE
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS remediation_actions (
            id TEXT PRIMARY KEY,
            plan_id TEXT NOT NULL,
            plan_item_id TEXT NOT NULL,
            package_name TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            exit_status INTEGER NOT NULL,
            result TEXT NOT NULL,
            before_version TEXT NOT NULL,
            after_version TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (plan_id) REFERENCES plans (id) ON DELETE CASCADE
        );
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_remediation_actions_pkg
            ON remediation_actions (package_name, result);
        """,
    ],
}


def default_data_dir() -> Path:
    """Return user-local data directory (never system package-owned paths)."""
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "trivyscan"
    legacy = Path.home() / ".local" / "share" / "trivyscan"
    if platform.system() == "Windows" and not (legacy / "trivyscan.db").exists():
        local = Path(os.environ.get("LOCALAPPDATA", ""))
        if local.is_absolute():
            return local / "TrivyScan"
    return legacy


def default_db_path() -> Path:
    return default_data_dir() / "trivyscan.db"


class Storage:
    """Local SQLite store for raw reports, normalized findings, plans, and audit logs."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            parent = Path(self.db_path).parent
            parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA journal_mode = WAL;") if self.db_path != ":memory:" else None
        self.migrate()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def migrate(self) -> int:
        with self._conn:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            )
            row = self._conn.execute(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'"
            ).fetchone()
            current = int(row["value"]) if row else 0
            for version in sorted(_MIGRATIONS):
                if version > current:
                    for stmt in _MIGRATIONS[version]:
                        self._conn.execute(stmt)
                    self._conn.execute(
                        "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (str(version),),
                    )
                    current = version
        return current

    def schema_version(self) -> int:
        row = self._conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
        return int(row["value"]) if row else 0

    def save_scan(
        self,
        run: ScanRun,
        findings: Iterable[Finding],
        raw_content: bytes,
    ) -> None:
        """Persist raw report bytes, scan metadata, and normalized findings atomically."""
        with self._conn:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO raw_reports (digest, content, size_bytes, imported_at)
                VALUES (?, ?, ?, ?)
                """,
                (run.input_digest, raw_content, len(raw_content), run.finished_at),
            )
            self._conn.execute(
                """
                INSERT INTO scan_runs (
                    id, host_local_id, started_at, finished_at, scanner_version,
                    vulnerability_db_metadata, source, scan_type, normalized_scope,
                    normalized_options, input_digest, status, report_path, label,
                    is_synthetic, error_detail, finding_count, unique_vuln_count,
                    severity_counts_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.id,
                    run.host_local_id,
                    run.started_at,
                    run.finished_at,
                    run.scanner_version,
                    run.vulnerability_db_metadata,
                    run.source,
                    run.scan_type,
                    run.normalized_scope,
                    run.normalized_options,
                    run.input_digest,
                    run.status.value,
                    run.report_path,
                    run.label,
                    1 if run.is_synthetic else 0,
                    run.error_detail,
                    run.finding_count,
                    run.unique_vuln_count,
                    json.dumps(run.severity_counts, sort_keys=True),
                ),
            )
            self._conn.executemany(
                """
                INSERT INTO findings (
                    id, scan_id, target, result_class, package_type, vulnerability_id,
                    package_name, package_identity, installed_version, fixed_version,
                    severity, title, advisory_uri, location, source, fingerprint,
                    eligibility, eligibility_reason, verified_candidate
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f.id,
                        f.scan_id,
                        f.target,
                        f.result_class,
                        f.package_type,
                        f.vulnerability_id,
                        f.package_name,
                        f.package_identity,
                        f.installed_version,
                        f.fixed_version,
                        f.severity.value,
                        f.title,
                        f.advisory_uri,
                        f.location,
                        f.source,
                        f.fingerprint,
                        f.eligibility.value,
                        f.eligibility_reason,
                        f.verified_candidate,
                    )
                    for f in findings
                ],
            )
            self._conn.execute(
                """
                INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                VALUES (?, ?, ?, ?)
                """,
                (
                    run.finished_at,
                    "SCAN_STORED",
                    run.id,
                    f"source={run.source} status={run.status.value} findings={run.finding_count}",
                ),
            )

    def list_scans(self) -> list[ScanRun]:
        rows = self._conn.execute(
            "SELECT * FROM scan_runs ORDER BY finished_at DESC, id DESC"
        ).fetchall()
        return [self._row_to_scan(r) for r in rows]

    def get_scan(self, scan_id: str) -> ScanRun | None:
        row = self._conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_scan(row) if row else None

    def get_findings(self, scan_id: str) -> list[Finding]:
        rows = self._conn.execute(
            """
            SELECT * FROM findings WHERE scan_id = ?
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 0
                    WHEN 'HIGH' THEN 1
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 3
                    ELSE 4
                END,
                package_name ASC,
                vulnerability_id ASC,
                id ASC
            """,
            (scan_id,),
        ).fetchall()
        return [self._row_to_finding(r) for r in rows]

    def get_raw_report(self, digest: str) -> bytes | None:
        row = self._conn.execute(
            "SELECT content FROM raw_reports WHERE digest = ?", (digest,)
        ).fetchone()
        return bytes(row["content"]) if row else None

    def save_plan(self, plan: Plan) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO plans (
                    id, baseline_scan_id, created_at, expires_at, policy_version,
                    inventory_digest, simulation_digest, plan_hash, status,
                    simulation_status, simulation_summary, is_synthetic
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.id,
                    plan.baseline_scan_id,
                    plan.created_at,
                    plan.expires_at,
                    plan.policy_version,
                    plan.inventory_digest,
                    plan.simulation_digest,
                    plan.plan_hash,
                    plan.status.value,
                    plan.simulation_status,
                    plan.simulation_summary,
                    1 if plan.is_synthetic else 0,
                ),
            )
            self._conn.executemany(
                """
                INSERT INTO plan_items (
                    id, plan_id, package_identity, package_name, installed_version,
                    proposed_version, finding_ids_json, vuln_ids_json,
                    highest_severity, eligibility, reason, evidence, impact, action
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        item.id,
                        item.plan_id,
                        item.package_identity,
                        item.package_name,
                        item.installed_version,
                        item.proposed_version,
                        json.dumps(list(item.finding_ids)),
                        json.dumps(list(item.vuln_ids)),
                        item.highest_severity.value,
                        item.eligibility.value,
                        item.reason,
                        item.evidence,
                        item.impact,
                        item.action,
                    )
                    for item in plan.items
                ],
            )
            self._conn.execute(
                """
                INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                VALUES (?, ?, ?, ?)
                """,
                (
                    plan.created_at,
                    "PLAN_CREATED",
                    plan.id,
                    f"baseline={plan.baseline_scan_id} status={plan.status.value} items={len(plan.items)}",
                ),
            )

    def record_audit(self, created_at: str, event_type: str, subject_id: str, detail: str) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                VALUES (?, ?, ?, ?)
                """,
                (created_at, event_type, subject_id, detail),
            )

    def save_approval(self, approval: Approval) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO plan_approvals (
                    plan_id, plan_hash, approved_at, operator_local_identifier, decision
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    approval.plan_id,
                    approval.plan_hash,
                    approval.approved_at,
                    approval.operator_local_identifier,
                    approval.decision,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                VALUES (?, ?, ?, ?)
                """,
                (
                    approval.approved_at,
                    "PLAN_APPROVAL_DECISION",
                    approval.plan_id,
                    f"decision={approval.decision} hash={approval.plan_hash[:16]}",
                ),
            )

    def save_remediation_action(self, action: RemediationAction) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO remediation_actions (
                    id, plan_id, plan_item_id, package_name, started_at, finished_at,
                    exit_status, result, before_version, after_version, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action.id,
                    action.plan_id,
                    action.plan_item_id,
                    action.package_name,
                    action.started_at,
                    action.finished_at,
                    action.exit_status,
                    action.result,
                    action.before_version,
                    action.after_version,
                    action.notes,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                VALUES (?, ?, ?, ?)
                """,
                (
                    action.finished_at,
                    "REMEDIATION_ACTION",
                    action.plan_id,
                    f"pkg={action.package_name} result={action.result} {action.before_version}->{action.after_version}",
                ),
            )

    def list_completed_upgrades_between(
        self,
        before_scan_id: str,
        after_finished_at: str,
    ) -> dict[str, RemediationAction]:
        """Return completed package upgrades recorded against plans for `before_scan_id`."""
        rows = self._conn.execute(
            """
            SELECT ra.*
            FROM remediation_actions ra
            JOIN plans p ON p.id = ra.plan_id
            WHERE p.baseline_scan_id = ?
              AND ra.result = 'COMPLETED'
              AND ra.finished_at <= ?
            ORDER BY ra.finished_at DESC
            """,
            (before_scan_id, after_finished_at),
        ).fetchall()
        out: dict[str, RemediationAction] = {}
        for r in rows:
            pkg = r["package_name"]
            if pkg not in out:
                out[pkg] = RemediationAction(
                    id=r["id"],
                    plan_id=r["plan_id"],
                    plan_item_id=r["plan_item_id"],
                    package_name=pkg,
                    started_at=r["started_at"],
                    finished_at=r["finished_at"],
                    exit_status=int(r["exit_status"]),
                    result=r["result"],
                    before_version=r["before_version"],
                    after_version=r["after_version"],
                    notes=r["notes"],
                )
        return out

    def update_findings_assessment(self, findings: Iterable[Finding]) -> None:
        """Persist enriched read-only eligibility and verified APT candidate annotations."""
        with self._conn:
            self._conn.executemany(
                """
                UPDATE findings
                SET package_identity = ?,
                    eligibility = ?,
                    eligibility_reason = ?,
                    verified_candidate = ?
                WHERE id = ?
                """,
                [
                    (
                        f.package_identity,
                        f.eligibility.value,
                        f.eligibility_reason,
                        f.verified_candidate,
                        f.id,
                    )
                    for f in findings
                ],
            )

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> ScanRun:
        return ScanRun(
            id=row["id"],
            host_local_id=row["host_local_id"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            scanner_version=row["scanner_version"],
            vulnerability_db_metadata=row["vulnerability_db_metadata"],
            source=row["source"],
            scan_type=row["scan_type"],
            normalized_scope=row["normalized_scope"],
            normalized_options=row["normalized_options"],
            input_digest=row["input_digest"],
            status=ScanStatus(row["status"]),
            report_path=row["report_path"],
            label=row["label"],
            is_synthetic=bool(row["is_synthetic"]),
            error_detail=row["error_detail"],
            finding_count=int(row["finding_count"]),
            unique_vuln_count=int(row["unique_vuln_count"]),
            severity_counts=json.loads(row["severity_counts_json"] or "{}"),
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> Finding:
        return Finding(
            id=row["id"],
            scan_id=row["scan_id"],
            target=row["target"],
            result_class=row["result_class"],
            package_type=row["package_type"],
            vulnerability_id=row["vulnerability_id"],
            package_name=row["package_name"],
            package_identity=row["package_identity"],
            installed_version=row["installed_version"],
            fixed_version=row["fixed_version"],
            severity=Severity(row["severity"]),
            title=row["title"],
            advisory_uri=row["advisory_uri"],
            location=row["location"],
            source=row["source"],
            fingerprint=row["fingerprint"],
            eligibility=Eligibility(row["eligibility"]),
            eligibility_reason=row["eligibility_reason"],
            verified_candidate=row["verified_candidate"],
        )


__all__ = ["SCHEMA_VERSION", "Storage", "default_data_dir", "default_db_path"]
