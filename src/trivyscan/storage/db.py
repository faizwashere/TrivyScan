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

SCHEMA_VERSION = 3

# Evidence of approvals and host changes must outlive any plan or scan cleanup.
APPEND_ONLY_TABLES = ("audit_events", "plan_approvals", "remediation_actions")


class PlanConflictError(RuntimeError):
    """Raised when a stored plan with the same id has different reviewed contents."""


def _append_only_triggers() -> list[str]:
    stmts: list[str] = []
    for table in APPEND_ONLY_TABLES:
        for op in ("UPDATE", "DELETE"):
            stmts.append(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()}
                BEFORE {op} ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )
    return stmts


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
    3: [
        # Rebuild evidence tables so deleting a plan can never cascade into them.
        """
        CREATE TABLE plan_approvals_v3 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            plan_id TEXT NOT NULL,
            plan_hash TEXT NOT NULL,
            approved_at TEXT NOT NULL,
            operator_local_identifier TEXT NOT NULL,
            decision TEXT NOT NULL,
            FOREIGN KEY (plan_id) REFERENCES plans (id) ON DELETE RESTRICT
        );
        """,
        """
        INSERT INTO plan_approvals_v3
            (id, plan_id, plan_hash, approved_at, operator_local_identifier, decision)
        SELECT id, plan_id, plan_hash, approved_at, operator_local_identifier, decision
        FROM plan_approvals ORDER BY id;
        """,
        "DROP TABLE plan_approvals;",
        "ALTER TABLE plan_approvals_v3 RENAME TO plan_approvals;",
        """
        CREATE TABLE remediation_actions_v3 (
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
            FOREIGN KEY (plan_id) REFERENCES plans (id) ON DELETE RESTRICT
        );
        """,
        """
        INSERT INTO remediation_actions_v3 SELECT
            id, plan_id, plan_item_id, package_name, started_at, finished_at,
            exit_status, result, before_version, after_version, notes
        FROM remediation_actions ORDER BY rowid;
        """,
        "DROP TABLE remediation_actions;",
        "ALTER TABLE remediation_actions_v3 RENAME TO remediation_actions;",
        """
        CREATE INDEX IF NOT EXISTS idx_remediation_actions_pkg
            ON remediation_actions (package_name, result);
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_remediation_actions_plan
            ON remediation_actions (plan_id);
        """,
        "ALTER TABLE raw_reports ADD COLUMN pruned_at TEXT NOT NULL DEFAULT '';",
        *_append_only_triggers(),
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
        self._conn.execute("PRAGMA recursive_triggers = ON;")  # Enforce delete guards on REPLACE.
        self._conn.execute("PRAGMA journal_mode = WAL;") if self.db_path != ":memory:" else None
        self.migrate()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def migrate(self) -> int:
        # One explicit transaction so a failed migration never leaves a half-built schema.
        with self._conn:
            if not self._conn.in_transaction:
                self._conn.execute("BEGIN")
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
                INSERT INTO raw_reports (digest, content, size_bytes, imported_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(digest) DO UPDATE SET content = excluded.content,
                    imported_at = excluded.imported_at, pruned_at = ''
                WHERE raw_reports.pruned_at != ''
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
            "SELECT content, pruned_at FROM raw_reports WHERE digest = ?", (digest,)
        ).fetchone()
        if row is None or row["pruned_at"]:
            return None
        return bytes(row["content"])

    def save_plan(self, plan: Plan) -> None:
        """Store a plan. Re-saving identical reviewed contents only refreshes its timestamps.

        Raises PlanConflictError when the id exists with a different plan hash.
        """
        existing = self._conn.execute(
            "SELECT plan_hash FROM plans WHERE id = ?", (plan.id,)
        ).fetchone()
        if existing is not None:
            if existing["plan_hash"] != plan.plan_hash:
                raise PlanConflictError(
                    f"Plan {plan.id} is already stored with different contents. Rebuild the plan."
                )
            with self._conn:
                self._conn.execute(
                    """
                    UPDATE plans
                    SET created_at = ?, expires_at = ?, status = ?,
                        simulation_status = ?, simulation_summary = ?
                    WHERE id = ?
                    """,
                    (
                        plan.created_at,
                        plan.expires_at,
                        plan.status.value,
                        plan.simulation_status,
                        plan.simulation_summary,
                        plan.id,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                    VALUES (?, ?, ?, ?)
                    """,
                    (plan.created_at, "PLAN_REFRESHED", plan.id, f"expires={plan.expires_at}"),
                )
            return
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

    def get_plan(self, plan_id: str) -> Plan | None:
        """Load a stored plan with its items in their original order."""
        row = self._conn.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
        if row is None:
            return None
        item_rows = self._conn.execute(
            "SELECT * FROM plan_items WHERE plan_id = ? ORDER BY rowid", (plan_id,)
        ).fetchall()
        items = tuple(
            PlanItem(
                id=r["id"],
                plan_id=r["plan_id"],
                package_identity=r["package_identity"],
                package_name=r["package_name"],
                installed_version=r["installed_version"],
                proposed_version=r["proposed_version"],
                finding_ids=tuple(json.loads(r["finding_ids_json"])),
                vuln_ids=tuple(json.loads(r["vuln_ids_json"])),
                highest_severity=Severity(r["highest_severity"]),
                eligibility=Eligibility(r["eligibility"]),
                reason=r["reason"],
                evidence=r["evidence"],
                impact=r["impact"],
                action=r["action"],
            )
            for r in item_rows
        )
        return Plan(
            id=row["id"],
            baseline_scan_id=row["baseline_scan_id"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            policy_version=row["policy_version"],
            inventory_digest=row["inventory_digest"],
            simulation_digest=row["simulation_digest"],
            plan_hash=row["plan_hash"],
            status=PlanStatus(row["status"]),
            items=items,
            simulation_status=row["simulation_status"],
            simulation_summary=row["simulation_summary"],
            is_synthetic=bool(row["is_synthetic"]),
        )

    def get_latest_approval(self, plan_id: str) -> Approval | None:
        row = self._conn.execute(
            "SELECT * FROM plan_approvals WHERE plan_id = ? ORDER BY id DESC LIMIT 1",
            (plan_id,),
        ).fetchone()
        if row is None:
            return None
        return Approval(
            plan_id=row["plan_id"],
            plan_hash=row["plan_hash"],
            approved_at=row["approved_at"],
            operator_local_identifier=row["operator_local_identifier"],
            decision=row["decision"],
        )

    def has_remediation_actions(self, plan_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM remediation_actions WHERE plan_id = ? LIMIT 1", (plan_id,)
        ).fetchone()
        return row is not None

    def list_prunable_raw_reports(self, older_than_iso: str) -> list[tuple[str, int, str]]:
        """Return (digest, size_bytes, imported_at) of unpruned raw reports older than the cutoff."""
        rows = self._conn.execute(
            """
            SELECT digest, size_bytes, imported_at FROM raw_reports
            WHERE pruned_at = '' AND imported_at < ?
            ORDER BY imported_at
            """,
            (older_than_iso,),
        ).fetchall()
        return [(r["digest"], int(r["size_bytes"]), r["imported_at"]) for r in rows]

    def prune_raw_reports(self, digests: Iterable[str], *, now_iso: str) -> int:
        """Drop stored raw report bytes. Scan metadata, findings, digests and audit stay intact."""
        count = 0
        with self._conn:
            for digest in digests:
                cur = self._conn.execute(
                    "UPDATE raw_reports SET content = X'', pruned_at = ? WHERE digest = ? AND pruned_at = ''",
                    (now_iso, digest),
                )
                if cur.rowcount:
                    count += 1
                    self._conn.execute(
                        """
                        INSERT INTO audit_events (created_at, event_type, subject_id, detail)
                        VALUES (?, ?, ?, ?)
                        """,
                        (now_iso, "RAW_REPORT_PRUNED", digest, "raw bytes removed; digest kept"),
                    )
        return count

    def claim_execution(self, plan: Plan, approval: Approval, started_at: str) -> None:
        """Commit intent once, even if a worker crashes before recording its first action."""
        with self._conn:
            self._conn.execute("BEGIN IMMEDIATE")
            if self.get_latest_approval(plan.id) != approval or self.get_plan(plan.id) != plan:
                raise PlanConflictError("Plan or decision changed during revalidation.")
            prior = self._conn.execute(
                "SELECT 1 FROM audit_events WHERE subject_id = ? AND event_type = 'PLAN_EXECUTION_STARTED'",
                (plan.id,),
            ).fetchone()
            if prior or self.has_remediation_actions(plan.id):
                raise PlanConflictError("Execution already started. Check package state and rescan.")
            self._conn.execute(
                "INSERT INTO audit_events (created_at, event_type, subject_id, detail) VALUES (?, ?, ?, ?)",
                (started_at, "PLAN_EXECUTION_STARTED", plan.id, f"hash={plan.plan_hash}"),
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
                INSERT INTO remediation_actions (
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


__all__ = [
    "APPEND_ONLY_TABLES",
    "SCHEMA_VERSION",
    "PlanConflictError",
    "Storage",
    "default_data_dir",
    "default_db_path",
]
