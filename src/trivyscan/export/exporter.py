"""Sanitized local JSON and CSV export (no remote endpoints, formula-injection safe)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from trivyscan.models import Comparison, Finding, ScanRun
from trivyscan.sanitize import sanitize_csv_cell, sanitize_text


def export_findings_json(run: ScanRun, findings: list[Finding], output_path: Path) -> Path:
    payload = {
        "scan": {
            "id": run.id,
            "host": run.host_local_id,
            "finished_at": run.finished_at,
            "source": run.source,
            "scanner_version": run.scanner_version,
            "db_metadata": run.vulnerability_db_metadata,
            "scope": run.normalized_scope,
            "status": run.status.value,
            "is_synthetic": run.is_synthetic,
            "finding_count": run.finding_count,
            "unique_vuln_count": run.unique_vuln_count,
            "severity_counts": run.severity_counts,
        },
        "findings": [
            {
                "id": f.id,
                "vulnerability_id": sanitize_text(f.vulnerability_id),
                "severity": f.severity.value,
                "package_name": sanitize_text(f.package_name),
                "package_identity": sanitize_text(f.package_identity),
                "installed_version": sanitize_text(f.installed_version),
                "fixed_version": sanitize_text(f.fixed_version),
                "verified_candidate": sanitize_text(f.verified_candidate),
                "eligibility": f.eligibility.value,
                "eligibility_reason": sanitize_text(f.eligibility_reason),
                "target": sanitize_text(f.target),
                "title": sanitize_text(f.title),
                "advisory_uri": sanitize_text(f.advisory_uri),
            }
            for f in findings
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def export_comparison_json(comparison: Comparison, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(comparison.to_dict(), indent=2), encoding="utf-8")
    return output_path


def export_comparison_csv(comparison: Comparison, output_path: Path) -> Path:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "before_id",
            "after_id",
            "comparability",
            "outcome",
            "vulnerability_id",
            "package_name",
            "target",
            "before_severity",
            "after_severity",
            "before_version",
            "after_version",
            "note",
        ]
    )
    for t in comparison.transitions:
        writer.writerow(
            [
                sanitize_csv_cell(comparison.before_id),
                sanitize_csv_cell(comparison.after_id),
                sanitize_csv_cell(comparison.comparability_status.value),
                sanitize_csv_cell(t.outcome.value),
                sanitize_csv_cell(t.vulnerability_id),
                sanitize_csv_cell(t.package_name),
                sanitize_csv_cell(t.target),
                sanitize_csv_cell(t.before_severity),
                sanitize_csv_cell(t.after_severity),
                sanitize_csv_cell(t.before_version),
                sanitize_csv_cell(t.after_version),
                sanitize_csv_cell(t.note),
            ]
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(buf.getvalue(), encoding="utf-8", newline="")
    return output_path
