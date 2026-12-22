"""Comparison engine with comparability checks and conservative outcome matching."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Mapping

from trivyscan.models import (
    ComparabilityStatus,
    Comparison,
    ComparisonTransition,
    Finding,
    MatchOutcome,
    RemediationAction,
    SEVERITY_ORDER,
    ScanRun,
    ScanStatus,
)


def _group_by_fingerprint(findings: Iterable[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[f.fingerprint].append(f)
    return grouped


def compare_scans(
    before_run: ScanRun,
    before_findings: Iterable[Finding],
    after_run: ScanRun,
    after_findings: Iterable[Finding],
    *,
    verified_upgrades: Mapping[str, RemediationAction] | None = None,
) -> Comparison:
    """Compare two scans conservatively without overstating remediation."""
    uncertainty_notes: list[str] = []
    scope_diff = "equal"
    db_diff = "equal"
    comparable = True
    qualified = False

    is_synthetic = before_run.is_synthetic or after_run.is_synthetic
    if is_synthetic:
        qualified = True
        uncertainty_notes.append("Synthetic/demo data: no real package update evidence.")

    if before_run.status == ScanStatus.PARTIAL or after_run.status == ScanStatus.PARTIAL:
        comparable = False
        uncertainty_notes.append("One or both scans are PARTIAL; absence cannot be verified as fixed.")
    if before_run.status == ScanStatus.ERROR or after_run.status == ScanStatus.ERROR:
        comparable = False
        uncertainty_notes.append("One or both scans ended in ERROR.")

    if before_run.normalized_scope != after_run.normalized_scope:
        comparable = False
        scope_diff = f"{before_run.normalized_scope} -> {after_run.normalized_scope}"
        uncertainty_notes.append("Scan scope differs between before and after reports.")
    elif "unknown" in before_run.normalized_scope:
        comparable = False
        scope_diff = "unknown"
        uncertainty_notes.append("Scan scope is incomplete/unknown.")

    if before_run.normalized_options != after_run.normalized_options:
        comparable = False
        scope_diff = (
            f"options: ({before_run.normalized_options}) -> ({after_run.normalized_options})"
            if scope_diff == "equal"
            else f"{scope_diff}; options changed"
        )
        uncertainty_notes.append(
            f"Scan options/coverage differed ({before_run.normalized_options} vs {after_run.normalized_options})."
        )

    if before_run.scanner_version == "unknown" or after_run.scanner_version == "unknown":
        qualified = True
        uncertainty_notes.append("Missing scanner version provenance.")
    elif before_run.scanner_version != after_run.scanner_version:
        qualified = True
        uncertainty_notes.append(
            f"Scanner version changed: {before_run.scanner_version} -> {after_run.scanner_version}."
        )

    if before_run.vulnerability_db_metadata == "unknown" or after_run.vulnerability_db_metadata == "unknown":
        qualified = True
        db_diff = "unknown"
        uncertainty_notes.append("Missing vulnerability DB metadata; counts may reflect DB drift.")
    elif before_run.vulnerability_db_metadata != after_run.vulnerability_db_metadata:
        qualified = True
        db_diff = f"{before_run.vulnerability_db_metadata} -> {after_run.vulnerability_db_metadata}"
        uncertainty_notes.append("Vulnerability DB metadata changed between scans.")

    if not comparable:
        status = ComparabilityStatus.UNKNOWN
    elif qualified:
        status = ComparabilityStatus.QUALIFIED
    else:
        status = ComparabilityStatus.COMPARABLE

    before_list = list(before_findings)
    after_list = list(after_findings)

    # Counts by severity (signed diff = after - before; negative means fewer).
    counts_by_severity: dict[str, tuple[int, int, int]] = {}
    total_before = len(before_list)
    total_after = len(after_list)
    for sev in SEVERITY_ORDER:
        b = sum(1 for f in before_list if f.severity == sev)
        a = sum(1 for f in after_list if f.severity == sev)
        counts_by_severity[sev.value] = (b, a, a - b)

    total_diff = total_after - total_before
    reduction_pct: float | None = None
    if total_before > 0:
        reduction_pct = ((total_before - total_after) / total_before) * 100.0

    before_map = _group_by_fingerprint(before_list)
    after_map = _group_by_fingerprint(after_list)
    all_keys = sorted(set(before_map) | set(after_map))

    outcome_counts: dict[str, int] = {o.value: 0 for o in MatchOutcome}
    transitions: list[ComparisonTransition] = []

    for key in all_keys:
        b_items = before_map.get(key, [])
        a_items = after_map.get(key, [])

        if b_items and a_items:
            b0 = b_items[0]
            a0 = a_items[0]
            if b0.severity != a0.severity or b0.installed_version != a0.installed_version:
                outcome = MatchOutcome.CHANGED
                note = f"version {b0.installed_version}->{a0.installed_version}, severity {b0.severity.value}->{a0.severity.value}"
            else:
                outcome = MatchOutcome.STILL_PRESENT
                note = "Unchanged finding present in both reports"
            transitions.append(
                ComparisonTransition(
                    fingerprint=key,
                    outcome=outcome,
                    vulnerability_id=a0.vulnerability_id,
                    package_name=a0.package_name,
                    target=a0.target,
                    before_severity=b0.severity.value,
                    after_severity=a0.severity.value,
                    before_version=b0.installed_version,
                    after_version=a0.installed_version,
                    note=note,
                )
            )
            outcome_counts[outcome.value] += 1
        elif b_items and not a_items:
            b0 = b_items[0]
            if not comparable:
                outcome = MatchOutcome.UNKNOWN
                note = "Absent in after report, but comparability is UNKNOWN"
            else:
                act = (verified_upgrades or {}).get(b0.package_name)
                if (
                    not is_synthetic
                    and act is not None
                    and act.result == "COMPLETED"
                    and act.after_version
                    and act.after_version != act.before_version
                ):
                    outcome = MatchOutcome.VERIFIED_REMEDIATED
                    note = (
                        f"Absent under comparable scope after verified upgrade "
                        f"({act.before_version} -> {act.after_version})"
                    )
                else:
                    outcome = MatchOutcome.CANDIDATE_RESOLVED
                    note = "Absent under comparable scope; no verified package-update evidence"
            transitions.append(
                ComparisonTransition(
                    fingerprint=key,
                    outcome=outcome,
                    vulnerability_id=b0.vulnerability_id,
                    package_name=b0.package_name,
                    target=b0.target,
                    before_severity=b0.severity.value,
                    before_version=b0.installed_version,
                    after_version=(
                        verified_upgrades[b0.package_name].after_version
                        if (verified_upgrades and b0.package_name in verified_upgrades)
                        else ""
                    ),
                    note=note,
                )
            )
            outcome_counts[outcome.value] += 1
        else:
            a0 = a_items[0]
            if not comparable:
                outcome = MatchOutcome.UNKNOWN
                note = "Present only in after report, but comparability is UNKNOWN"
            else:
                outcome = MatchOutcome.NEW
                note = "New finding under comparable scope"
            transitions.append(
                ComparisonTransition(
                    fingerprint=key,
                    outcome=outcome,
                    vulnerability_id=a0.vulnerability_id,
                    package_name=a0.package_name,
                    target=a0.target,
                    after_severity=a0.severity.value,
                    after_version=a0.installed_version,
                    note=note,
                )
            )
            outcome_counts[outcome.value] += 1

    return Comparison(
        before_id=before_run.id,
        after_id=after_run.id,
        comparability_status=status,
        scope_diff=scope_diff,
        db_diff=db_diff,
        counts_by_severity=counts_by_severity,
        total_before=total_before,
        total_after=total_after,
        total_diff=total_diff,
        reduction_pct=reduction_pct,
        outcome_counts=outcome_counts,
        transitions=tuple(transitions),
        uncertainty_notes=tuple(uncertainty_notes),
        is_synthetic=is_synthetic,
    )
