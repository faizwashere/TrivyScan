"""Validated immutable domain models for TrivyScan."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.UNKNOWN: 4,
        }[self]


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.UNKNOWN,
)


class ScanStatus(str, Enum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    ERROR = "ERROR"
    DEMO = "DEMO"


class Eligibility(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    REVIEW = "REVIEW"
    NO_FIX = "NO_FIX"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


class PlanStatus(str, Enum):
    DRAFT = "DRAFT"
    BLOCKED = "BLOCKED"
    REVIEWED = "REVIEWED"
    EXPIRED = "EXPIRED"
    INVALIDATED = "INVALIDATED"


class ComparabilityStatus(str, Enum):
    COMPARABLE = "COMPARABLE"
    QUALIFIED = "QUALIFIED"
    UNKNOWN = "UNKNOWN"


class MatchOutcome(str, Enum):
    STILL_PRESENT = "STILL_PRESENT"
    CANDIDATE_RESOLVED = "CANDIDATE_RESOLVED"
    VERIFIED_REMEDIATED = "VERIFIED_REMEDIATED"
    NEW = "NEW"
    CHANGED = "CHANGED"
    UNKNOWN = "UNKNOWN"
    REMOVED_OUT_OF_SCOPE = "REMOVED_OUT_OF_SCOPE"


class TrivyStatusKind(str, Enum):
    INSTALLED = "INSTALLED"
    MISSING = "MISSING"
    INCOMPATIBLE = "INCOMPATIBLE"
    ERROR = "ERROR"


@dataclass(frozen=True)
class TrivyStatus:
    kind: TrivyStatusKind
    version: str = ""
    executable_path: str = ""
    message: str = ""
    db_info: str = ""
    trusted_candidate_available: bool = False
    trusted_candidate_origin: str = ""
    trusted_candidate_version: str = ""

    @property
    def label(self) -> str:
        if self.kind == TrivyStatusKind.INSTALLED:
            return f"installed {self.version}" if self.version else "installed"
        if self.kind == TrivyStatusKind.MISSING:
            return "missing"
        if self.kind == TrivyStatusKind.INCOMPATIBLE:
            return f"incompatible {self.version}" if self.version else "incompatible"
        return "error"


@dataclass(frozen=True)
class ScanRun:
    id: str
    host_local_id: str
    started_at: str
    finished_at: str
    scanner_version: str
    vulnerability_db_metadata: str
    source: str  # "import" | "scan" | "demo"
    scan_type: str
    normalized_scope: str
    normalized_options: str
    input_digest: str
    status: ScanStatus
    report_path: str = ""
    label: str = ""
    is_synthetic: bool = False
    error_detail: str = ""
    finding_count: int = 0
    unique_vuln_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    id: str
    scan_id: str
    target: str
    result_class: str
    package_type: str
    vulnerability_id: str
    package_name: str
    package_identity: str
    installed_version: str
    fixed_version: str
    severity: Severity
    title: str
    advisory_uri: str
    location: str
    source: str
    fingerprint: str
    # Planning-time read-only annotations (never trust raw FixedVersion alone).
    eligibility: Eligibility = Eligibility.REVIEW
    eligibility_reason: str = "Not assessed against live distro inventory"
    verified_candidate: str = ""


@dataclass(frozen=True)
class PlanItem:
    id: str
    plan_id: str
    package_identity: str
    package_name: str
    installed_version: str
    proposed_version: str
    finding_ids: tuple[str, ...]
    vuln_ids: tuple[str, ...]
    highest_severity: Severity
    eligibility: Eligibility
    reason: str
    evidence: str
    impact: str
    action: str = "None"


@dataclass(frozen=True)
class Plan:
    id: str
    baseline_scan_id: str
    created_at: str
    expires_at: str
    policy_version: str
    inventory_digest: str
    simulation_digest: str
    plan_hash: str
    status: PlanStatus
    items: tuple[PlanItem, ...]
    simulation_status: str = "Not run"
    simulation_summary: str = "No changes have been made."
    is_synthetic: bool = False


@dataclass(frozen=True)
class Approval:
    plan_id: str
    plan_hash: str
    approved_at: str
    operator_local_identifier: str
    decision: str  # "DENIED" | "CANCELLED" | "APPROVED"


@dataclass(frozen=True)
class RemediationAction:
    id: str
    plan_id: str
    plan_item_id: str
    package_name: str
    started_at: str
    finished_at: str
    exit_status: int
    result: str  # "COMPLETED" | "FAILED" | "SKIPPED" | "BLOCKED" | "UNKNOWN"
    before_version: str
    after_version: str
    notes: str = ""


@dataclass(frozen=True)
class ComparisonTransition:
    fingerprint: str
    outcome: MatchOutcome
    vulnerability_id: str
    package_name: str
    target: str
    before_severity: str = ""
    after_severity: str = ""
    before_version: str = ""
    after_version: str = ""
    note: str = ""


@dataclass(frozen=True)
class Comparison:
    before_id: str
    after_id: str
    comparability_status: ComparabilityStatus
    scope_diff: str
    db_diff: str
    counts_by_severity: dict[str, tuple[int, int, int]]  # sev -> (before, after, diff)
    total_before: int
    total_after: int
    total_diff: int
    reduction_pct: float | None  # None when before == 0
    outcome_counts: dict[str, int]
    transitions: tuple[ComparisonTransition, ...]
    uncertainty_notes: tuple[str, ...]
    is_synthetic: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "before_id": self.before_id,
            "after_id": self.after_id,
            "comparability_status": self.comparability_status.value,
            "scope_diff": self.scope_diff,
            "db_diff": self.db_diff,
            "total_before": self.total_before,
            "total_after": self.total_after,
            "total_diff": self.total_diff,
            "reduction_pct": self.reduction_pct,
            "counts_by_severity": {
                k: {"before": v[0], "after": v[1], "difference": v[2]}
                for k, v in self.counts_by_severity.items()
            },
            "outcome_counts": dict(self.outcome_counts),
            "uncertainty_notes": list(self.uncertainty_notes),
            "is_synthetic": self.is_synthetic,
            "transitions": [
                {
                    "fingerprint": t.fingerprint,
                    "outcome": t.outcome.value,
                    "vulnerability_id": t.vulnerability_id,
                    "package_name": t.package_name,
                    "target": t.target,
                    "before_severity": t.before_severity,
                    "after_severity": t.after_severity,
                    "before_version": t.before_version,
                    "after_version": t.after_version,
                    "note": t.note,
                }
                for t in self.transitions
            ],
        }
