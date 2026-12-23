"""Validated Trivy JSON report importer with immutable provenance."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from trivyscan.models import (
    Eligibility,
    Finding,
    ScanRun,
    ScanStatus,
    Severity,
)
from trivyscan.sanitize import sanitize_text, sanitize_url

MIB = 1024 * 1024
MAX_REPORT_BYTES = 50 * MIB
MAX_LOCAL_OUTPUT_BYTES = 256 * MIB


class ImportErrorDetail(ValueError):
    """Raised when a Trivy report fails validation (fail closed)."""


def _check_size(size: int, limit: int) -> None:
    if size > limit:
        raise ImportErrorDetail(
            f"Report too large: {size:,} bytes (max {limit // MIB} MiB)."
        )


def read_report_bytes(path: Path, *, limit: int = MAX_REPORT_BYTES) -> bytes:
    """Check the open file before allocating, and bound the read if it grows."""
    try:
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            _check_size(size, limit)
            raw = stream.read(size + 1)
    except OSError as exc:
        raise ImportErrorDetail("Could not read report file.") from exc
    if len(raw) != size:
        raise ImportErrorDetail("Report size changed while reading.")
    return raw


@dataclass(frozen=True)
class ImportResult:
    run: ScanRun
    findings: tuple[Finding, ...]
    raw_content: bytes
    warnings: tuple[str, ...] = ()


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_severity(raw: object) -> Severity:
    text = sanitize_text(raw, max_length=16).upper()
    try:
        return Severity(text)
    except ValueError:
        return Severity.UNKNOWN


def _stable_fingerprint(
    target: str,
    package_type: str,
    package_identity: str,
    location: str,
    vulnerability_id: str,
) -> str:
    """Stable composite key excluding installed_version so upgrades match properly."""
    parts = [target, package_type, package_identity or "", location or "", vulnerability_id]
    payload = "\x1f".join(parts).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:24]


def _initial_eligibility(
    package_type: str,
    result_class: str,
    fixed_version: str,
    is_synthetic: bool,
) -> tuple[Eligibility, str]:
    if is_synthetic:
        if not fixed_version:
            return Eligibility.NO_FIX, "Synthetic fixture: no fixed version reported"
        return Eligibility.REVIEW, "Synthetic fixture: scanner FixedVersion is not a verified candidate"
    if result_class and result_class != "os-pkgs":
        return Eligibility.UNSUPPORTED, f"Non-OS package class ({result_class}) unsupported in MVP"
    if package_type not in {"debian", "ubuntu"}:
        return Eligibility.UNSUPPORTED, f"Package ecosystem '{package_type or 'unknown'}' unsupported in MVP"
    if not fixed_version:
        return Eligibility.NO_FIX, "No fixed version reported by scanner"
    return Eligibility.REVIEW, "Requires local distro inventory & APT candidate verification"


def import_trivy_bytes(
    raw_content: bytes,
    *,
    scan_id: str | None = None,
    source: str = "import",
    report_path: str = "",
    label: str = "",
    host_local_id: str = "local",
    is_synthetic: bool = False,
    timestamp: str | None = None,
    scanner_version: str = "",
    vulnerability_db_metadata: str = "",
) -> ImportResult:
    """Parse and validate Trivy JSON bytes into normalized domain records.

    Fails closed on oversized input, invalid JSON, or unexpected schema structure.
    Never treats unparsable or malformed reports as clean (0 findings).
    """
    _check_size(len(raw_content), MAX_LOCAL_OUTPUT_BYTES if source == "scan" else MAX_REPORT_BYTES)
    if not raw_content.strip():
        raise ImportErrorDetail("Report file is empty.")

    try:
        payload: Any = json.loads(raw_content.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ImportErrorDetail(f"Invalid UTF-8 JSON report: {exc}") from exc

    if not isinstance(payload, dict):
        raise ImportErrorDetail("Trivy report root must be a JSON object.")

    schema_version = payload.get("SchemaVersion")
    if schema_version not in (2, None):
        raise ImportErrorDetail(f"Unsupported Trivy SchemaVersion: {sanitize_text(schema_version)}")

    results = payload.get("Results")
    if results is None:
        raise ImportErrorDetail("Missing 'Results' array in Trivy report; refusing to treat as clean.")
    if not isinstance(results, list):
        raise ImportErrorDetail("'Results' field must be a JSON array.")

    digest = hashlib.sha256(raw_content).hexdigest()
    now = timestamp or _now_iso()
    run_id = scan_id or f"{'demo' if is_synthetic else 'imp'}-{digest[:12]}"

    warnings: list[str] = []
    if schema_version is None:
        warnings.append("SchemaVersion absent in report; provenance incomplete.")

    artifact_name = sanitize_text(payload.get("ArtifactName"), max_length=256)
    artifact_type = sanitize_text(payload.get("ArtifactType"), max_length=64)
    metadata = payload.get("Metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    os_meta = metadata.get("OS")
    if not isinstance(os_meta, dict):
        os_meta = {}
    os_family = sanitize_text(os_meta.get("Family"), max_length=64)
    os_name = sanitize_text(os_meta.get("Name"), max_length=64)

    if not scanner_version:
        scanner_version = sanitize_text(payload.get("TrivyVersion") or metadata.get("TrivyVersion"), max_length=64) or "unknown"
    if not vulnerability_db_metadata:
        db_info = metadata.get("DB")
        if isinstance(db_info, dict):
            updated = sanitize_text(db_info.get("UpdatedAt"), max_length=64)
            ver = sanitize_text(db_info.get("Version"), max_length=32)
            vulnerability_db_metadata = f"v{ver} ({updated})" if ver or updated else "unknown"
        else:
            vulnerability_db_metadata = "unknown"

    scope_parts = [p for p in [artifact_name, artifact_type, f"{os_family}:{os_name}" if os_family or os_name else ""] if p]
    normalized_scope = " | ".join(scope_parts) if scope_parts else "unknown-scope"

    findings: list[Finding] = []
    severity_counts: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.UNKNOWN.value: 0,
    }
    unique_vulns: set[str] = set()
    partial = False

    for res_idx, result in enumerate(results):
        if not isinstance(result, dict):
            partial = True
            warnings.append(f"Result entry {res_idx} is not an object; marked partial.")
            continue

        target = sanitize_text(result.get("Target"), max_length=256) or f"target-{res_idx}"
        result_class = sanitize_text(result.get("Class"), max_length=64)
        pkg_type = sanitize_text(result.get("Type"), max_length=64)
        vulns = result.get("Vulnerabilities")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            partial = True
            warnings.append(f"Vulnerabilities in target '{target}' is not a list; marked partial.")
            continue

        for vuln_idx, vuln in enumerate(vulns):
            if not isinstance(vuln, dict):
                partial = True
                warnings.append(f"Vulnerability entry {res_idx}.{vuln_idx} is not an object; marked partial.")
                continue

            vuln_id = sanitize_text(vuln.get("VulnerabilityID"), max_length=128)
            pkg_name = sanitize_text(vuln.get("PkgName"), max_length=256)
            if not vuln_id or not pkg_name:
                partial = True
                warnings.append(f"Entry {res_idx}.{vuln_idx} missing VulnerabilityID or PkgName; skipped.")
                continue

            installed_version = sanitize_text(vuln.get("InstalledVersion"), max_length=128)
            fixed_version = sanitize_text(vuln.get("FixedVersion"), max_length=128)
            severity = _parse_severity(vuln.get("Severity"))
            title = sanitize_text(vuln.get("Title"), max_length=256)
            advisory_uri = sanitize_url(vuln.get("PrimaryURL"))
            location = sanitize_text(vuln.get("PkgPath") or vuln.get("DataSource", {}).get("Name", "") if isinstance(vuln.get("DataSource"), dict) else vuln.get("PkgPath"), max_length=256)
            pkg_id = sanitize_text(vuln.get("PkgID"), max_length=256) or f"{pkg_type or 'pkg'}:{pkg_name}"

            fp = _stable_fingerprint(target, pkg_type, f"{pkg_type}:{pkg_name}", location, vuln_id)
            finding_id = hashlib.sha256(
                f"{run_id}:{res_idx}:{vuln_idx}:{fp}".encode("utf-8")
            ).hexdigest()[:16]

            elig, reason = _initial_eligibility(pkg_type, result_class, fixed_version, is_synthetic)
            findings.append(
                Finding(
                    id=finding_id,
                    scan_id=run_id,
                    target=target,
                    result_class=result_class,
                    package_type=pkg_type,
                    vulnerability_id=vuln_id,
                    package_name=pkg_name,
                    package_identity=pkg_id,
                    installed_version=installed_version,
                    fixed_version=fixed_version,
                    severity=severity,
                    title=title,
                    advisory_uri=advisory_uri,
                    location=location,
                    source=source,
                    fingerprint=fp,
                    eligibility=elig,
                    eligibility_reason=reason,
                    verified_candidate="",
                )
            )
            severity_counts[severity.value] += 1
            unique_vulns.add(vuln_id)

    if not scanner_version or scanner_version == "unknown":
        warnings.append("Scanner version not recorded in report.")
    if vulnerability_db_metadata == "unknown":
        warnings.append("Vulnerability DB metadata not recorded in report.")

    status = ScanStatus.DEMO if is_synthetic else (ScanStatus.PARTIAL if partial else ScanStatus.COMPLETE)
    if is_synthetic and partial:
        status = ScanStatus.PARTIAL

    run = ScanRun(
        id=run_id,
        host_local_id=sanitize_text(host_local_id, max_length=64) or "local",
        started_at=now,
        finished_at=now,
        scanner_version=scanner_version,
        vulnerability_db_metadata=vulnerability_db_metadata,
        source=source,
        scan_type=artifact_type or "unknown",
        normalized_scope=normalized_scope,
        normalized_options="imported-json" if source == "import" else ("synthetic-fixture" if is_synthetic else "local-scan"),
        input_digest=digest,
        status=status,
        report_path=sanitize_text(report_path, max_length=512),
        label=sanitize_text(label, max_length=64),
        is_synthetic=is_synthetic,
        error_detail="; ".join(warnings[:5]) if warnings else "",
        finding_count=len(findings),
        unique_vuln_count=len(unique_vulns),
        severity_counts=severity_counts,
    )
    return ImportResult(run=run, findings=tuple(findings), raw_content=raw_content, warnings=tuple(warnings))


def import_trivy_file(
    path: str | Path,
    *,
    scan_id: str | None = None,
    source: str = "import",
    label: str = "",
    is_synthetic: bool = False,
    timestamp: str | None = None,
) -> ImportResult:
    file_path = Path(path)
    if not file_path.is_file():
        raise ImportErrorDetail(f"Report file not found: {sanitize_text(file_path.name)}")
    raw = read_report_bytes(file_path)
    return import_trivy_bytes(
        raw,
        scan_id=scan_id,
        source=source,
        report_path=file_path.name,  # avoid storing unnecessary private full paths
        label=label,
        is_synthetic=is_synthetic,
        timestamp=timestamp,
    )
