"""Conservative remediation policy, APT dry-run planner, and approval safeguards (no host mutation)."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from trivyscan.inventory.linux import (
    InventoryAdapter,
    compare_debian_versions,
    is_valid_debian_package_name,
)
from trivyscan.models import (
    Eligibility,
    Finding,
    Plan,
    PlanItem,
    PlanStatus,
    ScanRun,
)

POLICY_VERSION = "rev02-conservative-3"
GROUP_UPGRADE_ACTION = "Upgrade together"

# Packages explicitly protected from automatic or plan-based upgrades in MVP.
PROTECTED_PACKAGE_PREFIXES: tuple[str, ...] = (
    "trivy",
    "linux-image",
    "linux-headers",
    "linux-modules",
    "linux-generic",
    "linux-kvm",
    "linux-aws",
    "linux-azure",
    "linux-gcp",
    "linux-oem",
    "linux-virtual",
    "linux-lowlatency",
    "openssh",
    "sshd",
    "systemd",
    "libsystemd",
    "udev",
    "libudev",
    "grub",
    "shim",
    "nvidia",
    "cuda",
    "libnvidia",
    "docker",
    "containerd",
    "runc",
    "postgresql",
    "mysql",
    "mariadb",
    "redis",
    "mongodb",
    "iptables",
    "nftables",
    "ufw",
    "netplan",
    "network-manager",
    "sudo",
    "apparmor",
)

RESTART_REVIEW_PREFIXES: tuple[str, ...] = (
    "libc6",
    "libssl",
    "openssl",
    "libpam",
    "dbus",
    "libdbus",
    "ca-certificates",
)

_VERSIONED_KERNEL_PREFIXES: tuple[str, ...] = (
    "linux-image-",
    "linux-headers-",
    "linux-modules-",
    "linux-tools-",
)


@dataclass(frozen=True)
class PlanApprovalCheck:
    allowed: bool
    status: PlanStatus
    reasons: tuple[str, ...]


def is_trivy_package(package_name: str) -> bool:
    """Return True if package_name refers to upstream Trivy itself."""
    base = package_name.split(":", 1)[0].strip().lower()
    return not base or base == "trivy" or base.startswith("trivy-")


def is_versioned_kernel_package(package_name: str) -> bool:
    """Return True for ABI-versioned kernel packages (e.g. linux-headers-6.8.0-45-generic)."""
    base = package_name.split(":", 1)[0].strip().lower()
    if not base.startswith(_VERSIONED_KERNEL_PREFIXES):
        return False
    for prefix in _VERSIONED_KERNEL_PREFIXES:
        if base.startswith(prefix):
            rest = base[len(prefix):]
            return bool(rest and rest[0].isdigit())
    return False


def is_protected_package(package_name: str) -> bool:
    """Return True if a package name matches a protected system/workload component (including Trivy)."""
    base = package_name.split(":", 1)[0].strip().lower()
    if is_trivy_package(base):
        return True
    return any(base == p or base.startswith(p + "-") or base.startswith(p) for p in PROTECTED_PACKAGE_PREFIXES)


def requires_restart_review(package_name: str) -> bool:
    """Return True if upgrading this package typically requires service/daemon restart review."""
    base = package_name.split(":", 1)[0].strip().lower()
    return any(base == p or base.startswith(p) for p in RESTART_REVIEW_PREFIXES)


def compute_plan_hash(
    *,
    baseline_scan_id: str,
    policy_version: str,
    is_synthetic: bool,
    inventory_digest: str,
    simulation_digest: str,
    items: Iterable[PlanItem],
) -> str:
    payload: dict[str, object] = {
        "baseline_scan_id": baseline_scan_id,
        "policy_version": policy_version,
        "is_synthetic": is_synthetic,
        "inventory_digest": inventory_digest,
        "simulation_digest": simulation_digest,
        "items": [
            {
                "pkg_id": i.package_identity,
                "pkg": i.package_name,
                "cur": i.installed_version,
                "prop": i.proposed_version,
                "elig": i.eligibility.value,
                "action": i.action,
                "vulns": list(i.vuln_ids),
            }
            for i in items
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _highest_fixed_version(versions: Iterable[str]) -> str:
    valid = [v.strip() for v in versions if v and v.strip()]
    if not valid:
        return ""
    best = valid[0]
    for candidate in valid[1:]:
        try:
            if compare_debian_versions(candidate, best) > 0:
                best = candidate
        except ValueError:
            # If scanner emits multiple comma-separated fixed versions, try first token
            parts = [p.strip() for p in candidate.split(",") if p.strip()]
            for part in parts:
                try:
                    if compare_debian_versions(part, best) > 0:
                        best = part
                except ValueError:
                    continue
    return best


def _extract_required_fixes(group: list[Finding]) -> tuple[list[str], bool]:
    """Extract individual Debian fixed versions; return (versions, had_parse_error)."""
    out: list[str] = []
    parse_err = False
    for g in group:
        if not g.fixed_version:
            continue
        for tok in g.fixed_version.split(","):
            v = tok.strip()
            if not v:
                continue
            try:
                compare_debian_versions(v, v)
                out.append(v)
            except ValueError:
                parse_err = True
    return sorted(set(out)), parse_err


def build_plan(
    baseline: ScanRun,
    selected_findings: Iterable[Finding],
    *,
    inventory: InventoryAdapter | None = None,
    simulate: bool = False,
    created_at: str | None = None,
    ttl_minutes: int = 30,
    group_upgrades: bool = False,
) -> Plan:
    """Group selected findings by package identity and build a conservative read-only plan.

    Never executes real package upgrades or modifies Trivy.
    """
    findings = list(selected_findings)
    if created_at:
        try:
            now_dt = datetime.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            now_dt = datetime.now(timezone.utc)
    else:
        now_dt = datetime.now(timezone.utc)

    created = created_at or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now_dt + timedelta(minutes=ttl_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    grouped: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[(f.package_identity or f.package_name, f.installed_version)].append(f)

    if not grouped:
        empty_hash = compute_plan_hash(
            baseline_scan_id=baseline.id,
            policy_version=POLICY_VERSION,
            is_synthetic=baseline.is_synthetic,
            inventory_digest="empty",
            simulation_digest="not-run",
            items=(),
        )
        return Plan(
            id=f"plan-{empty_hash[:10]}",
            baseline_scan_id=baseline.id,
            created_at=created,
            expires_at=expires,
            policy_version=POLICY_VERSION,
            inventory_digest="empty",
            simulation_digest="not-run",
            plan_hash=empty_hash,
            status=PlanStatus.DRAFT,
            items=(),
            simulation_status="Not run",
            simulation_summary="No findings selected. No changes have been made.",
            is_synthetic=baseline.is_synthetic,
        )

    if inventory is not None and not baseline.is_synthetic and inventory.distro.supported:
        inventory.prefetch_packages(
            [
                g[0].package_name
                for g in grouped.values()
                if not is_trivy_package(g[0].package_name)
                and ((not g[0].result_class or g[0].result_class == "os-pkgs")
                     and (not g[0].package_type or g[0].package_type in ("debian", "ubuntu")))
            ]
        )

    draft_items: list[dict[str, object]] = []
    pre_eligible_pkgs: list[str] = []
    inspected_pkg_names: list[str] = []

    for idx, ((pkg_identity, report_ver), group) in enumerate(sorted(grouped.items())):
        pkg_name = group[0].package_name.strip()
        inspected_pkg_names.append(pkg_name)
        highest_sev = min((g.severity for g in group), key=lambda s: s.rank)
        fixed_list, had_ver_err = _extract_required_fixes(group)
        raw_fixed = sorted({g.fixed_version for g in group if g.fixed_version})
        required_fix = _highest_fixed_version(fixed_list)
        vuln_ids = tuple(sorted({g.vulnerability_id for g in group}))
        finding_ids = tuple(sorted(g.id for g in group))
        item_id = hashlib.sha256(f"{baseline.id}:{idx}:{pkg_identity}:{report_ver}".encode()).hexdigest()[:12]

        # 1. Synthetic / demo dataset: never query real APT with synthetic names!
        if baseline.is_synthetic:
            proposed = raw_fixed[0] if raw_fixed else "-"
            if not raw_fixed:
                elig = Eligibility.NO_FIX
                reason = "Synthetic fixture: no fixed version available."
            elif is_protected_package(pkg_name):
                elig = Eligibility.REVIEW
                reason = "Protected package (never auto-remediated in MVP)."
            else:
                elig = Eligibility.REVIEW
                reason = "Synthetic/demo mode: cannot verify APT candidate."
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": proposed,
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": elig,
                    "reason": reason,
                    "evidence": "Synthetic fixture only (no live distro inventory).",
                    "impact": "None (demo/read-only preview).",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        # 2. Trivy itself is ALWAYS excluded regardless of ecosystem or candidate state
        if is_trivy_package(pkg_name):
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": "Protected component. Trivy itself is always excluded from host remediation plans.",
                    "evidence": "Matched conservative protected-package policy.",
                    "impact": "Excluded from host remediation plans.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        # 3. Ecosystem / class gate
        res_class = group[0].result_class
        pkg_type = group[0].package_type
        if (res_class and res_class != "os-pkgs") or (pkg_type and pkg_type not in ("debian", "ubuntu")):
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": raw_fixed[0] if raw_fixed else "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.UNSUPPORTED,
                    "reason": f"Non-distro package ({res_class or 'unknown'}/{pkg_type or 'unknown'}) unsupported in MVP.",
                    "evidence": "Scanner report target class/type check.",
                    "impact": "None (requires manual application/container workflow).",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        protected_reason = (
            "Protected systemd component. Review updates with the system administrator."
            if pkg_name.startswith(("systemd", "libsystemd"))
            else "Protected component. Automatic upgrades are disabled for this package."
        )
        is_protected = is_protected_package(pkg_name)

        # Offline protected check when no live Ubuntu/Debian inventory is attached
        if is_protected and (inventory is None or not inventory.distro.supported):
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": protected_reason,
                    "evidence": "Matched conservative protected-package policy.",
                    "impact": "Excluded from host remediation plans.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        if not is_valid_debian_package_name(pkg_name):
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.ERROR,
                    "reason": "Invalid Debian package identifier in report.",
                    "evidence": "Failed Debian package name validation.",
                    "impact": "Blocked (fail closed).",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        # 4. No live inventory adapter supplied -> read-only offline assessment
        if inventory is None:
            proposed = required_fix or (raw_fixed[0] if raw_fixed else "-")
            if not raw_fixed:
                elig = Eligibility.NO_FIX
                reason = "No fixed version reported by scanner."
            else:
                elig = Eligibility.REVIEW
                reason = "Candidate not yet checked against local dpkg/APT metadata ([D] Dry-run)."
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": proposed,
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": elig,
                    "reason": reason,
                    "evidence": f"Scanner FixedVersion={proposed}; local APT inventory not queried yet.",
                    "impact": "Run [D] Dry-run on supported Ubuntu/Debian host to simulate.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        # 5. Live read-only Ubuntu/Debian inventory & APT candidate checks
        if not inventory.distro.supported:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.UNSUPPORTED,
                    "reason": inventory.distro.reason or "Unsupported OS for APT remediation.",
                    "evidence": f"Detected platform: {inventory.distro.pretty_name}",
                    "impact": "Host remediation unavailable on unsupported OS.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        inst = inventory.get_installed_package(pkg_name)
        if inst is None:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": pkg_identity,
                    "pkg_name": pkg_name,
                    "installed": report_ver,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": "Package not confirmed installed in local dpkg database.",
                    "evidence": "dpkg-query did not report 'install ok installed'.",
                    "impact": "Blocked: ownership unconfirmed.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        canonical_id = inst.canonical_identity
        try:
            if report_ver and compare_debian_versions(inst.version, report_ver) != 0:
                draft_items.append(
                    {
                        "id": item_id,
                        "pkg_identity": canonical_id,
                        "pkg_name": inst.name,
                        "installed": inst.version,
                        "proposed": "-",
                        "finding_ids": finding_ids,
                        "vuln_ids": vuln_ids,
                        "highest_sev": highest_sev,
                        "elig": Eligibility.REVIEW,
                        "reason": f"Installed version ({inst.version}) differs from baseline report ({report_ver}).",
                        "evidence": "Package state drifted since baseline report; rescan required.",
                        "impact": "Blocked on stale baseline.",
                        "action": "None",
                        "pre_eligible": False,
                    }
                )
                continue
        except ValueError:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": canonical_id,
                    "pkg_name": inst.name,
                    "installed": inst.version,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.ERROR,
                    "reason": "Unparsable Debian version string; failing closed.",
                    "evidence": f"dpkg={inst.version}, report={report_ver}",
                    "impact": "Blocked (fail closed).",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        if had_ver_err:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": canonical_id,
                    "pkg_name": inst.name,
                    "installed": inst.version,
                    "proposed": "-",
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": "Malformed FixedVersion in scanner report; manual advisory verification required.",
                    "evidence": f"Raw FixedVersion={','.join(raw_fixed)}",
                    "impact": "Blocked from automated upgrade.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        cand = inventory.get_apt_candidate(inst.name)
        superseded_kernel = False
        if is_versioned_kernel_package(inst.name) and required_fix:
            try:
                superseded_kernel = compare_debian_versions(required_fix, inst.version) > 0
            except ValueError:
                superseded_kernel = False

        if not cand.candidate_version:
            if superseded_kernel:
                draft_items.append(
                    {
                        "id": item_id,
                        "pkg_identity": canonical_id,
                        "pkg_name": inst.name,
                        "installed": inst.version,
                        "proposed": "-",
                        "finding_ids": finding_ids,
                        "vuln_ids": vuln_ids,
                        "highest_sev": highest_sev,
                        "elig": Eligibility.REVIEW,
                        "reason": (
                            f"Old versioned kernel package superseded by ABI >= {required_fix}; "
                            "verify active kernel (`uname -r`) and remove unused kernels manually."
                        ),
                        "evidence": "No newer candidate exists in this versioned kernel ABI slot.",
                        "impact": "Manual kernel cleanup required after reboot verification.",
                        "action": "None",
                        "pre_eligible": False,
                    }
                )
            else:
                draft_items.append(
                    {
                        "id": item_id,
                        "pkg_identity": canonical_id,
                        "pkg_name": inst.name,
                        "installed": inst.version,
                        "proposed": "-",
                        "finding_ids": finding_ids,
                        "vuln_ids": vuln_ids,
                        "highest_sev": highest_sev,
                        "elig": Eligibility.NO_FIX,
                        "reason": cand.reason or "No APT candidate version found.",
                        "evidence": "apt-cache policy returned no candidate.",
                        "impact": "None (no fix candidate available).",
                        "action": "None",
                        "pre_eligible": False,
                    }
                )
            continue

        try:
            cmp_inst = compare_debian_versions(cand.candidate_version, inst.version)
        except ValueError:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": canonical_id,
                    "pkg_name": inst.name,
                    "installed": inst.version,
                    "proposed": cand.candidate_version,
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.ERROR,
                    "reason": "Invalid APT candidate version syntax.",
                    "evidence": cand.candidate_version,
                    "impact": "Blocked (fail closed).",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        if cmp_inst <= 0:
            if superseded_kernel:
                draft_items.append(
                    {
                        "id": item_id,
                        "pkg_identity": canonical_id,
                        "pkg_name": inst.name,
                        "installed": inst.version,
                        "proposed": "-",
                        "finding_ids": finding_ids,
                        "vuln_ids": vuln_ids,
                        "highest_sev": highest_sev,
                        "elig": Eligibility.REVIEW,
                        "reason": (
                            f"Old versioned kernel package superseded by ABI >= {required_fix}; "
                            "verify active kernel (`uname -r`) and remove unused kernels manually."
                        ),
                        "evidence": f"Installed={inst.version}; newer fixes ship in newer kernel ABI packages.",
                        "impact": "Manual kernel cleanup required after reboot verification.",
                        "action": "None",
                        "pre_eligible": False,
                    }
                )
            else:
                draft_items.append(
                    {
                        "id": item_id,
                        "pkg_identity": canonical_id,
                        "pkg_name": inst.name,
                        "installed": inst.version,
                        "proposed": "-",
                        "finding_ids": finding_ids,
                        "vuln_ids": vuln_ids,
                        "highest_sev": highest_sev,
                        "elig": Eligibility.NO_FIX,
                        "reason": "Installed package is already at newest configured APT candidate.",
                        "evidence": f"Installed={inst.version}, Candidate={cand.candidate_version} ({cand.origin_summary or 'dpkg status'})",
                        "impact": "No newer trusted candidate available.",
                        "action": "None",
                        "pre_eligible": False,
                    }
                )
            continue

        if not cand.trusted_origin:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": canonical_id,
                    "pkg_name": inst.name,
                    "installed": inst.version,
                    "proposed": cand.candidate_version,
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": "Candidate has no configured APT repository origin.",
                    "evidence": cand.reason,
                    "impact": "Blocked: untrusted/local-only package origin.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        if is_protected:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": canonical_id,
                    "pkg_name": inst.name,
                    "installed": inst.version,
                    "proposed": cand.candidate_version,
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": protected_reason,
                    "evidence": f"Matched protected-package policy; APT candidate {cand.candidate_version} ({cand.origin_summary}).",
                    "impact": "Excluded from automated upgrades; apply manually during maintenance window.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        if required_fix and compare_debian_versions(cand.candidate_version, required_fix) < 0:
            draft_items.append(
                {
                    "id": item_id,
                    "pkg_identity": canonical_id,
                    "pkg_name": inst.name,
                    "installed": inst.version,
                    "proposed": cand.candidate_version,
                    "finding_ids": finding_ids,
                    "vuln_ids": vuln_ids,
                    "highest_sev": highest_sev,
                    "elig": Eligibility.REVIEW,
                    "reason": (
                        f"APT candidate ({cand.candidate_version}) < scanner FixedVersion ({required_fix}); "
                        "uncertain backport."
                    ),
                    "evidence": f"Origin: {cand.origin_summary}",
                    "impact": "Manual security tracker review required.",
                    "action": "None",
                    "pre_eligible": False,
                }
            )
            continue

        restart_sensitive = requires_restart_review(inst.name)
        unconfirmed_advisory = not required_fix
        pre_notes: list[str] = []
        if unconfirmed_advisory:
            pre_notes.append("scanner FixedVersion blank (rescan after upgrade to confirm)")
        if restart_sensitive:
            pre_notes.append("dependent services may require restart")
        note_str = f" [{'; '.join(pre_notes)}]" if pre_notes else ""
        ev_fix = f" >= Fixed={required_fix}" if required_fix else " (no scanner FixedVersion)"

        # Passed metadata & version checks; requires APT dry-run simulation to become ELIGIBLE.
        pre_eligible_pkgs.append(inst.name)
        draft_items.append(
            {
                "id": item_id,
                "pkg_identity": canonical_id,
                "pkg_name": inst.name,
                "installed": inst.version,
                "proposed": cand.candidate_version,
                "finding_ids": finding_ids,
                "vuln_ids": vuln_ids,
                "highest_sev": highest_sev,
                "elig": Eligibility.REVIEW,
                "reason": f"Verified APT candidate{note_str}; run [D] Dry-run simulation to confirm dependency safety.",
                "evidence": f"Candidate={cand.candidate_version}{ev_fix} ({cand.origin_summary})",
                "impact": (
                    "Dependent services may require restart. Pending apt-get -s dry-run."
                    if restart_sensitive
                    else "Pending apt-get -s dry-run simulation."
                ),
                "action": "None",
                "pre_eligible": True,
                "restart_sensitive": restart_sensitive,
                "unconfirmed_advisory": unconfirmed_advisory,
            }
        )

    inventory_digest = (
        inventory.compute_inventory_digest(inspected_pkg_names)
        if (inventory is not None and not baseline.is_synthetic and inventory.distro.supported)
        else "not-collected"
    )
    simulation_digest = "not-run"
    sim_status = "Not run"
    sim_summary = "No changes have been made."

    if simulate and not baseline.is_synthetic:
        if inventory is None or not inventory.distro.supported:
            sim_status = "Blocked"
            reason_msg = inventory.distro.reason if inventory else "Inventory adapter unavailable."
            sim_summary = f"Dry-run unavailable: {reason_msg} No changes have been made."
        elif not pre_eligible_pkgs:
            sim_status = "Blocked"
            sim_summary = "No candidate-eligible packages passed policy checks for APT dry-run. No changes made."
        else:
            pins = {
                str(d["pkg_name"]): str(d["proposed"]) for d in draft_items if d["pre_eligible"]
            } if group_upgrades else None
            sim = inventory.simulate_upgrade(
                pre_eligible_pkgs, is_protected_fn=is_protected_package, versions=pins,
            )
            simulation_digest = sim.simulation_digest
            if sim.ok:
                sim_status = "Result available (dry-run passed)"
                notes = list(sim.restart_notes)
                note_suffix = f" Caveats: {' '.join(notes)}" if notes else ""
                sim_summary = (
                    f"APT dry-run (`apt-get -s --only-upgrade`): {sim.raw_summary}.{note_suffix} "
                    "No host changes applied."
                )
                unrequested = sorted(set(sim.upgraded_packages) - set(pre_eligible_pkgs))
                for d in draft_items:
                    if not d["pre_eligible"]:
                        continue
                    pname = str(d["pkg_name"])
                    if pname in sim.upgraded_packages:
                        old_v, new_v = sim.upgraded_packages[pname]
                        if (old_v, new_v) != (d["installed"], d["proposed"]):
                            d["elig"] = Eligibility.REVIEW
                            d["reason"] = "APT dry-run versions differ from the reviewed candidate."
                            d["action"] = "None"
                        elif unrequested:
                            d["elig"] = Eligibility.REVIEW
                            d["reason"] = (
                                "APT dry-run also upgrades unselected companion package(s): "
                                f"{', '.join(unrequested[:5])}."
                            )
                            d["impact"] = " ".join(sim.restart_notes) or sim.raw_summary
                            d["action"] = "None"
                        else:
                            d["elig"] = Eligibility.ELIGIBLE
                            caveats: list[str] = []
                            if d.get("unconfirmed_advisory"):
                                caveats.append("scanner FixedVersion blank — rescan after upgrade to confirm CVE status")
                            if d.get("restart_sensitive"):
                                caveats.append("service restart may be required after upgrade")
                            caveat_txt = f" ({'; '.join(caveats)})" if caveats else ""
                            d["reason"] = (
                                f"Verified APT dry-run upgrade ({old_v} -> {new_v}); "
                                f"zero removals/new deps{caveat_txt}."
                            )
                            impact_parts = [f"apt-get -s clean ({sim.raw_summary})."]
                            if d.get("restart_sensitive"):
                                impact_parts.append("Dependent services may require restart.")
                            if d.get("unconfirmed_advisory"):
                                impact_parts.append("Verify CVE resolution with a post-upgrade scan.")
                            d["impact"] = " ".join(impact_parts)
                            d["action"] = GROUP_UPGRADE_ACTION if group_upgrades else "Dry-run verified"
                    else:
                        d["elig"] = Eligibility.REVIEW
                        d["reason"] = "APT dry-run did not schedule package for upgrade (possibly held/pinned)."
                        d["action"] = "None"
            else:
                sim_status = "Blocked"
                joined_reasons = "; ".join(sim.blocked_reasons) or "APT simulation failed."
                sim_summary = f"APT dry-run blocked: {joined_reasons} No changes have been made."
                for d in draft_items:
                    if d["pre_eligible"]:
                        d["elig"] = Eligibility.ERROR if "failed" in joined_reasons.lower() else Eligibility.REVIEW
                        d["reason"] = f"Blocked by APT simulation: {joined_reasons}"
                        d["impact"] = sim.raw_summary or joined_reasons
                        d["action"] = "None"
    elif simulate and baseline.is_synthetic:
        sim_status = "Not run (DEMO)"
        sim_summary = "Synthetic demo fixtures are never passed to the host package manager. No changes made."

    temp_items = [
        PlanItem(
            id=str(d["id"]),
            plan_id="",
            package_identity=str(d["pkg_identity"]),
            package_name=str(d["pkg_name"]),
            installed_version=str(d["installed"]),
            proposed_version=str(d["proposed"]),
            finding_ids=tuple(d["finding_ids"]),  # type: ignore[arg-type]
            vuln_ids=tuple(d["vuln_ids"]),  # type: ignore[arg-type]
            highest_severity=d["highest_sev"],  # type: ignore[arg-type]
            eligibility=d["elig"],  # type: ignore[arg-type]
            reason=str(d["reason"]),
            evidence=str(d["evidence"]),
            impact=str(d["impact"]),
            action=str(d["action"]),
        )
        for d in draft_items
    ]

    plan_hash = compute_plan_hash(
        baseline_scan_id=baseline.id,
        policy_version=POLICY_VERSION,
        is_synthetic=baseline.is_synthetic,
        inventory_digest=inventory_digest,
        simulation_digest=simulation_digest,
        items=temp_items,
    )
    plan_id = f"plan-{plan_hash[:10]}"
    final_items = tuple(
        PlanItem(
            # A subset and its parent can contain the same package in the audit log.
            id=f"{plan_id}:{i.id}",
            plan_id=plan_id,
            package_identity=i.package_identity,
            package_name=i.package_name,
            installed_version=i.installed_version,
            proposed_version=i.proposed_version,
            finding_ids=i.finding_ids,
            vuln_ids=i.vuln_ids,
            highest_severity=i.highest_severity,
            eligibility=i.eligibility,
            reason=i.reason,
            evidence=i.evidence,
            impact=i.impact,
            action=i.action,
        )
        for i in temp_items
    )

    any_eligible = any(i.eligibility == Eligibility.ELIGIBLE for i in final_items)
    any_non_eligible = any(i.eligibility != Eligibility.ELIGIBLE for i in final_items)

    if baseline.is_synthetic:
        status = PlanStatus.BLOCKED
    elif simulate:
        status = PlanStatus.REVIEWED if (any_eligible and not any_non_eligible) else (
            PlanStatus.REVIEWED if any_eligible else PlanStatus.BLOCKED
        )
    else:
        status = PlanStatus.DRAFT if any(d["pre_eligible"] for d in draft_items) else PlanStatus.BLOCKED

    return Plan(
        id=plan_id,
        baseline_scan_id=baseline.id,
        created_at=created,
        expires_at=expires,
        policy_version=POLICY_VERSION,
        inventory_digest=inventory_digest,
        simulation_digest=simulation_digest,
        plan_hash=plan_hash,
        status=status,
        items=final_items,
        simulation_status=sim_status,
        simulation_summary=sim_summary,
        is_synthetic=baseline.is_synthetic,
    )


def validate_plan_for_approval(
    plan: Plan,
    *,
    inventory: InventoryAdapter | None = None,
    now_iso: str | None = None,
) -> PlanApprovalCheck:
    """Enforce all remediation approval safeguards (expiry, hash integrity, protected rules, drift)."""
    reasons: list[str] = []

    if plan.is_synthetic:
        return PlanApprovalCheck(
            allowed=False,
            status=PlanStatus.BLOCKED,
            reasons=("Synthetic/demo plans cannot be approved for package modifications.",),
        )

    if not plan.items:
        return PlanApprovalCheck(
            allowed=False,
            status=PlanStatus.BLOCKED,
            reasons=("Plan contains zero items.",),
        )

    now_str = now_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        now = datetime.strptime(now_str, "%Y-%m-%dT%H:%M:%SZ")
        created = datetime.strptime(plan.created_at, "%Y-%m-%dT%H:%M:%SZ")
        expires = datetime.strptime(plan.expires_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return PlanApprovalCheck(False, PlanStatus.BLOCKED, ("Invalid plan or clock timestamp.",))
    if now < created:
        return PlanApprovalCheck(False, PlanStatus.BLOCKED, ("Plan creation time is in the future.",))
    if now >= expires:
        return PlanApprovalCheck(
            allowed=False,
            status=PlanStatus.EXPIRED,
            reasons=(f"Plan expired at {plan.expires_at}; regenerate plan and re-run simulation.",),
        )

    expected_hash = compute_plan_hash(
        baseline_scan_id=plan.baseline_scan_id,
        policy_version=plan.policy_version,
        is_synthetic=plan.is_synthetic,
        inventory_digest=plan.inventory_digest,
        simulation_digest=plan.simulation_digest,
        items=plan.items,
    )
    if expected_hash != plan.plan_hash:
        return PlanApprovalCheck(
            allowed=False,
            status=PlanStatus.INVALIDATED,
            reasons=("Plan hash integrity check failed (plan drift or tampering detected).",),
        )

    for item in plan.items:
        if is_protected_package(item.package_name) and item.eligibility == Eligibility.ELIGIBLE:
            return PlanApprovalCheck(
                allowed=False,
                status=PlanStatus.BLOCKED,
                reasons=(f"Protected package '{item.package_name}' can never be approved.",),
            )

    eligible_items = [i for i in plan.items if i.eligibility == Eligibility.ELIGIBLE]
    if not eligible_items:
        reasons.append("No items in this plan passed all eligibility and APT dry-run gates.")
        return PlanApprovalCheck(allowed=False, status=PlanStatus.BLOCKED, reasons=tuple(reasons))

    if plan.simulation_digest in ("", "not-run") or plan.inventory_digest in ("", "not-collected"):
        return PlanApprovalCheck(
            allowed=False,
            status=PlanStatus.BLOCKED,
            reasons=("APT dry-run simulation and inventory verification have not been executed.",),
        )

    if inventory is not None:
        if not inventory.distro.supported:
            return PlanApprovalCheck(
                allowed=False,
                status=PlanStatus.BLOCKED,
                reasons=(inventory.distro.reason or "Unsupported OS.",),
            )
        all_pkgs = [i.package_name for i in plan.items]
        live_inv_digest = inventory.compute_inventory_digest(all_pkgs, fresh=True)
        if live_inv_digest != plan.inventory_digest:
            return PlanApprovalCheck(
                allowed=False,
                status=PlanStatus.INVALIDATED,
                reasons=("Installed package versions or APT candidates changed since plan creation.",),
            )
        pins = None
        if any(i.action == GROUP_UPGRADE_ACTION for i in eligible_items):
            pins = {i.package_name: i.proposed_version for i in eligible_items}
        live_sim = inventory.simulate_upgrade(
            [i.package_name for i in eligible_items],
            is_protected_fn=is_protected_package, versions=pins,
        )
        expected = {item.package_name: (item.installed_version, item.proposed_version) for item in eligible_items}
        if (
            not live_sim.ok or live_sim.simulation_digest != plan.simulation_digest
            or live_sim.upgraded_packages != expected
            or live_sim.newly_installed or live_sim.removed_packages
        ):
            return PlanApprovalCheck(
                allowed=False,
                status=PlanStatus.INVALIDATED,
                reasons=("APT dry-run simulation output drifted since plan creation; re-run dry-run.",),
            )

    return PlanApprovalCheck(
        allowed=True,
        status=PlanStatus.REVIEWED,
        reasons=("All dry-run policy gates and drift checks passed.",),
    )


def enrich_findings_with_inventory(
    baseline: ScanRun,
    findings: Iterable[Finding],
    inventory: InventoryAdapter | None,
) -> tuple[Finding, ...]:
    """Enrich findings read-only with live dpkg identity, verified APT candidate, and policy status."""
    items = list(findings)
    if baseline.is_synthetic or not items or inventory is None or not inventory.distro.supported:
        return tuple(items)

    plan = build_plan(baseline, items, inventory=inventory, simulate=False)
    by_pkg_ver = {(p.package_name, p.installed_version): p for p in plan.items}
    by_pkg = {p.package_name: p for p in plan.items}

    enriched: list[Finding] = []
    for f in items:
        p_item = by_pkg_ver.get((f.package_name, f.installed_version)) or by_pkg.get(f.package_name)
        if p_item is None:
            enriched.append(f)
            continue
        cand = "" if p_item.proposed_version == "-" else p_item.proposed_version
        enriched.append(
            Finding(
                id=f.id,
                scan_id=f.scan_id,
                target=f.target,
                result_class=f.result_class,
                package_type=f.package_type,
                vulnerability_id=f.vulnerability_id,
                package_name=f.package_name,
                package_identity=p_item.package_identity,
                installed_version=f.installed_version,
                fixed_version=f.fixed_version,
                severity=f.severity,
                title=f.title,
                advisory_uri=f.advisory_uri,
                location=f.location,
                source=f.source,
                fingerprint=f.fingerprint,
                eligibility=p_item.eligibility,
                eligibility_reason=p_item.reason,
                verified_candidate=cand,
            )
        )
    return tuple(enriched)
