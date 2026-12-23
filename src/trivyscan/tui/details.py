"""Details and operator remediation guidance for the Textual application."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

from textual.widgets import DataTable

from trivyscan.inventory.linux import is_valid_debian_package_name
from trivyscan.models import (
    Eligibility,
    Finding,
    PlanItem,
    ScanStatus,
)
from trivyscan.planner import (
    is_protected_package,
    is_trivy_package,
    is_versioned_kernel_package,
)
from trivyscan.sanitize import sanitize_text
from trivyscan.setup import UPSTREAM_INSTALL_GUIDE
from trivyscan.tui.modals import DetailModal

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def remediation_guidance_for_package(
    *,
    package_name: str,
    eligibility: Eligibility,
    reason: str,
    proposed_version: str = "",
    fixed_version: str = "",
    result_class: str = "",
    package_type: str = "",
) -> str:
    """Build safe, read-only operator guidance for resolving or reviewing an item."""
    pkg = sanitize_text(package_name, max_length=128)
    cand = "" if proposed_version in ("", "-") else sanitize_text(proposed_version, max_length=128)
    fix = "" if fixed_version in ("", "-") else sanitize_text(fixed_version, max_length=128)
    safe_deb = is_valid_debian_package_name(pkg)

    if eligibility == Eligibility.ELIGIBLE:
        msg = "Select in Plan [3], press [D] Dry-run, then [A] Review to apply via APT."
        if "restart" in reason.lower():
            msg += " Check dependent services (e.g. systemctl / needrestart) after upgrading."
        if "fixedversion blank" in reason.lower():
            msg += " Run a follow-up scan after upgrading to confirm CVE resolution."
        return msg

    if eligibility == Eligibility.NO_FIX:
        return "Already at the newest configured distro candidate (or no vendor fix yet). Monitor advisories and rescan later."

    if is_trivy_package(pkg):
        return "Trivy itself is excluded from host plans. Maintain Trivy separately via your normal upstream method."

    if "differs from baseline report" in reason.lower():
        return "Installed version changed after this scan. Press [S] in Overview (or run 'trivyscan scan') to refresh."

    if is_versioned_kernel_package(pkg) and "superseded" in reason.lower():
        return (
            "Check active kernel with 'uname -r'. After booting into the latest installed kernel, "
            "review unused old kernel packages manually with 'sudo apt autoremove --dry-run' "
            "before 'sudo apt autoremove'."
        )

    if is_protected_package(pkg):
        if cand and safe_deb:
            return (
                f"Protected component (candidate {cand}). Review reboot/service impact and apply "
                f"manually during a maintenance window: sudo apt update && sudo apt install --only-upgrade {pkg}"
            )
        if safe_deb:
            return (
                f"Protected component. Verify candidate and maintenance impact manually: "
                f"apt-cache policy {pkg}"
            )
        return "Protected component. Review updates manually during a scheduled maintenance window."

    if eligibility == Eligibility.UNSUPPORTED or (result_class and result_class != "os-pkgs"):
        ver_hint = f" to >= {fix}" if fix else ""
        if package_type == "python-pkg":
            return (
                f"Python package (not managed by APT). Upgrade '{pkg}'{ver_hint} inside the owning "
                "virtualenv/environment shown in Location (pip/uv), or remove unused environments."
            )
        if package_type == "node-pkg":
            return (
                f"Node.js package (not managed by APT). Update '{pkg}'{ver_hint} in the owning "
                "project/tooling at Location (npm/pnpm/yarn), or remove stale cached tool directories."
            )
        if package_type in ("gobinary", "rustbinary"):
            return (
                f"Compiled {package_type} (not managed by APT). Rebuild or upgrade the binary at "
                f"Location with patched dependencies/toolchain{ver_hint}, or remove unused binaries."
            )
        return f"Non-distro artifact ({result_class or package_type or 'custom'}). Update via its owning build or deployment workflow."

    if cand and safe_deb:
        return (
            f"Manual review required (candidate {cand}). Inspect with 'apt-cache policy {pkg}' "
            f"and test with 'apt-get -s --only-upgrade install {pkg}'."
        )
    return "Inspect package origin, vendor security tracker advisory, and dependencies manually."


def finding_guidance(f: Finding) -> str:
    return remediation_guidance_for_package(
        package_name=f.package_name,
        eligibility=f.eligibility,
        reason=f.eligibility_reason,
        proposed_version=f.verified_candidate,
        fixed_version=f.fixed_version,
        result_class=f.result_class,
        package_type=f.package_type,
    )


def plan_item_guidance(item: PlanItem, findings: Iterable[Finding]) -> tuple[str, list[str]]:
    """Return (guidance_text, unique_locations) for a PlanItem using its linked findings."""
    matched = [f for f in findings if f.id in set(item.finding_ids)]
    first = matched[0] if matched else None
    fixed = next((f.fixed_version for f in matched if f.fixed_version), "")
    locations: list[str] = []
    seen: set[str] = set()
    for f in matched:
        loc = sanitize_text(f.location, max_length=180)
        if loc and loc not in seen:
            seen.add(loc)
            locations.append(loc)
    guidance = remediation_guidance_for_package(
        package_name=item.package_name,
        eligibility=item.eligibility,
        reason=item.reason,
        proposed_version=item.proposed_version,
        fixed_version=fixed,
        result_class=first.result_class if first else "",
        package_type=first.package_type if first else "",
    )
    return guidance, locations


def action_show_help(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    help_text = "\n".join(
        [
            "Global:",
            "  1-5      Jump to Overview / Findings / Plan / Compare / History",
            "  ← / →    Switch to previous / next view (or choose modal option)",
            "  ↑ / ↓    Navigate rows and scroll content panes / modals",
            "  Tab      Switch focus between table and scrollable detail pane",
            "  Esc      Back / close modal        Q  Quit        ?  Help",
            "",
            "Overview:",
            "  S        Review scope and run read-only local Trivy scan",
            "  I        Import local Trivy JSON report",
            "",
            "Findings:",
            "  /        Search package / CVE / target (Esc to exit search)",
            "  F        Cycle severity filter preset",
            "  Space    Toggle finding selection for Plan",
            "  Enter    Open full finding details & remediation guidance",
            "  P        Open Plan view with selected findings",
            "",
            "Plan:",
            "  D        Run read-only APT dry-run (`apt-get -s --only-upgrade`)",
            "  Space    Toggle a fix and its required upgrades after dry-run",
            "  Ctrl+A   Select all available fixes or clear all",
            "  [x] Chosen  [+] Required companion  [ ] Available  - Unavailable",
            "  Enter    Show reason, affected file paths, and manual fix steps",
            "  A        Review the selected upgrades (default Cancel)",
            "",
            "Compare / History:",
            "  B        Set selected run as baseline (before)",
            "  N        Set selected run as after",
            "  Enter    Show details",
            "  E        Export sanitized local JSON / CSV",
            "",
            f"Trivy status: {self.trivy_status.label}",
            f"Upstream guide: {UPSTREAM_INSTALL_GUIDE}",
        ]
    )
    self.push_screen(DetailModal("TrivyScan Keyboard Help", help_text))


def action_open_details(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    if self.current_view == "findings":
        f = self._active_finding()
        if f:
            lines = [
                f"Vulnerability ID: {f.vulnerability_id}",
                f"Severity: {f.severity.value}",
                f"Package: {f.package_name}",
                f"Package Identity: {f.package_identity}",
                f"Installed Version: {f.installed_version or '-'}",
                f"Scanner FixedVersion: {f.fixed_version or '-'} (not verified candidate)",
                f"Verified Candidate: {f.verified_candidate or '-'}",
                f"Eligibility: {f.eligibility.value}",
                f"Reason: {f.eligibility_reason}",
                f"Remediation: {finding_guidance(f)}",
                f"Target: {f.target}",
            ]
            if f.location:
                lines.append(f"Location: {sanitize_text(f.location, max_length=200)}")
            lines.extend(
                [
                    f"Class / Type: {f.result_class or '-'} / {f.package_type or '-'}",
                    f"Fingerprint: {f.fingerprint}",
                    f"Title: {f.title or '-'}",
                    f"Advisory: {f.advisory_uri or '-'}",
                ]
            )
            self.push_screen(DetailModal(f"Finding: {f.vulnerability_id}", "\n".join(lines)))
    elif self.current_view == "plan" and self.current_plan is not None:
        idx = self.query_one("#plan-table", DataTable).cursor_row
        if 0 <= idx < len(self.current_plan.items):
            item = self.current_plan.items[idx]
            guidance, locations = plan_item_guidance(item, self.baseline_findings)
            vulns = ", ".join(item.vuln_ids[:10])
            if len(item.vuln_ids) > 10:
                vulns += f" (+{len(item.vuln_ids) - 10} more)"
            lines = [
                f"Eligibility: {item.eligibility.value}",
                f"Reason: {self._fix_reason(item)}",
                f"Remediation: {guidance}",
                f"Evidence: {item.evidence}",
                f"Impact: {item.impact}",
                f"Installed: {item.installed_version}",
                f"Proposed: {item.proposed_version}",
                f"Action: {item.action}",
                f"Vulnerabilities ({len(item.vuln_ids)}): {vulns or '-'}",
            ]
            if locations:
                lines.append("Locations:")
                for loc in locations[:5]:
                    lines.append(f"  - {loc}")
                if len(locations) > 5:
                    lines.append(f"  (+{len(locations) - 5} more paths)")
            self.push_screen(DetailModal(f"Plan item: {item.package_name}", "\n".join(lines)))
    elif self.current_view == "history":
        r = self._active_history_run()
        if r:
            body = "\n".join(
                [
                    f"Run ID: {r.id}",
                    f"Host: {r.host_local_id}",
                    f"Status: {r.status.value}",
                    f"Source: {r.source}",
                    f"Timestamp: {r.finished_at}",
                    f"Scanner Version: {r.scanner_version}",
                    f"DB Metadata: {r.vulnerability_db_metadata}",
                    f"Scope: {r.normalized_scope}",
                    f"Input SHA-256: {r.input_digest[:24]}…",
                    "Counts unavailable (report failed)"
                    if r.status == ScanStatus.ERROR
                    else f"Occurrences: {r.finding_count}  |  Unique CVEs: {r.unique_vuln_count}",
                    f"Notes: {sanitize_text(r.error_detail) or 'none'}",
                ]
            )
            self.push_screen(DetailModal(f"Report: {r.id}", body))
    elif self.current_view == "compare" and self.current_comparison is not None:
        tr_table = self.query_one("#compare-transitions", DataTable)
        idx = tr_table.cursor_row
        if 0 <= idx < len(self.current_comparison.transitions):
            tr = self.current_comparison.transitions[idx]
            body = "\n".join(
                [
                    f"Outcome: {tr.outcome.value}",
                    f"Vulnerability ID: {tr.vulnerability_id}",
                    f"Package: {tr.package_name}",
                    f"Target: {tr.target}",
                    f"Before: {tr.before_severity or '-'} {tr.before_version or ''}".strip(),
                    f"After: {tr.after_severity or '-'} {tr.after_version or ''}".strip(),
                    f"Fingerprint: {tr.fingerprint}",
                    f"Note: {tr.note}",
                ]
            )
            self.push_screen(DetailModal(f"Transition: {tr.vulnerability_id}", body))
