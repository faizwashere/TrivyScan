"""Plan choices from read-only APT simulations. Selection never grants approval."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable

from trivyscan.inventory import InventoryAdapter
from trivyscan.models import Eligibility, Finding, Plan, PlanStatus, ScanRun
from trivyscan.planner.policy import (
    PlanApprovalCheck,
    build_plan,
    is_protected_package,
    validate_plan_for_approval,
)


@dataclass
class FixSelection:
    requires: dict[str, set[str]] = field(default_factory=dict)
    blocked: dict[str, str] = field(default_factory=dict)
    selected: set[str] = field(default_factory=set)
    requested: set[str] = field(default_factory=set)

    @classmethod
    def from_plan(cls, plan: Plan, inventory: InventoryAdapter | None) -> FixSelection:
        choices = cls()
        if plan.is_synthetic or plan.status != PlanStatus.REVIEWED or inventory is None:
            return choices
        eligible = [i for i in plan.items if i.eligibility == Eligibility.ELIGIBLE]
        versions = {i.package_name: (i.installed_version, i.proposed_version) for i in eligible}
        if (len(versions) != len(eligible) or any(is_protected_package(p) for p in versions)
                or any(i.package_name in versions and i.eligibility != Eligibility.ELIGIBLE for i in plan.items)):
            choices.blocked = dict.fromkeys(versions, "Ambiguous or protected package. Review manually.")
            return choices
        if len(eligible) == 1:
            # The full dry-run already checked this single upgrade.
            name = eligible[0].package_name
            return cls({name: set()}, selected={name}, requested={name})

        # A combined simulation cannot tell which package caused a companion
        # upgrade. Ask APT about each candidate separately in the dry-run worker.
        for name in versions:
            result = inventory.simulate_upgrade([name], is_protected_fn=is_protected_package)
            upgrades = result.upgraded_packages
            if (not result.ok or name not in upgrades or result.newly_installed
                    or result.removed_packages or result.blocked_reasons
                    or any(versions.get(p) != pair for p, pair in upgrades.items())):
                choices.blocked[name] = "APT could not verify this fix within the eligible package set."
                continue
            choices.requires[name] = set(upgrades) - {name}

        # Propagate a blocked prerequisite to all dependent choices.
        while True:
            invalid = {p for p, deps in choices.requires.items() if not deps <= choices.requires.keys()}
            if not invalid:
                break
            for name in invalid:
                del choices.requires[name]
                choices.blocked[name] = "A required companion upgrade needs manual review."
        return choices

    def toggle_all(self) -> None:
        self.requested = set() if self.selected == self.requires.keys() else set(self.requires)
        self.selected = self.requested.copy()

    @staticmethod
    def _closure(roots: set[str], edges: dict[str, set[str]]) -> set[str]:
        reached = set()
        pending = list(roots)
        while pending:
            current = pending.pop()
            if current not in reached:
                reached.add(current)
                pending.extend(edges[current])
        return reached

    def toggle(self, package: str) -> None:
        if package not in self.requires:
            return
        if package in self.selected:
            reverse: dict[str, set[str]] = {name: set() for name in self.requires}
            for name, deps in self.requires.items():
                for dep in deps:
                    reverse[dep].add(name)
            self.requested.difference_update(self._closure({package}, reverse))
        else:
            self.requested.add(package)
        # Auto-selected companions disappear only after their last user is cleared.
        self.selected = self._closure(self.requested, self.requires)

    def review(
        self, original: Plan, baseline: ScanRun, findings: Iterable[Finding], inventory: InventoryAdapter,
    ) -> tuple[Plan, PlanApprovalCheck]:
        """Rebuild a subset from its findings, then verify its exact operations."""
        def blocked(reason: str) -> tuple[Plan, PlanApprovalCheck]:
            return original, PlanApprovalCheck(False, PlanStatus.BLOCKED, (reason,))

        if not self.selected:
            return blocked("Select one or more eligible fixes first.")
        if original.baseline_scan_id != baseline.id or any(
            name not in self.requires or not self.requires[name] <= self.selected for name in self.selected
        ):
            return blocked("Selection changed or a prerequisite is missing. Run the dry-run again.")
        check = validate_plan_for_approval(original, inventory=inventory)
        if not check.allowed:
            return original, check
        items = [i for i in original.items if i.eligibility == Eligibility.ELIGIBLE
                 and i.package_name in self.selected]
        if len(items) != len(self.selected):
            return blocked("The selection no longer matches the eligible upgrades.")
        if len(items) == len(original.items) == 1:
            return original, check

        ids = {fid for item in items for fid in item.finding_ids}
        subset = build_plan(
            baseline, [f for f in findings if f.id in ids], inventory=inventory,
            simulate=True, created_at=original.created_at, group_upgrades=len(items) > 1,
        )
        subset = replace(subset, expires_at=original.expires_at)
        expected = {(i.package_identity, i.package_name, i.installed_version, i.proposed_version,
                     i.finding_ids) for i in items}
        actual = {(i.package_identity, i.package_name, i.installed_version, i.proposed_version,
                   i.finding_ids) for i in subset.items if i.eligibility == Eligibility.ELIGIBLE}
        if actual != expected or len(subset.items) != len(items):
            return blocked("APT did not confirm the exact selected upgrades. Run the dry-run again.")
        return subset, validate_plan_for_approval(subset, inventory=inventory)
