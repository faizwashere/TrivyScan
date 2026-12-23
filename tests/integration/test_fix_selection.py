"""Read-only plan selection tests with an in-memory APT model."""

from dataclasses import replace
from unittest.mock import Mock

import pytest

from trivyscan.executor import confirmation_code, record_plan_approval
from trivyscan.executor.apt_executor import execute_approved_plan
from trivyscan.inventory.linux import AptCandidate, AptSimulationResult, DistroInfo, InstalledPackage, InventoryAdapter
from trivyscan.models import Eligibility, PlanStatus, TrivyStatus, TrivyStatusKind
from trivyscan.planner import build_plan
from trivyscan.planner.selection import FixSelection
from trivyscan.scanner import import_trivy_bytes
from trivyscan.storage import Storage
from trivyscan.tui import TrivyScanApp
from trivyscan.tui.app import ApprovalModal


def sample():
    report = import_trivy_bytes(b'''{"SchemaVersion":2,"Results":[{"Target":"local","Class":"os-pkgs",
        "Type":"ubuntu","Vulnerabilities":[{"VulnerabilityID":"DEMO-1","PkgName":"alpha",
        "InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}''')
    findings = [
        replace(report.findings[0], id=name, package_name=name, package_identity=name, fingerprint=name)
        for name in ("alpha", "bravo", "charlie", "systemd")
    ]
    inventory = Mock(spec=InventoryAdapter)
    inventory.distro = DistroInfo("Linux", "ubuntu", "24.04", "noble", "Ubuntu", True, True, True)
    inventory.get_installed_package.side_effect = lambda name: InstalledPackage(name, "1", "amd64", distro_id="ubuntu")
    inventory.get_apt_candidate.side_effect = lambda name: AptCandidate(name, "1", "2", "noble", True)
    inventory.compute_inventory_digest.side_effect = lambda names, **kw: ",".join(sorted(names))

    def simulate(names, **kwargs):
        assert "systemd" not in names
        upgrades = set(names)
        if "alpha" in names:
            upgrades.add("bravo")
        return AptSimulationResult(
            ok=True, requested_packages=tuple(names), upgraded_packages={p: ("1", "2") for p in upgrades},
            simulation_digest=",".join(sorted(upgrades)), raw_summary="Test dry-run",
        )

    inventory.simulate_upgrade.side_effect = simulate
    return report, findings, inventory


def test_chain_shared_dependencies_cycles_and_bulk_clear():
    choices = FixSelection({"a": {"b"}, "b": {"c"}, "c": {"b"}, "d": {"c"}, "e": set()})
    choices.toggle("a")
    assert choices.selected == {"a", "b", "c"}
    choices.toggle("d")
    choices.toggle("a")
    assert choices.selected == {"b", "c", "d"}
    choices.toggle("d")
    assert not choices.selected
    choices.toggle("a")
    choices.toggle("d")
    choices.toggle("e")
    choices.toggle("b")
    assert choices.selected == {"e"}
    choices.toggle_all()
    assert choices.selected == set(choices.requires)
    choices.toggle_all()
    assert not choices.selected


def test_subset_gets_independent_hash_and_excludes_unselected_and_protected_items():
    report, findings, inventory = sample()
    plan = build_plan(report.run, findings, inventory=inventory, simulate=True, ttl_minutes=5)
    choices = FixSelection.from_plan(plan, inventory)
    assert choices.requires == {"alpha": {"bravo"}, "bravo": set(), "charlie": set()}
    assert not choices.review(plan, report.run, findings, inventory)[1].allowed
    choices.toggle("systemd")
    assert not choices.selected
    choices.toggle("alpha")
    assert choices.selected == {"alpha", "bravo"}
    subset, check = choices.review(plan, report.run, findings, inventory)
    assert check.allowed, check.reasons
    assert {i.package_name for i in subset.items} == {"alpha", "bravo"}
    assert subset.plan_hash != plan.plan_hash
    assert subset.expires_at == plan.expires_at
    with Storage(":memory:") as storage:
        storage.save_scan(report.run, findings, report.raw_content)
        storage.save_plan(plan)
        storage.save_plan(subset)
    choices.toggle("bravo")
    assert not choices.selected
    choices.toggle_all()
    assert choices.selected == {"alpha", "bravo", "charlie"}
    choices.selected.remove("bravo")
    assert not choices.review(plan, report.run, findings, inventory)[1].allowed
    choices.toggle_all()
    expired = replace(plan, expires_at="2000-01-01T00:00:00Z")
    assert choices.review(expired, report.run, findings, inventory)[1].status == PlanStatus.EXPIRED


def test_outside_dependency_or_changed_versions_block_selection():
    report, findings, inventory = sample()
    plan = build_plan(report.run, findings, inventory=inventory, simulate=True)
    simulate = inventory.simulate_upgrade.side_effect

    def unexpected(names, **kwargs):
        sim = simulate(names)
        if names == ["bravo"]:
            sim.upgraded_packages["outside"] = ("1", "2")
        return sim

    inventory.simulate_upgrade.side_effect = unexpected
    choices = FixSelection.from_plan(plan, inventory)
    assert set(choices.blocked) == {"alpha", "bravo"}
    choices.toggle_all()
    assert choices.selected == {"charlie"}
    inventory.compute_inventory_digest.side_effect = None
    inventory.compute_inventory_digest.return_value = "drifted"
    assert not choices.review(plan, report.run, findings, inventory)[1].allowed


async def test_keyboard_all_toggle_reverse_selection_and_approval_scope():
    report, findings, inventory = sample()
    with Storage(":memory:") as storage:
        storage.save_scan(report.run, findings, report.raw_content)
        app = TrivyScanApp(storage, inventory=inventory, initial_view="plan",
                           trivy_status=TrivyStatus(kind=TrivyStatusKind.MISSING))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.press("d")
            await pilot.pause()
            assert app.current_plan.status == PlanStatus.REVIEWED
            assert app.current_plan.items[-1].eligibility == Eligibility.REVIEW
            await pilot.press("ctrl+a")
            assert app.fix_selection.selected == {"alpha", "bravo", "charlie"}
            await pilot.press("ctrl+a", "a")
            assert not app.fix_selection.selected
            assert not isinstance(app.screen, ApprovalModal)
            await pilot.press("space")
            assert app.fix_selection.selected == {"alpha", "bravo"}
            await pilot.press("down", "space")
            assert not app.fix_selection.selected
            await pilot.press("down", "space", "a")
            await pilot.pause()
            assert isinstance(app.screen, ApprovalModal)
            assert app.screen.focused.id == "btn-cancel"
            assert [i.package_name for i in app.screen._plan.items] == ["charlie"]
            await pilot.press("escape")
            assert app.fix_selection.selected == {"charlie"}


@pytest.mark.parametrize("exit_code", [0, 1])
def test_grouped_execution_is_one_pinned_transaction(exit_code):
    report, findings, inventory = sample()
    parent = build_plan(report.run, findings, inventory=inventory, simulate=True)
    choices = FixSelection.from_plan(parent, inventory)
    choices.toggle("alpha")
    plan, check = choices.review(parent, report.run, findings, inventory)
    assert check.allowed, check.reasons
    pins = {"alpha": "2", "bravo": "2"}
    assert inventory.simulate_upgrade.call_args.kwargs["versions"] == pins
    calls = []

    def run(args):
        calls.append(args)
        if not exit_code:
            inventory.get_installed_package.side_effect = lambda name: InstalledPackage(
                name, "2", "amd64", distro_id="ubuntu"
            )
        return exit_code

    with Storage(":memory:") as storage:
        storage.save_scan(report.run, findings, report.raw_content)
        storage.save_plan(parent)
        record_plan_approval(plan, storage=storage, typed_confirmation=confirmation_code(plan))
        result = execute_approved_plan(
            plan.id, storage=storage, inventory=inventory,
            priv_runner=run, which_fn=lambda _: "/usr/bin/sudo",
        )
    assert len(calls) == 1
    assert "--no-remove" in calls[0]
    assert sorted(calls[0][calls[0].index("install") + 2:]) == ["alpha=2", "bravo=2"]
    assert len(result.actions) == 2 and result.skipped_count == 0
    assert result.failed_count == (2 if exit_code else 0)
    assert result.completed_count == (0 if exit_code else 2)


def test_pinned_dry_run_validates_versions_before_calling_apt():
    runner = Mock(return_value=(0, "Inst alpha [1] (2 Ubuntu:24.04/noble [amd64])\n", ""))
    inventory = InventoryAdapter(distro=sample()[2].distro, cmd_runner=runner)
    for pins in ({}, {"alpha": "2 bad"}, {"alpha": "2", "extra": "1"}):
        assert not inventory.simulate_upgrade(
            ["alpha"], is_protected_fn=lambda _: False, versions=pins,
        ).ok
    runner.assert_not_called()
    result = inventory.simulate_upgrade(
        ["alpha"], is_protected_fn=lambda _: False, versions={"alpha": "2"},
    )
    assert result.ok and result.upgraded_packages == {"alpha": ("1", "2")}
    args = runner.call_args.args[0]
    assert "-s" in args and args[-3:] == ["install", "--", "alpha=2"]


def test_changed_candidate_in_simulation_never_becomes_selectable():
    report, findings, inventory = sample()
    simulate = inventory.simulate_upgrade.side_effect

    def changed(names, **kwargs):
        result = simulate(names)
        result.upgraded_packages["alpha"] = ("1", "3")
        return result

    inventory.simulate_upgrade.side_effect = changed
    plan = build_plan(report.run, findings, inventory=inventory, simulate=True)
    alpha = next(i for i in plan.items if i.package_name == "alpha")
    assert alpha.eligibility == Eligibility.REVIEW
    assert "alpha" not in FixSelection.from_plan(plan, inventory).requires


@pytest.mark.parametrize("approve", [False, True])
def test_cli_records_review_before_execution(tmp_path, monkeypatch, approve):
    from typer.testing import CliRunner

    from trivyscan import cli

    report, findings, inventory = sample()
    db = tmp_path / "review.db"
    with Storage(db) as storage:
        storage.save_scan(report.run, findings, report.raw_content)
    monkeypatch.setattr(cli, "InventoryAdapter", lambda: inventory)
    plan = build_plan(report.run, findings, inventory=inventory, simulate=True)

    def execute(plan_id, *, inventory, storage):
        assert storage.get_plan(plan_id).plan_hash == plan.plan_hash
        assert storage.get_latest_approval(plan_id).decision == "APPROVED"
        return Mock(summary="Executed", failed_count=0, halted_early=False)

    runner = Mock(side_effect=execute)
    monkeypatch.setattr(cli, "execute_approved_plan", runner)
    typed = confirmation_code(plan) if approve else plan.id
    result = CliRunner().invoke(cli.app, ["fix", "--interactive", "--db", str(db)], input=typed + "\n")
    assert result.exit_code == (0 if approve else 3), (result.output, result.exception)
    assert runner.call_count == int(approve)
    with Storage(db) as storage:
        assert storage.get_latest_approval(plan.id).decision == ("APPROVED" if approve else "CANCELLED")
