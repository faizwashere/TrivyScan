"""Textual TUI keyboard navigation, responsive layout, Yazi scan scope picker, and dry-run approval tests."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

from textual.widgets import Input

from trivyscan.executor import ExecutionReport, confirmation_code

from textual.containers import VerticalScroll

from trivyscan.demo import load_demo_dataset
from trivyscan.inventory import DistroInfo, InventoryAdapter
from trivyscan.models import Eligibility, TrivyStatus, TrivyStatusKind
from trivyscan.scanner import import_trivy_bytes
from trivyscan.storage import Storage
from trivyscan.tui import TrivyScanApp
from trivyscan.tui.app import ApprovalModal, DetailModal, ImportModal
from trivyscan.tui.scan_modal import (
    ScanModal,
    ScanModalSelection,
    ScanOptionsChecklist,
    YaziDirectoryPicker,
)


async def test_tui_navigation_and_keyboard_wide_and_narrow() -> None:
    with Storage(":memory:") as storage:
        load_demo_dataset(storage)
        app = TrivyScanApp(
            storage,
            trivy_status=TrivyStatus(
                kind=TrivyStatusKind.MISSING, message="Trivy missing"
            ),
            demo_mode=True,
        )
        async with app.run_test(size=(120, 40)) as pilot:
            assert app.current_view == "overview"
            assert not app.query_one("#findings-detail").has_class("hidden")

            # Left / Right arrows cycle cleanly across all 5 views (even when DataTable has focus)
            await pilot.press("right")
            await pilot.pause()
            assert app.current_view == "findings"

            await pilot.press("right")
            await pilot.pause()
            assert app.current_view == "plan"

            await pilot.press("right")
            await pilot.pause()
            assert app.current_view == "compare"

            await pilot.press("right")
            await pilot.pause()
            assert app.current_view == "history"

            await pilot.press("right")
            await pilot.pause()
            assert app.current_view == "overview"

            await pilot.press("left")
            await pilot.pause()
            assert app.current_view == "history"

            await pilot.press("1")
            await pilot.pause()
            assert app.current_view == "overview"

            # Missing Trivy: pressing S opens read-only DetailModal (never silent install/upgrade)
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause()

            # Switch to Findings; test Tab into scrollable right-hand detail pane + search Left/Right isolation
            await pilot.press("2")
            await pilot.pause()
            assert app.current_view == "findings"

            await pilot.press("tab")
            await pilot.pause()
            assert app.focused is not None
            assert app.focused.id == "findings-detail"
            await pilot.press("shift+tab")
            await pilot.pause()

            # While typing in `/` search input, Left/Right moves cursor and MUST NOT switch views
            await pilot.press("slash")
            await pilot.pause()
            await pilot.press("d", "e", "m", "o", "left")
            await pilot.pause()
            assert app.current_view == "findings"
            await pilot.press("escape")
            await pilot.pause()

            # Open detail overlay with Enter and close with Esc
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause()
            assert app.current_view == "findings"

            # Select a finding with Space and jump to Plan with P
            await pilot.press("space")
            await pilot.pause()
            assert len(app.selected_finding_ids) == 1
            await pilot.press("p")
            await pilot.pause()
            assert app.current_view == "plan"

            # Open approval modal; default focus must be Cancel and approve disabled on DEMO
            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ApprovalModal)
            assert app.screen.focused is not None
            assert app.screen.focused.id == "btn-cancel"
            assert app.screen.query_one("#btn-approve").disabled is True
            await pilot.press("right")
            await pilot.pause()
            assert app.screen.focused.id == "btn-cancel"
            await pilot.press("escape")
            await pilot.pause()

        # Narrow 80x24 layout collapses detail pane + verifies Up/Down keyboard scrolling inside Help modal
        narrow_app = TrivyScanApp(
            storage,
            trivy_status=TrivyStatus(
                kind=TrivyStatusKind.MISSING, message="Trivy missing"
            ),
            demo_mode=True,
        )
        async with narrow_app.run_test(size=(80, 24)) as pilot:
            await pilot.press("2")
            await pilot.pause()
            assert narrow_app.query_one("#findings-detail").has_class("hidden")
            assert narrow_app.query_one("#findings-table").has_class("narrow")

            await pilot.press("?")
            await pilot.pause()
            assert isinstance(narrow_app.screen, DetailModal)
            scroller = narrow_app.screen.query_one("#modal-scroll", VerticalScroll)
            assert scroller.scroll_y == 0
            await pilot.press("down", "down")
            await pilot.pause()
            assert scroller.scroll_y > 0
            await pilot.press("home")
            await pilot.pause()
            assert scroller.scroll_y == 0
            await pilot.press("escape")
            await pilot.pause()

        # Below 80x24 shows size warning banner
        tiny_app = TrivyScanApp(storage, demo_mode=True)
        async with tiny_app.run_test(size=(70, 20)) as pilot:
            await pilot.pause()
            assert str(tiny_app.query_one("#size-warning").styles.display) == "block"


async def test_tui_modal_navigation_and_hash_bound_approval() -> None:
    distro = DistroInfo(
        system="Linux",
        distro_id="ubuntu",
        version_id="24.04",
        codename="noble",
        pretty_name="Ubuntu 24.04.3 LTS",
        has_dpkg=True,
        has_apt=True,
        supported=True,
    )

    def mock_cmd(args: list[str] | tuple[str, ...]) -> tuple[int, str, str]:
        if args[0] == "dpkg-query":
            return (
                0,
                "install ok installed\tlibexpat1\t2.6.1-2build1\tamd64\texpat\n",
                "",
            )
        if args[0] == "apt-cache":
            return (
                0,
                "libexpat1:\n  Installed: 2.6.1-2build1\n  Candidate: 2.6.1-2ubuntu0.2\n"
                "  Version table:\n     2.6.1-2ubuntu0.2 500\n"
                "        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n",
                "",
            )
        return (
            0,
            "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
            "Inst libexpat1 [2.6.1-2build1] (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])\n"
            "Conf libexpat1 (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])\n",
            "",
        )

    inv = InventoryAdapter(distro=distro, cmd_runner=mock_cmd)
    report_bytes = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "/",
            "ArtifactType": "rootfs",
            "Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04"}},
            "Results": [
                {
                    "Target": "Ubuntu 24.04",
                    "Class": "os-pkgs",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-99999",
                            "PkgName": "libexpat1",
                            "InstalledVersion": "2.6.1-2build1",
                            "FixedVersion": "2.6.1-2ubuntu0.2",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")

    with Storage(":memory:") as storage:
        imp = import_trivy_bytes(
            report_bytes, scan_id="ub-scan-1", scanner_version="0.71.2"
        )
        storage.save_scan(imp.run, imp.findings, imp.raw_content)

        app = TrivyScanApp(
            storage,
            trivy_status=TrivyStatus(
                kind=TrivyStatusKind.INSTALLED,
                version="0.71.2",
                executable_path="/usr/bin/trivy",
            ),
            inventory=inv,
        )
        async with app.run_test(size=(120, 40)) as pilot:
            # 1. ScanModal: Cancel default -> Right selects Start -> Left returns to Cancel -> Up enters Yazi picker
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, ScanModal)
            assert app.screen.focused is not None
            assert app.screen.focused.id == "btn-cancel"

            await pilot.press("right")
            await pilot.pause()
            assert app.screen.focused.id == "btn-start-scan"

            await pilot.press("left")
            await pilot.pause()
            assert app.screen.focused.id == "btn-cancel"

            await pilot.press("up")
            await pilot.pause()
            assert app.screen.focused.id == "yazi-picker"

            await pilot.press("escape")
            await pilot.pause()

            # 2. ImportModal: Cancel default -> Right selects Import -> Left returns to Cancel
            await pilot.press("i")
            await pilot.pause()
            assert isinstance(app.screen, ImportModal)
            assert app.screen.focused is not None
            assert app.screen.focused.id == "btn-cancel"

            await pilot.press("right")
            await pilot.pause()
            assert app.screen.focused.id == "btn-import"

            await pilot.press("left")
            await pilot.pause()
            assert app.screen.focused.id == "btn-cancel"
            await pilot.press("escape")
            await pilot.pause()

            # 3. Plan -> Dry-run (D) -> ApprovalModal (A): Cancel default -> Right selects Approve -> Left returns to Cancel
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("d")
            for _ in range(10):
                await pilot.pause()
                if (
                    app.current_plan is not None
                    and app.current_plan.items[0].eligibility == Eligibility.ELIGIBLE
                ):
                    break
            assert app.current_plan is not None
            assert app.current_plan.items[0].eligibility == Eligibility.ELIGIBLE

            await pilot.press("a")
            await pilot.pause()
            assert isinstance(app.screen, ApprovalModal)
            assert app.screen.focused is not None
            assert app.screen.focused.id == "btn-cancel"

            await pilot.press("right")
            await pilot.pause()
            assert app.screen.focused.id == "btn-approve"

            await pilot.press("left")
            await pilot.pause()
            assert app.screen.focused.id == "btn-cancel"

            await pilot.press("escape")
            await pilot.pause()

            cancelled_plan = app.current_plan
            assert cancelled_plan is not None
            cancelled = storage.get_latest_approval(cancelled_plan.id)
            assert cancelled is not None and cancelled.decision == "CANCELLED"

            with patch("trivyscan.tui.plan_workflow.execute_approved_plan") as execute:
                await pilot.press("a")
                await pilot.pause()
                assert isinstance(app.screen, ApprovalModal)
                modal = app.screen
                assert modal.focused is not None and modal.focused.id == "btn-cancel"
                # Moving to Approve and pressing Enter cannot reuse the opening key as consent.
                await pilot.press("right", "enter")
                assert app.screen is modal
                assert "does not match" in str(
                    modal.query_one("#approval-error").render()
                )
                execute.assert_not_called()
                assert storage.get_latest_approval(cancelled_plan.id) == cancelled

                field = modal.query_one("#approval-code-input", Input)
                field.value = "wrong-code"
                await pilot.press("enter")
                assert app.screen is modal
                execute.assert_not_called()

                def inspect_approved_plan(
                    plan_id: str, **kwargs: object
                ) -> ExecutionReport:
                    stored = storage.get_plan(plan_id)
                    approval = storage.get_latest_approval(plan_id)
                    assert stored is not None and approval is not None
                    assert (
                        stored.plan_hash
                        == approval.plan_hash
                        == cancelled_plan.plan_hash
                    )
                    assert approval.decision == "APPROVED"
                    assert kwargs["inventory"] is inv
                    assert kwargs["storage"] is storage
                    return ExecutionReport(
                        plan_id, 0, 0, 0, False, (), "Mock execution complete"
                    )

                execute.side_effect = inspect_approved_plan
                # Inject a runner so the test never suspends the terminal or asks for OS authorization.
                app._priv_runner = lambda _args: 0
                field.value = confirmation_code(cancelled_plan)
                await pilot.press("enter")
                await pilot.pause()
                execute.assert_called_once()
                assert not isinstance(app.screen, ApprovalModal)
                assert app.status_message == "Mock execution complete"

                await pilot.press("a")
                await pilot.pause()
                assert isinstance(app.screen, ApprovalModal)
                with patch(
                    "trivyscan.tui.plan_workflow.record_plan_decision",
                    side_effect=sqlite3.OperationalError("database locked"),
                ):
                    await pilot.press("escape")
                    await pilot.pause()
                assert "Could not record cancellation" in app.status_message
                assert execute.call_count == 1


async def test_scan_modal_checklist_and_yazi_directory_picker(tmp_path: Path) -> None:
    (tmp_path / "alpha" / "nested").mkdir(parents=True)
    (tmp_path / "beta").mkdir()
    (tmp_path / ".secret").mkdir()
    (tmp_path / "alpha" / "readme.txt").write_text("hi", encoding="utf-8")

    results: list[ScanModalSelection | None] = []
    trivy_ok = TrivyStatus(
        kind=TrivyStatusKind.INSTALLED,
        version="0.71.2",
        executable_path="/usr/bin/trivy",
    )

    with Storage(":memory:") as storage:
        app = TrivyScanApp(storage, trivy_status=trivy_ok)
        async with app.run_test(size=(120, 40)) as pilot:
            modal = ScanModal(trivy_ok, start_dir=tmp_path)
            app.push_screen(modal, results.append)
            await pilot.pause()

            opts = modal.query_one("#scan-options-list", ScanOptionsChecklist)
            picker = modal.query_one("#yazi-picker", YaziDirectoryPicker)

            # Default: Scan All checked, Cancel focused
            assert opts.values["scan_all"] is True
            assert modal.focused is not None and modal.focused.id == "btn-cancel"

            # Focus checklist -> untick Language & App Libraries (index 2) and tick Offline Mode (index 4)
            opts.focus()
            await pilot.pause()
            await pilot.press("down", "down", "space")  # index 2: pkg_lib -> False
            await pilot.press("down", "down", "space")  # index 4: offline_db -> True
            await pilot.pause()
            assert opts.values["pkg_lib"] is False
            assert opts.values["offline_db"] is True

            # Down through last option (index 5: skip_external) enters folder browser
            await pilot.press("down", "down")
            await pilot.pause()
            assert modal.focused is picker
            assert picker.active_directory().name == "alpha"

            # Opening alpha/ with Right automatically selects alpha/ (no extra Space needed!)
            await pilot.press("right")
            await pilot.pause()
            assert picker.current_dir == (tmp_path / "alpha").resolve()
            assert picker.selected_dir == (tmp_path / "alpha").resolve()
            assert opts.values["scan_all"] is False
            assert picker.active_directory().name == "nested"

            # Left goes back up to parent, positioning cursor on alpha/
            await pilot.press("left")
            await pilot.pause()
            assert picker.current_dir == tmp_path.resolve()
            assert picker.active_directory().name == "alpha"

            # Instant `/` folder filter narrows down to beta/, then Down + Space selects beta/
            await pilot.press("slash")
            await pilot.pause()
            await pilot.press("b", "e", "t", "down", "space")
            await pilot.pause()
            assert picker.selected_dir == (tmp_path / "beta").resolve()
            assert opts.values["scan_all"] is False
            # Esc clears active filter without closing modal!
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, ScanModal)
            assert picker.filter_text == ""

            # Toggle hidden dot-directories with `.`
            await pilot.press(".")
            await pilot.pause()
            assert picker.show_hidden is True

            # Verify live scan time estimate is available
            est = modal.current_estimate()
            assert est is not None and est.range_label == "unknown"

            # Focus cancel button -> Right to Start -> Enter confirms selection
            modal.query_one("#btn-cancel").focus()
            await pilot.pause()
            assert modal.focused is not None and modal.focused.id == "btn-cancel"
            await pilot.press("right", "enter")
            await pilot.pause()

    assert len(results) == 1
    chosen = results[0]
    assert chosen is not None
    assert chosen.target_path == str((tmp_path / "beta").resolve())
    assert chosen.mode == "filesystem"
    assert chosen.pkg_types == ("os",)
    assert chosen.offline_db is True


async def test_compact_folder_picker(tmp_path: Path) -> None:
    from textual.widgets import Input

    (tmp_path / "alpha").mkdir()
    (tmp_path / "beta").mkdir()
    status = TrivyStatus(kind=TrivyStatusKind.INSTALLED, version="0.71.2")
    with Storage(":memory:") as storage:
        app = TrivyScanApp(storage, trivy_status=status)
        async with app.run_test(size=(80, 24)) as pilot:
            modal = ScanModal(status, start_dir=tmp_path)
            app.push_screen(modal)
            await pilot.pause()
            picker = modal.query_one(YaziDirectoryPicker)
            field = modal.query_one("#dir-filter-input", Input)
            assert field.region.width >= 10 and field.region.height > 0
            assert modal.query_one("#btn-cancel").region.bottom <= 24
            await pilot.press("slash", "b", "e", "down", "right")
            assert picker.current_dir == tmp_path.resolve() / "beta"
            assert field.value == picker.filter_text == ""
            await pilot.press("left", "slash")
            field.value = str(tmp_path / "missing")
            await pilot.press("enter")
            assert modal.focused is field
            assert picker.current_dir == tmp_path.resolve()
            field.value = str(tmp_path / "alpha")
            await pilot.press("enter")
            assert picker.current_dir == tmp_path.resolve() / "alpha"
            assert field.value == ""
            await pilot.resize_terminal(120, 40)
            await pilot.press("left")
            await pilot.pause()
            await pilot.click("#yazi-preview", offset=(3, 2))
            assert picker.selected_dir is None
            await pilot.click("#yazi-current", offset=(4, 4))
            assert picker.selected_dir == tmp_path.resolve() / "beta"
            await pilot.press("escape")
            assert app.screen is not modal


async def test_error_overview_does_not_show_zero_findings() -> None:
    from dataclasses import replace
    from trivyscan.models import ScanStatus

    with Storage(":memory:") as storage:
        load_demo_dataset(storage)
        sample = storage.get_scan("demo-before")
        assert sample is not None
        failed = replace(
            sample,
            id="err-example",
            status=ScanStatus.ERROR,
            is_synthetic=False,
            source="scan",
            finding_count=0,
            unique_vuln_count=0,
            error_detail="Report too large",
        )
        storage.save_scan(failed, (), b"{}")
        app = TrivyScanApp(
            storage,
            baseline_id=failed.id,
            trivy_status=TrivyStatus(kind=TrivyStatusKind.MISSING),
        )
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert "Unique CVEs: N/A" in str(app.query_one("#overview-left").render())
            assert "Compare: unavailable" in str(
                app.query_one("#overview-right").render()
            )


async def test_reuse_tables_and_show_selected_plan_reason() -> None:
    from unittest.mock import patch

    from textual.widgets import DataTable

    with Storage(":memory:") as storage:
        load_demo_dataset(storage)
        app = TrivyScanApp(
            storage,
            demo_mode=True,
            trivy_status=TrivyStatus(kind=TrivyStatusKind.MISSING),
        )
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.press("2", "down")
            table = app.query_one("#findings-table", DataTable)
            row = table.cursor_row
            assert row > 0
            with patch.object(table, "clear", wraps=table.clear) as clear:
                await pilot.press("1", "2", "space")
                assert table.cursor_row == row
                assert str(table.get_row_at(row)[0]) == "[x]"
                assert app.current_plan is None
                clear.assert_not_called()
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                assert clear.called
                assert len(table.columns) == 4
            await pilot.press("space", "p")
            await pilot.pause()
            plan = app.current_plan
            assert plan is not None and len(plan.items) > 1
            await pilot.press("down")
            await pilot.pause()
            selected = app.query_one("#plan-table", DataTable).cursor_row
            assert selected == 1
            reason = plan.items[selected].reason
            assert reason in str(app.query_one("#plan-status-text").render())
            await pilot.press("enter")
            assert isinstance(app.screen, DetailModal)
            assert reason in str(app.screen.query_one("#modal-body").render())
            await pilot.press("escape", "1", "3")
            assert app.query_one("#plan-table", DataTable).cursor_row == selected
            await pilot.press("5", "down", "b", "2")
            await pilot.pause()
            assert table.row_count == len(app.filtered_findings)
            assert not app.selected_finding_ids
            assert all(
                str(table.get_row_at(i)[0]) == "[ ]" for i in range(table.row_count)
            )


async def test_windows_local_scan_is_blocked_before_runner() -> None:
    distro = DistroInfo(
        system="Windows",
        distro_id="",
        version_id="",
        codename="",
        pretty_name="Windows",
        has_dpkg=False,
        has_apt=False,
        supported=False,
    )
    inventory = InventoryAdapter(distro=distro)
    status = TrivyStatus(kind=TrivyStatusKind.INSTALLED, version="0.71.2")
    with Storage(":memory:") as storage:
        app = TrivyScanApp(storage, inventory=inventory, trivy_status=status)
        async with app.run_test(size=(120, 40)) as pilot:
            with patch("trivyscan.tui.scan_workflow.prepare_local_scan") as prepare:
                await pilot.press("s")
                assert isinstance(app.screen, DetailModal)
                assert "Linux only" in str(app.screen.query_one("#modal-body").render())
                prepare.assert_not_called()


async def test_details_show_file_locations_and_manual_remediation_commands() -> None:
    import json

    from textual.widgets import DataTable, Input

    from trivyscan.inventory.linux import AptCandidate, InstalledPackage

    report_bytes = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "/",
            "ArtifactType": "rootfs",
            "Results": [
                {
                    "Target": "Node.js",
                    "Class": "lang-pkgs",
                    "Type": "node-pkg",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-9001",
                            "PkgName": "ip-address",
                            "InstalledVersion": "10.4.0",
                            "FixedVersion": "10.7.4",
                            "Severity": "MEDIUM",
                            "PkgPath": "home/user/.vscode-server/server/node_modules/ip-address/package.json",
                        }
                    ],
                },
                {
                    "Target": "Ubuntu 26.04",
                    "Class": "os-pkgs",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-9002",
                            "PkgName": "systemd",
                            "InstalledVersion": "255.4-1ubuntu8",
                            "FixedVersion": "255.4-1ubuntu8.5",
                            "Severity": "HIGH",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-9003",
                            "PkgName": "linux-headers-6.8.0-40-generic",
                            "InstalledVersion": "6.8.0-40.40",
                            "FixedVersion": "6.8.0-45.45",
                            "Severity": "CRITICAL",
                        },
                    ],
                },
            ],
        }
    ).encode("utf-8")
    imp = import_trivy_bytes(report_bytes, scan_id="scan-details")

    distro = DistroInfo("Linux", "ubuntu", "26.04", "resolute", "Ubuntu 26.04", True, True, True)
    inv = InventoryAdapter(distro=distro)
    inv._installed_cache["systemd"] = InstalledPackage("systemd", "255.4-1ubuntu8", "amd64", distro_id="ubuntu")
    inv._candidate_cache["systemd"] = AptCandidate("systemd", "255.4-1ubuntu8", "255.4-1ubuntu8.5", "resolute-updates", True)
    inv._installed_cache["linux-headers-6.8.0-40-generic"] = InstalledPackage(
        "linux-headers-6.8.0-40-generic", "6.8.0-40.40", "amd64", distro_id="ubuntu"
    )
    inv._candidate_cache["linux-headers-6.8.0-40-generic"] = AptCandidate(
        "linux-headers-6.8.0-40-generic", "6.8.0-40.40", "6.8.0-40.40", "", False
    )

    with Storage(":memory:") as storage:
        storage.save_scan(imp.run, imp.findings, imp.raw_content)
        app = TrivyScanApp(
            storage,
            inventory=inv,
            initial_view="findings",
            trivy_status=TrivyStatus(kind=TrivyStatusKind.MISSING),
        )
        async with app.run_test(size=(120, 40)) as pilot:
            # Search by file location path (.vscode-server)
            await pilot.press("slash")
            search = app.query_one("#search-input", Input)
            search.value = ".vscode-server"
            await pilot.press("enter")
            await pilot.pause()
            assert len(app.filtered_findings) == 1
            detail_pane = str(app.query_one("#findings-detail-text").render())
            assert ".vscode-server" in detail_pane
            assert "Node.js package" in detail_pane

            # Clear search and check Plan details modals
            await pilot.press("slash")
            search.value = ""
            await pilot.press("enter", "3")
            await pilot.pause()

            plan_table = app.query_one("#plan-table", DataTable)
            assert plan_table.row_count == 3
            assert app.current_plan is not None
            names = [i.package_name for i in app.current_plan.items]

            # Inspect each item's DetailModal
            seen_bodies: dict[str, str] = {}
            for idx, name in enumerate(names):
                plan_table.move_cursor(row=idx)
                await pilot.press("enter")
                await pilot.pause()
                assert isinstance(app.screen, DetailModal)
                seen_bodies[name] = str(app.screen.query_one("#modal-body").render())
                await pilot.press("escape")
                await pilot.pause()

            assert ".vscode-server" in seen_bodies["ip-address"]
            assert ">= 10.7.4" in seen_bodies["ip-address"]
            assert "sudo apt update && sudo apt install --only-upgrade systemd" in seen_bodies["systemd"]
            assert "uname -r" in seen_bodies["linux-headers-6.8.0-40-generic"]
            assert "apt autoremove" in seen_bodies["linux-headers-6.8.0-40-generic"]
