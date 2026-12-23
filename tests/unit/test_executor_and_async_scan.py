"""Tests for async streaming Trivy scans, ScanProgressModal loading screen, batched inventory, executor safety, and VERIFIED_REMEDIATED comparison."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Sequence

import pytest

from trivyscan.compare import compare_scans
from trivyscan.executor import (
    ExecutionBlockedError,
    build_narrow_apt_install_command,
    confirmation_code,
    execute_approved_plan,
    record_plan_approval,
)
from trivyscan.inventory import DistroInfo, InventoryAdapter
from trivyscan.inventory.linux import parse_multi_apt_cache_policy
from trivyscan.models import (
    Eligibility,
    MatchOutcome,
    PlanItem,
    Severity,
    TrivyStatus,
    TrivyStatusKind,
)
from trivyscan.planner import build_plan
from trivyscan.scanner import (
    LocalScanRequest,
    ScanCancelledError,
    classify_trivy_log_phase,
    estimate_scan_duration,
    execute_local_scan_async,
    import_trivy_bytes,
)
from trivyscan.models import ScanRun, ScanStatus
from trivyscan.scanner.runner import ProgressCallback
from trivyscan.storage import Storage
from trivyscan.tui import TrivyScanApp
from trivyscan.tui.progress_modal import ScanProgressModal


def test_multi_apt_cache_policy_batch_parser() -> None:
    multi_out = """libexpat1:
  Installed: 2.6.1-2build1
  Candidate: 2.6.1-2ubuntu0.2
  Version table:
     2.6.1-2ubuntu0.2 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
zlib1g:
  Installed: 1:1.3.dfsg-3.1ubuntu2
  Candidate: 1:1.3.dfsg-3.1ubuntu2.1
  Version table:
     1:1.3.dfsg-3.1ubuntu2.1 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
"""
    parsed = parse_multi_apt_cache_policy(multi_out)
    assert parsed["libexpat1"].candidate_version == "2.6.1-2ubuntu0.2"
    assert parsed["libexpat1"].trusted_origin is True
    assert parsed["zlib1g"].candidate_version == "1:1.3.dfsg-3.1ubuntu2.1"


async def test_async_streaming_scan_phases_and_cancellation(tmp_path: Path) -> None:
    assert "vulnerability db" in classify_trivy_log_phase("INFO Need to update DB").lower()
    assert "os packages" in classify_trivy_log_phase('INFO Detected OS: family="ubuntu"').lower()

    req = LocalScanRequest(
        mode="filesystem",
        target_path=str(tmp_path),
        executable_path="/usr/bin/trivy",
        scanner_version="0.71.2",
    )

    observed_phases: list[str] = []

    async def fake_stream_runner(
        args: Sequence[str],
        timeout: int,
        on_progress: ProgressCallback | None,
        cancel_event: asyncio.Event | None,
    ) -> tuple[int, str]:
        out_idx = list(args).index("--output") + 1
        if on_progress:
            on_progress(classify_trivy_log_phase("INFO Need to update DB"), "INFO Need to update DB")
            on_progress(classify_trivy_log_phase("INFO Detected OS: ubuntu"), "INFO Detected OS: ubuntu")
        Path(args[out_idx]).write_bytes(
            json.dumps({"SchemaVersion": 2, "ArtifactName": str(tmp_path), "Results": []}).encode("utf-8")
        )
        return 0, "INFO Completed"

    res = await execute_local_scan_async(
        req,
        on_progress=lambda ph, _ln: observed_phases.append(ph),
        async_runner_fn=fake_stream_runner,
    )
    assert res.run.finding_count == 0
    assert any("vulnerability db" in p.lower() for p in observed_phases)

    # Test mid-scan cancellation
    cancel_ev = asyncio.Event()

    async def slow_cancellable_runner(
        args: Sequence[str],
        timeout: int,
        on_progress: ProgressCallback | None,
        cancel_event: asyncio.Event | None,
    ) -> tuple[int, str]:
        assert cancel_event is not None
        await cancel_event.wait()
        raise ScanCancelledError("cancelled")

    task = asyncio.create_task(
        execute_local_scan_async(req, cancel_event=cancel_ev, async_runner_fn=slow_cancellable_runner)
    )
    await asyncio.sleep(0.02)
    cancel_ev.set()
    with pytest.raises(ScanCancelledError):
        await task


def test_executor_command_safety_early_halt_and_verified_remediated_loop() -> None:
    # Protected package (`trivy`) can NEVER produce an apt-get command even if forged as ELIGIBLE
    forged_trivy = PlanItem(
        id="i1",
        plan_id="p1",
        package_identity="ubuntu:trivy:amd64",
        package_name="trivy",
        installed_version="0.71.0",
        proposed_version="0.71.2",
        finding_ids=("f1",),
        vuln_ids=("CVE-1",),
        highest_severity=Severity.HIGH,
        eligibility=Eligibility.ELIGIBLE,
        reason="forged",
        evidence="",
        impact="",
    )
    with pytest.raises(ExecutionBlockedError):
        build_narrow_apt_install_command(forged_trivy)

    # Valid narrow command uses exact `pkg=version` and `--only-upgrade --no-install-recommends`
    valid_item = PlanItem(
        id="i2",
        plan_id="p1",
        package_identity="ubuntu:libexpat1:amd64",
        package_name="libexpat1",
        installed_version="2.6.1-2build1",
        proposed_version="2.6.1-2ubuntu0.2",
        finding_ids=("f2",),
        vuln_ids=("CVE-2024-99999",),
        highest_severity=Severity.HIGH,
        eligibility=Eligibility.ELIGIBLE,
        reason="ok",
        evidence="",
        impact="",
    )
    cmd = build_narrow_apt_install_command(valid_item, sudo_path="/usr/bin/sudo")
    assert "--only-upgrade" in cmd
    assert "--no-install-recommends" in cmd
    assert "libexpat1=2.6.1-2ubuntu0.2" in cmd

    # End-to-end closed loop: baseline -> plan -> dry-run -> approved apply -> post-scan -> VERIFIED_REMEDIATED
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
    pkg_state = {"libexpat1": "2.6.1-2build1", "zlib1g": "1:1.3.dfsg-3.1ubuntu2"}

    def cmd_runner(args: Sequence[str]) -> tuple[int, str, str]:
        if args[0] == "dpkg-query":
            pkgs = list(args[args.index("--") + 1 :])
            lines = []
            for p in pkgs:
                if p in pkg_state:
                    lines.append(f"install ok installed\t{p}\t{pkg_state[p]}\tamd64\t{p}")
            return (0 if lines else 1), "\n".join(lines) + "\n", ""
        if args[0] == "apt-cache":
            return (
                0,
                "libexpat1:\n"
                f"  Installed: {pkg_state['libexpat1']}\n"
                "  Candidate: 2.6.1-2ubuntu0.2\n"
                "  Version table:\n"
                "     2.6.1-2ubuntu0.2 500\n"
                "        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n"
                "zlib1g:\n"
                f"  Installed: {pkg_state['zlib1g']}\n"
                "  Candidate: 1:1.3.dfsg-3.1ubuntu2.1\n"
                "  Version table:\n"
                "     1:1.3.dfsg-3.1ubuntu2.1 500\n"
                "        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n",
                "",
            )
        # apt-get -s
        return (
            0,
            "2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
            f"Inst libexpat1 [{pkg_state['libexpat1']}] (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])\n"
            f"Inst zlib1g [{pkg_state['zlib1g']}] (1:1.3.dfsg-3.1ubuntu2.1 Ubuntu:24.04/noble-security [amd64])\n",
            "",
        )

    inv = InventoryAdapter(distro=distro, cmd_runner=cmd_runner)
    before_json = json.dumps(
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
                        },
                        {
                            "VulnerabilityID": "CVE-2024-77777",
                            "PkgName": "zlib1g",
                            "InstalledVersion": "1:1.3.dfsg-3.1ubuntu2",
                            "FixedVersion": "1:1.3.dfsg-3.1ubuntu2.1",
                            "Severity": "CRITICAL",
                        },
                    ],
                }
            ],
        }
    ).encode("utf-8")

    after_json = json.dumps(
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
                            "VulnerabilityID": "CVE-2024-77777",
                            "PkgName": "zlib1g",
                            "InstalledVersion": "1:1.3.dfsg-3.1ubuntu2",
                            "FixedVersion": "1:1.3.dfsg-3.1ubuntu2.1",
                            "Severity": "CRITICAL",
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")

    with Storage(":memory:") as storage:
        b_imp = import_trivy_bytes(
            before_json,
            scan_id="scan-before",
            timestamp="2026-12-22T10:00:00Z",
            scanner_version="0.71.2",
            vulnerability_db_metadata="v2 (2026-12-22)",
        )
        storage.save_scan(b_imp.run, b_imp.findings, b_imp.raw_content)

        plan = build_plan(
            b_imp.run,
            b_imp.findings,
            inventory=inv,
            simulate=True,
            created_at="2026-12-22T10:05:00Z",
        )
        assert len([i for i in plan.items if i.eligibility == Eligibility.ELIGIBLE]) == 2

        # Unapproved plan, wrong confirmation code -> blocked before any command runs.
        never_run = lambda _args: pytest.fail("apt must not run without approval")  # noqa: E731
        with pytest.raises(ExecutionBlockedError):
            execute_approved_plan(
                plan.id, inventory=inv, storage=storage, priv_runner=never_run,
                which_fn=lambda _: "/usr/bin/sudo", now_iso="2026-12-22T10:06:00Z",
            )
        with pytest.raises(ExecutionBlockedError):
            record_plan_approval(
                plan, storage=storage, typed_confirmation="wrong-hash", now_iso="2026-12-22T10:06:00Z",
            )
        record_plan_approval(
            plan, storage=storage, typed_confirmation=confirmation_code(plan), now_iso="2026-12-22T10:06:00Z",
        )

        # Simulate libexpat1 succeeding (first item alphabetically) and zlib1g failing -> must halt early!
        def mock_priv_runner(cmd_args: Sequence[str]) -> int:
            spec = cmd_args[-1]
            if spec.startswith("libexpat1="):
                pkg_state["libexpat1"] = "2.6.1-2ubuntu0.2"
                return 0
            return 100  # apt failure on second item

        rep = execute_approved_plan(
            plan.id,
            inventory=inv,
            storage=storage,
            priv_runner=mock_priv_runner,
            which_fn=lambda _: "/usr/bin/sudo",
            now_iso="2026-12-22T10:06:00Z",
        )
        assert rep.completed_count == 1
        assert rep.failed_count == 1
        assert rep.halted_early is True

        # Post-update scan: libexpat1 CVE disappeared AND has verified upgrade evidence -> VERIFIED_REMEDIATED!
        a_imp = import_trivy_bytes(
            after_json,
            scan_id="scan-after",
            timestamp="2026-12-22T11:00:00Z",
            scanner_version="0.71.2",
            vulnerability_db_metadata="v2 (2026-12-22)",
        )
        storage.save_scan(a_imp.run, a_imp.findings, a_imp.raw_content)

        upgrades = storage.list_completed_upgrades_between("scan-before", a_imp.run.finished_at)
        assert "libexpat1" in upgrades
        assert "zlib1g" not in upgrades

        comp = compare_scans(
            b_imp.run,
            b_imp.findings,
            a_imp.run,
            a_imp.findings,
            verified_upgrades=upgrades,
        )
        assert comp.outcome_counts[MatchOutcome.VERIFIED_REMEDIATED.value] == 1
        assert comp.outcome_counts[MatchOutcome.STILL_PRESENT.value] == 1


async def test_tui_live_scan_loading_screen_and_ingest(tmp_path: Path) -> None:
    gate = asyncio.Event()

    async def gated_async_runner(
        args: Sequence[str],
        timeout: int,
        on_progress: ProgressCallback | None,
        cancel_event: asyncio.Event | None,
    ) -> tuple[int, str]:
        if on_progress:
            on_progress("Updating / verifying upstream Trivy vulnerability DB…", "INFO Checking vulnerability DB")
        await gate.wait()
        out_idx = list(args).index("--output") + 1
        Path(args[out_idx]).write_bytes(
            json.dumps(
                {
                    "SchemaVersion": 2,
                    "ArtifactName": str(tmp_path),
                    "ArtifactType": "filesystem",
                    "Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04"}},
                    "Results": [
                        {
                            "Target": "Ubuntu 24.04",
                            "Class": "os-pkgs",
                            "Type": "ubuntu",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2026-4242",
                                    "PkgName": "bash",
                                    "InstalledVersion": "5.2.21-2ubuntu4",
                                    "FixedVersion": "5.2.21-2ubuntu5",
                                    "Severity": "HIGH",
                                }
                            ],
                        }
                    ],
                }
            ).encode("utf-8")
        )
        return 0, "INFO Done"

    trivy_ok = TrivyStatus(kind=TrivyStatusKind.INSTALLED, version="0.71.2", executable_path="/usr/bin/trivy")
    with Storage(":memory:") as storage:
        inventory = InventoryAdapter(distro=DistroInfo("Linux", "ubuntu", "24.04", "noble", "Ubuntu", True, True, True))
        app = TrivyScanApp(storage, inventory=inventory, trivy_status=trivy_ok,
                           async_scan_runner=gated_async_runner, demo_mode=True)
        async with app.run_test(size=(120, 40)) as pilot:
            req = LocalScanRequest(
                mode="filesystem",
                target_path=str(tmp_path),
                executable_path="/usr/bin/trivy",
                scanner_version="0.71.2",
            )
            app._launch_scan_with_loading(req)
            await pilot.pause()

            # Verify ScanProgressModal loading screen is active while scan is running!
            assert isinstance(app.screen, ScanProgressModal)

            await pilot.resize_terminal(80, 24)
            await pilot.pause()
            assert app.screen.query_one("#btn-cancel-scan").region.bottom <= 24
            assert "Est. total" in str(app.screen.query_one("#progress-scope").render())
            assert "Est. left" in str(app.screen.query_one("#progress-indicator").render())

            # Release scan completion -> ingests into SQLite, clears DEMO mode, loads 1 finding!
            gate.set()
            # A cold Ubuntu package cache can take longer than the modal transition.
            async with asyncio.timeout(10):
                while isinstance(app.screen, ScanProgressModal) or app.baseline_id is None:
                    await pilot.pause(0.05)

            assert app.baseline_id is not None and app.baseline_id.startswith("scan-")
            assert app._is_demo_active() is False
            assert len(app.baseline_findings) == 1
            assert app.baseline_findings[0].vulnerability_id == "CVE-2026-4242"


def test_scan_time_estimator_history_db_cache_and_adaptive_remaining(tmp_path: Path) -> None:
    from dataclasses import replace

    first = estimate_scan_duration("/", db_cached_override=True)
    assert first.range_label == first.format_remaining(200) == "unknown"

    past = ScanRun(
        id="scan-hist1",
        host_local_id="local",
        started_at="2026-12-22T12:00:00Z",
        finished_at="2026-12-22T12:00:20Z",
        scanner_version="0.71.2",
        vulnerability_db_metadata="v2",
        source="scan",
        scan_type="filesystem",
        normalized_scope=f"{tmp_path} | filesystem",
        normalized_options="mode=filesystem scanners=vuln pkg-types=os,library",
        input_digest="a" * 64,
        status=ScanStatus.COMPLETE,
    )
    hist_est = estimate_scan_duration(
        tmp_path,
        mode="filesystem",
        pkg_types=("os", "library"),
        past_runs=(past,),
        db_cached_override=True,
    )
    assert "prior scan" in hist_est.basis
    assert 12 <= hist_est.min_seconds <= 20 < hist_est.max_seconds

    assert estimate_scan_duration(tmp_path, mode="filesystem", past_runs=[past],
                                  db_cached_override=False).range_label == "unknown"
    for changes in ({"pkg_types": ("os",)}, {"skip_dirs": ("/mnt",)}, {"offline_db": True}):
        unmatched = estimate_scan_duration(
            tmp_path, mode="filesystem", past_runs=[past], db_cached_override=True, **changes
        )
        assert unmatched.range_label == "unknown"

    history = [
        replace(past, status=ScanStatus.ERROR),
        replace(past, is_synthetic=True),
        replace(past, source="import"),
        replace(past, finished_at="invalid"),
        past,
        replace(past, finished_at="2026-12-22T12:03:00Z"),
        replace(past, finished_at="2026-12-22T12:02:00Z"),
    ]
    recent = estimate_scan_duration(tmp_path, mode="filesystem", past_runs=history, db_cached_override=True)
    assert "median of 3" in recent.basis
    assert recent.max_seconds >= 180
    assert recent.format_remaining(60) != "unknown (estimate exceeded)"

    assert "~" in hist_est.format_remaining(3.0)
    assert "up to ~" in hist_est.format_remaining(float(hist_est.min_seconds))
    overtime = hist_est.format_remaining(hist_est.max_seconds + 15)
    assert overtime == "unknown (estimate exceeded)"
    assert hist_est.format_remaining(hist_est.max_seconds) == overtime
