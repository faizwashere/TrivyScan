"""Tests for Linux compatibility, Debian version semantics, Trivy scan failures, malformed reports, and approval gates."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from trivyscan.inventory import (
    DistroInfo,
    InventoryAdapter,
    compare_debian_versions,
    detect_distro,
    is_valid_debian_package_name,
    parse_apt_cache_policy,
    parse_apt_simulation_output,
    parse_debian_version,
)
from trivyscan.models import Eligibility, Plan, PlanStatus, ScanStatus, TrivyStatus, TrivyStatusKind
from trivyscan.planner import (
    build_plan,
    is_protected_package,
    validate_plan_for_approval,
)
from trivyscan.scanner import (
    LocalScanRequest,
    ScanBlockedError,
    ScanExecutionError,
    execute_local_scan,
    import_trivy_bytes,
    prepare_local_scan,
)
from trivyscan.setup import detect_trivy

# ---- 1. Debian Version Semantics ----


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.0-1", "1.0-1", 0),
        ("1.0-1", "1.0-2", -1),
        ("1.0~beta1-1", "1.0-1", -1),
        ("1.0~rc1", "1.0~beta2", 1),
        ("1:1.0-1", "2.9-9", 1),
        ("3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.4", -1),
        ("7.88.1-10+deb12u8", "7.88.1-10+deb12u7", 1),
        ("1.2.10", "1.2.2", 1),
    ],
)
def test_debian_version_comparison(left: str, right: str, expected: int) -> None:
    assert compare_debian_versions(left, right) == expected


def test_debian_version_invalid_fails_closed() -> None:
    for bad in ("", "   ", "abc:1.0", "1.0; rm -rf /", "1.0\n2.0"):
        with pytest.raises(ValueError):
            parse_debian_version(bad)


def test_package_name_validation_blocks_injection() -> None:
    assert is_valid_debian_package_name("libssl3t64")
    assert is_valid_debian_package_name("python3.12-minimal")
    assert is_valid_debian_package_name("zlib1g:amd64")
    assert not is_valid_debian_package_name("-oApt::Update")
    assert not is_valid_debian_package_name("pkg;id")
    assert not is_valid_debian_package_name("UPPERCASE")


# ---- 2. Linux OS Detection ----


def test_detect_distro_ubuntu_debian_and_unsupported(tmp_path: Path) -> None:
    ub = tmp_path / "os-release-ubuntu"
    ub.write_text(
        'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nVERSION_CODENAME=noble\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\n',
        encoding="utf-8",
    )
    info = detect_distro(os_release_path=ub, system_name="Linux", which_fn=lambda _: "/usr/bin/mock")
    assert info.supported is True
    assert info.distro_id == "ubuntu"
    assert info.codename == "noble"

    fed = tmp_path / "os-release-fedora"
    fed.write_text('NAME="Fedora"\nID=fedora\nVERSION_ID="41"\n', encoding="utf-8")
    f_info = detect_distro(os_release_path=fed, system_name="Linux", which_fn=lambda _: "/usr/bin/mock")
    assert f_info.supported is False
    assert "unsupported" in f_info.reason.lower()

    missing = detect_distro(os_release_path=tmp_path / "nope", system_name="Linux", which_fn=lambda _: "/usr/bin/mock")
    assert missing.supported is False

    win = detect_distro(os_release_path=ub, system_name="Windows", which_fn=lambda _: "/usr/bin/mock")
    assert win.supported is False


# ---- 3. APT Policy & Dry-Run Simulation Safety Gates ----


def test_parse_apt_cache_policy_trusted_vs_local_only() -> None:
    trusted_out = """libexpat1:
  Installed: 2.6.1-2build1
  Candidate: 2.6.1-2ubuntu0.2
  Version table:
     2.6.1-2ubuntu0.2 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 2.6.1-2build1 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
"""
    cand = parse_apt_cache_policy("libexpat1", trusted_out)
    assert cand.installed_version == "2.6.1-2build1"
    assert cand.candidate_version == "2.6.1-2ubuntu0.2"
    assert cand.trusted_origin is True
    assert "noble-security" in cand.origin_summary

    local_only_out = """custom-pkg:
  Installed: 1.0-1
  Candidate: 1.0-1
  Version table:
 *** 1.0-1 100
        100 /var/lib/dpkg/status
"""
    local_cand = parse_apt_cache_policy("custom-pkg", local_only_out)
    assert local_cand.trusted_origin is False


def test_apt_simulation_blocks_removals_new_deps_downgrades_and_protected() -> None:
    clean_out = """Reading package lists...
Building dependency tree...
The following packages will be upgraded:
  libexpat1
1 upgraded, 0 newly installed, 0 to remove and 12 not upgraded.
Inst libexpat1 [2.6.1-2build1] (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])
Conf libexpat1 (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])
"""
    res_ok = parse_apt_simulation_output(
        ["libexpat1"], returncode=0, stdout=clean_out, stderr="", is_protected_fn=is_protected_package
    )
    assert res_ok.ok is True
    assert res_ok.upgraded_packages["libexpat1"] == ("2.6.1-2build1", "2.6.1-2ubuntu0.2")

    remv_out = clean_out + "\nRemv old-helper [1.0-1]\n"
    res_remv = parse_apt_simulation_output(
        ["libexpat1"], returncode=0, stdout=remv_out, stderr="", is_protected_fn=is_protected_package
    )
    assert res_remv.ok is False
    assert any("removal" in r.lower() for r in res_remv.blocked_reasons)

    new_dep_out = """Inst extra-lib (1.0-1 Ubuntu:24.04/noble [amd64])
Inst libexpat1 [2.6.1-2build1] (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])
"""
    res_new = parse_apt_simulation_output(
        ["libexpat1"], returncode=0, stdout=new_dep_out, stderr="", is_protected_fn=is_protected_package
    )
    assert res_new.ok is False
    assert any("new dependency" in r.lower() for r in res_new.blocked_reasons)

    downgrade_out = """Inst libexpat1 [2.6.1-2ubuntu0.2] (2.6.1-2build1 Ubuntu:24.04/noble [amd64])"""
    res_down = parse_apt_simulation_output(
        ["libexpat1"], returncode=0, stdout=downgrade_out, stderr="", is_protected_fn=is_protected_package
    )
    assert res_down.ok is False
    assert any("downgrade" in r.lower() for r in res_down.blocked_reasons)

    trivy_side_effect = """Inst trivy [0.70.0] (0.71.2 TrivyRepo [amd64])
Inst libexpat1 [2.6.1-2build1] (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])
"""
    res_prot = parse_apt_simulation_output(
        ["libexpat1"], returncode=0, stdout=trivy_side_effect, stderr="", is_protected_fn=is_protected_package
    )
    assert res_prot.ok is False
    assert any("trivy" in r.lower() for r in res_prot.blocked_reasons)


# ---- 4. End-to-End Planner & Approval Safeguards (Drift, Expiry, Tampering, Trivy Protection) ----


def _make_mock_ubuntu_inventory(
    *,
    installed_ver: str = "2.6.1-2build1",
    candidate_ver: str = "2.6.1-2ubuntu0.2",
    sim_stdout: str | None = None,
) -> InventoryAdapter:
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
    default_sim = f"""1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst libexpat1 [{installed_ver}] ({candidate_ver} Ubuntu:24.04/noble-security [amd64])
Conf libexpat1 ({candidate_ver} Ubuntu:24.04/noble-security [amd64])
"""

    def runner(args: list[str] | tuple[str, ...]) -> tuple[int, str, str]:
        cmd = args[0]
        pkg = args[-1]
        if cmd == "dpkg-query":
            if pkg == "libexpat1":
                return 0, f"install ok installed\tlibexpat1\t{installed_ver}\tamd64\texpat\n", ""
            if pkg == "trivy":
                return 0, "install ok installed\ttrivy\t0.71.2\tamd64\ttrivy\n", ""
            return 1, "", "not installed"
        if cmd == "apt-cache":
            if pkg == "libexpat1":
                return (
                    0,
                    f"libexpat1:\n  Installed: {installed_ver}\n  Candidate: {candidate_ver}\n"
                    f"  Version table:\n     {candidate_ver} 500\n"
                    "        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n",
                    "",
                )
            return 0, f"{pkg}:\n  Installed: (none)\n  Candidate: (none)\n", ""
        if cmd == "apt-get":
            return 0, (sim_stdout if sim_stdout is not None else default_sim), ""
        return 1, "", "unexpected command"

    return InventoryAdapter(distro=distro, cmd_runner=runner)


def _sample_real_report_bytes() -> bytes:
    return json.dumps(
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
                            "Title": "XML parser flaw",
                        },
                        {
                            "VulnerabilityID": "CVE-2024-88888",
                            "PkgName": "trivy",
                            "InstalledVersion": "0.71.2",
                            "FixedVersion": "0.72.0",
                            "Severity": "CRITICAL",
                            "Title": "Must never touch Trivy itself",
                        },
                    ],
                }
            ],
        }
    ).encode("utf-8")


def test_plan_simulation_and_approval_safeguards() -> None:
    imp = import_trivy_bytes(_sample_real_report_bytes(), scan_id="scan-ub1", scanner_version="0.71.2")
    inv = _make_mock_ubuntu_inventory()

    # 1. Before simulation -> approval MUST be blocked
    draft_plan = build_plan(imp.run, imp.findings, inventory=inv, simulate=False, created_at="2026-12-22T12:00:00Z")
    chk_unsim = validate_plan_for_approval(draft_plan, inventory=inv, now_iso="2026-12-22T12:05:00Z")
    assert chk_unsim.allowed is False
    assert chk_unsim.status == PlanStatus.BLOCKED

    # 2. Trivy finding is ALWAYS blocked/REVIEW even after simulation; libexpat1 becomes ELIGIBLE
    sim_plan = build_plan(imp.run, imp.findings, inventory=inv, simulate=True, created_at="2026-12-22T12:00:00Z")
    by_pkg = {i.package_name: i for i in sim_plan.items}
    assert by_pkg["trivy"].eligibility == Eligibility.REVIEW
    assert "Protected" in by_pkg["trivy"].reason
    assert by_pkg["libexpat1"].eligibility == Eligibility.ELIGIBLE
    assert by_pkg["libexpat1"].proposed_version == "2.6.1-2ubuntu0.2"

    # 3. Valid simulated plan passes approval checks before expiry
    chk_ok = validate_plan_for_approval(sim_plan, inventory=inv, now_iso="2026-12-22T12:10:00Z")
    assert chk_ok.allowed is True
    assert chk_ok.status == PlanStatus.REVIEWED

    # 4. Expired plan -> EXPIRED & disallowed
    chk_exp = validate_plan_for_approval(sim_plan, inventory=inv, now_iso="2026-12-22T13:00:00Z")
    assert chk_exp.allowed is False
    assert chk_exp.status == PlanStatus.EXPIRED

    # 5. Tampered plan hash -> INVALIDATED & disallowed
    tampered = Plan(
        id=sim_plan.id,
        baseline_scan_id=sim_plan.baseline_scan_id,
        created_at=sim_plan.created_at,
        expires_at=sim_plan.expires_at,
        policy_version=sim_plan.policy_version,
        inventory_digest=sim_plan.inventory_digest,
        simulation_digest=sim_plan.simulation_digest,
        plan_hash="0" * 64,
        status=sim_plan.status,
        items=sim_plan.items,
        simulation_status=sim_plan.simulation_status,
        simulation_summary=sim_plan.simulation_summary,
    )
    chk_tamper = validate_plan_for_approval(tampered, inventory=inv, now_iso="2026-12-22T12:10:00Z")
    assert chk_tamper.allowed is False
    assert chk_tamper.status == PlanStatus.INVALIDATED

    # 6. Inventory drift (package upgraded/changed out-of-band) -> INVALIDATED & disallowed
    drifted_inv = _make_mock_ubuntu_inventory(installed_ver="2.6.1-2ubuntu0.1")
    chk_drift = validate_plan_for_approval(sim_plan, inventory=drifted_inv, now_iso="2026-12-22T12:10:00Z")
    assert chk_drift.allowed is False
    assert chk_drift.status == PlanStatus.INVALIDATED


# ---- 5. Local Trivy Scan Adapter: Failures, Malformed Output, Permission Partial, & No-Trivy-Upgrade ----


def test_local_scan_blocks_missing_incompatible_and_bad_targets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    missing = TrivyStatus(kind=TrivyStatusKind.MISSING)
    with pytest.raises(ScanBlockedError):
        prepare_local_scan(tmp_path, mode="filesystem", trivy_status=missing)

    incompat = TrivyStatus(kind=TrivyStatusKind.INCOMPATIBLE, version="0.30.0", executable_path="/usr/bin/trivy")
    with pytest.raises(ScanBlockedError):
        prepare_local_scan(tmp_path, mode="filesystem", trivy_status=incompat)

    ready = TrivyStatus(kind=TrivyStatusKind.INSTALLED, version="0.71.2", executable_path="/usr/bin/trivy")
    with pytest.raises(ScanBlockedError):
        prepare_local_scan("--option-injection", mode="filesystem", trivy_status=ready)
    with pytest.raises(ScanBlockedError):
        prepare_local_scan(tmp_path / "does-not-exist", mode="filesystem", trivy_status=ready)
    with pytest.raises(ScanBlockedError):
        prepare_local_scan(tmp_path, mode="filesystem", pkg_types=(), trivy_status=ready)
    with pytest.raises(ScanBlockedError):
        prepare_local_scan(tmp_path, mode="filesystem", pkg_types=("invalid",), trivy_status=ready)

    req_os = prepare_local_scan(tmp_path, mode="filesystem", pkg_types=("os",), offline_db=True, trivy_status=ready)
    assert req_os.pkg_types == ("os",)
    assert "--pkg-types" in req_os.build_args("/tmp/out.json")
    assert "--offline-scan" in req_os.build_args("/tmp/out.json")


def test_local_scan_fails_closed_on_nonzero_timeout_and_malformed_json(tmp_path: Path) -> None:
    req = LocalScanRequest(
        mode="filesystem",
        target_path=str(tmp_path),
        executable_path="/usr/bin/trivy",
        scanner_version="0.71.2",
        timeout_seconds=10,
    )

    # Non-zero exit code -> ScanExecutionError with ERROR run (never clean 0 findings!)
    def fail_runner(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, returncode=1, stdout="", stderr="DB download error")

    with pytest.raises(ScanExecutionError) as exc_info:
        execute_local_scan(req, runner_fn=fail_runner)
    assert exc_info.value.failed_run is not None
    assert exc_info.value.failed_run.status == ScanStatus.ERROR

    # Timeout -> ScanExecutionError with ERROR run
    def timeout_runner(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)

    with pytest.raises(ScanExecutionError) as exc_timeout:
        execute_local_scan(req, runner_fn=timeout_runner)
    assert exc_timeout.value.failed_run is not None
    assert exc_timeout.value.failed_run.status == ScanStatus.ERROR

    # Malformed JSON written by scanner -> ScanExecutionError
    def corrupt_runner(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        out_idx = args.index("--output") + 1
        Path(args[out_idx]).write_text("{corrupt-json", encoding="utf-8")
        return subprocess.CompletedProcess(args, returncode=0, stdout="", stderr="")

    with pytest.raises(ScanExecutionError) as exc_corrupt:
        execute_local_scan(req, runner_fn=corrupt_runner)
    assert exc_corrupt.value.failed_run is not None
    assert exc_corrupt.value.failed_run.status == ScanStatus.ERROR

    def oversized_runner(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        from trivyscan.scanner.importer import MAX_LOCAL_OUTPUT_BYTES

        with Path(args[args.index("--output") + 1]).open("wb") as stream:
            stream.truncate(MAX_LOCAL_OUTPUT_BYTES + 1)
        return subprocess.CompletedProcess(args, returncode=0, stdout="", stderr="")

    with pytest.raises(ScanExecutionError, match="256 MiB") as oversized:
        execute_local_scan(req, runner_fn=oversized_runner)
    assert oversized.value.failed_run is not None
    assert oversized.value.failed_run.status == ScanStatus.ERROR
    assert "268,435,457 bytes" in oversized.value.failed_run.error_detail



def test_local_scan_marks_permission_denied_as_partial(tmp_path: Path) -> None:
    req = LocalScanRequest(
        mode="filesystem",
        target_path=str(tmp_path),
        executable_path="/usr/bin/trivy",
        scanner_version="0.71.2",
    )

    def perm_runner(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        out_idx = args.index("--output") + 1
        Path(args[out_idx]).write_bytes(
            json.dumps({"SchemaVersion": 2, "ArtifactName": str(tmp_path), "Results": []}).encode("utf-8")
        )
        return subprocess.CompletedProcess(
            args,
            returncode=0,
            stdout="",
            stderr="2026-12-22 WARN permission denied reading /etc/shadow",
        )

    res = execute_local_scan(req, runner_fn=perm_runner)
    assert res.run.status == ScanStatus.PARTIAL
    assert any("unreadable paths" in w.lower() for w in res.warnings)


def test_malformed_report_partial_entries_never_silently_dropped() -> None:
    partial_report = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "rootfs",
            "Results": [
                "not-an-object",
                {
                    "Target": "ubuntu",
                    "Class": "os-pkgs",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {"PkgName": "missing-vuln-id"},
                        {
                            "VulnerabilityID": "CVE-2026-1111",
                            "PkgName": "bash",
                            "InstalledVersion": "5.2",
                            "Severity": "MEDIUM",
                        },
                    ],
                },
            ],
        }
    ).encode("utf-8")
    res = import_trivy_bytes(partial_report)
    assert res.run.status == ScanStatus.PARTIAL
    assert res.run.finding_count == 1


def test_doctor_detects_missing_trivy_trusted_apt_candidate_without_modifying() -> None:
    distro = DistroInfo(
        system="Linux",
        distro_id="ubuntu",
        version_id="24.04",
        codename="noble",
        pretty_name="Ubuntu 24.04",
        has_dpkg=True,
        has_apt=True,
        supported=True,
    )

    def runner(args: list[str] | tuple[str, ...]) -> tuple[int, str, str]:
        return (
            0,
            "trivy:\n  Installed: (none)\n  Candidate: 0.71.2\n  Version table:\n"
            "     0.71.2 500\n        500 https://aquasecurity.github.io/trivy-repo/deb generic/main amd64 Packages\n",
            "",
        )

    inv = InventoryAdapter(distro=distro, cmd_runner=runner)
    st = detect_trivy(which_fn=lambda _: None, inventory=inv)
    assert st.kind == TrivyStatusKind.MISSING
    assert st.trusted_candidate_available is True
    assert st.trusted_candidate_version == "0.71.2"


def test_protected_no_fix_upgradable_kernel_restart_libs_and_blank_fixed_version() -> None:
    from trivyscan.planner.selection import FixSelection

    report_bytes = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "/",
            "ArtifactType": "rootfs",
            "Metadata": {"OS": {"Family": "ubuntu", "Name": "26.04"}},
            "Results": [
                {
                    "Target": "Ubuntu 26.04",
                    "Class": "os-pkgs",
                    "Type": "ubuntu",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "grub-efi-amd64",
                            "InstalledVersion": "2.14-2ubuntu1",
                            "FixedVersion": "",
                            "Severity": "MEDIUM",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0002",
                            "PkgName": "systemd",
                            "InstalledVersion": "255.4-1ubuntu8",
                            "FixedVersion": "255.4-1ubuntu8.5",
                            "Severity": "HIGH",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0003",
                            "PkgName": "linux-headers-6.8.0-40-generic",
                            "InstalledVersion": "6.8.0-40.40",
                            "FixedVersion": "6.8.0-45.45",
                            "Severity": "CRITICAL",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0004",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.13-0ubuntu3.1",
                            "FixedVersion": "3.0.13-0ubuntu3.4",
                            "Severity": "HIGH",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0005",
                            "PkgName": "bpftool",
                            "InstalledVersion": "7.7.0+7.0.0-48.48",
                            "FixedVersion": "",
                            "Severity": "CRITICAL",
                        },
                    ],
                }
            ],
        }
    ).encode("utf-8")
    imp = import_trivy_bytes(report_bytes, scan_id="scan-2604", scanner_version="0.71.2")

    distro = DistroInfo(
        system="Linux",
        distro_id="ubuntu",
        version_id="26.04",
        codename="resolute",
        pretty_name="Ubuntu 26.04.1 LTS",
        has_dpkg=True,
        has_apt=True,
        supported=True,
    )
    installed_map = {
        "grub-efi-amd64": "2.14-2ubuntu1",
        "systemd": "255.4-1ubuntu8",
        "linux-headers-6.8.0-40-generic": "6.8.0-40.40",
        "openssl": "3.0.13-0ubuntu3.1",
        "bpftool": "7.7.0+7.0.0-48.48",
    }
    candidate_map = {
        "grub-efi-amd64": ("2.14-2ubuntu1", True),
        "systemd": ("255.4-1ubuntu8.5", True),
        "linux-headers-6.8.0-40-generic": ("6.8.0-40.40", False),
        "openssl": ("3.0.13-0ubuntu3.4", True),
        "bpftool": ("7.7.0+7.0.0-56.56", True),
    }

    def runner(args: list[str] | tuple[str, ...]) -> tuple[int, str, str]:
        cmd = args[0]
        if cmd == "dpkg-query":
            sep = args.index("--")
            lines = []
            for p in args[sep + 1 :]:
                if p in installed_map:
                    lines.append(f"install ok installed\t{p}\t{installed_map[p]}\tamd64\t{p}")
            return (0 if lines else 1), "\n".join(lines) + ("\n" if lines else ""), ""
        if cmd == "apt-cache":
            sep = args.index("--")
            blocks = []
            for p in args[sep + 1 :]:
                inst_v = installed_map.get(p, "(none)")
                cand_v, trusted = candidate_map.get(p, ("(none)", False))
                origin = (
                    "        500 http://archive.ubuntu.com/ubuntu resolute-updates/main amd64 Packages\n"
                    if trusted
                    else "        100 /var/lib/dpkg/status\n"
                )
                blocks.append(
                    f"{p}:\n  Installed: {inst_v}\n  Candidate: {cand_v}\n"
                    f"  Version table:\n     {cand_v} 500\n{origin}"
                )
            return 0, "\n".join(blocks), ""
        if cmd == "apt-get":
            sep = args.index("--")
            specs = [s.split("=", 1)[0] for s in args[sep + 1 :]]
            inst_lines = []
            conf_lines = []
            for p in specs:
                old_v = installed_map[p]
                new_v = candidate_map[p][0]
                inst_lines.append(f"Inst {p} [{old_v}] ({new_v} Ubuntu:26.04/resolute-updates [amd64])")
                conf_lines.append(f"Conf {p} ({new_v} Ubuntu:26.04/resolute-updates [amd64])")
            out = f"{len(inst_lines)} upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
            out += "\n".join(inst_lines + conf_lines) + "\n"
            return 0, out, ""
        return 1, "", "unexpected"

    inv = InventoryAdapter(distro=distro, cmd_runner=runner)
    plan = build_plan(imp.run, imp.findings, inventory=inv, simulate=True, created_at="2026-12-23T08:00:00Z")
    by_pkg = {i.package_name: i for i in plan.items}

    # 1. Protected package already at latest candidate -> NO_FIX (not cluttering REVIEW)
    assert by_pkg["grub-efi-amd64"].eligibility == Eligibility.NO_FIX
    # 2. Protected package with newer candidate -> REVIEW with real proposed version
    assert by_pkg["systemd"].eligibility == Eligibility.REVIEW
    assert by_pkg["systemd"].proposed_version == "255.4-1ubuntu8.5"
    # 3. Superseded versioned kernel slot -> REVIEW with kernel cleanup guidance
    assert by_pkg["linux-headers-6.8.0-40-generic"].eligibility == Eligibility.REVIEW
    assert "superseded" in by_pkg["linux-headers-6.8.0-40-generic"].reason.lower()
    # 4. Restart-sensitive userland library -> ELIGIBLE with restart warning
    assert by_pkg["openssl"].eligibility == Eligibility.ELIGIBLE
    assert "restart" in by_pkg["openssl"].reason.lower()
    # 5. Blank FixedVersion with newer trusted APT candidate -> ELIGIBLE with rescan caveat
    assert by_pkg["bpftool"].eligibility == Eligibility.ELIGIBLE
    assert "fixedversion blank" in by_pkg["bpftool"].reason.lower()

    # Both openssl and bpftool can be selected and pass approval revalidation
    choices = FixSelection.from_plan(plan, inv)
    choices.toggle_all()
    assert choices.selected == {"openssl", "bpftool"}
    subset, check = choices.review(plan, imp.run, imp.findings, inv)
    assert check.allowed is True, check.reasons
    assert {i.package_name for i in subset.items} == {"openssl", "bpftool"}
