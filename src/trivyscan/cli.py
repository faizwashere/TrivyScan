"""Typer CLI entry point for TrivyScan."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.live import Live
from rich.text import Text
from rich.table import Table

from trivyscan import __version__
from trivyscan.compare import compare_scans
from trivyscan.demo import load_demo_dataset
from trivyscan.executor import (
    APPROVAL_TTL_MINUTES,
    ExecutionBlockedError,
    confirmation_code,
    execute_approved_plan,
    record_plan_approval,
    record_plan_decision,
)
from trivyscan.export import export_comparison_csv, export_comparison_json, export_findings_json
from trivyscan.inventory import InventoryAdapter
from trivyscan.models import Eligibility, ScanStatus, Severity, TrivyStatusKind
from trivyscan.planner import build_plan, enrich_findings_with_inventory, validate_plan_for_approval
from trivyscan.sanitize import sanitize_text
from trivyscan.scanner import (
    ImportErrorDetail,
    ScanBlockedError,
    ScanExecutionError,
    estimate_scan_duration,
    execute_local_scan_async,
    import_trivy_file,
    prepare_local_scan,
)
from trivyscan.setup import UPSTREAM_INSTALL_GUIDE, run_doctor
from trivyscan.storage import Storage, default_db_path
from trivyscan.storage.db import PlanConflictError
from trivyscan.tui import TrivyScanApp

app = typer.Typer(
    name="trivyscan",
    help="TrivyScan: local Trivy report review on Windows and Linux, with APT planning on Ubuntu and Debian.",
    no_args_is_help=False,
)
console = Console()


def _open_storage(db: Optional[Path]) -> Storage:
    return Storage(db if db is not None else default_db_path())


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", help="Show version and exit."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Launch the full-screen TrivyScan terminal interface."""
    if version:
        console.print(f"trivyscan {__version__}")
        raise typer.Exit(0)
    if ctx.invoked_subcommand is not None:
        return
    with _open_storage(db) as storage:
        TrivyScanApp(storage).run()


@app.command()
def demo(
    view: str = typer.Option("overview", "--view", help="Initial view: overview|findings|plan|compare|history."),
) -> None:
    """Launch TrivyScan with built-in synthetic demo fixtures (no Trivy or root required)."""
    with Storage(":memory:") as storage:
        load_demo_dataset(storage)
        TrivyScanApp(
            storage,
            demo_mode=True,
            initial_view=view,
            baseline_id="demo-before",
            after_id="demo-after",
        ).run()


@app.command("import")
def import_cmd(
    report: Path = typer.Argument(..., help="Path to local Trivy JSON report."),
    label: str = typer.Option("", "--label", help="Optional display label."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Import a local Trivy JSON report read-only with SHA-256 provenance."""
    try:
        res = import_trivy_file(report, label=label)
    except ImportErrorDetail as exc:
        console.print(f"[red]Import failed:[/red] {exc}")
        raise typer.Exit(2)

    inv = InventoryAdapter()
    enriched = enrich_findings_with_inventory(res.run, res.findings, inv)
    with _open_storage(db) as storage:
        storage.save_scan(res.run, enriched, res.raw_content)

    console.print(
        f"Imported [bold]{res.run.id}[/bold] | status={res.run.status.value} "
        f"| occurrences={res.run.finding_count} | unique_cves={res.run.unique_vuln_count}"
    )
    if res.warnings:
        for w in res.warnings:
            console.print(f"[yellow]Warning:[/yellow] {w}")


@app.command()
def scan(
    target: Path = typer.Option(Path("/"), "--target", help="Local directory or rootfs path to scan read-only."),
    mode: str = typer.Option("rootfs", "--mode", help="Trivy scan mode: rootfs or filesystem."),
    pkg_types: str = typer.Option("os,library", "--pkg-types", help="Comma-separated package types: os,library."),
    skip_virtual: bool = typer.Option(True, "--skip-virtual/--no-skip-virtual", help="Skip /proc,/sys,/dev,/run."),
    offline_db: bool = typer.Option(False, "--offline-db", help="Pass --skip-db-update --offline-scan to Trivy."),
    confirm_scope: bool = typer.Option(False, "--confirm-scope", help="Confirm disclosed read-only local scan scope."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Run a read-only local vulnerability scan using the existing upstream Trivy executable."""
    parsed_pkgs = [p.strip() for p in pkg_types.split(",") if p.strip()]
    skips = ("/proc", "/sys", "/dev", "/run") if skip_virtual else ()
    try:
        req = prepare_local_scan(
            target,
            mode=mode,
            pkg_types=parsed_pkgs,
            skip_dirs=skips,
            offline_db=offline_db,
        )
    except ScanBlockedError as exc:
        console.print(f"[yellow]Scan blocked:[/yellow] {exc}")
        raise typer.Exit(3)

    past_runs = []
    if (db or default_db_path()).is_file():
        with _open_storage(db) as storage:
            past_runs = storage.list_scans()
    est = estimate_scan_duration(
        req.target_path,
        mode=req.mode,
        pkg_types=req.pkg_types,
        skip_dirs=req.skip_dirs,
        offline_db=req.offline_db,
        past_runs=past_runs,
    )
    console.print("[bold]Read-Only Local Scan Scope Disclosure[/bold]")
    console.print(f"  Scanner:  Trivy {req.scanner_version} ({req.executable_path})")
    console.print(f"  Mode:     {req.mode}")
    console.print(f"  Target:   {req.target_path}")
    console.print(f"  Est.Time: {est.range_label} ({est.basis})")
    console.print(f"  Command:  {req.display_command}")
    console.print("  Note:     Runs unprivileged; upstream Trivy manages its normal DB cache.")

    if not confirm_scope:
        proceed = typer.confirm("Proceed with this read-only local scan?", default=False)
        if not proceed:
            console.print("Scan cancelled.")
            raise typer.Exit(3)

    started = time.monotonic()
    activity = "Starting…"

    def _on_prog(phase: str, line: str) -> None:
        nonlocal activity
        activity = sanitize_text(f"{phase} {line}", max_length=120)

    def _render_progress() -> Text:
        elapsed = int(time.monotonic() - started)
        return Text(
            f"Elapsed {elapsed}s | Est. left: {est.format_remaining(elapsed)} | {activity}",
            no_wrap=True, overflow="ellipsis",
        )

    try:
        with Live(console=console, get_renderable=_render_progress, refresh_per_second=2, transient=True):
            res = asyncio.run(execute_local_scan_async(req, on_progress=_on_prog))
    except ScanExecutionError as exc:
        if exc.failed_run is not None:
            with _open_storage(db) as storage:
                storage.save_scan(exc.failed_run, (), b"{}")
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(4)

    inv = InventoryAdapter()
    enriched = enrich_findings_with_inventory(res.run, res.findings, inv)
    with _open_storage(db) as storage:
        storage.save_scan(res.run, enriched, res.raw_content)

    console.print(
        f"Completed [bold]{res.run.id}[/bold] | status={res.run.status.value} "
        f"| occurrences={res.run.finding_count} | unique_cves={res.run.unique_vuln_count}"
    )
    for w in res.warnings:
        console.print(f"[yellow]Warning:[/yellow] {w}")
    if res.run.status == ScanStatus.PARTIAL:
        raise typer.Exit(4)


@app.command()
def findings(
    severity: Optional[str] = typer.Option(None, "--severity", help="Comma-separated severities, e.g. CRITICAL,HIGH."),
    scan_id: Optional[str] = typer.Option(None, "--scan", help="Scan run ID (defaults to newest)."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """List normalized findings from a stored report."""
    allowed: set[Severity] | None = None
    if severity:
        try:
            allowed = {Severity(s.strip().upper()) for s in severity.split(",") if s.strip()}
        except ValueError as exc:
            console.print(f"[red]Invalid severity filter:[/red] {exc}")
            raise typer.Exit(2)

    with _open_storage(db) as storage:
        runs = storage.list_scans()
        target_id = scan_id or (runs[0].id if runs else None)
        if not target_id or storage.get_scan(target_id) is None:
            console.print("[yellow]No report found.[/yellow]")
            raise typer.Exit(4)
        items = storage.get_findings(target_id)

    if allowed is not None:
        items = [f for f in items if f.severity in allowed]

    table = Table(title=f"Findings for {target_id} ({len(items)})")
    table.add_column("SEVERITY")
    table.add_column("PACKAGE")
    table.add_column("INSTALLED")
    table.add_column("VULN ID")
    table.add_column("ELIGIBILITY")
    for f in items:
        table.add_row(f.severity.value, f.package_name, f.installed_version, f.vulnerability_id, f.eligibility.value)
    console.print(table)


@app.command()
def compare(
    before: str = typer.Option(..., "--before", help="Baseline scan ID."),
    after: str = typer.Option(..., "--after", help="After scan ID."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Compare two stored scan runs conservatively."""
    with _open_storage(db) as storage:
        b_run = storage.get_scan(before)
        a_run = storage.get_scan(after)
        if not b_run or not a_run:
            console.print("[red]One or both scan IDs not found.[/red]")
            raise typer.Exit(2)
        upgrades = storage.list_completed_upgrades_between(before, a_run.finished_at)
        comp = compare_scans(
            b_run,
            storage.get_findings(before),
            a_run,
            storage.get_findings(after),
            verified_upgrades=upgrades,
        )

    pct = f"{comp.reduction_pct:.2f}%" if comp.reduction_pct is not None else "N/A"
    console.print(
        f"Compare [bold]{before}[/bold] -> [bold]{after}[/bold] | "
        f"comparability={comp.comparability_status.value} | "
        f"total={comp.total_before}->{comp.total_after} ({comp.total_diff:+d}, reduction={pct})"
    )
    for note in comp.uncertainty_notes:
        console.print(f"[yellow]Uncertainty:[/yellow] {note}")


@app.command()
def history(
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """List chronological imported/scanned runs."""
    with _open_storage(db) as storage:
        runs = storage.list_scans()
    table = Table(title=f"Scan History ({len(runs)})")
    table.add_column("ID")
    table.add_column("TIMESTAMP")
    table.add_column("SOURCE")
    table.add_column("STATUS")
    table.add_column("TOTAL", justify="right")
    for r in runs:
        count = "N/A" if r.status == ScanStatus.ERROR else f"{r.finding_count:,}"
        table.add_row(r.id, r.finished_at, r.source, r.status.value, count)
    console.print(table)


@app.command()
def plan(
    scan_id: Optional[str] = typer.Option(None, "--scan", help="Baseline scan ID."),
    simulate: bool = typer.Option(False, "--simulate", "--dry-run", help="Run read-only APT dry-run (`apt-get -s`)."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Generate a read-only conservative remediation plan (with optional APT dry-run)."""
    inv = InventoryAdapter()
    if inv.distro.system == "Windows" and simulate:
        console.print("APT simulation requires Ubuntu or Debian.")
        raise typer.Exit(3)
    with _open_storage(db) as storage:
        runs = storage.list_scans()
        target_id = scan_id or (runs[0].id if runs else None)
        run = storage.get_scan(target_id) if target_id else None
        if run is None:
            console.print("[yellow]No baseline report found.[/yellow]")
            raise typer.Exit(4)
        p = build_plan(
            run,
            storage.get_findings(run.id),
            inventory=None if run.is_synthetic else inv,
            simulate=simulate,
        )
        if simulate and not run.is_synthetic:
            try:
                storage.save_plan(p)
            except (PlanConflictError, sqlite3.Error) as exc:
                console.print(f"[yellow]Plan not saved to history:[/yellow] {exc}")

    console.print(
        f"Plan [bold]{p.id}[/bold] | status={p.status.value} | sim={p.simulation_status} | hash={p.plan_hash[:24]}…"
    )
    console.print(f"Summary: {p.simulation_summary}")
    for item in p.items:
        console.print(
            f"  - {item.package_name} {item.installed_version} -> {item.proposed_version} "
            f"[{item.eligibility.value}] {item.reason}"
        )


@app.command()
def fix(
    dry_run: bool = typer.Option(False, "--dry-run", help="Run read-only APT dry-run simulation without host changes."),
    interactive: bool = typer.Option(False, "--interactive", help="Attended interactive plan approval and upgrade."),
    scan_id: Optional[str] = typer.Option(None, "--scan", help="Baseline scan ID."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Run APT dry-run (`--dry-run`) or attended exact-plan upgrade (`--interactive`)."""
    if dry_run and interactive:
        console.print("Choose either --dry-run or --interactive.")
        raise typer.Exit(2)
    if not dry_run and not interactive:
        console.print(
            "[yellow]Specify either `--dry-run` (read-only simulation) or `--interactive` (attended plan review).[/yellow] "
            "Non-interactive unattended upgrades are prohibited."
        )
        raise typer.Exit(2)

    inv = InventoryAdapter()
    if inv.distro.system == "Windows":
        console.print("APT actions require Ubuntu or Debian.")
        raise typer.Exit(3)
    with _open_storage(db) as storage:
        runs = storage.list_scans()
        target_id = scan_id or (runs[0].id if runs else None)
        run = storage.get_scan(target_id) if target_id else None
        if run is None:
            console.print("[yellow]No baseline report found.[/yellow]")
            raise typer.Exit(4)
        p = build_plan(
            run,
            storage.get_findings(run.id),
            inventory=None if run.is_synthetic else inv,
            simulate=True,
        )

        console.print(f"Plan [bold]{p.id}[/bold] | status={p.status.value} | hash={p.plan_hash}")
        console.print(f"Expires:    {p.expires_at}")
        console.print(Text(f"Simulation: {p.simulation_status} — {p.simulation_summary}"))
        for item in p.items:
            console.print(Text(
                f"  - {item.package_name}: {item.installed_version} -> {item.proposed_version} "
                f"[{item.eligibility.value}] ({item.reason})"
            ))

        if dry_run and not interactive:
            return

        check = validate_plan_for_approval(p, inventory=None if p.is_synthetic else inv)
        if not check.allowed:
            console.print(f"[yellow]Approval blocked ({check.status.value}):[/yellow] {'; '.join(check.reasons)}")
            raise typer.Exit(3)

        eligible_cnt = sum(1 for i in p.items if i.eligibility == Eligibility.ELIGIBLE)
        code = confirmation_code(p)
        console.print(
            f"\n[bold]Attended Approval Required[/bold]: {eligible_cnt} eligible package(s) will be upgraded via sudo apt-get."
        )
        console.print(f"Full plan hash: {p.plan_hash}")
        console.print(
            f"The approval is bound to this hash and expires after {APPROVAL_TTL_MINUTES} minutes."
        )
        typed = typer.prompt(
            f"Type the first {len(code)} characters of the plan hash to approve (anything else cancels)",
            default="",
        )
        if typed.strip().lower() != code.lower():
            try:
                record_plan_decision(p, storage=storage, decision="CANCELLED")
            except sqlite3.Error as exc:
                console.print(Text(f"Could not record cancellation: {exc}"))
            console.print("Approval cancelled. Zero packages changed.")
            raise typer.Exit(3)

        try:
            record_plan_approval(p, storage=storage, typed_confirmation=typed)
            rep = execute_approved_plan(p.id, inventory=inv, storage=storage)
        except ExecutionBlockedError as exc:
            console.print(f"[red]Execution blocked:[/red] {exc}")
            raise typer.Exit(3)

        console.print(rep.summary)
        if rep.failed_count > 0 or rep.halted_early:
            raise typer.Exit(5)


@app.command()
def prune(
    older_than_days: int = typer.Option(..., "--older-than-days", min=1, max=365000, help="Raw reports imported before this many days ago."),
    apply: bool = typer.Option(False, "--apply", help="Remove the raw report bytes. Without it, only list them."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Free space by dropping old raw report bytes. Findings, digests, plans and audit records are kept."""
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=older_than_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _open_storage(db) as storage:
        candidates = storage.list_prunable_raw_reports(cutoff)
        total = sum(size for _, size, _ in candidates)
        for digest, size, imported_at in candidates:
            console.print(f"  {digest[:16]}…  {size:,} bytes  imported {imported_at}")
        if not apply:
            console.print(f"{len(candidates)} raw report(s), {total:,} bytes. Re-run with --apply to remove them.")
            return
        removed = storage.prune_raw_reports(
            [d for d, _, _ in candidates], now_iso=now.strftime("%Y-%m-%dT%H:%M:%SZ")
        )
    console.print(f"Removed raw bytes of {removed} report(s), {total:,} bytes. Findings and audit history kept.")


@app.command()
def doctor() -> None:
    """Check local Trivy and platform capabilities without making changes."""
    rep = run_doctor()
    console.print(f"Platform: {rep.platform_name}")
    console.print(f"APT:      {rep.distro_name} ({'available' if rep.supported_os else 'unavailable'})")
    console.print(f"Python:   {rep.python_version}")
    console.print(f"Trivy:    {rep.trivy.label}")
    if rep.trivy.executable_path:
        console.print(Text(f"Path:     {rep.trivy.executable_path}"))
    if rep.trivy.db_info:
        console.print(f"DB Info:  {rep.trivy.db_info}")
    if rep.trivy.trusted_candidate_available:
        console.print(
            f"APT Cand: trivy {rep.trivy.trusted_candidate_version} ({rep.trivy.trusted_candidate_origin})"
        )
    console.print(f"Guidance: {rep.guidance}")
    if rep.trivy.kind in (TrivyStatusKind.INCOMPATIBLE, TrivyStatusKind.ERROR):
        raise typer.Exit(3)


@app.command()
def setup() -> None:
    """Show read-only Trivy setup status (never modifies repositories or upgrades Trivy)."""
    rep = run_doctor()
    console.print(f"System:       {rep.distro_name}")
    console.print(f"Trivy status: {rep.trivy.label}")
    if rep.distro_name == "Windows":
        console.print(Text(rep.guidance))
        return
    if rep.trivy.kind == TrivyStatusKind.INSTALLED:
        console.print("Compatible Trivy already installed. TrivyScan reuses it read-only without changes.")
    elif rep.trivy.kind == TrivyStatusKind.MISSING:
        if rep.trivy.trusted_candidate_available:
            console.print(
                f"Configured APT candidate detected: trivy {rep.trivy.trusted_candidate_version}\n"
                f"Origin: {rep.trivy.trusted_candidate_origin}\n"
                "To install using your OS package manager, run manually:\n"
                "  sudo apt-get install --no-install-recommends trivy"
            )
        else:
            console.print(
                "No configured APT candidate for Trivy was found. Install upstream Trivy manually:\n"
                f"  {UPSTREAM_INSTALL_GUIDE}"
            )
        console.print("Offline report import and `trivyscan demo` remain fully functional without Trivy.")
    else:
        console.print(rep.trivy.message)
        console.print("TrivyScan will never automatically upgrade or replace an existing Trivy installation.")


@app.command()
def report(
    fmt: str = typer.Option("json", "--format", help="Export format: json or csv."),
    output: Path = typer.Option(..., "--output", help="Local output file path."),
    before: Optional[str] = typer.Option(None, "--before", help="Baseline scan ID for comparison export."),
    after: Optional[str] = typer.Option(None, "--after", help="After scan ID for comparison export."),
    scan_id: Optional[str] = typer.Option(None, "--scan", help="Scan ID for findings JSON export."),
    db: Optional[Path] = typer.Option(None, "--db", help="Path to local SQLite database."),
) -> None:
    """Export sanitized findings or comparison report locally (JSON/CSV)."""
    fmt = fmt.lower()
    if fmt not in ("json", "csv"):
        console.print("[red]Supported formats: json, csv.[/red]")
        raise typer.Exit(2)

    with _open_storage(db) as storage:
        if before and after:
            b_run, a_run = storage.get_scan(before), storage.get_scan(after)
            if not b_run or not a_run:
                console.print("[red]Before/after scan IDs not found.[/red]")
                raise typer.Exit(2)
            upgrades = storage.list_completed_upgrades_between(before, a_run.finished_at)
            comp = compare_scans(
                b_run,
                storage.get_findings(before),
                a_run,
                storage.get_findings(after),
                verified_upgrades=upgrades,
            )
            if fmt == "json":
                export_comparison_json(comp, output)
            else:
                export_comparison_csv(comp, output)
            console.print(f"Exported comparison ({fmt}) to {output}")
            return

        if fmt != "json":
            console.print("[red]CSV export currently supports --before/--after comparisons.[/red]")
            raise typer.Exit(2)

        runs = storage.list_scans()
        target_id = scan_id or (runs[0].id if runs else None)
        run = storage.get_scan(target_id) if target_id else None
        if run is None:
            console.print("[yellow]No report found.[/yellow]")
            raise typer.Exit(4)
        export_findings_json(run, storage.get_findings(run.id), output)
        console.print(f"Exported findings JSON to {output}")
