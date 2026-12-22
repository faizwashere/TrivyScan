"""Built-in synthetic demo dataset loader (no Trivy, no network, no privileges)."""

from __future__ import annotations

from pathlib import Path

from trivyscan.scanner.importer import ImportResult, import_trivy_bytes
from trivyscan.storage.db import Storage

_BEFORE_FALLBACK = """{
  "SchemaVersion": 2,
  "ArtifactName": "synthetic-local-rootfs",
  "ArtifactType": "filesystem",
  "Metadata": {"OS": {"Family": "debian", "Name": "synthetic"}},
  "Results": [
    {
      "Target": "synthetic-rootfs",
      "Class": "os-pkgs",
      "Type": "debian",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "DEMO-001",
          "PkgName": "demo-lib",
          "InstalledVersion": "1.0",
          "FixedVersion": "1.1",
          "Severity": "CRITICAL",
          "Title": "Synthetic fixture finding"
        },
        {
          "VulnerabilityID": "DEMO-002",
          "PkgName": "demo-runtime",
          "InstalledVersion": "2.0",
          "FixedVersion": "",
          "Severity": "HIGH",
          "Title": "Synthetic fixture finding"
        }
      ]
    }
  ]
}""".encode("utf-8")

_AFTER_FALLBACK = """{
  "SchemaVersion": 2,
  "ArtifactName": "synthetic-local-rootfs",
  "ArtifactType": "filesystem",
  "Metadata": {"OS": {"Family": "debian", "Name": "synthetic"}},
  "Results": [
    {
      "Target": "synthetic-rootfs",
      "Class": "os-pkgs",
      "Type": "debian",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "DEMO-002",
          "PkgName": "demo-runtime",
          "InstalledVersion": "2.0",
          "FixedVersion": "",
          "Severity": "HIGH",
          "Title": "Synthetic fixture finding"
        },
        {
          "VulnerabilityID": "DEMO-003",
          "PkgName": "demo-other",
          "InstalledVersion": "3.0",
          "FixedVersion": "",
          "Severity": "HIGH",
          "Title": "Synthetic new finding"
        }
      ]
    }
  ]
}""".encode("utf-8")


def _find_fixture_bytes(filename: str, fallback: bytes) -> bytes:
    candidates = [
        Path.cwd() / "fixtures" / filename,
        Path(__file__).resolve().parents[2] / "fixtures" / filename,
    ]
    for path in candidates:
        if path.is_file():
            return path.read_bytes()
    return fallback


def load_demo_dataset(storage: Storage) -> tuple[ImportResult, ImportResult]:
    """Load the synthetic before/after fixtures into storage without host mutation."""
    before_bytes = _find_fixture_bytes("before.synthetic.json", _BEFORE_FALLBACK)
    after_bytes = _find_fixture_bytes("after.synthetic.json", _AFTER_FALLBACK)

    before = import_trivy_bytes(
        before_bytes,
        scan_id="demo-before",
        source="demo",
        report_path="before.synthetic.json",
        label="DEMO baseline",
        is_synthetic=True,
        timestamp="2026-12-22T09:00:00Z",
        scanner_version="synthetic",
        vulnerability_db_metadata="synthetic",
    )
    after = import_trivy_bytes(
        after_bytes,
        scan_id="demo-after",
        source="demo",
        report_path="after.synthetic.json",
        label="DEMO after",
        is_synthetic=True,
        timestamp="2026-12-22T10:00:00Z",
        scanner_version="synthetic",
        vulnerability_db_metadata="synthetic",
    )

    if storage.get_scan(before.run.id) is None:
        storage.save_scan(before.run, before.findings, before.raw_content)
    if storage.get_scan(after.run.id) is None:
        storage.save_scan(after.run, after.findings, after.raw_content)

    return before, after
