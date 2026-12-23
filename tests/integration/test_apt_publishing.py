"""Exercise offline APT index generation and package metadata guards."""

from __future__ import annotations

import gzip
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "packaging/index-ubuntu.sh"
TOOLS = ("bash", "dpkg-deb", "apt-ftparchive")


def _build_deb(root: Path, dest: Path, *, pkg: str = "trivyscan", version: str = "1.0-1", arch: str = "all") -> None:
    stage = root / f"pkg-{pkg}-{version}-{arch}"
    control = stage / "DEBIAN/control"
    control.parent.mkdir(parents=True, exist_ok=True)
    control.write_text(
        f"Package: {pkg}\nVersion: {version}\nArchitecture: {arch}\n"
        "Maintainer: Test <test@example.invalid>\nDescription: Synthetic test\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["dpkg-deb", "--root-owner-group", "--build", str(stage), str(dest)],
        check=True,
        capture_output=True,
    )


@unittest.skipUnless(
    os.name == "posix" and all(shutil.which(tool) for tool in TOOLS),
    "Requires Linux APT publishing tools",
)
class AptPublishingTests(unittest.TestCase):
    def test_rejects_missing_key_or_mismatched_deb(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "apt/noble"
            repository.mkdir(parents=True)

            # Missing ../trivyscan.gpg fails closed.
            res_no_key = subprocess.run(
                ["bash", str(SCRIPT), str(repository)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_no_key.returncode, 0)

            shutil.copyfile(ROOT / "apt/trivyscan.gpg", repository.parent / "trivyscan.gpg")

            # Empty repository fails closed.
            res_empty = subprocess.run(
                ["bash", str(SCRIPT), str(repository)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_empty.returncode, 0)

            # Filename/version mismatch fails closed.
            _build_deb(root, repository / "trivyscan_9.9-1_all.deb", version="1.0-1")
            res_mismatch = subprocess.run(
                ["bash", str(SCRIPT), str(repository)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_mismatch.returncode, 0)
            self.assertFalse((repository / "Release").exists())

    def test_generates_indexes_and_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "apt/noble"
            repository.mkdir(parents=True)
            shutil.copyfile(ROOT / "apt/trivyscan.gpg", repository.parent / "trivyscan.gpg")
            package = repository / "trivyscan_1.0-1_all.deb"
            _build_deb(root, package, version="1.0-1")
            original = package.read_bytes()

            subprocess.run(["bash", str(SCRIPT), str(repository)], check=True, capture_output=True)
            index = (repository / "Packages").read_bytes()
            self.assertEqual(gzip.decompress((repository / "Packages.gz").read_bytes()), index)
            digest = hashlib.sha256(original).hexdigest()
            self.assertIn(f"SHA256: {digest}", index.decode())
            self.assertEqual(
                (repository / "SHA256SUMS").read_text(encoding="utf-8"),
                f"{digest}  {package.name}\n",
            )
            release_text = (repository / "Release").read_text(encoding="utf-8")
            self.assertIn(hashlib.sha256(index).hexdigest(), release_text)
            self.assertEqual(package.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
