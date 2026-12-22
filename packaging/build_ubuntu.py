"""Build the Ubuntu APT package offline from verified, pure-Python wheels."""

from __future__ import annotations

import argparse
import gzip
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from trivyscan import __version__
from trivyscan.setup.deb_builder import stage_debian_tree

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = """#!/usr/bin/python3 -ISB
import sys
sys.path.insert(0, "/usr/lib/trivyscan")
from trivyscan.cli import app
sys.exit(app())
"""


def build(wheels: Path, revision: int) -> Path:
    if revision < 1 or not wheels.is_dir():
        raise ValueError("Expected a positive revision and a local wheel directory")
    output = ROOT / "dist" / f"trivyscan_{__version__}-{revision}_all.deb"
    output.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = stage_debian_tree(ROOT, Path(tmp) / "stage", deb_revision=str(revision))
        private = stage / "usr/lib/trivyscan"
        subprocess.run(
            [
                sys.executable, "-m", "pip", "--isolated", "install",
                "--no-index", "--find-links", str(wheels.resolve()),
                "--require-hashes", "--only-binary=:all:", "--platform", "any",
                "--no-compile", "--target", str(private),
                "-r", str(ROOT / "packaging/ubuntu-runtime.txt"),
            ],
            check=True,
        )
        # Dependency console scripts are not public TrivyScan commands.
        if (private / "bin").exists():
            shutil.rmtree(private / "bin")
        dist = stage / "usr/lib/python3/dist-packages"
        (dist / "trivyscan").rename(private / "trivyscan")
        dist.rmdir()
        dist.parent.rmdir()
        (stage / "usr/bin/trivyscan").write_text(LAUNCHER, encoding="utf-8")
        meta = stage / "DEBIAN"
        # No maintainer scripts or network access are needed at installation.
        for script in ("postinst", "postrm"):
            (meta / script).unlink()
        doc = stage / "usr/share/doc/trivyscan"
        changelog = doc / "changelog.Debian"
        (doc / "changelog.Debian.gz").write_bytes(gzip.compress(changelog.read_bytes(), mtime=0))
        changelog.unlink()
        man = stage / "usr/share/man/man1"
        man.mkdir(parents=True)
        page = (ROOT / "packaging/trivyscan.1").read_bytes()
        (man / "trivyscan.1.gz").write_bytes(gzip.compress(page, mtime=0))
        control = meta / "control"
        lines = control.read_text(encoding="utf-8").splitlines()
        size = sum(
            (p.stat().st_size + 1023) // 1024 if p.is_file() else 1
            for p in (stage / "usr").rglob("*")
        )
        fields = {
            "Depends": "python3 (>= 3.12)",
            "Installed-Size": str(size),
        }
        for i, line in enumerate(lines):
            name = line.partition(":")[0]
            if name in fields:
                lines[i] = f"{name}: {fields.pop(name)}"
        if fields:
            raise ValueError(f"Missing package fields: {list(fields)}")
        control.write_text("\n".join(lines) + "\n", encoding="utf-8")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, output], check=True)
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", type=Path)
    parser.add_argument("--revision", type=int, default=2)
    args = parser.parse_args()
    print(build(args.wheels, args.revision))
