"""CLI wrapper to build local rootless .deb artifact for disposable VM testing."""

from __future__ import annotations

from pathlib import Path

from trivyscan.setup.deb_builder import build_deb_artifact

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    artifact = build_deb_artifact(root, root / "dist")
    print(f"Built Debian package: {artifact}")
