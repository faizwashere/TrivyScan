# Ubuntu 24.04 release process

Source lives on `main`. The independent `apt` branch contains the public key and a flat repository under `noble/`. The source checkout never needs a private signing key.

## Build

Use a clean Ubuntu 24.04 environment with Python 3.12, python3-venv, dpkg-dev, apt-utils and lintian. Run from the checkout root. Set a new, increasing package revision for each release and update the changelog. Never replace a published version with different bytes.

```bash
python3 -m venv .venv
.venv/bin/python -m pip download --only-binary=:all: --platform any --require-hashes \
  -r packaging/ubuntu-runtime.txt --dest dist/wheels
PYTHONPATH=src .venv/bin/python packaging/build_ubuntu.py dist/wheels --revision 1
lintian dist/trivyscan_0.1.1-1_all.deb
dpkg-deb --info dist/trivyscan_0.1.1-1_all.deb
dpkg-deb --contents dist/trivyscan_0.1.1-1_all.deb
```

Only the download step needs network access. The Ubuntu build uses private, hash-pinned Python wheels because Noble's Textual and Typer packages are too old. Keep their license files. Review and refresh the pins when updating dependencies. Rebuild and release to ship library fixes. The alternative `stage_deb.py` builder depends on system Python packages and is unsuitable for stock Noble.

## Index and sign

Use a separate checkout of the `apt` branch. Copy the new verified package into its `noble/` directory. Preserve existing versions. Set `repo` to the absolute path of that checkout. Run the following from the source root in a trusted signing environment with the dedicated GnuPG keyring selected.

```bash
bash packaging/index-ubuntu.sh "$repo/noble"
cd "$repo/noble"
key=BA51DEBFB8896EED30DCD5365E3FC324608DCC66
gpg --local-user "$key" --yes --digest-algo SHA256 --clearsign --output InRelease Release
gpg --local-user "$key" --yes --armor --digest-algo SHA256 --detach-sign --output Release.gpg Release
gpgv --keyring ../trivyscan.gpg InRelease
gpgv --keyring ../trivyscan.gpg Release.gpg Release
sha256sum -c SHA256SUMS
```

Keep key material and backups outside both checkouts. The current key expires on 2029-12-21. Plan rotation before expiry and update the public key digest in the installation guide.

## Verify and publish

Use a disposable Noble system. Add the staged folder as a local APT source with the same scoped public key as in the installation guide. Check the APT candidate, installation, upgrade from an earlier revision, ordinary-user demo and import, and removal with history preserved. Check that changing a signed index causes APT to reject it. Never bypass signature checks.

Publish the new package, indexes, signatures and checksums together on `apt`. Repeat the README installation from GitHub in a clean environment. Confirm the package origin and revision with `apt policy trivyscan`. The package must remain usable without Trivy.
