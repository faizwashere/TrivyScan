#!/bin/bash
# Run in an isolated checkout of the apt branch. Pass its noble/ directory.
set -euo pipefail
cd "${1:?usage: index-ubuntu.sh /path/to/apt/noble}"
test -f ../trivyscan.gpg
shopt -s nullglob
packages=(trivyscan_*_all.deb)
(( ${#packages[@]} > 0 ))
for package in "${packages[@]}"; do
    test "$(dpkg-deb -f "$package" Package)" = trivyscan
    test "$(dpkg-deb -f "$package" Architecture)" = all
    test "$package" = "trivyscan_$(dpkg-deb -f "$package" Version)_all.deb"
done
test "$(find . -name '*.deb' | wc -l)" -eq "${#packages[@]}"
apt-ftparchive packages . > Packages
gzip -n -9 -c Packages > Packages.gz
sha256sum "${packages[@]}" > SHA256SUMS
# Only hash the indexes. Never include an old Release in its replacement.
tmp=$(mktemp -d)
trap 'rm -f "$tmp/Packages" "$tmp/Packages.gz" && rmdir "$tmp"' EXIT
cp Packages Packages.gz "$tmp/"
apt-ftparchive -o APT::FTPArchive::Release::Origin=TrivyScan \
    -o APT::FTPArchive::Release::Label=TrivyScan \
    -o APT::FTPArchive::Release::Description="TrivyScan for Ubuntu 24.04" \
    release "$tmp" > Release
