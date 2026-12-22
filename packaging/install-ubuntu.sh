#!/bin/bash
# Run as the installing user after configuring the signed TrivyScan source.
set -euo pipefail
export LC_ALL=C
sudo apt-get update -o APT::Update::Error-Mode=any

# Check the user's PATH before sudo can replace it with secure_path.
if type -P trivy >/dev/null || [[ -e /usr/bin/trivy || -L /usr/bin/trivy ]] ||
    [[ $(dpkg-query -W -f='${db:Status-Status}' trivy 2>/dev/null || :) == installed ]]; then
    echo "Keeping existing Trivy installation."
    exec sudo apt install trivyscan
fi

# Use Aqua's signed index solely to fetch a missing package. Never persist
# a vendor key or source, or mix its candidates with system updates.
work=$(mktemp -d /tmp/trivyscan-install.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
base=https://aquasecurity.github.io/trivy-repo/deb
curl -fsSL --retry 3 "$base/public.key" -o aqua.asc
echo '067f4782e5f2a736710c5256a9695c3ccb4731727a6118da8d8f532be97ecb39  aqua.asc' | sha256sum -c -
echo "deb [signed-by=$work/aqua.asc] $base generic main" > aqua.list
mkdir -p lists/partial
options=(
    -o "Dir::Etc::sourcelist=$work/aqua.list"
    -o Dir::Etc::sourceparts=-
    -o "Dir::State::lists=$work/lists"
    -o Dir::Cache::pkgcache=
    -o Dir::Cache::srcpkgcache=
    -o APT::Update::Error-Mode=any
)
apt-get "${options[@]}" update
apt-get "${options[@]}" download trivy
files=(trivy_*.deb)
[[ ${#files[@]} == 1 && $(dpkg-deb -f "${files[0]}" Package) == trivy ]]
sudo apt install trivyscan "$work/${files[0]}"
