#!/usr/bin/env bash
# Install the pinned OPA binary used by CI and verify its published checksum.
set -euo pipefail

OPA_VERSION="${OPA_VERSION:-1.23.3}"
dest="${1:-${HOME}/.local/bin}"
mkdir -p "$dest"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    asset="opa_linux_amd64_static"
    sha256="eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c"
    ;;
  aarch64|arm64)
    asset="opa_linux_arm64_static"
    sha256="74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5"
    ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

url="https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/${asset}"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL -o "$tmp" "$url"
echo "${sha256}  ${tmp}" | sha256sum -c -
install -m 0755 "$tmp" "${dest}/opa"
"${dest}/opa" version
