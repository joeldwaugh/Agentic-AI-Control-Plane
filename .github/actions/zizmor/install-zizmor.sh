#!/usr/bin/env bash
# Install the pinned zizmor binary used by CI and verify its published checksum.
set -euo pipefail

ZIZMOR_VERSION="${ZIZMOR_VERSION:-1.34.0}"
dest="${1:-${GITHUB_WORKSPACE:-$PWD}/.tools}"
mkdir -p "$dest"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    asset="zizmor-x86_64-unknown-linux-gnu.tar.gz"
    sha256="00033f081cb32597a3b65c1eb127d463fa2ea3a568ff3f0c0a0b7eeb4c0fed50"
    ;;
  aarch64|arm64)
    asset="zizmor-aarch64-unknown-linux-gnu.tar.gz"
    sha256="c150b694fae62a0e7f543dfac0ddb3d2662a2016d3948e5fb7c15ac28212f75f"
    ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

url="https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/${asset}"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL -o "$tmpdir/$asset" "$url"
echo "${sha256}  ${tmpdir}/${asset}" | sha256sum -c -
tar -xzf "$tmpdir/$asset" -C "$tmpdir"
install -m 0755 "$tmpdir/zizmor" "${dest}/zizmor"
"${dest}/zizmor" --version
