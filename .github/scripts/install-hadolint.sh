#!/usr/bin/env bash
# Install the pinned hadolint binary and verify its published checksum.
set -euo pipefail

HADOLINT_VERSION="${HADOLINT_VERSION:-2.19.0}"
dest="${1:-${GITHUB_WORKSPACE:-$PWD}/.tools}"
mkdir -p "$dest"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    asset="hadolint-linux-x86_64"
    sha256="be87c92c3ffa61ebaaa241784b133250fdc024f3c15c3b86a02137d967af599c"
    ;;
  aarch64|arm64)
    asset="hadolint-linux-arm64"
    sha256="368ae353a7d9f473ec00c641b0d4940de3ee81f51396b8b6aec1e13201b7d89d"
    ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

url="https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/${asset}"
curl -fsSL -o "${dest}/hadolint" "$url"
echo "${sha256}  ${dest}/hadolint" | sha256sum -c -
chmod 0755 "${dest}/hadolint"
"${dest}/hadolint" --version
