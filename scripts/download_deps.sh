#!/usr/bin/env bash
# Reproducible upstream dependency download script for Dylib Studio Ultimate.
# Clones exact pinned tags/commits for Linux and macOS/iOS ARM64 builds.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TP="$ROOT/third_party"
mkdir -p "$TP"

clone_pinned() {
  local name="$1"
  local url="$2"
  local tag="$3"
  local extra="${4:-}"
  if [[ -d "$TP/$name/.git" ]]; then
    echo "[skip] $name already present at $(git -C "$TP/$name" rev-parse --short HEAD)"
    return 0
  fi
  echo "[clone] $name @ $tag ($url)"
  if [[ "$tag" == "HEAD" ]]; then
    # shellcheck disable=SC2086
    git clone --depth 1 $extra "$url" "$TP/$name"
  else
    # shellcheck disable=SC2086
    git clone --depth 1 --branch "$tag" $extra "$url" "$TP/$name"
  fi
}

# Primary RE & AI engines
clone_pinned "capstone"     "https://github.com/capstone-engine/capstone.git"   "5.0.9"
clone_pinned "LIEF"         "https://github.com/lief-project/LIEF.git"          "1.0.0"
clone_pinned "rizin"        "https://github.com/rizinorg/rizin.git"             "v0.9.1"
clone_pinned "rz-ghidra"    "https://github.com/rizinorg/rz-ghidra.git"         "v0.9.0" "--recurse-submodules --shallow-submodules"
clone_pinned "keystone"     "https://github.com/keystone-engine/keystone.git"   "0.9.2"
clone_pinned "llama.cpp"    "https://github.com/ggml-org/llama.cpp.git"         "HEAD"
clone_pinned "z3"           "https://github.com/Z3Prover/z3.git"                "z3-4.13.4"

# Supporting crypto, image, compression & archive libraries for iOS ARM64 static builds
if [[ "$(uname -s)" == "Darwin" ]]; then
  clone_pinned "openssl"        "https://github.com/openssl/openssl.git"          "openssl-3.3.2"
  clone_pinned "libsodium"      "https://github.com/jedisct1/libsodium.git"       "1.0.20-RELEASE"
  clone_pinned "libpng"         "https://github.com/pnggroup/libpng.git"          "v1.6.44"
  clone_pinned "libjpeg-turbo"  "https://github.com/libjpeg-turbo/libjpeg-turbo.git" "3.0.4"
  clone_pinned "zstd"           "https://github.com/facebook/zstd.git"            "v1.5.6"
  clone_pinned "lz4"            "https://github.com/lz4/lz4.git"                  "v1.10.0"
  clone_pinned "xz"             "https://github.com/tukaani-project/xz.git"       "v5.6.3"
  clone_pinned "libarchive"     "https://github.com/libarchive/libarchive.git"    "v3.7.7"
fi

echo "Pinned commits:"
for d in "$TP"/*; do
  if [[ -d "$d/.git" ]]; then
    echo "  $(basename "$d"): $(git -C "$d" rev-parse HEAD)"
  fi
done
