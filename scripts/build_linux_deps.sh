#!/usr/bin/env bash
# Reproducible Linux host build script for all 5 pinned native reverse engineering engines:
# Capstone 5.0.9, Keystone 0.9.2, LIEF 1.0.0, Rizin v0.9.1, and rz-ghidra v0.9.0 (Ghidra C++ + SLEIGH)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PREFIX="$ROOT/build/deps_prefix"
BUILD="$ROOT/build/deps_build"
JOBS="$(nproc)"
mkdir -p "$PREFIX" "$BUILD"

cmake -S "$ROOT/third_party/capstone" -B "$BUILD/capstone" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF -DCAPSTONE_ARM64_SUPPORT=ON \
  -DCAPSTONE_X86_SUPPORT=ON -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_BUILD_MACOS_THIN=OFF
cmake --build "$BUILD/capstone" -j"$JOBS" && cmake --install "$BUILD/capstone"

cmake -S "$ROOT/third_party/keystone" -B "$BUILD/keystone" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_LIBS_ONLY=ON -DLLVM_TARGETS_TO_BUILD="AArch64;X86" -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build "$BUILD/keystone" -j"$JOBS" && cmake --install "$BUILD/keystone"

cmake -S "$ROOT/third_party/LIEF" -B "$BUILD/LIEF" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF -DLIEF_MACHO=ON -DLIEF_ELF=OFF -DLIEF_PE=OFF -DLIEF_DEX=OFF \
  -DLIEF_VDEX=OFF -DLIEF_OAT=OFF -DLIEF_ART=OFF -DLIEF_COFF=OFF -DLIEF_PYTHON_API=OFF \
  -DLIEF_EXAMPLES=OFF -DLIEF_TESTS=OFF -DLIEF_C_API=ON -DLIEF_LOGGING=OFF
cmake --build "$BUILD/LIEF" -j"$JOBS" && cmake --install "$BUILD/LIEF"

meson setup "$BUILD/rizin" "$ROOT/third_party/rizin" --prefix="$PREFIX" --libdir=lib --buildtype=release \
  -Denable_tests=false -Denable_rz_test=false -Ddebugger=false -Duse_sys_capstone=disabled \
  -Duse_sys_zlib=enabled -Duse_sys_lz4=enabled -Duse_sys_xxhash=enabled -Duse_sys_openssl=enabled
ninja -C "$BUILD/rizin" -j"$JOBS" && ninja -C "$BUILD/rizin" install

export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
export LD_LIBRARY_PATH="$PREFIX/lib:${LD_LIBRARY_PATH:-}"
cmake -S "$ROOT/third_party/rz-ghidra" -B "$BUILD/rz-ghidra" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_PREFIX_PATH="$PREFIX" \
  -DRizin_DIR="$PREFIX/lib/cmake/Rizin" -DBUILD_CUTTER_PLUGIN=OFF -DBUILD_SLASPECS=ON -DUSE_SYSTEM_PUGIXML=OFF
cmake --build "$BUILD/rz-ghidra" -j"$JOBS" && cmake --install "$BUILD/rz-ghidra"
