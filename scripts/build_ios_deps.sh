#!/usr/bin/env bash
# Reproducible iOS ARM64 & iOS Simulator XCFramework dependency build script.
# MUST be executed on macOS with Xcode 16+ / Command Line Tools, cmake, ninja, meson, bison, flex.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: iOS XCFramework cross-compilation requires macOS with Xcode SDKs (iphoneos / iphonesimulator)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TOOLCHAIN="$ROOT/cmake/ios.toolchain.cmake"
IOS_DEPLOYMENT_TARGET="${IOS_DEPLOYMENT_TARGET:-17.0}"
OUT_XC="$ROOT/ios/Frameworks"
mkdir -p "$OUT_XC"

build_cmake_dep_for_platform() {
  local name="$1"
  local src="$2"
  local platform="$3"
  shift 3
  local bdir="$ROOT/build/ios/$platform/$name"
  local prefix="$ROOT/build/ios/$platform/prefix"
  cmake -S "$src" -B "$bdir" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DIOS_PLATFORM="$platform" \
    -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DBUILD_SHARED_LIBS=OFF \
    "$@"
  cmake --build "$bdir" -j"$(sysctl -n hw.ncpu)"
  cmake --install "$bdir"
}

for PLATFORM in OS64 SIMULATORARM64; do
  echo "=== Building Capstone ($PLATFORM) ==="
  build_cmake_dep_for_platform capstone "$ROOT/third_party/capstone" "$PLATFORM" \
    -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF \
    -DCAPSTONE_ARM64_SUPPORT=ON \
    -DCAPSTONE_X86_SUPPORT=OFF \
    -DCAPSTONE_BUILD_TESTS=OFF \
    -DCAPSTONE_BUILD_CSTOOL=OFF \
    -DCAPSTONE_BUILD_MACOS_THIN=OFF

  echo "=== Building Keystone ($PLATFORM) ==="
  build_cmake_dep_for_platform keystone "$ROOT/third_party/keystone" "$PLATFORM" \
    -DBUILD_LIBS_ONLY=ON \
    -DLLVM_TARGETS_TO_BUILD="AArch64" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5

  echo "=== Building LIEF ($PLATFORM) ==="
  build_cmake_dep_for_platform LIEF "$ROOT/third_party/LIEF" "$PLATFORM" \
    -DLIEF_MACHO=ON -DLIEF_ELF=OFF -DLIEF_PE=OFF -DLIEF_DEX=OFF \
    -DLIEF_VDEX=OFF -DLIEF_OAT=OFF -DLIEF_ART=OFF -DLIEF_COFF=OFF \
    -DLIEF_PYTHON_API=OFF -DLIEF_EXAMPLES=OFF -DLIEF_TESTS=OFF \
    -DLIEF_C_API=ON -DLIEF_LOGGING=OFF

  echo "=== Building DylibStudioCore ($PLATFORM) ==="
  build_cmake_dep_for_platform DylibStudioCore "$ROOT/native" "$PLATFORM" \
    -DDYLIB_STUDIO_DEPS_PREFIX="$ROOT/build/ios/$platform/prefix" \
    -DDYLIB_STUDIO_IOS=ON
done

echo "=== Creating DylibStudioCore.xcframework ==="
rm -rf "$OUT_XC/DylibStudioCore.xcframework"
xcodebuild -create-xcframework \
  -library "$ROOT/build/ios/OS64/prefix/lib/libdylibstudio_core_merged.a" \
  -headers "$ROOT/native/include" \
  -library "$ROOT/build/ios/SIMULATORARM64/prefix/lib/libdylibstudio_core_merged.a" \
  -headers "$ROOT/native/include" \
  -output "$OUT_XC/DylibStudioCore.xcframework"

echo "SUCCESS: $OUT_XC/DylibStudioCore.xcframework created."
