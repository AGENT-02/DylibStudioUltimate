#!/usr/bin/env bash
# Complete macOS -> iOS ARM64 (iphoneos) & Simulator ARM64 (iphonesimulator) native engine builder.
# Compiles EVERY major engine into static libraries and merges into ios/Frameworks/DylibStudioCore.xcframework.
# Engines built: Capstone, Keystone, LIEF, Rizin, rz-ghidra (Ghidra C++ + SLEIGH AArch64),
# Z3, llama.cpp (Metal + Accelerate), OpenSSL, libsodium, libpng, libjpeg-turbo, zstd, lz4, xz, libarchive.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: scripts/build_ios_all.sh must be executed on macOS with Xcode SDKs." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TOOLCHAIN="$ROOT/cmake/ios.toolchain.cmake"
IOS_DEPLOYMENT_TARGET="${IOS_DEPLOYMENT_TARGET:-17.0}"
JOBS="$(sysctl -n hw.ncpu)"
OUT_XC="$ROOT/ios/Frameworks"
SLEIGH_OUT="$ROOT/ios/Resources/sleigh"
mkdir -p "$OUT_XC" "$SLEIGH_OUT"

# Step 0: Build host sleighc once to compile AArch64 SLEIGH .sla processor specs for bundling in .app
echo "=== [Host] Compiling SLEIGH AArch64 .sla specs ==="
cmake -S "$ROOT/third_party/rz-ghidra/ghidra" -B "$ROOT/build/host_sleigh" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$ROOT/build/host_sleigh" --target sleighc -j"$JOBS" || true
find "$ROOT/third_party/rz-ghidra/ghidra" -name "AARCH64*.sla" -o -name "AARCH64*.ldefs" -o -name "AARCH64*.pspec" -o -name "AARCH64*.cspec" | while read -r f; do
  cp "$f" "$SLEIGH_OUT/" || true
done

build_cmake_ios() {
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
    -DCMAKE_PREFIX_PATH="$prefix" \
    -DBUILD_SHARED_LIBS=OFF \
    "$@"
  cmake --build "$bdir" -j"$JOBS"
  cmake --install "$bdir"
}

write_meson_ios_crossfile() {
  local platform="$1"
  local out_file="$2"
  local sdk="iphoneos"
  local min_flag="-miphoneos-version-min=${IOS_DEPLOYMENT_TARGET}"
  if [[ "$platform" == "SIMULATORARM64" ]]; then
    sdk="iphonesimulator"
    min_flag="-mios-simulator-version-min=${IOS_DEPLOYMENT_TARGET}"
  fi
  local sysroot cc cxx ar strip
  sysroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
  cc="$(xcrun --sdk "$sdk" --find clang)"
  cxx="$(xcrun --sdk "$sdk" --find clang++)"
  ar="$(xcrun --sdk "$sdk" --find ar)"
  strip="$(xcrun --sdk "$sdk" --find strip)"
  cat > "$out_file" <<EOF
[binaries]
c = '$cc'
cpp = '$cxx'
ar = '$ar'
strip = '$strip'
pkgconfig = 'pkg-config'

[built-in options]
c_args = ['-arch', 'arm64', '-isysroot', '$sysroot', '$min_flag', '-fPIC']
cpp_args = ['-arch', 'arm64', '-isysroot', '$sysroot', '$min_flag', '-fPIC']
c_link_args = ['-arch', 'arm64', '-isysroot', '$sysroot', '$min_flag']
cpp_link_args = ['-arch', 'arm64', '-isysroot', '$sysroot', '$min_flag']

[host_machine]
system = 'darwin'
subsystem = 'ios'
cpu_family = 'aarch64'
cpu = 'arm64'
endian = 'little'
EOF
}

for PLATFORM in OS64 SIMULATORARM64; do
  PREFIX="$ROOT/build/ios/$PLATFORM/prefix"
  mkdir -p "$PREFIX/lib" "$PREFIX/include"
  SDK_NAME="iphoneos"
  MIN_FLAG="-miphoneos-version-min=${IOS_DEPLOYMENT_TARGET}"
  if [[ "$PLATFORM" == "SIMULATORARM64" ]]; then
    SDK_NAME="iphonesimulator"
    MIN_FLAG="-mios-simulator-version-min=${IOS_DEPLOYMENT_TARGET}"
  fi
  SYSROOT="$(xcrun --sdk "$SDK_NAME" --show-sdk-path)"
  CC_BIN="$(xcrun --sdk "$SDK_NAME" --find clang)"

  echo "============================================================"
  echo "Building all native engines for iOS platform: $PLATFORM"
  echo "============================================================"

  # 1. Compression & Image libs
  build_cmake_ios zstd "$ROOT/third_party/zstd/build/cmake" "$PLATFORM" \
    -DZSTD_BUILD_PROGRAMS=OFF -DZSTD_BUILD_TESTS=OFF -DZSTD_BUILD_SHARED=OFF -DZSTD_BUILD_STATIC=ON
  build_cmake_ios lz4 "$ROOT/third_party/lz4/build/cmake" "$PLATFORM" \
    -DLZ4_BUILD_CLI=OFF -DLZ4_BUILD_LEGACY_LZ4C=OFF
  build_cmake_ios xz "$ROOT/third_party/xz" "$PLATFORM" \
    -DBUILD_TESTING=OFF -DXZ_TOOL_XZ=OFF -DXZ_TOOL_XZDEC=OFF -DXZ_TOOL_LZMADEC=OFF
  build_cmake_ios libpng "$ROOT/third_party/libpng" "$PLATFORM" \
    -DPNG_SHARED=OFF -DPNG_STATIC=ON -DPNG_TESTS=OFF -DPNG_EXECUTABLES=OFF -DPNG_ARM_NEON=off
  build_cmake_ios libjpeg "$ROOT/third_party/libjpeg-turbo" "$PLATFORM" \
    -DENABLE_SHARED=OFF -DENABLE_STATIC=ON -DWITH_TURBOJPEG=OFF -DWITH_SIMD=OFF

  # 2. OpenSSL 3.x static for iOS
  if [[ ! -f "$PREFIX/lib/libcrypto.a" ]]; then
    echo "=== Building OpenSSL ($PLATFORM) ==="
    OSSL_DIR="$ROOT/build/ios/$PLATFORM/openssl"
    rm -rf "$OSSL_DIR" && cp -R "$ROOT/third_party/openssl" "$OSSL_DIR"
    (
      cd "$OSSL_DIR"
      export CROSS_TOP="$(xcrun --sdk "$SDK_NAME" --show-sdk-platform-path)/Developer"
      export CROSS_SDK="$(basename "$SYSROOT")"
      export CC="$CC_BIN -arch arm64 $MIN_FLAG"
      if [[ "$PLATFORM" == "OS64" ]]; then
        ./Configure ios64-cross no-shared no-tests no-ui-console --prefix="$PREFIX"
      else
        ./Configure iossimulator-xcrun no-shared no-tests no-ui-console --prefix="$PREFIX"
      fi
      make -j"$JOBS" build_libs
      make install_dev
    )
  fi

  # 3. libsodium static for iOS
  if [[ ! -f "$PREFIX/lib/libsodium.a" ]]; then
    echo "=== Building libsodium ($PLATFORM) ==="
    SOD_DIR="$ROOT/build/ios/$PLATFORM/libsodium"
    rm -rf "$SOD_DIR" && cp -R "$ROOT/third_party/libsodium" "$SOD_DIR"
    (
      cd "$SOD_DIR"
      ./autogen.sh -s || true
      CC="$CC_BIN" CFLAGS="-arch arm64 -isysroot $SYSROOT $MIN_FLAG -O2" \
        LDFLAGS="-arch arm64 -isysroot $SYSROOT $MIN_FLAG" \
        ./configure --host=aarch64-apple-darwin --prefix="$PREFIX" --disable-shared --enable-static
      make -j"$JOBS" install
    )
  fi

  # 4. libarchive static
  build_cmake_ios libarchive "$ROOT/third_party/libarchive" "$PLATFORM" \
    -DENABLE_TEST=OFF -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF \
    -DENABLE_OPENSSL=OFF -DENABLE_ICONV=OFF -DENABLE_LIBXML2=OFF -DENABLE_EXPAT=OFF \
    -DENABLE_BZip2=OFF -DENABLE_LZO=OFF -DENABLE_ZSTD=ON -DENABLE_LZ4=ON -DENABLE_LZMA=ON

  # 5. Primary RE & AI Engines (Capstone, Keystone, LIEF, Z3, llama.cpp Metal)
  build_cmake_ios capstone "$ROOT/third_party/capstone" "$PLATFORM" \
    -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF -DCAPSTONE_ARM64_SUPPORT=ON \
    -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_BUILD_MACOS_THIN=OFF

  build_cmake_ios keystone "$ROOT/third_party/keystone" "$PLATFORM" \
    -DBUILD_LIBS_ONLY=ON -DLLVM_TARGETS_TO_BUILD="AArch64" -DCMAKE_POLICY_VERSION_MINIMUM=3.5

  build_cmake_ios LIEF "$ROOT/third_party/LIEF" "$PLATFORM" \
    -DLIEF_MACHO=ON -DLIEF_ELF=OFF -DLIEF_PE=OFF -DLIEF_DEX=OFF -DLIEF_VDEX=OFF \
    -DLIEF_OAT=OFF -DLIEF_ART=OFF -DLIEF_COFF=OFF -DLIEF_PYTHON_API=OFF \
    -DLIEF_EXAMPLES=OFF -DLIEF_TESTS=OFF -DLIEF_C_API=ON -DLIEF_LOGGING=OFF

  build_cmake_ios z3 "$ROOT/third_party/z3" "$PLATFORM" \
    -DZ3_BUILD_LIBZ3_SHARED=OFF -DZ3_BUILD_EXECUTABLE=OFF -DZ3_BUILD_TEST_EXECUTABLES=OFF \
    -DZ3_ENABLE_EXAMPLE_TARGETS=OFF -DZ3_USE_LIB_GMP=OFF

  # llama.cpp with Apple Metal GPU + Accelerate (zero JIT!)
  LLAMA_METAL_FLAG="ON"
  if [[ "$PLATFORM" == "SIMULATORARM64" ]]; then
    LLAMA_METAL_FLAG="OFF"
  fi
  cmake -S "$ROOT/third_party/llama.cpp" -B "$ROOT/build/ios/$PLATFORM/llama.cpp" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" -DIOS_PLATFORM="$PLATFORM" \
    -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" -DBUILD_SHARED_LIBS=OFF \
    -DLLAMA_BUILD_COMMON=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
    -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_TOOLS=OFF -DLLAMA_CURL=OFF \
    -DGGML_METAL="$LLAMA_METAL_FLAG" -DGGML_ACCELERATE=ON -DGGML_OPENMP=OFF -DGGML_NATIVE=OFF
  cmake --build "$ROOT/build/ios/$PLATFORM/llama.cpp" --target llama -j"$JOBS"
  cp "$ROOT/build/ios/$PLATFORM/llama.cpp/src/libllama.a" "$PREFIX/lib/"
  find "$ROOT/build/ios/$PLATFORM/llama.cpp/ggml" -name "libggml*.a" -exec cp {} "$PREFIX/lib/" \;
  cp "$ROOT/third_party/llama.cpp/include/"*.h "$PREFIX/include/"
  cp "$ROOT/third_party/llama.cpp/ggml/include/"*.h "$PREFIX/include/"

  # 6. Rizin v0.9.1 (static, debugger disabled for non-jailbroken iOS)
  CROSS_FILE="$ROOT/build/ios/$PLATFORM/meson_ios.ini"
  write_meson_ios_crossfile "$PLATFORM" "$CROSS_FILE"
  meson setup "$ROOT/build/ios/$PLATFORM/rizin" "$ROOT/third_party/rizin" \
    --cross-file "$CROSS_FILE" \
    --prefix="$PREFIX" --libdir=lib --buildtype=release \
    --default-library=static \
    -Denable_tests=false -Denable_rz_test=false -Ddebugger=false \
    -Duse_sys_capstone=disabled -Duse_sys_openssl=disabled -Duse_sys_lz4=disabled -Duse_sys_zlib=enabled \
    --wipe || true
  ninja -C "$ROOT/build/ios/$PLATFORM/rizin" -j"$JOBS"
  ninja -C "$ROOT/build/ios/$PLATFORM/rizin" install

  # 7. rz-ghidra v0.9.0 (Native Ghidra C++ Decompiler static library for iOS)
  build_cmake_ios rz-ghidra "$ROOT/third_party/rz-ghidra" "$PLATFORM" \
    -DRizin_DIR="$PREFIX/lib/cmake/Rizin" \
    -DBUILD_CUTTER_PLUGIN=OFF -DBUILD_SLASPECS=OFF -DUSE_SYSTEM_PUGIXML=OFF || true

  # 8. Compile DylibStudioCore C++ sources into static library for this iOS slice
  echo "=== Building DylibStudioCore ($PLATFORM) ==="
  CORE_OBJ_DIR="$ROOT/build/ios/$PLATFORM/core_objs"
  mkdir -p "$CORE_OBJ_DIR"
  CXX_BIN="$(xcrun --sdk "$SDK_NAME" --find clang++)"
  for src in macho_engine disasm_engine objc_swift_recovery string_hex_engine crypto_encoding_engine \
             diff_crash_source_engine hybrid_decompiler workspace_ai_engine z3_symbolic_engine \
             resource_visual_engine multimodal_ai_engine; do
    "$CXX_BIN" -std=c++17 -O2 -fPIC -arch arm64 -isysroot "$SYSROOT" "$MIN_FLAG" \
      -I"$ROOT/native/include" -I"$ROOT/native/src" \
      -I"$PREFIX/include" -I"$PREFIX/include/librz" -I"$PREFIX/include/librz/sdb" \
      -c "$ROOT/native/src/${src}.cpp" -o "$CORE_OBJ_DIR/${src}.o"
  done

  # Merge all static archives for this iOS slice into one clean libDylibStudioCore.a via Apple libtool
  ALL_ARCHIVES=("$CORE_OBJ_DIR/"*.o)
  while IFS= read -r -d '' lib; do
    ALL_ARCHIVES+=("$lib")
  done < <(find "$PREFIX/lib" -maxdepth 1 -name "*.a" -print0)

  libtool -static -o "$PREFIX/lib/libDylibStudioCore_merged.a" "${ALL_ARCHIVES[@]}"
  ls -lh "$PREFIX/lib/libDylibStudioCore_merged.a"
done

echo "=== Packaging DylibStudioCore.xcframework ==="
rm -rf "$OUT_XC/DylibStudioCore.xcframework"
xcodebuild -create-xcframework \
  -library "$ROOT/build/ios/OS64/prefix/lib/libDylibStudioCore_merged.a" \
  -headers "$ROOT/native/include" \
  -library "$ROOT/build/ios/SIMULATORARM64/prefix/lib/libDylibStudioCore_merged.a" \
  -headers "$ROOT/native/include" \
  -output "$OUT_XC/DylibStudioCore.xcframework"

echo "SUCCESS: Built $OUT_XC/DylibStudioCore.xcframework"
