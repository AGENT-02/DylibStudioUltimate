#!/usr/bin/env bash
# Complete macOS -> iOS ARM64 (iphoneos) & iOS Simulator native engine builder.
# Auto-detects host macOS architecture for the Simulator slice (SIMULATORARM64 on Apple Silicon,
# SIMULATOR64 on Intel macOS) while ALWAYS building OS64 (ARM64) for real iPhone IPA archives.
# Compiles EVERY major engine into static libraries, isolates Capstone 5 + Keystone symbols via
# Apple `ld -r -exported_symbol` so Rizin's bundled Capstone 6 never collides, statically embeds
# rz-ghidra (Native Ghidra C++ Decompiler + SLEIGH), and merges into DylibStudioCore.xcframework.
set -euo pipefail
export CMAKE_POLICY_VERSION_MINIMUM=3.5  # inherited by nested CMake (e.g. Keystone LLVM NATIVE sub-configure)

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
mkdir -p "$OUT_XC"

SIM_PLATFORM="SIMULATORARM64"
if [[ "$(uname -m)" == "x86_64" ]]; then
  SIM_PLATFORM="SIMULATOR64"
fi
echo "Host macOS arch: $(uname -m) -> Building OS64 (iPhone ARM64) + $SIM_PLATFORM (iOS Simulator)"

NINJA_BIN="$(command -v ninja)"

build_cmake_ios() {
  local name="$1"
  local src="$2"
  local platform="$3"
  shift 3
  local bdir="$ROOT/build/ios/$platform/$name"
  local prefix="$ROOT/build/ios/$platform/prefix"
  if [[ -f "$bdir/.ds_built_ok" ]]; then
    echo "[cache-hit] $name ($platform)"
    return 0
  fi
  rm -rf "$bdir"
  cmake -S "$src" -B "$bdir" -G Ninja \
    -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DIOS_PLATFORM="$platform" \
    -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DCMAKE_PREFIX_PATH="$prefix" \
    -DCMAKE_IGNORE_PREFIX_PATH="/usr/local;/opt/homebrew" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DBUILD_SHARED_LIBS=OFF \
    "$@"
  cmake --build "$bdir" -j"$JOBS"
  cmake --install "$bdir"
  touch "$bdir/.ds_built_ok"
}

write_meson_ios_crossfile() {
  local platform="$1"
  local out_file="$2"
  local prefix="$3"
  local sdk="iphoneos"
  local arch="arm64"
  local cpu_family="aarch64"
  local min_flag="-miphoneos-version-min=${IOS_DEPLOYMENT_TARGET}"
  if [[ "$platform" == "SIMULATORARM64" ]]; then
    sdk="iphonesimulator"
    arch="arm64"
    cpu_family="aarch64"
    min_flag="-mios-simulator-version-min=${IOS_DEPLOYMENT_TARGET}"
  elif [[ "$platform" == "SIMULATOR64" ]]; then
    sdk="iphonesimulator"
    arch="x86_64"
    cpu_family="x86_64"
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

[properties]
pkg_config_libdir = '$prefix/lib/pkgconfig'

[built-in options]
c_args = ['-arch', '$arch', '-isysroot', '$sysroot', '$min_flag', '-fPIC']
cpp_args = ['-arch', '$arch', '-isysroot', '$sysroot', '$min_flag', '-fPIC']
c_link_args = ['-arch', '$arch', '-isysroot', '$sysroot', '$min_flag']
cpp_link_args = ['-arch', '$arch', '-isysroot', '$sysroot', '$min_flag']

[host_machine]
system = 'darwin'
subsystem = 'ios'
cpu_family = '$cpu_family'
cpu = '$arch'
endian = 'little'
EOF
}

for PLATFORM in OS64 "$SIM_PLATFORM"; do
  PREFIX="$ROOT/build/ios/$PLATFORM/prefix"
  ISOLATED_PREFIX="$ROOT/build/ios/$PLATFORM/isolated_prefix"
  mkdir -p "$PREFIX/lib" "$PREFIX/include" "$ISOLATED_PREFIX/lib" "$ISOLATED_PREFIX/include"

  SDK_NAME="iphoneos"
  ARCH_NAME="arm64"
  HOST_TRIPLET="aarch64-apple-darwin"
  MIN_FLAG="-miphoneos-version-min=${IOS_DEPLOYMENT_TARGET}"
  LD_PLAT="ios"
  if [[ "$PLATFORM" == "SIMULATORARM64" ]]; then
    SDK_NAME="iphonesimulator"
    ARCH_NAME="arm64"
    HOST_TRIPLET="aarch64-apple-darwin"
    MIN_FLAG="-mios-simulator-version-min=${IOS_DEPLOYMENT_TARGET}"
    LD_PLAT="ios-simulator"
  elif [[ "$PLATFORM" == "SIMULATOR64" ]]; then
    SDK_NAME="iphonesimulator"
    ARCH_NAME="x86_64"
    HOST_TRIPLET="x86_64-apple-darwin"
    MIN_FLAG="-mios-simulator-version-min=${IOS_DEPLOYMENT_TARGET}"
    LD_PLAT="ios-simulator"
  fi
  SYSROOT="$(xcrun --sdk "$SDK_NAME" --show-sdk-path)"
  CC_BIN="$(xcrun --sdk "$SDK_NAME" --find clang)"
  CXX_BIN="$(xcrun --sdk "$SDK_NAME" --find clang++)"
  LD_BIN="$(xcrun --sdk "$SDK_NAME" --find ld)"

  echo "============================================================"
  echo "Building ALL native engines for iOS platform: $PLATFORM ($ARCH_NAME)"
  echo "============================================================"

  # 1. Compression & Image libraries
  build_cmake_ios zstd "$ROOT/third_party/zstd/build/cmake" "$PLATFORM" \
    -DZSTD_BUILD_PROGRAMS=OFF -DZSTD_BUILD_TESTS=OFF -DZSTD_BUILD_SHARED=OFF -DZSTD_BUILD_STATIC=ON
  build_cmake_ios lz4 "$ROOT/third_party/lz4/build/cmake" "$PLATFORM" \
    -DLZ4_BUILD_CLI=OFF -DLZ4_BUILD_LEGACY_LZ4C=OFF
  XZ_ARM64_CRC_FLAG="-DALLOW_ARM64_CRC32=ON"
  if [[ "$PLATFORM" == "SIMULATOR64" ]]; then
    # XZ's feature probe can detect the host's ARM CRC support instead of the x86_64 target.
    XZ_ARM64_CRC_FLAG="-DALLOW_ARM64_CRC32=OFF"
  fi
  build_cmake_ios xz "$ROOT/third_party/xz" "$PLATFORM" \
    -DBUILD_TESTING=OFF -DXZ_TOOL_XZ=OFF -DXZ_TOOL_XZDEC=OFF -DXZ_TOOL_LZMADEC=OFF \
    "$XZ_ARM64_CRC_FLAG"
  build_cmake_ios libpng "$ROOT/third_party/libpng" "$PLATFORM" \
    -DPNG_SHARED=OFF -DPNG_STATIC=ON -DPNG_TESTS=OFF -DPNG_EXECUTABLES=OFF -DPNG_ARM_NEON=off
  build_cmake_ios libjpeg "$ROOT/third_party/libjpeg-turbo" "$PLATFORM" \
    -DENABLE_SHARED=OFF -DENABLE_STATIC=ON -DWITH_TURBOJPEG=OFF -DWITH_SIMD=OFF

  # 2. OpenSSL 3.x static for iOS
  if [[ ! -f "$PREFIX/lib/libcrypto.a" ]]; then
    echo "=== Building OpenSSL 3.3.2 ($PLATFORM) ==="
    OSSL_DIR="$ROOT/build/ios/$PLATFORM/openssl"
    rm -rf "$OSSL_DIR" && cp -R "$ROOT/third_party/openssl" "$OSSL_DIR"
    (
      cd "$OSSL_DIR"
      export CROSS_TOP="$(xcrun --sdk "$SDK_NAME" --show-sdk-platform-path)/Developer"
      export CROSS_SDK="$(basename "$SYSROOT")"
      if [[ "$PLATFORM" == "OS64" ]]; then
        ./Configure ios64-cross no-shared no-tests no-ui-console --prefix="$PREFIX"
      else
        ./Configure iossimulator-xcrun no-shared no-tests no-ui-console --prefix="$PREFIX" \
          CC="$CC_BIN -arch $ARCH_NAME -isysroot $SYSROOT $MIN_FLAG"
      fi
      make -j"$JOBS" build_libs
      make install_dev
    )
  fi

  # 3. libsodium static for iOS
  if [[ ! -f "$PREFIX/lib/libsodium.a" ]]; then
    echo "=== Building libsodium 1.0.20 ($PLATFORM) ==="
    SOD_DIR="$ROOT/build/ios/$PLATFORM/libsodium"
    rm -rf "$SOD_DIR" && cp -R "$ROOT/third_party/libsodium" "$SOD_DIR"
    (
      cd "$SOD_DIR"
      ./autogen.sh -s || true
      CC="$CC_BIN" CFLAGS="-arch $ARCH_NAME -isysroot $SYSROOT $MIN_FLAG -O2" \
        LDFLAGS="-arch $ARCH_NAME -isysroot $SYSROOT $MIN_FLAG" \
        ./configure --host="$HOST_TRIPLET" --prefix="$PREFIX" --disable-shared --enable-static
      make -j"$JOBS" install
    )
  fi

  # 4. libarchive static (libraries only, no CLI executables, no POSIX ACL/xattr probes)
  build_cmake_ios libarchive "$ROOT/third_party/libarchive" "$PLATFORM" \
    -DENABLE_TEST=OFF -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF \
    -DENABLE_ACL=OFF -DENABLE_XATTR=OFF -DENABLE_LIBB2=OFF -DENABLE_MBEDTLS=OFF -DENABLE_NETTLE=OFF -DENABLE_CNG=OFF \
    -DENABLE_OPENSSL=OFF -DENABLE_ICONV=OFF -DENABLE_LIBXML2=OFF -DENABLE_EXPAT=OFF \
    -DENABLE_BZip2=OFF -DENABLE_LZO=OFF -DENABLE_ZSTD=ON -DENABLE_LZ4=ON -DENABLE_LZMA=ON -DENABLE_ZLIB=ON

  # 5. Isolated Capstone 5.0.9 + Keystone 0.9.2
  if [[ ! -f "$ISOLATED_PREFIX/lib/libcapstone.a" ]]; then
    rm -rf "$ROOT/build/ios/$PLATFORM/capstone"
    cmake -S "$ROOT/third_party/capstone" -B "$ROOT/build/ios/$PLATFORM/capstone" -G Ninja \
      -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" -DCMAKE_IGNORE_PREFIX_PATH="/usr/local;/opt/homebrew" \
      -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" -DIOS_PLATFORM="$PLATFORM" -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$ISOLATED_PREFIX" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DBUILD_SHARED_LIBS=OFF \
      -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF -DCAPSTONE_ARM64_SUPPORT=ON \
      -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_BUILD_MACOS_THIN=ON
    cmake --build "$ROOT/build/ios/$PLATFORM/capstone" -j"$JOBS"
    cmake --install "$ROOT/build/ios/$PLATFORM/capstone"
  fi

  if [[ ! -f "$ISOLATED_PREFIX/lib/libkeystone.a" ]]; then
    rm -rf "$ROOT/build/ios/$PLATFORM/keystone"
    # CMake 4.x removed OLD behavior for CMP0051; upstream LLVM uses NEW.
    sed -i.bak 's/cmake_policy(SET CMP0051 OLD)/cmake_policy(SET CMP0051 NEW)/' \
      "$ROOT/third_party/keystone/CMakeLists.txt" "$ROOT/third_party/keystone/llvm/CMakeLists.txt"
    cmake -S "$ROOT/third_party/keystone" -B "$ROOT/build/ios/$PLATFORM/keystone" -G Ninja \
      -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" -DCMAKE_IGNORE_PREFIX_PATH="/usr/local;/opt/homebrew" \
      -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" -DIOS_PLATFORM="$PLATFORM" -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$ISOLATED_PREFIX" -DBUILD_SHARED_LIBS=OFF \
      -DBUILD_LIBS_ONLY=ON -DLLVM_TARGETS_TO_BUILD="AArch64" -DCMAKE_POLICY_VERSION_MINIMUM=3.5
    cmake --build "$ROOT/build/ios/$PLATFORM/keystone" -j"$JOBS"
    cmake --install "$ROOT/build/ios/$PLATFORM/keystone"
  fi

  # 6. LIEF 1.0.0 (Mach-O only) & Z3 4.13.4
  build_cmake_ios LIEF "$ROOT/third_party/LIEF" "$PLATFORM" \
    -DLIEF_MACHO=ON -DLIEF_ELF=OFF -DLIEF_PE=OFF -DLIEF_DEX=OFF -DLIEF_VDEX=OFF \
    -DLIEF_OAT=OFF -DLIEF_ART=OFF -DLIEF_COFF=OFF -DLIEF_PYTHON_API=OFF \
    -DLIEF_EXAMPLES=OFF -DLIEF_TESTS=OFF -DLIEF_C_API=ON -DLIEF_LOGGING=OFF

  build_cmake_ios z3 "$ROOT/third_party/z3" "$PLATFORM" \
    -DZ3_BUILD_LIBZ3_SHARED=OFF -DZ3_BUILD_EXECUTABLE=OFF -DZ3_BUILD_TEST_EXECUTABLES=OFF \
    -DZ3_ENABLE_EXAMPLE_TARGETS=OFF -DZ3_USE_LIB_GMP=OFF

  # 7. llama.cpp (Metal GPU + Accelerate on OS64; Accelerate CPU on Simulator)
  if [[ ! -f "$PREFIX/lib/libllama.a" ]]; then
    LLAMA_METAL_FLAG="ON"
    LLAMA_BLAS_FLAG="ON"
    if [[ "$PLATFORM" != "OS64" ]]; then LLAMA_METAL_FLAG="OFF"; fi
    if [[ "$PLATFORM" == "SIMULATOR64" ]]; then LLAMA_BLAS_FLAG="OFF"; fi
    rm -rf "$ROOT/build/ios/$PLATFORM/llama.cpp"
    # ggml-cpu uses Accelerate directly; ggml-blas's probe fails for the Intel simulator target.
    cmake -S "$ROOT/third_party/llama.cpp" -B "$ROOT/build/ios/$PLATFORM/llama.cpp" -G Ninja \
      -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" -DCMAKE_IGNORE_PREFIX_PATH="/usr/local;/opt/homebrew" \
      -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" -DIOS_PLATFORM="$PLATFORM" \
      -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DBUILD_SHARED_LIBS=OFF \
      -DLLAMA_BUILD_COMMON=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
      -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_TOOLS=OFF -DLLAMA_CURL=OFF \
      -DGGML_METAL="$LLAMA_METAL_FLAG" -DGGML_METAL_EMBED_LIBRARY="$LLAMA_METAL_FLAG" \
      -DGGML_ACCELERATE=ON -DGGML_BLAS="$LLAMA_BLAS_FLAG" -DGGML_OPENMP=OFF -DGGML_NATIVE=OFF
    cmake --build "$ROOT/build/ios/$PLATFORM/llama.cpp" --target llama -j"$JOBS"
    cp "$ROOT/build/ios/$PLATFORM/llama.cpp/src/libllama.a" "$PREFIX/lib/"
    find "$ROOT/build/ios/$PLATFORM/llama.cpp/ggml" -name "libggml*.a" -exec cp {} "$PREFIX/lib/" \;
    cp "$ROOT/third_party/llama.cpp/include/"*.h "$PREFIX/include/"
    cp "$ROOT/third_party/llama.cpp/ggml/include/"*.h "$PREFIX/include/"
  fi

  # 8. Rizin v0.9.1 (static, debugger disabled for non-jailbroken iOS)
  if [[ ! -f "$PREFIX/lib/librz_core.a" ]]; then
    CROSS_FILE="$ROOT/build/ios/$PLATFORM/meson_ios.ini"
    write_meson_ios_crossfile "$PLATFORM" "$CROSS_FILE" "$PREFIX"
    rm -rf "$ROOT/build/ios/$PLATFORM/rizin"
    meson setup "$ROOT/build/ios/$PLATFORM/rizin" "$ROOT/third_party/rizin" \
      --cross-file "$CROSS_FILE" \
      --prefix="$PREFIX" --libdir=lib --buildtype=release \
      --default-library=static \
      -Denable_tests=false -Denable_rz_test=false -Ddebugger=false \
      -Duse_sys_capstone=disabled -Duse_sys_openssl=auto -Duse_sys_lz4=auto -Duse_sys_libzstd=auto -Duse_sys_lzma=auto -Duse_sys_zlib=auto \
      -Dsubprojects_check=false
    ninja -C "$ROOT/build/ios/$PLATFORM/rizin" -j"$JOBS"
    ninja -C "$ROOT/build/ios/$PLATFORM/rizin" install
  fi

  # 9. rz-ghidra v0.9.0 (Native Ghidra C++ Decompiler + SLEIGH + pugixml built STATICALLY with -DCORELIB)
  if [[ ! -f "$PREFIX/lib/libghidra_libdecomp.a" ]]; then
    echo "=== Building rz-ghidra static Native Ghidra C++ Decompiler ($PLATFORM) ==="
    rm -rf "$ROOT/build/ios/$PLATFORM/rz-ghidra"
    # Rizin's static-only Meson build installs .pc files, not CMake packages.
    # Supply rz-ghidra's expected Core target from this architecture's static prefix.
    RIZIN_BRIDGE_DIR="$ROOT/build/ios/$PLATFORM/rizin-static-cmake"
    test -f "$PREFIX/lib/librz_core.a"
    test -f "$PREFIX/lib/pkgconfig/rz_core.pc"
    test -d "$PREFIX/include/librz"
    mkdir -p "$RIZIN_BRIDGE_DIR"
    cat > "$RIZIN_BRIDGE_DIR/RizinConfig.cmake" <<'RIZIN_CMAKE'
if(NOT TARGET Rizin::Core)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(RZ_STATIC REQUIRED NO_CMAKE_PATH NO_CMAKE_ENVIRONMENT_PATH rz_core)
  pkg_get_variable(_rz_prefix rz_core prefix)
  pkg_get_variable(Rizin_PLUGINDIR rz_core plugindir)
  if(NOT "${_rz_prefix}" STREQUAL "$ENV{RIZIN_TARGET_PREFIX}")
    message(FATAL_ERROR "Rizin pkg-config metadata does not refer to the current iOS slice")
  endif()
  add_library(Rizin::Core STATIC IMPORTED)
  set_target_properties(Rizin::Core PROPERTIES
    IMPORTED_LOCATION "${_rz_prefix}/lib/librz_core.a"
    INTERFACE_INCLUDE_DIRECTORIES "${RZ_STATIC_STATIC_INCLUDE_DIRS}"
    INTERFACE_COMPILE_OPTIONS "${RZ_STATIC_STATIC_CFLAGS_OTHER}"
    INTERFACE_LINK_DIRECTORIES "${RZ_STATIC_STATIC_LIBRARY_DIRS}"
    INTERFACE_LINK_OPTIONS "${RZ_STATIC_STATIC_LDFLAGS_OTHER}")
  set(_rz_deps ${RZ_STATIC_STATIC_LIBRARIES})
  list(REMOVE_ITEM _rz_deps rz_core)
  set_property(TARGET Rizin::Core PROPERTY INTERFACE_LINK_LIBRARIES "${_rz_deps}")
endif()
set(Rizin_Core_FOUND TRUE)
RIZIN_CMAKE
    env RIZIN_TARGET_PREFIX="$PREFIX" PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$PREFIX/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR= \
      cmake -S "$ROOT/third_party/rz-ghidra" -B "$ROOT/build/ios/$PLATFORM/rz-ghidra" -G Ninja \
      -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" -DCMAKE_IGNORE_PREFIX_PATH="/usr/local;/opt/homebrew" \
      -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" -DIOS_PLATFORM="$PLATFORM" -DIOS_DEPLOYMENT_TARGET="$IOS_DEPLOYMENT_TARGET" \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_PREFIX_PATH="$PREFIX" \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
      -DRizin_DIR="$RIZIN_BRIDGE_DIR" -DBUILD_SHARED_LIBS=OFF \
      -DBUILD_CUTTER_PLUGIN=OFF -DBUILD_SLASPECS=OFF -DBUILD_SLEIGH_PLUGIN=OFF -DUSE_SYSTEM_PUGIXML=OFF \
      -DCMAKE_CXX_FLAGS="-DCORELIB"
    cmake --build "$ROOT/build/ios/$PLATFORM/rz-ghidra" --target ghidra_libdecomp pugixml -j"$JOBS"
    for ghlib in libghidra_base.a libghidra_decompiler.a libghidra_sleigh.a libghidra_libdecomp.a libpugixml.a; do
      find "$ROOT/build/ios/$PLATFORM/rz-ghidra" -name "$ghlib" -exec cp {} "$PREFIX/lib/" \;
    done
  fi

  # Compile rz-ghidra core plugin C++ sources statically with -DCORELIB
  RZG_OBJ_DIR="$ROOT/build/ios/$PLATFORM/rz_ghidra_objs"
  mkdir -p "$RZG_OBJ_DIR"
  for f in core_ghidra RizinArchitecture RizinLoadImage RizinScope RizinTypeFactory \
           RizinCommentDatabase CodeXMLParse ArchMap RizinPrintC RzCoreMutex PcodeFixupPreprocessor; do
    "$CXX_BIN" -std=c++20 -O2 -fPIC -DCORELIB -arch "$ARCH_NAME" -isysroot "$SYSROOT" "$MIN_FLAG" \
      -I"$ROOT/third_party/rz-ghidra/src" \
      -I"$ROOT/third_party/rz-ghidra/ghidra/ghidra/Ghidra/Features/Decompiler/src/decompile/cpp" \
      -I"$ROOT/third_party/rz-ghidra/third-party/pugixml/src" \
      -I"$ROOT/build/ios/$PLATFORM/rz-ghidra/ghidra" \
      -I"$PREFIX/include" -I"$PREFIX/include/librz" -I"$PREFIX/include/librz/sdb" \
      -c "$ROOT/third_party/rz-ghidra/src/${f}.cpp" -o "$RZG_OBJ_DIR/${f}.o"
  done

  # 10. Compile DylibStudioCore C++ sources & isolate Capstone 5 + Keystone via Apple `ld -r`
  echo "=== Building & Linking DylibStudioCore ($PLATFORM) ==="
  CORE_OBJ_DIR="$ROOT/build/ios/$PLATFORM/core_objs"
  mkdir -p "$CORE_OBJ_DIR"

  "$CXX_BIN" -std=c++17 -O2 -fPIC -fvisibility=hidden -arch "$ARCH_NAME" -isysroot "$SYSROOT" "$MIN_FLAG" \
    -I"$ROOT/native/include" -I"$ROOT/native/src" \
    -I"$ISOLATED_PREFIX/include" -I"$PREFIX/include" \
    -c "$ROOT/native/src/disasm_engine.cpp" -o "$CORE_OBJ_DIR/disasm_engine_raw.o"

  "$LD_BIN" -r -arch "$ARCH_NAME" \
    -platform_version "$LD_PLAT" "$IOS_DEPLOYMENT_TARGET" "$IOS_DEPLOYMENT_TARGET" \
    -exported_symbol _ds_disassemble_range_json \
    -exported_symbol _ds_assemble_arm64_json \
    "$CORE_OBJ_DIR/disasm_engine_raw.o" \
    "$ISOLATED_PREFIX/lib/libcapstone.a" \
    "$ISOLATED_PREFIX/lib/libkeystone.a" \
    -o "$CORE_OBJ_DIR/disasm_isolated.o"
  rm -f "$CORE_OBJ_DIR/disasm_engine_raw.o"

  for src in macho_engine objc_swift_recovery string_hex_engine crypto_encoding_engine \
             diff_crash_source_engine hybrid_decompiler workspace_ai_engine z3_symbolic_engine \
             resource_visual_engine multimodal_ai_engine; do
    "$CXX_BIN" -std=c++17 -O2 -fPIC -DDS_STATIC_RZ_GHIDRA -arch "$ARCH_NAME" -isysroot "$SYSROOT" "$MIN_FLAG" \
      -I"$ROOT/native/include" -I"$ROOT/native/src" \
      -I"$PREFIX/include" -I"$PREFIX/include/librz" -I"$PREFIX/include/librz/sdb" \
      -c "$ROOT/native/src/${src}.cpp" -o "$CORE_OBJ_DIR/${src}.o"
  done

  ALL_ITEMS=("$CORE_OBJ_DIR/"*.o "$RZG_OBJ_DIR/"*.o)
  while IFS= read -r -d '' lib; do
    ALL_ITEMS+=("$lib")
  done < <(find "$PREFIX/lib" -maxdepth 1 -name "*.a" ! -name "libDylibStudioCore_merged.a" -print0)

  rm -f "$PREFIX/lib/libDylibStudioCore_merged.a"
  libtool -static -o "$PREFIX/lib/libDylibStudioCore_merged.a" "${ALL_ITEMS[@]}"
  ls -lh "$PREFIX/lib/libDylibStudioCore_merged.a"
done

echo "=== Packaging DylibStudioCore.xcframework ==="
rm -rf "$OUT_XC/DylibStudioCore.xcframework"
xcodebuild -create-xcframework \
  -library "$ROOT/build/ios/OS64/prefix/lib/libDylibStudioCore_merged.a" \
  -headers "$ROOT/native/include" \
  -library "$ROOT/build/ios/$SIM_PLATFORM/prefix/lib/libDylibStudioCore_merged.a" \
  -headers "$ROOT/native/include" \
  -output "$OUT_XC/DylibStudioCore.xcframework"

echo "SUCCESS: Built $OUT_XC/DylibStudioCore.xcframework"
