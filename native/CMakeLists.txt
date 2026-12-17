cmake_minimum_required(VERSION 3.22)
project(DylibStudioCore LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(DYLIB_STUDIO_DEPS_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/../build/deps_prefix" CACHE PATH "Prefix of compiled native dependencies")
option(DYLIB_STUDIO_IOS "Build for iOS target" OFF)

find_package(PkgConfig REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(SQLite3 REQUIRED)

set(ENV{PKG_CONFIG_PATH} "${DYLIB_STUDIO_DEPS_PREFIX}/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")

pkg_check_modules(RIZIN_CORE REQUIRED IMPORTED_TARGET rz_core)
pkg_check_modules(LIBSODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(LIBZSTD REQUIRED IMPORTED_TARGET libzstd)
pkg_check_modules(LIBLZ4 REQUIRED IMPORTED_TARGET liblz4)
pkg_check_modules(LIBLZMA REQUIRED IMPORTED_TARGET liblzma)
pkg_check_modules(LIBARCHIVE REQUIRED IMPORTED_TARGET libarchive)

# Isolate Capstone 5.0.9 + Keystone 0.9.2 into a symbol-hidden module so their cs_* symbols
# never interpose Rizin v0.9.1's internal Capstone 6 ABI inside librz_arch.so.
add_library(dylibstudio_disasm SHARED
    src/disasm_engine.cpp
)
target_compile_options(dylibstudio_disasm PRIVATE -fvisibility=hidden)
target_include_directories(dylibstudio_disasm
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${DYLIB_STUDIO_DEPS_PREFIX}/include"
)
target_link_libraries(dylibstudio_disasm
    PRIVATE
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libcapstone.a"
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libkeystone.a"
        OpenSSL::Crypto
)
target_link_options(dylibstudio_disasm PRIVATE -Wl,-Bsymbolic -Wl,--exclude-libs,ALL)

find_package(PNG REQUIRED)
find_package(JPEG REQUIRED)

add_library(dylibstudio_core STATIC
    src/macho_engine.cpp
    src/objc_swift_recovery.cpp
    src/string_hex_engine.cpp
    src/crypto_encoding_engine.cpp
    src/diff_crash_source_engine.cpp
    src/hybrid_decompiler.cpp
    src/workspace_ai_engine.cpp
    src/z3_symbolic_engine.cpp
    src/resource_visual_engine.cpp
    src/multimodal_ai_engine.cpp
)

target_include_directories(dylibstudio_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${DYLIB_STUDIO_DEPS_PREFIX}/include"
        "${DYLIB_STUDIO_DEPS_PREFIX}/include/librz"
        "${DYLIB_STUDIO_DEPS_PREFIX}/include/librz/sdb"
)

target_link_libraries(dylibstudio_core
    PUBLIC
        dylibstudio_disasm
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libLIEF.a"
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libllama.a"
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libggml.a"
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libggml-cpu.a"
        "${DYLIB_STUDIO_DEPS_PREFIX}/lib/libggml-base.a"
        PkgConfig::RIZIN_CORE
        z3
        PNG::PNG
        JPEG::JPEG
        OpenSSL::SSL
        OpenSSL::Crypto
        ZLIB::ZLIB
        SQLite::SQLite3
        PkgConfig::LIBSODIUM
        PkgConfig::LIBZSTD
        PkgConfig::LIBLZ4
        PkgConfig::LIBLZMA
        PkgConfig::LIBARCHIVE
        pthread
        dl
        m
)

# Command-line engine driver for testing, automation, and benchmarking
add_executable(dylibstudio_cli src/cli_main.cpp)
target_link_libraries(dylibstudio_cli PRIVATE dylibstudio_core)
set_target_properties(dylibstudio_cli PROPERTIES
    BUILD_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib;${CMAKE_CURRENT_BINARY_DIR}"
    INSTALL_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib"
)

# Comprehensive C++ automated test suite
add_executable(dylibstudio_tests ../tests/test_core_suite.cpp)
target_link_libraries(dylibstudio_tests PRIVATE dylibstudio_core)
set_target_properties(dylibstudio_tests PROPERTIES
    BUILD_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib;${CMAKE_CURRENT_BINARY_DIR}"
    INSTALL_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib"
)

# Comparative benchmark harness (Quick / Deep / Maximum + standalone Rizin comparison)
add_executable(dylibstudio_bench ../benchmarks/bench_suite.cpp)
target_link_libraries(dylibstudio_bench PRIVATE dylibstudio_core)
set_target_properties(dylibstudio_bench PROPERTIES
    BUILD_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib;${CMAKE_CURRENT_BINARY_DIR}"
    INSTALL_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib"
)

# Multimodal AI, Z3, and Fast-Path Editing benchmark harness
add_executable(dylibstudio_ai_bench ../benchmarks/bench_ai_multimodal.cpp)
target_link_libraries(dylibstudio_ai_bench PRIVATE dylibstudio_core)
set_target_properties(dylibstudio_ai_bench PROPERTIES
    BUILD_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib;${CMAKE_CURRENT_BINARY_DIR}"
    INSTALL_RPATH "${DYLIB_STUDIO_DEPS_PREFIX}/lib"
)
