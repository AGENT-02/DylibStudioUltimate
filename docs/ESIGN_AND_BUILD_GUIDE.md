# Build, Xcode Archive & ESign Distribution Guide

## 1. Platform Build Matrix

| Target | Required Host | Status in Current Environment |
| :--- | :--- | :--- |
| **Native C/C++ Core Engine + CLI + Tests + Benchmarks** (`libdylibstudio_core.a`, `dylibstudio_cli`, `dylibstudio_tests`, `dylibstudio_bench`) | Linux x86_64 or macOS | **Compiled, Linked & Verified on Linux x86_64** |
| **Controlled ARM64 & ARM64e Mach-O Test Fixtures** | Linux x86_64 (`clang` + `ld64.lld-18`) or macOS | **Compiled & Verified on Linux x86_64** |
| **iOS ARM64 / Simulator XCFramework (`DylibStudioCore.xcframework`)** | macOS 15+ with Xcode 16+ / iOS SDK | **Blocked on Linux (requires macOS `iphoneos` SDK); scripts & CMake toolchain provided** |
| **iOS `.xcarchive` & Unsigned `.ipa` for ESign** | macOS 15+ with Xcode 16+ | **Blocked on Linux (requires macOS `xcodebuild`); Xcode project & packaging script provided** |
| **ESign Runtime Installation Testing on iOS 27.0.1 iPhone** | Physical non-jailbroken iPhone + signing certificate | **Not yet performed (requires macOS build + physical iPhone)** |

---

## 2. Reproducible Linux Host Build & Verification

```bash
# 1. Download pinned upstream dependencies
./scripts/download_deps.sh

# 2. Build native third-party engines (Capstone, Keystone, LIEF, Rizin, rz-ghidra)
./scripts/build_linux_deps.sh

# 3. Compile DylibStudioCore, CLI, Automated Tests & Benchmark Harness
cmake -S native -B build/native -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/native -j$(nproc)

# 4. Build ARM64 & ARM64e Mach-O test fixtures
python3 tests/fixtures/build_fixtures.py

# 5. Run full automated test suite
LD_LIBRARY_PATH=$PWD/build/deps_prefix/lib ./build/native/dylibstudio_tests \
  tests/fixtures/generated \
  build/deps_prefix/share/rizin/plugins/rz_ghidra_sleigh

# 6. Run comparative benchmarks (Quick / Deep / Maximum + standalone Rizin baseline)
LD_LIBRARY_PATH=$PWD/build/deps_prefix/lib ./build/native/dylibstudio_bench \
  tests/fixtures/generated \
  build/deps_prefix/bin/rizin \
  docs/benchmark_results.json
```

---

## 3. macOS Xcode Build & ESign `.ipa` Generation

Run on macOS with Xcode Command Line Tools, `cmake`, `ninja`, `meson`, `bison`, and `flex`:

```bash
# 1. Cross-compile native engines + DylibStudioCore into ios/Frameworks/DylibStudioCore.xcframework
./scripts/build_ios_deps.sh

# 2. Open ios/DylibStudioUltimate.xcodeproj in Xcode, link ios/Frameworks/DylibStudioCore.xcframework,
#    and embed the compiled AArch64 SLEIGH specs folder (sleigh/) in Copy Bundle Resources.

# 3. Produce unsigned ARM64 Release archive and ESign-ready IPA:
./scripts/package_ipa_esign.sh
# Output: dist/DylibStudioUltimate-unsigned.ipa
```

## 4. Authorized Signing & Installation via ESign

1. Transfer `dist/DylibStudioUltimate-unsigned.ipa` to your iPhone via **AirDrop** or the native **Files** app.
2. Import the `.ipa` into **ESign** using the iOS Share Sheet.
3. Sign with your own authorized Apple Developer or enterprise signing certificate and matching provisioning profile.
4. No jailbreak, no MDM, no supervision, no root certificate, no private entitlements, and no JIT entitlements are required.
5. **Important Disclosure:** ESign compatibility is architected to standard non-jailbroken iOS constraints, but actual installation and runtime verification on an iOS 27.0.1 device has NOT yet been executed because macOS/Xcode and a physical iPhone are unavailable in this Linux build environment.

## 5. Troubleshooting

- **Missing SLEIGH specs at runtime:** Ensure the `sleigh/` resource folder containing `AARCH64.sla` and `AARCH64.ldefs` is included in the `.app` bundle; `WorkspaceStore.swift` passes `Bundle.main.resourceURL?.appendingPathComponent("sleigh")` directly to `ds_session_open`.
- **Code signature invalidation after patching a dylib:** Modifying any byte in a Mach-O binary invalidates its existing Apple `LC_CODE_SIGNATURE`. Export the modified unsigned binary via the iOS Share Sheet and re-sign with your authorized identity before deployment.
- **Large binary memory pressure on iPhone:** Switch Analysis Depth to **Quick** in Settings for >250 MB binaries; `WorkspaceStore` also automatically lowers depth on `UIApplication.didReceiveMemoryWarningNotification`.
