# Known Limitations & Technical Blockers — Dylib Studio Ultimate

In accordance with strict engineering transparency, every limitation and platform blocker is explicitly documented below:

1. **macOS / Xcode / iOS SDK Compilation Blocker (Current Environment):**
   - This build & verification environment runs Linux x86_64 (Ubuntu 24.04).
   - While all 5 native C/C++ engines (Capstone 5.0.9, Keystone 0.9.2, LIEF 1.0.0, Rizin v0.9.1, rz-ghidra v0.9.0 + SLEIGH) and `libdylibstudio_core.a` are compiled, linked, tested, and benchmarked on Linux against genuine ARM64 & ARM64e Mach-O binaries, compiling SwiftUI/UIKit (`ios/DylibStudioUltimate.xcodeproj`), producing `DylibStudioCore.xcframework`, building an `.xcarchive` / `.ipa`, and testing ESign installation on a physical iOS 27.0.1 iPhone **require macOS with Xcode**.
   - Reproducible macOS scripts (`scripts/build_ios_deps.sh`, `scripts/package_ipa_esign.sh`, `cmake/ios.toolchain.cmake`) are included.

2. **Unicorn Engine Excluded on Non-Jailbroken iOS:**
   - Unicorn Engine relies on QEMU TCG dynamic binary translation (W+X JIT memory), which is prohibited on non-jailbroken iOS without `com.apple.security.cs.allow-jit`.
   - Core analysis uses non-JIT Rizin RzIL/ESIL static evaluation and SLEIGH P-code instead.

3. **FairPlay Encrypted Binaries:**
   - `MachOEngine` and `CryptoAnalysisEngine` accurately detect `LC_ENCRYPTION_INFO_64` (`cryptid != 0`) and warn the user.
   - Encrypted executable segments are NOT decrypted; authorized unencrypted builds are required for full instruction disassembly and decompilation.

4. **Expanded String Rewriting for PC-Relative `__TEXT` References:**
   - Equal-length and shorter UTF-8/Arabic strings are safely patched in-place with NUL padding.
   - Longer strings referenced via pointer tables (`__cfstring`, `__data`, `__const`) are safely relocated into a LIEF-allocated `__DSTR` segment with pointer & `CFString` length updates.
   - Longer strings referenced exclusively by PC-relative `ADRP+ADD` instructions inside `__TEXT` are explicitly rejected rather than corrupting adjacent data or unverified instruction pairs.

5. **Code Signature Invalidation:**
   - Any byte modification to a Mach-O binary invalidates its existing Apple `LC_CODE_SIGNATURE`.
   - Structural validation confirms Mach-O header/segment/load-command integrity only and never claims runtime compatibility or automatic re-signing.

6. **Keystone GPL-2.0 Licensing Notice:**
   - `Keystone 0.9.2` is licensed under GPL-2.0-only. For closed-source App Store distribution, replace Keystone with an Apache-2.0 LLVM MC AArch64 assembler component.

7. **Source Recovery Buildability:**
   - Exported C/Objective-C/Swift reconstructed source projects include full per-function provenance manifests (`source_recovery_manifest.json`) and explicitly mark `buildable_verified: false` until manually reviewed and compiled.
