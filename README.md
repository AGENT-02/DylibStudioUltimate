# Dylib Studio Ultimate

**The Ultimate Intelligent Binary Engineering Suite**

A production-architected, offline-first Mach-O & ARM64/ARM64e reverse engineering suite combining genuine native open-source engines (**Rizin v0.9.1**, **Native Ghidra C++ Decompiler & SLEIGH via rz-ghidra v0.9.0**, **LIEF 1.0.0**, **Capstone 5.0.9**, **Keystone 0.9.2**, **OpenSSL 3.x**, **libsodium**, **SQLite3**, **zlib/zstd/lz4/lzma/libarchive**) behind a stable C ABI (`libdylibstudio_core.a`) and a bilingual (Arabic & English) native SwiftUI/UIKit/Objective-C++ iOS application (`DylibStudioUltimate.xcodeproj`).

## Repository Structure

```
DylibStudioUltimate/
├── native/                     # Native C/C++ analysis, decompiler, Mach-O, crypto, diff & workspace library
│   ├── include/dylib_studio_core.h
│   ├── src/
│   │   ├── macho_engine.cpp           # LIEF 1.0.0 + independent Mach-O/FAT/CodeSig cross-validator
│   │   ├── disasm_engine.cpp          # Capstone 5.0.9 ARM64/ARM64e + Keystone 0.9.2 assembler
│   │   ├── hybrid_decompiler.cpp      # Rizin v0.9.1 + native Ghidra C++ decompiler (rz-ghidra) + SLEIGH
│   │   ├── objc_swift_recovery.cpp    # ObjC runtime & Swift 5 metadata + Swift demangler
│   │   ├── string_hex_engine.cpp      # UTF-8/Arabic safe string editor + LIEF expansion + Hex inspector
│   │   ├── crypto_encoding_engine.cpp # OpenSSL + libsodium + entropy + bounded recursive decoder
│   │   ├── diff_crash_source_engine.cpp # Binary diff, smart patch migration, .ips crash & libarchive IPA
│   │   ├── workspace_ai_engine.cpp    # SQLite3 WAL persistence, universal search & bilingual AI dispatcher
│   │   └── cli_main.cpp               # Native command-line engine driver
│   └── CMakeLists.txt
├── ios/                        # Native iOS Xcode project (SwiftUI + UIKit + Objective-C++ bridge)
│   ├── DylibStudioUltimate.xcodeproj/
│   └── DylibStudioUltimate/
│       ├── Bridge/             # DylibStudioBridge.h / .mm / Bridging-Header.h
│       ├── Core/               # AppModels, WorkspaceStore, VisionScreenshotAnalyzer, KeychainAndAuthService
│       ├── Views/              # Workspace, Analyze, DecompilerWorkspace, Editor, AIAssistant, Settings
│       └── Resources/          # Info.plist, Assets.xcassets (1024x1024 AppIcon), en.lproj, ar.lproj
├── third_party/                # Genuine pinned upstream repositories (Capstone, Keystone, LIEF, Rizin, rz-ghidra)
├── tests/                      # ARM64/ARM64e Mach-O fixture builder + automated C++ test suite
├── benchmarks/                 # Quick/Deep/Maximum & standalone Rizin CLI comparative benchmark harness
├── scripts/                    # Reproducible download, Linux build, iOS XCFramework build & ESign IPA scripts
├── cmake/                      # CMake iOS cross-compilation toolchain
└── docs/                       # Architecture, Dependency Matrix, Implementation Status, Benchmarks, Notices
```

## Quick Start

See [docs/ESIGN_AND_BUILD_GUIDE.md](docs/ESIGN_AND_BUILD_GUIDE.md) for Linux host verification, macOS XCFramework cross-compilation, and Xcode/ESign IPA packaging.
