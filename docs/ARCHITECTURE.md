# Technical Architecture — Dylib Studio Ultimate

## 1. Layered Modular Design

```
┌─────────────────────────────────────────────────────────────────────────┐
│                SwiftUI & UIKit Native iOS Interface                     │
│  Beginner Mode (Default)  │  Developer Mode  │  Expert Mode             │
│  • WorkspaceView  • AnalyzeView  • DecompilerWorkspaceView              │
│  • EditorView (Visual / Strings / Vision OCR Screenshot / Hex / ARM64)  │
│  • AIAssistantView (EN/AR)  • SettingsView (RTL/LTR, Face ID, Offline)  │
└──────────────────────────────┬──────────────────────────────────────────┘
                               │ Swift Concurrency (@MainActor / Task.detached)
                               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│            Objective-C++ Bridge (DylibStudioBridge.h / .mm)             │
│  • Thread-safe session & SQLite workspace lifecycle                     │
│  • Progress/Cancellation callback trampoline (DSProgressBlock)          │
│  • RAII C-string ownership (ds_free_string)                             │
└──────────────────────────────┬──────────────────────────────────────────┘
                               │ Stable C ABI (native/include/dylib_studio_core.h)
                               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│             Native C/C++ Core Library (libdylibstudio_core.a)           │
├──────────────────────────┬───────────────────────────┬──────────────────┤
│ MachOEngine & Rewriter   │ Hybrid Decompiler Engine  │ Metadata & Edit  │
│ • LIEF 1.0.0             │ • Rizin v0.9.1 (librizin) │ • ObjC Runtime   │
│ • Independent Mach-O     │ • rz-ghidra v0.9.0        │   (incl. rel.    │
│   Cross-Validator        │   (Native Ghidra C++ +    │   method lists)  │
│ • FAT/Universal/ARM64e   │    SLEIGH P-code)         │ • Swift 5 Meta + │
│ • CodeSig & Entitlements │ • Multi-mode Views (C,    │   Demangler      │
│ • Patch Tx & Rollback    │   ObjC, Swift, ASM, IL,   │ • String Safety  │
│                          │   Beginner EN/AR)         │   & LIEF Expand  │
├──────────────────────────┼───────────────────────────┼──────────────────┤
│ Disasm / Asm Engine      │ Crypto / Encoding / Deobf │ Diff/Crash/Proj  │
│ • Capstone 5.0.9 (ARM64) │ • OpenSSL 3.x + libsodium │ • Binary Diff    │
│ • Keystone 0.9.2 (ARM64) │ • zlib/zstd/lz4/xz/archive│ • Patch Migrate  │
│ • PAC & Operand Detail   │ • Entropy & Crypto Consts │ • .ips/.crash    │
│ • Round-Trip Validation  │ • Bounded Recursive Chain │ • Source Export  │
│                          │ • Static Deobfuscation    │ • SQLite3 WAL DB │
└──────────────────────────┴───────────────────────────┴──────────────────┘
```

## 2. Non-Negotiable Engineering Guarantees

1. **Zero Fabrication / Real Native Decompilation:** All function decompilation flows directly through `Rizin v0.9.1` (`rz_core`) + `rz-ghidra v0.9.0` (the real upstream Ghidra C++ decompiler + compiled AArch64 SLEIGH `.sla` instruction semantics). AI explanations never replace native decompilation.
2. **Dual Independent Structural Validation:** Every binary modification (in-place UTF-8/Arabic string replacement, LIEF `__DSTR` expanded segment retargeting, RPATH edits, dylib dependency edits, raw byte patching) preserves the original imported binary untouched, computes before/after SHA-256 hashes, writes atomically via temp-file + `rename()`, and re-parses the output with BOTH LIEF 1.0.0 AND our independent Mach-O 64-bit/FAT header/load-command validator.
3. **Zero JIT / Non-Jailbroken Sandbox Design:** No Unicorn/QEMU TCG JIT, no private entitlements, no dynamic code execution of untrusted imported binaries, no debugger entitlements (`-Ddebugger=false`).
4. **Offline-First & Prompt-Injection Isolation:** All core engines operate 100% locally with zero network dependency. The offline bilingual AI tool dispatcher (`ds_ai_execute_request_json`) routes English and conversational Arabic requests to real C API tools, attaches verifiable addresses/offsets as evidence, and strictly isolates binary string content as untrusted data.
5. **Bilingual RTL/LTR Correctness:** Full English (`en.lproj`) and Arabic (`ar.lproj`) localization with dynamic `.environment(\.layoutDirection, ...)` while explicitly enforcing `.leftToRight` on assembly, hex dumps, C/ObjC/Swift pseudocode, SLEIGH P-code, and virtual addresses.
