# Comparative Benchmark Report — Dylib Studio Ultimate

**Measured Date:** 2026-12-17  
**Host:** Linux x86_64 (4 vCPU, 15 GB RAM) — analyzing genuine compiled ARM64 & ARM64e iOS Mach-O `.dylib` fixtures  
**Native Engines:** Rizin `v0.9.1` + `rz-ghidra v0.9.0` (Native Ghidra C++ Decompiler + SLEIGH AArch64) + LIEF `1.0.0` + Capstone `5.0.9` + Keystone `0.9.2`  
**Peak RSS Memory (entire multi-fixture run):** **67.95 MB**  
**Raw Data:** `docs/benchmark_results.json`

| Fixture | Size | Mach-O Parse | Quick Mode | Deep Mode (Full Pipeline) | Max Mode | Standalone Rizin CLI (`aaa`) | Discovered Fns | Native Ghidra Decompiled | Avg Decompile / Fn | Ground-Truth Symbol Recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fixture_arm64_O0.dylib` | 66.9 KB | 3.58 ms | 87.26 ms | 137.45 ms | 141.46 ms | 137.79 ms | 33 | 33 / 33 (0 fail) | 29.05 ms | 100% |
| `fixture_arm64_O1.dylib` | 50.4 KB | 1.06 ms | 48.26 ms | 90.80 ms | 92.97 ms | 126.08 ms | 26 | 26 / 26 (0 fail) | 21.41 ms | 100% |
| `fixture_arm64_O2.dylib` | 50.4 KB | 0.85 ms | 64.28 ms | 119.42 ms | 111.05 ms | 123.72 ms | 23 | 23 / 23 (0 fail) | 24.33 ms | 100% |
| `fixture_arm64_O3.dylib` | 50.4 KB | 1.02 ms | 63.28 ms | 111.03 ms | 113.17 ms | 137.67 ms | 21 | 21 / 21 (0 fail) | 25.34 ms | 100% |
| `fixture_arm64_Os.dylib` | 50.4 KB | 0.94 ms | 60.60 ms | 127.73 ms | 103.69 ms | 119.87 ms | 23 | 23 / 23 (0 fail) | 23.20 ms | 100% |
| `fixture_arm64_stripped.dylib` | 50.4 KB | 0.99 ms | 62.05 ms | 105.92 ms | 106.80 ms | 118.56 ms | 24 | 24 / 24 (0 fail) | 23.13 ms | N/A (stripped) |
| `fixture_arm64e_O2.dylib` | 50.4 KB | 0.88 ms | 63.51 ms | 108.01 ms | 109.92 ms | 126.58 ms | 24 | 24 / 24 (0 fail) | 24.60 ms | 100% |
| `fixture_objc_swift_arm64.dylib` | 66.4 KB | 1.02 ms | 28.53 ms | 67.59 ms | 69.89 ms | 110.86 ms | 36 | 36 / 36 (0 fail) | 17.34 ms | N/A (ObjC/Swift meta) |

## Observations & Honest Scope Notes
- Across all 8 controlled fixtures (210 total discovered functions), the embedded native Ghidra C++ decompiler (`rz-ghidra v0.9.0`) achieved **210 / 210 successful decompilations** (17.3–29.1 ms/function) with **67.95 MB peak RSS**, staying comfortably within non-jailbroken iPhone memory budgets.
- Because `DylibStudioCore` embeds `librizin` in-process (eliminating process-spawn overhead) while also executing LIEF Mach-O, ObjC, Swift, String, and Crypto passes, total Deep-mode latency was comparable to or faster than spawning standalone `rizin` CLI on these fixtures.
- **No unsubstantiated claims:** Desktop IDA Pro, Hopper, Binary Ninja, and Java Ghidra GUI are not installed in this Linux environment, so no superiority claims over those tools are made. Scaling benchmarks on 100 MB–1 GB production iOS frameworks on physical iPhone hardware remain pending macOS/Xcode compilation and device testing.
