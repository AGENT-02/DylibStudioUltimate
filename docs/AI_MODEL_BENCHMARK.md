# Local Offline Multimodal AI, Z3 & Fast-Path Benchmark Report

**Measured Date:** 2026-12-17  
**Raw Measured Data:** `docs/ai_benchmark_results.json`  
**Runtime:** Compiled `llama.cpp` (GGML 1.3.0, zero JIT, `mmap` lazy paging) + Z3 SMT Solver 4.8.12 + libpng/libjpeg perceptual hashing (`dHash`/`aHash`/RGB histogram) + LIEF 1.0.0.

## 1. Measured Native Engine & Local AI Performance

| Operation | Execution Tier | Measured Latency | Throughput / Result | Peak RSS |
| :--- | :--- | ---: | :--- | ---: |
| **Color Change (`#1E293B` → `#8B5CF6`) + Dual Mach-O Validation** | Tier-1 Native Fast-Path | **1.26 ms** | 0 MB LLM RAM | 17.3 MB |
| **Batch Arabic UI Translation + Mach-O Validation** | Tier-1 Native Fast-Path | **7.00 ms** | 0 MB LLM RAM | 17.3 MB |
| **Perceptual Image Match + Resize (256×128 → 128×64) + PNG Encode** | Tier-1 Native Vision/Hash | **7.08 ms** | Exact format & size preserved | 17.3 MB |
| **Z3 SMT Symbolic Lifting & Path Proving (ARM64 `ds_dispatch_mode`)** | Native Z3 SMT Solver | **271.32 ms** | 3 feasible branch witnesses proved | 101.7 MB |
| **Quantized GGUF Lazy Load (`SmolLM2-135M-Instruct-Q4_K_M`, 103.7 MB)** | Tier-2 `llama.cpp` (CPU, 4T) | **137.49 ms** | `mmap` enabled, zero JIT | 229.7 MB |
| **Quantized GGUF Inference (84 prompt tok → 14 gen tok)** | Tier-2 `llama.cpp` (CPU, 4T) | **158.24 ms gen** (236 ms eval) | **88.47 tok/s** | 229.7 MB |
| **Lazy Model Unload (`ds_llm_unload_model_json`)** | Tier-2 Memory Lifecycle | < 5 ms | Context & weights freed | Released |

## 2. Quantized Candidate Model Selection for iPhone Hardware

| Candidate Model (GGUF Q4_K_M) | Disk Size | Est. iOS Peak RAM | Arabic + English Quality | Vision Support | Recommendation |
| :--- | ---: | ---: | :--- | :--- | :--- |
| **SmolLM2-135M-Instruct Q4_K_M** *(Measured above)* | 104 MB | ~230 MB | Basic English, limited Arabic | Via Apple Vision OCR + FeaturePrint | **Verified CI / Ultra-Low-RAM Baseline** (all iPhones incl. 4 GB RAM) |
| **Qwen2.5-0.5B-Instruct Q4_K_M** | ~398 MB | ~650 MB | Good Arabic + English + Code | Via Apple Vision OCR + FeaturePrint | **Recommended Default for 4–6 GB iPhones** |
| **Qwen2.5-1.5B-Instruct Q4_K_M** | ~1.05 GB | ~1.4 GB | Strong Arabic + English + C/ObjC/Swift | Via Apple Vision OCR + FeaturePrint | **Recommended High-Intelligence Option (6–8 GB iPhones, Metal GPU)** |
| **Qwen2.5-VL-3B-Instruct Q4_K_M / FastVLM-0.5B** | ~1.9 GB / ~450 MB | ~2.3 GB / ~700 MB | Strong Native Multimodal + Arabic | Native VLM + Apple Vision | **Optional Pro Tier (iPhone 15 Pro / 16 Pro / 8 GB RAM, lazy-loaded)** |

> **Design Decision:** Simple edits (image replacement, color change, button/title rename, batch Arabic localization, patch migration) execute in **1.2–7.1 ms** on **Tier-1 Deterministic Native Tools** with **0 MB LLM RAM**. The quantized `llama.cpp` model is lazy-loaded only for complex open-ended comprehension/reconstruction and automatically unloaded on memory warnings, critical thermal state, or 120 seconds of inactivity.
