#ifndef DYLIB_STUDIO_CORE_H
#define DYLIB_STUDIO_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Analysis depth levels matching specification section 27
typedef enum ds_analysis_depth {
    DS_DEPTH_QUICK = 0,
    DS_DEPTH_DEEP = 1,
    DS_DEPTH_MAXIMUM = 2
} ds_analysis_depth_t;

// Progress callback (return non-zero to request cancellation)
typedef int (*ds_progress_cb)(double progress_0_to_1, const char* stage_en, const char* stage_ar, void* user_data);

// Opaque handle to an open project workspace backed by SQLite3
typedef struct ds_project ds_project_t;

// Opaque handle to a loaded binary analysis session (Rizin + rz-ghidra + LIEF + Capstone)
typedef struct ds_session ds_session_t;

// Memory management: every char* returned by ds_* functions MUST be freed via ds_free_string
void ds_free_string(char* str);

// 1. Engine metadata & runtime capabilities (verified compiled engines)
char* ds_engine_version(void);
char* ds_engine_capabilities_json(void);

// 2. Session lifecycle (memory-mapped/lazy, thread-safe per session, untrusted binary safe)
ds_session_t* ds_session_open(const char* binary_path, const char* sleigh_home_dir, char** out_error);
void ds_session_close(ds_session_t* session);

// One-Click "Analyze Everything" progressive pipeline
char* ds_session_analyze_all_json(
    ds_session_t* session,
    ds_analysis_depth_t depth,
    ds_progress_cb progress_cb,
    void* user_data
);

// 3. Comprehensive Mach-O & FAT structural intelligence
char* ds_macho_analyze_json(const char* binary_path);
char* ds_macho_va_to_offset_json(const char* binary_path, uint64_t virtual_address, int slice_index);
char* ds_macho_offset_to_va_json(const char* binary_path, uint64_t file_offset, int slice_index);

// 4. Disassembly (Capstone ARM64/ARM64e) & Assembly (Keystone ARM64)
char* ds_disassemble_range_json(const char* binary_path, uint64_t file_offset, size_t byte_length, uint64_t base_va, int is_arm64e);
char* ds_assemble_arm64_json(const char* asm_text, uint64_t base_va);

// 5. Hybrid Decompiler (Rizin + Native Ghidra C++ Decompiler via rz-ghidra + SLEIGH + Semantic Layer)
char* ds_session_list_functions_json(ds_session_t* session);
char* ds_session_decompile_function_json(ds_session_t* session, uint64_t function_va);
char* ds_session_get_cfg_json(ds_session_t* session, uint64_t function_va);
char* ds_session_get_callgraph_json(ds_session_t* session);
char* ds_session_get_xrefs_json(ds_session_t* session, uint64_t address);

// 6. Objective-C Runtime Metadata Recovery
char* ds_objc_recover_json(const char* binary_path);

// 7. Swift Metadata Recovery & Demangling
char* ds_swift_recover_json(const char* binary_path);
char* ds_swift_demangle(const char* mangled_name);

// 8. Intelligent String Extraction & Safe Binary String Editing
char* ds_strings_extract_json(const char* binary_path, size_t min_length);
char* ds_string_patch_json(
    const char* input_binary_path,
    const char* output_binary_path,
    uint64_t file_offset,
    const char* original_utf8,
    const char* replacement_utf8,
    int allow_section_expansion
);

// 9. Binary Rewriting (LIEF) & Independent Structural Validation
char* ds_binary_patch_bytes_json(
    const char* input_binary_path,
    const char* output_binary_path,
    uint64_t file_offset,
    const uint8_t* replacement_bytes,
    size_t replacement_len,
    const char* description
);
char* ds_binary_patch_rpath_json(
    const char* input_binary_path,
    const char* output_binary_path,
    const char* old_rpath,
    const char* new_rpath
);
char* ds_binary_patch_dylib_json(
    const char* input_binary_path,
    const char* output_binary_path,
    const char* old_dylib_name,
    const char* new_dylib_name
);
char* ds_binary_validate_json(const char* binary_path);

// 10. Crypto Intelligence, Encoding, Compression & Authorized Static Deobfuscation
char* ds_crypto_analyze_json(const char* binary_path, size_t window_size);
char* ds_crypto_transform_json(const char* request_json);
char* ds_encoding_decode_chain_json(const char* input_data, size_t input_len, int max_depth);
char* ds_deobfuscate_function_json(ds_session_t* session, uint64_t function_va);

// 11. Advanced Hex Editor & Data Inspector
char* ds_hex_read_json(const char* binary_path, uint64_t offset, size_t length);
char* ds_hex_inspect_types_json(const char* binary_path, uint64_t offset, int big_endian);
char* ds_hex_search_pattern_json(const char* binary_path, const char* hex_pattern_with_wildcards, size_t max_results);

// 12. Binary Comparison & Smart Patch Migration
char* ds_compare_binaries_json(const char* binary_a_path, const char* binary_b_path);
char* ds_migrate_patches_json(const char* old_binary_path, const char* new_binary_path, const char* patches_json);

// 13. Crash Intelligence (.ips & .crash)
char* ds_crash_analyze_json(const char* crash_report_text, const char* optional_binary_path, ds_session_t* optional_session);

// 14. Full Source Recovery & Multi-Format Export
char* ds_recover_source_project_json(
    ds_session_t* session,
    const char* output_dir,
    const char* export_format /* "xcode" | "theos" | "cmake" | "raw" | "markdown" | "html" | "zip" */
);

// 15. Safe IPA / Framework / ZIP / Resource Workspace
char* ds_archive_inspect_json(const char* archive_path);
char* ds_archive_extract_safe_json(const char* archive_path, const char* dest_dir, uint64_t max_total_bytes);
char* ds_archive_repack_zip_json(const char* source_dir, const char* output_zip_path);

// 16. Persistent Project Workspace (SQLite3)
ds_project_t* ds_project_open(const char* project_db_path, char** out_error);
void ds_project_close(ds_project_t* project);
char* ds_project_import_binary_json(ds_project_t* project, const char* source_binary_path, const char* display_name);
char* ds_project_record_patch_json(ds_project_t* project, const char* patch_tx_json);
char* ds_project_list_patches_json(ds_project_t* project);
char* ds_project_create_snapshot_json(ds_project_t* project, const char* snapshot_name);
char* ds_project_list_snapshots_json(ds_project_t* project);
char* ds_project_save_analysis_cache_json(ds_project_t* project, const char* cache_key, const char* json_payload);
char* ds_project_load_analysis_cache_json(ds_project_t* project, const char* cache_key);
char* ds_project_universal_search_json(ds_project_t* project, ds_session_t* session, const char* query, const char* filter_type);

// 17. Autonomous AI Engineering Tool Dispatcher (legacy single-string entrypoint)
char* ds_ai_execute_request_json(ds_session_t* session, ds_project_t* project, const char* natural_language_prompt, const char* language_hint);

// 18. Z3 SMT Symbolic Execution, Opaque Predicate Proving & Type/Range Recovery
char* ds_z3_analyze_function_json(ds_session_t* session, uint64_t function_va);

// 19. Perceptual Image Hashing, Resource Discovery, Visual Image/Color/Plist Editing & Batch Processing
char* ds_image_fingerprint_json(const char* image_path);
char* ds_resource_discover_json(const char* target_path);
char* ds_resource_replace_image_json(
    const char* target_binary_or_dir,
    const char* replacement_image_path,
    const char* output_path,
    const char* hint_query,
    int auto_select
);
char* ds_resource_edit_color_json(
    const char* input_path,
    const char* output_path,
    const char* old_color_or_hint,
    const char* new_color_spec
);
char* ds_resource_edit_plist_json(
    const char* file_path,
    const char* output_path,
    const char* key,
    const char* new_value
);
char* ds_batch_process_json(
    const char* input_path,
    const char* output_path,
    const char* operations_json
);

// 20. Bilingual Semantic Search (EN/AR concept expansion + weighted scoring)
char* ds_semantic_search_json(ds_project_t* project, ds_session_t* session, const char* query);

// 21. Ultra-Lightweight Offline Local Multimodal AI Runtime (llama.cpp + Deterministic Tool Executor)
char* ds_llm_load_model_json(const char* gguf_model_path, int n_ctx, int n_threads, int n_gpu_layers);
char* ds_llm_unload_model_json(void);
char* ds_llm_status_json(void);
char* ds_llm_generate_json(const char* system_prompt, const char* user_prompt, int max_tokens, float temperature);
char* ds_ai_agent_execute_json(ds_session_t* session, ds_project_t* project, const char* request_json);

#ifdef __cplusplus
}
#endif

#endif /* DYLIB_STUDIO_CORE_H */
