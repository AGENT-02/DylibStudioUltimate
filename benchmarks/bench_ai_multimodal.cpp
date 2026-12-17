#include "dylib_studio_core.h"
#include "../native/src/ds_json.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <sys/resource.h>

namespace fs = std::filesystem;

static double rss_mb() {
    struct rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    return static_cast<double>(ru.ru_maxrss) / 1024.0;
}

static ds::JsonValue parse_free(char* s) {
    ds::JsonValue j;
    if (s) { ds::JsonValue::parse(s, j); ds_free_string(s); }
    return j;
}

int main() {
    std::string fix = "/home/antigravity/DylibStudioUltimate/tests/fixtures/generated";
    std::string dylib = fix + "/fixture_arm64_O2.dylib";
    std::string bundle = fix + "/DemoApp.app";
    std::string repl = fix + "/replacement_menu.png";
    std::string model = "/home/antigravity/DylibStudioUltimate/tests/models/SmolLM2-135M-Instruct-Q4_K_M.gguf";
    std::string tmp = "/tmp/ds_ai_bench";
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    ds::JsonValue rep = ds::JsonValue::object();
    rep.set("rss_before_mb", rss_mb());

    // 1. Perceptual image hash + visual similarity replacement latency
    auto t0 = std::chrono::steady_clock::now();
    auto r_img = parse_free(ds_resource_replace_image_json(bundle.c_str(), repl.c_str(), (tmp + "/app_out").c_str(), "menu", 1));
    auto t1 = std::chrono::steady_clock::now();
    rep.set("image_match_and_replace_ms", std::chrono::duration<double, std::milli>(t1 - t0).count());

    // 2. Color edit + dual Mach-O validation latency
    t0 = std::chrono::steady_clock::now();
    auto r_col = parse_free(ds_resource_edit_color_json(dylib.c_str(), (tmp + "/col.dylib").c_str(), "", "purple"));
    t1 = std::chrono::steady_clock::now();
    rep.set("color_patch_and_validate_ms", std::chrono::duration<double, std::milli>(t1 - t0).count());

    // 3. Batch Arabic UI translation latency
    std::string tr_req = std::string(R"({"prompt":"Translate all interface labels into Arabic","binary_path":")") +
                         dylib + R"(","output_dir":")" + tmp + R"(","confirmed":true})";
    t0 = std::chrono::steady_clock::now();
    auto r_tr = parse_free(ds_ai_agent_execute_json(nullptr, nullptr, tr_req.c_str()));
    t1 = std::chrono::steady_clock::now();
    rep.set("tier1_batch_arabic_translate_ms", std::chrono::duration<double, std::milli>(t1 - t0).count());

    // 4. Z3 symbolic analysis latency on ARM64 Mach-O function
    char* err = nullptr;
    ds_session_t* s = ds_session_open(dylib.c_str(), "/home/antigravity/DylibStudioUltimate/build/deps_prefix/lib/rizin/plugins/rz_ghidra_sleigh", &err);
    if (err) ds_free_string(err);
    if (s) {
        auto fns = parse_free(ds_session_list_functions_json(s));
        uint64_t va = 0;
        if (const auto* arr = fns.get("functions")) {
            for (const auto& f : arr->aval) {
                if (f.get_string("name").find("ds_dispatch_mode") != std::string::npos) {
                    va = static_cast<uint64_t>(f.get_int("offset"));
                    break;
                }
            }
        }
        if (va) {
            auto z3r = parse_free(ds_z3_analyze_function_json(s, va));
            rep.set("z3_symbolic_solve_ms", z3r.get("elapsed_ms") ? z3r.get("elapsed_ms")->dval : 0.0);
            rep.set("z3_branches_proved", z3r.get_int("feasible_branches", 0));
        }
        ds_session_close(s);
    }
    rep.set("rss_after_tier1_and_z3_mb", rss_mb());

    // 5. Local llama.cpp Quantized GGUF Model Load -> Generate -> Unload benchmark
    if (fs::exists(model)) {
        auto ll = parse_free(ds_llm_load_model_json(model.c_str(), 1024, 4, 0));
        rep.set("llm_model_desc", ll.get_string("model_desc"));
        rep.set("llm_model_size_bytes", ll.get_int("model_size_bytes", 0));
        rep.set("llm_load_ms", ll.get("load_latency_ms") ? ll.get("load_latency_ms")->dval : 0.0);

        auto gen = parse_free(ds_llm_generate_json(
            "You are a concise binary engineering assistant.",
            "Summarize this ARM64 function in one sentence: int ds_dispatch_mode(int mode, int x, int y) { switch(mode){ case 0: return x+y; case 1: return x-y; default: return -99; } }",
            48, 0.0f
        ));
        rep.set("llm_prompt_tokens", gen.get_int("prompt_tokens", 0));
        rep.set("llm_generated_tokens", gen.get_int("generated_tokens", 0));
        rep.set("llm_prompt_eval_ms", gen.get("prompt_eval_ms") ? gen.get("prompt_eval_ms")->dval : 0.0);
        rep.set("llm_generation_ms", gen.get("generation_ms") ? gen.get("generation_ms")->dval : 0.0);
        rep.set("llm_tokens_per_sec", gen.get("tokens_per_sec") ? gen.get("tokens_per_sec")->dval : 0.0);
        rep.set("llm_sample_output", gen.get_string("text"));
        rep.set("rss_peak_with_llm_mb", rss_mb());

        auto unl = parse_free(ds_llm_unload_model_json());
        rep.set("llm_unloaded", unl.get_bool("unloaded"));
    }

    std::string out_path = "/home/antigravity/DylibStudioUltimate/docs/ai_benchmark_results.json";
    std::ofstream ofs(out_path);
    ofs << rep.dump() << "\n";
    std::cout << rep.dump() << "\n";
    return 0;
}
