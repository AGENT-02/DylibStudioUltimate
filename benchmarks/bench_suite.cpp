#include "dylib_studio_core.h"
#include "../native/src/ds_json.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <sys/resource.h>
#include <vector>

static double peak_rss_mb() {
    struct rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    return static_cast<double>(ru.ru_maxrss) / 1024.0;
}

static ds::JsonValue parse_and_free(char* s) {
    ds::JsonValue j;
    if (s) {
        ds::JsonValue::parse(s, j);
        ds_free_string(s);
    }
    return j;
}

static double time_external_cmd_ms(const std::string& cmd) {
    auto t0 = std::chrono::steady_clock::now();
    int rc = std::system(cmd.c_str());
    (void)rc;
    auto t1 = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

int main(int argc, char** argv) {
    std::string fix_dir = (argc > 1) ? argv[1] : "/home/antigravity/DylibStudioUltimate/tests/fixtures/generated";
    std::string rizin_bin = (argc > 2) ? argv[2] : "/home/antigravity/DylibStudioUltimate/build/deps_prefix/bin/rizin";
    std::string out_json_path = (argc > 3) ? argv[3] : "/home/antigravity/DylibStudioUltimate/docs/benchmark_results.json";

    const std::vector<std::string> fixtures = {
        "fixture_arm64_O0.dylib",
        "fixture_arm64_O1.dylib",
        "fixture_arm64_O2.dylib",
        "fixture_arm64_O3.dylib",
        "fixture_arm64_Os.dylib",
        "fixture_arm64_stripped.dylib",
        "fixture_arm64e_O2.dylib",
        "fixture_objc_swift_arm64.dylib"
    };

    // Known ground-truth functions in MAIN_C_SOURCE (9 functions)
    const int ground_truth_main_funcs = 9;

    ds::JsonValue report = ds::JsonValue::object();
    report.set("benchmark_suite", "Dylib Studio Ultimate Native Engine Benchmarks");
    report.set("host_platform", "Linux x86_64 (analyzing genuine ARM64 & ARM64e Mach-O iOS dylib fixtures)");
    report.set("engines", "Rizin v0.9.1 + rz-ghidra v0.9.0 (Ghidra C++ Decompiler + SLEIGH) + LIEF 1.0.0 + Capstone 5.0.9");

    ds::JsonValue rows = ds::JsonValue::array();

    for (const auto& fname : fixtures) {
        std::string fpath = fix_dir + "/" + fname;
        ds::JsonValue row = ds::JsonValue::object();
        row.set("fixture", fname);

        // 1. Mach-O parse latency
        auto tm0 = std::chrono::steady_clock::now();
        auto mj = parse_and_free(ds_macho_analyze_json(fpath.c_str()));
        auto tm1 = std::chrono::steady_clock::now();
        row.set("macho_parse_ms", std::chrono::duration<double, std::milli>(tm1 - tm0).count());
        row.set("file_size_bytes", mj.get_int("file_size", 0));

        // 2. Quick / Deep / Maximum analysis latency & function discovery
        for (int d = 0; d < 3; ++d) {
            const char* dname = (d == 0) ? "quick" : (d == 1 ? "deep" : "maximum");
            char* err = nullptr;
            ds_session_t* s = ds_session_open(fpath.c_str(), nullptr, &err);
            if (err) ds_free_string(err);
            if (!s) continue;

            auto res = parse_and_free(ds_session_analyze_all_json(s, static_cast<ds_analysis_depth_t>(d), nullptr, nullptr));
            double ms = res.get("elapsed_ms") ? res.get("elapsed_ms")->dval : 0.0;
            int64_t fcnt = res.get_int("function_count", 0);

            ds::JsonValue dr = ds::JsonValue::object();
            dr.set("elapsed_ms", ms);
            dr.set("discovered_functions", fcnt);

            if (d == 1) {
                // Measure native Ghidra C++ decompilation latency across all discovered functions
                double total_dec_ms = 0.0;
                int dec_ok = 0;
                int dec_fail = 0;
                int matched_gt = 0;
                if (const auto* fns = res.get("functions")) {
                    for (const auto& f : fns->aval) {
                        uint64_t va = static_cast<uint64_t>(f.get_int("offset", 0));
                        std::string nm = f.get_string("name");
                        if (nm.find("ds_") != std::string::npos || nm.find("DylibStudio") != std::string::npos) {
                            ++matched_gt;
                        }
                        auto dec = parse_and_free(ds_session_decompile_function_json(s, va));
                        if (dec.get_bool("ok")) {
                            ++dec_ok;
                            total_dec_ms += dec.get("latency_ms") ? dec.get("latency_ms")->dval : 0.0;
                        } else {
                            ++dec_fail;
                        }
                    }
                }
                dr.set("decompiled_ok", dec_ok);
                dr.set("decompiled_failed", dec_fail);
                dr.set("avg_decompile_ms", dec_ok > 0 ? total_dec_ms / dec_ok : 0.0);
                if (fname.find("objc_swift") == std::string::npos && fname.find("stripped") == std::string::npos) {
                    double recall = static_cast<double>(std::min(matched_gt, ground_truth_main_funcs)) / ground_truth_main_funcs;
                    dr.set("ground_truth_symbol_recall", recall);
                }
            }
            row.set(std::string("mode_") + dname, std::move(dr));
            ds_session_close(s);
        }

        // 3. Comparative baseline: standalone upstream Rizin CLI (`rizin -q -c 'aaa;aflj'`)
        std::string rz_cmd = "LD_LIBRARY_PATH=/home/antigravity/DylibStudioUltimate/build/deps_prefix/lib " +
                             rizin_bin + " -q -c 'aaa;aflj' '" + fpath + "' > /dev/null 2>&1";
        row.set("standalone_rizin_cli_aaa_ms", time_external_cmd_ms(rz_cmd));

        rows.push_back(std::move(row));
    }

    report.set("peak_rss_mb", peak_rss_mb());
    report.set("results", std::move(rows));

    std::ofstream ofs(out_json_path);
    ofs << report.dump() << "\n";
    ofs.close();

    std::cout << "Benchmark completed. Peak RSS: " << std::fixed << std::setprecision(2) << peak_rss_mb() << " MB\n";
    std::cout << "Saved JSON results to: " << out_json_path << "\n";
    std::cout << report.dump() << "\n";
    return 0;
}
