#include "dylib_studio_core.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

static void print_and_free(char* s) {
    if (!s) {
        std::cerr << "{\"ok\":false,\"error\":\"null return\"}\n";
        return;
    }
    std::cout << s << "\n";
    ds_free_string(s);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: dylibstudio_cli <command> [args...]\n"
                  << "Commands:\n"
                  << "  version\n"
                  << "  capabilities\n"
                  << "  macho <path>\n"
                  << "  strings <path>\n"
                  << "  objc <path>\n"
                  << "  swift <path>\n"
                  << "  crypto <path>\n"
                  << "  analyze <path> [quick|deep|max]\n"
                  << "  decompile <path> <hex_va>\n"
                  << "  compare <path_a> <path_b>\n"
                  << "  validate <path>\n";
        return 1;
    }
    std::string cmd = argv[1];
    if (cmd == "version") {
        print_and_free(ds_engine_version());
        return 0;
    }
    if (cmd == "capabilities") {
        print_and_free(ds_engine_capabilities_json());
        return 0;
    }
    if (cmd == "macho" && argc >= 3) {
        print_and_free(ds_macho_analyze_json(argv[2]));
        return 0;
    }
    if (cmd == "strings" && argc >= 3) {
        print_and_free(ds_strings_extract_json(argv[2], 3));
        return 0;
    }
    if (cmd == "objc" && argc >= 3) {
        print_and_free(ds_objc_recover_json(argv[2]));
        return 0;
    }
    if (cmd == "swift" && argc >= 3) {
        print_and_free(ds_swift_recover_json(argv[2]));
        return 0;
    }
    if (cmd == "crypto" && argc >= 3) {
        print_and_free(ds_crypto_analyze_json(argv[2], 4096));
        return 0;
    }
    if (cmd == "validate" && argc >= 3) {
        print_and_free(ds_binary_validate_json(argv[2]));
        return 0;
    }
    if (cmd == "compare" && argc >= 4) {
        print_and_free(ds_compare_binaries_json(argv[2], argv[3]));
        return 0;
    }
    if (cmd == "analyze" && argc >= 3) {
        ds_analysis_depth_t depth = DS_DEPTH_DEEP;
        if (argc >= 4) {
            std::string d = argv[3];
            if (d == "quick") depth = DS_DEPTH_QUICK;
            else if (d == "max") depth = DS_DEPTH_MAXIMUM;
        }
        char* err = nullptr;
        ds_session_t* s = ds_session_open(argv[2], nullptr, &err);
        if (!s) {
            std::cerr << "Error: " << (err ? err : "unknown") << "\n";
            if (err) ds_free_string(err);
            return 2;
        }
        print_and_free(ds_session_analyze_all_json(s, depth, nullptr, nullptr));
        ds_session_close(s);
        return 0;
    }
    if (cmd == "decompile" && argc >= 4) {
        uint64_t va = std::strtoull(argv[3], nullptr, 0);
        char* err = nullptr;
        ds_session_t* s = ds_session_open(argv[2], nullptr, &err);
        if (!s) {
            std::cerr << "Error: " << (err ? err : "unknown") << "\n";
            if (err) ds_free_string(err);
            return 2;
        }
        print_and_free(ds_session_decompile_function_json(s, va));
        ds_session_close(s);
        return 0;
    }
    std::cerr << "Unknown or incomplete command: " << cmd << "\n";
    return 1;
}
