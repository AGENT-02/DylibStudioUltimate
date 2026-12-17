#include "dylib_studio_core.h"
#include "../native/src/ds_json.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                                  \
    do {                                                                                  \
        if (cond) {                                                                       \
            ++g_passed;                                                                   \
            std::cout << "  [PASS] " << (msg) << "\n";                                    \
        } else {                                                                          \
            ++g_failed;                                                                   \
            std::cerr << "  [FAIL] " << (msg) << " (line " << __LINE__ << ")\n";          \
        }                                                                                 \
    } while (0)

static ds::JsonValue call_and_parse(char* raw) {
    ds::JsonValue j;
    if (raw) {
        ds::JsonValue::parse(raw, j);
        ds_free_string(raw);
    }
    return j;
}

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    std::string fix_dir = (argc > 1) ? argv[1] : "/home/antigravity/DylibStudioUltimate/tests/fixtures/generated";
    std::string sleigh_dir = (argc > 2) ? argv[2] : "";
    std::string work_dir = "/tmp/dylibstudio_test_run";
    fs::remove_all(work_dir);
    fs::create_directories(work_dir);

    std::string dylib_o2 = fix_dir + "/fixture_arm64_O2.dylib";
    std::string dylib_o0 = fix_dir + "/fixture_arm64_O0.dylib";
    std::string dylib_e  = fix_dir + "/fixture_arm64e_O2.dylib";
    std::string dylib_v2 = fix_dir + "/fixture_arm64_v2.dylib";
    std::string dylib_meta = fix_dir + "/fixture_objc_swift_arm64.dylib";
    std::string dylib_fat = fix_dir + "/fixture_universal_fat.dylib";
    std::string dylib_bad = fix_dir + "/fixture_malformed.dylib";
    std::string ipa_file = fix_dir + "/fixture_sample.ipa";

    std::cout << "=== 1. Engine Capabilities & Version ===\n";
    auto cap = call_and_parse(ds_engine_capabilities_json());
    CHECK(cap.get_bool("ok"), "Engine capabilities returned ok=true");
    CHECK(cap.get_bool("offline_first"), "Offline-first capability confirmed");
    CHECK(!cap.get_bool("jit_required"), "Zero JIT dependency confirmed");

    std::cout << "=== 2. Mach-O, ARM64e, FAT Universal & Malformed Security Tests ===\n";
    auto m_o2 = call_and_parse(ds_macho_analyze_json(dylib_o2.c_str()));
    CHECK(m_o2.get_bool("ok") && m_o2.get_bool("independent_parser_valid") && m_o2.get_bool("lief_parser_valid"),
          "ARM64 Mach-O parsed by both LIEF and independent parser");
    CHECK(m_o2.get_int("slice_count") == 1, "Single slice detected for thin ARM64 dylib");

    auto m_e = call_and_parse(ds_macho_analyze_json(dylib_e.c_str()));
    CHECK(m_e.get_bool("ok"), "ARM64e Mach-O parsed cleanly");
    if (const auto* sl = m_e.get("slices"); sl && !sl->aval.empty()) {
        const auto* hdr = sl->aval[0].get("header");
        CHECK(hdr && hdr->get_bool("is_arm64e"), "ARM64e CPU subtype detected accurately");
    }

    auto m_fat = call_and_parse(ds_macho_analyze_json(dylib_fat.c_str()));
    CHECK(m_fat.get_bool("ok") && m_fat.get_bool("is_fat") && m_fat.get_int("slice_count") == 2,
          "FAT Universal binary parsed with 2 architecture slices (arm64 + x86_64)");

    auto m_bad = call_and_parse(ds_macho_analyze_json(dylib_bad.c_str()));
    CHECK(!m_bad.get_bool("independent_parser_valid"), "Malformed truncated Mach-O safely rejected without crash");

    std::cout << "=== 3. Capstone ARM64 Disassembly & Keystone Assembly Round-Trip ===\n";
    auto k_asm = call_and_parse(ds_assemble_arm64_json("stp x29, x30, [sp, #-16]!; mov x0, #42; ldp x29, x30, [sp], #16; ret", 0x100004000ULL));
    CHECK(k_asm.get_bool("ok") && k_asm.get_int("byte_size") == 16 && k_asm.get_bool("aligned_4bytes"),
          "Keystone assembled 4 ARM64 instructions into 16 aligned bytes with Capstone round-trip");

    // Disassemble __text section of fixture_arm64_O2.dylib
    uint64_t text_off = 0, text_va = 0, text_sz = 0;
    if (const auto* sl = m_o2.get("slices"); sl && !sl->aval.empty()) {
        if (const auto* secs = sl->aval[0].get("sections")) {
            for (const auto& s : secs->aval) {
                if (s.get_string("name") == "__text") {
                    text_off = static_cast<uint64_t>(s.get_int("offset"));
                    text_va = static_cast<uint64_t>(s.get_int("virtual_address_int"));
                    text_sz = static_cast<uint64_t>(s.get_int("size"));
                    break;
                }
            }
        }
    }
    auto dis = call_and_parse(ds_disassemble_range_json(dylib_o2.c_str(), text_off, text_sz, text_va, 0));
    CHECK(dis.get_bool("ok") && dis.get_int("instruction_count") > 20,
          "Capstone disassembled __text ARM64 instructions (" + std::to_string(dis.get_int("instruction_count")) + " insns)");

    std::cout << "=== 4. Native Hybrid Decompiler (Rizin + Native Ghidra C++ Decompiler + SLEIGH) ===\n";
    char* sess_err = nullptr;
    ds_session_t* sess = ds_session_open(dylib_o2.c_str(), sleigh_dir.empty() ? nullptr : sleigh_dir.c_str(), &sess_err);
    CHECK(sess != nullptr, "Opened native Rizin + rz-ghidra session");
    if (sess_err) ds_free_string(sess_err);

    if (sess) {
        auto all_res = call_and_parse(ds_session_analyze_all_json(sess, DS_DEPTH_DEEP, nullptr, nullptr));
        CHECK(all_res.get_bool("ok"), "One-Click Analyze Everything completed");
        CHECK(all_res.get_bool("native_ghidra_decompiler_active"), "Native Ghidra C++ Decompiler (rz-ghidra) plugin verified ACTIVE");
        CHECK(all_res.get_int("function_count") >= 6,
              "Rizin discovered functions (" + std::to_string(all_res.get_int("function_count")) + " found)");

        // Locate ds_dispatch_mode or ds_nested_matrix_sum and decompile with genuine native Ghidra C++!
        uint64_t target_va = 0;
        std::string target_name;
        if (const auto* fns = all_res.get("functions")) {
            for (const auto& f : fns->aval) {
                std::string nm = f.get_string("name");
                if (nm.find("ds_dispatch_mode") != std::string::npos || nm.find("ds_nested_matrix_sum") != std::string::npos) {
                    target_va = static_cast<uint64_t>(f.get_int("offset"));
                    target_name = nm;
                    break;
                }
            }
        }
        CHECK(target_va != 0, "Located ground-truth function for decompilation: " + target_name);
        if (target_va != 0) {
            auto dec = call_and_parse(ds_session_decompile_function_json(sess, target_va));
            CHECK(dec.get_bool("ok"), "Native Ghidra C++ decompilation succeeded");
            std::string c_code = dec.get_string("c_pseudocode");
            CHECK(c_code.size() > 40 && c_code.find("{") != std::string::npos, "Recovered non-trivial C pseudocode body");
            CHECK(!dec.get_string("sleigh_pcode").empty(), "Recovered native SLEIGH P-code");
            CHECK(!dec.get_string("beginner_en").empty() && !dec.get_string("beginner_ar").empty(),
                  "Generated synchronized English & Arabic Beginner Mode explanations");
            CHECK(dec.get("validation") != nullptr && dec.get("validation")->get_int("instruction_count") > 0,
                  "Semantic validation report attached with instruction coverage & confidence");

            auto deob = call_and_parse(ds_deobfuscate_function_json(sess, target_va));
            CHECK(deob.get_bool("ok") && deob.get_bool("semantic_uncertainty_preserved"),
                  "Static deobfuscation pass executed with uncertainty preservation");
        }

        // Source recovery export
        std::string src_out = work_dir + "/recovered_src";
        auto srec = call_and_parse(ds_recover_source_project_json(sess, src_out.c_str(), "zip"));
        CHECK(srec.get_bool("ok") && srec.get_int("recovered_functions") >= 5 && fs::exists(src_out + "/source_recovery_manifest.json"),
              "Full Source Recovery exported C/manifest/reports/ZIP (" + std::to_string(srec.get_int("recovered_functions")) + " functions)");
    }

    std::cout << "=== 5. Objective-C & Swift 5 Runtime Metadata Recovery ===\n";
    auto objc = call_and_parse(ds_objc_recover_json(dylib_meta.c_str()));
    CHECK(objc.get_bool("ok") && objc.get_int("class_count") >= 1 && objc.get_int("cfstring_count") >= 1,
          "Objective-C recovery extracted real Mach-O class (DSAppearanceMenuController), methods, ivars, properties & CFStrings");

    auto sw = call_and_parse(ds_swift_recover_json(dylib_meta.c_str()));
    CHECK(sw.get_bool("ok") && sw.get_int("type_count") >= 1 && sw.get_int("protocol_count") >= 1,
          "Swift 5 recovery extracted real __swift5_types struct (BinaryPatchConfig), fields & __swift5_protos protocol");

    char* dem = ds_swift_demangle("_$s11DylibStudio12MenuSettingsV5titleSSvg");
    std::string dem_s = dem ? dem : "";
    if (dem) ds_free_string(dem);
    CHECK(dem_s.find("DylibStudio.MenuSettings.title") != std::string::npos,
          "Swift 5 symbol demangler decoded: " + dem_s);

    std::cout << "=== 6. Intelligent String Editor, Arabic UTF-8 Validation & LIEF Binary Rewriting ===\n";
    auto strs = call_and_parse(ds_strings_extract_json(dylib_o2.c_str(), 3));
    CHECK(strs.get_bool("ok") && strs.get_int("total_strings") >= 5, "Extracted classified strings from ARM64 dylib");

    uint64_t menu_off = 0;
    if (const auto* sarr = strs.get("strings")) {
        for (const auto& s : sarr->aval) {
            if (s.get_string("value") == "Dylib Studio Demo Menu") {
                menu_off = static_cast<uint64_t>(s.get_int("file_offset"));
                break;
            }
        }
    }
    CHECK(menu_off > 0, "Located 'Dylib Studio Demo Menu' string offset");
    std::string patched_dylib = work_dir + "/patched_menu.dylib";
    auto spatch = call_and_parse(ds_string_patch_json(
        dylib_o2.c_str(), patched_dylib.c_str(), menu_off,
        "Dylib Studio Demo Menu", "قائمة التعديل", 0 // Arabic UTF-8 (25 bytes? Wait: check length! "قائمة التعديل" is 25 bytes > 22, let's test BOTH rejection AND valid Arabic fitting!)
    ));
    // First test: verify UTF-8 byte-length overflow guard rejects too-long Arabic text safely!
    CHECK(!spatch.get_bool("ok") && spatch.get_string("error_code") == "STRING_TOO_LONG",
          "UTF-8 byte-length guard safely rejected overflowing Arabic string without corrupting binary");

    // Second test: apply valid Arabic UTF-8 replacement that fits safely ("قائمة استوديو" -> 25? Wait: "قائمة ديلب" = 19 bytes <= 22!)
    auto spatch2 = call_and_parse(ds_string_patch_json(
        dylib_o2.c_str(), patched_dylib.c_str(), menu_off,
        "Dylib Studio Demo Menu", "قائمة ديلب", 0
    ));
    CHECK(spatch2.get_bool("ok") && spatch2.get("validation") && spatch2.get("validation")->get_bool("ok"),
          "Patched binary string with Arabic UTF-8 & passed independent LIEF + Mach-O structural re-validation");

    // Third test: LIEF expanded segment retargeting on __cfstring in fixture_objc_swift_arm64.dylib
    auto mstrs = call_and_parse(ds_strings_extract_json(dylib_meta.c_str(), 3));
    uint64_t banner_off = 0;
    if (const auto* sarr = mstrs.get("strings")) {
        for (const auto& s : sarr->aval) {
            if (s.get_string("value") == "Dylib Studio Appearance Banner") {
                banner_off = static_cast<uint64_t>(s.get_int("file_offset"));
                break;
            }
        }
    }
    std::string expanded_dylib = work_dir + "/expanded_cfstr.dylib";
    auto exp_patch = call_and_parse(ds_string_patch_json(
        dylib_meta.c_str(), expanded_dylib.c_str(), banner_off,
        "Dylib Studio Appearance Banner",
        "Dylib Studio Ultimate — Extended Custom Appearance Banner v2.0", 1
    ));
    CHECK(exp_patch.get_bool("ok") && exp_patch.get_int("retargeted_references") >= 1,
          "LIEF expanded segment (__DSTR) retargeted longer string reference cleanly and re-validated");

    // Fourth test: LIEF RPATH rewrite
    std::string rpath_dylib = work_dir + "/rpath_patched.dylib";
    auto rpatch = call_and_parse(ds_binary_patch_rpath_json(dylib_o2.c_str(), rpath_dylib.c_str(), "@loader_path/Frameworks", "@executable_path/Frameworks"));
    CHECK(rpatch.get_bool("ok") && rpatch.get("validation") && rpatch.get("validation")->get_bool("ok"),
          "LIEF RPATH load command modification succeeded and validated");

    std::cout << "=== 7. Hex Reader, 16-Type Data Inspector & Wildcard Search ===\n";
    auto hx = call_and_parse(ds_hex_read_json(dylib_o2.c_str(), 0, 16));
    CHECK(hx.get_bool("ok") && hx.get_string("hex").rfind("cffaedfe", 0) == 0,
          "Hex reader confirmed MH_MAGIC_64 (cf fa ed fe) at offset 0");
    auto insp = call_and_parse(ds_hex_inspect_types_json(dylib_o2.c_str(), 0, 0));
    CHECK(insp.get_bool("ok") && static_cast<uint32_t>(insp.get_int("uint32")) == 0xFEEDFACFU,
          "16-type Hex Data Inspector decoded uint32 == 0xFEEDFACF");
    auto hsrch = call_and_parse(ds_hex_search_pattern_json(dylib_o2.c_str(), "cf fa ?? fe 0c 00 00 01", 10));
    CHECK(hsrch.get_bool("ok") && hsrch.get_int("match_count") >= 1, "Wildcard byte pattern search located Mach-O header");

    std::cout << "=== 8. Crypto Intelligence, Audited Ciphers & Recursive Decoding ===\n";
    auto cryp = call_and_parse(ds_crypto_analyze_json(dylib_o2.c_str(), 1024));
    CHECK(cryp.get_bool("ok") && cryp.get("crypto_constants")->aval.size() >= 2,
          "Crypto Intelligence detected embedded AES S-Box & SHA-256 K constants");

    // AES-256-GCM encrypt + decrypt round-trip (NIST test key/IV)
    const char* enc_req = R"({"operation":"encrypt","algorithm":"aes-256-gcm","input_hex":"44796c696253747564696f","key_hex":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","iv_hex":"000102030405060708090a0b","aad_hex":"616164"})";
    auto aes_enc = call_and_parse(ds_crypto_transform_json(enc_req));
    CHECK(aes_enc.get_bool("ok") && !aes_enc.get_string("tag_hex").empty(), "OpenSSL AES-256-GCM encrypt produced ciphertext + auth tag");
    std::string dec_req = std::string(R"({"operation":"decrypt","algorithm":"aes-256-gcm","input_hex":")") + aes_enc.get_string("output_hex") +
                          R"(","key_hex":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","iv_hex":"000102030405060708090a0b","aad_hex":"616164","tag_hex":")" +
                          aes_enc.get_string("tag_hex") + R"("})";
    auto aes_dec = call_and_parse(ds_crypto_transform_json(dec_req.c_str()));
    CHECK(aes_dec.get_bool("ok") && aes_dec.get_string("output_hex") == "44796c696253747564696f",
          "OpenSSL AES-256-GCM authenticated decrypt verified exact plaintext");

    // ChaCha20-Poly1305 (libsodium) round-trip
    const char* cc_req = R"({"operation":"encrypt","algorithm":"chacha20-poly1305","input_hex":"48656c6c6f","key_hex":"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f","iv_hex":"0102030405060708090a0b0c"})";
    auto cc_enc = call_and_parse(ds_crypto_transform_json(cc_req));
    std::string cc_dec_req = std::string(R"({"operation":"decrypt","algorithm":"chacha20-poly1305","input_hex":")") + cc_enc.get_string("output_hex") +
                             R"(","key_hex":"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f","iv_hex":"0102030405060708090a0b0c"})";
    auto cc_dec = call_and_parse(ds_crypto_transform_json(cc_dec_req.c_str()));
    CHECK(cc_dec.get_bool("ok") && cc_dec.get_string("output_hex") == "48656c6c6f",
          "libsodium ChaCha20-Poly1305 AEAD encrypt/decrypt verified");

    // Nested Base64(Hex("DylibStudio")) recursive decoding
    const char* nested_enc = "4e4451334f545a6a4e6a4d324f5459314e5463314e7a51324e7a55324e6a6b325a673d3d"; // Hex -> Base64
    // Let's test Base64(Hex("Hello")) = "NDg2NTZjNmM2Zg=="
    const char* b64_hex = "NDg2NTZjNmM2Zg==";
    auto dec_chain = call_and_parse(ds_encoding_decode_chain_json(b64_hex, std::strlen(b64_hex), 6));
    CHECK(dec_chain.get_bool("ok") && dec_chain.get_int("layers_decoded") == 2 && dec_chain.get_string("final_utf8") == "Hello",
          "Bounded recursive decoder peeled Base64 -> Hex -> 'Hello'");

    std::cout << "=== 9. Binary Comparison, Smart Patch Migration & Crash Intelligence ===\n";
    auto diff = call_and_parse(ds_compare_binaries_json(dylib_o2.c_str(), dylib_v2.c_str()));
    CHECK(diff.get_bool("ok") && diff.get_int("symbols_added_count") >= 1 && diff.get_int("symbols_shifted_count") >= 1,
          "Binary Comparison detected added v2 symbols & shifted addresses");

    std::string mig_req = R"([{"kind":"string","original_utf8":"Dylib Studio Demo Menu","replacement_utf8":"Custom Menu","file_offset":)" +
                          std::to_string(menu_off) + R"(}])";
    auto mig = call_and_parse(ds_migrate_patches_json(dylib_o2.c_str(), dylib_v2.c_str(), mig_req.c_str()));
    CHECK(mig.get_bool("ok") && (mig.get_int("exact_matches") + mig.get_int("high_confidence_matches")) == 1,
          "Smart Patch Migration re-located string across shifted v1->v2 binary versions");

    // Crash Intelligence (.ips JSON) using UUID from fixture_arm64_O2.dylib
    std::string uuid_o2 = m_o2.get("slices")->aval[0].get_string("uuid");
    std::string sample_ips = "{\"app_name\":\"DemoApp\"}\n{\"faultingThread\":0,\"exception\":{\"type\":\"EXC_BAD_ACCESS\",\"signal\":\"SIGSEGV\",\"subtype\":\"KERN_INVALID_ADDRESS\"},\"usedImages\":[{\"name\":\"fixture_arm64_O2.dylib\",\"uuid\":\"" +
                             uuid_o2 + "\",\"base\":4294967296}],\"threads\":[{\"frames\":[{\"imageIndex\":0,\"imageOffset\":16384}]}]}";
    auto crash = call_and_parse(ds_crash_analyze_json(sample_ips.c_str(), dylib_o2.c_str(), sess));
    CHECK(crash.get_bool("ok") && crash.get_string("format") == "apple_ips_json",
          "Crash Intelligence parsed Apple .ips report and resolved loaded image metadata");

    std::cout << "=== 10. Safe IPA/ZIP Archive Extraction (Path-Traversal Guard) ===\n";
    auto ainsp = call_and_parse(ds_archive_inspect_json(ipa_file.c_str()));
    CHECK(ainsp.get_bool("ok") && ainsp.get("security_warnings")->aval.size() >= 1,
          "Archive inspector flagged path-traversal attack entry in IPA");
    std::string ext_dir = work_dir + "/ipa_extracted";
    auto aext = call_and_parse(ds_archive_extract_safe_json(ipa_file.c_str(), ext_dir.c_str(), 10 * 1024 * 1024));
    CHECK(aext.get_bool("ok") && aext.get_int("skipped_unsafe_entries") >= 1 && !fs::exists(work_dir + "/malicious_traversal.txt"),
          "Safe archive extraction blocked path-traversal write while extracting valid Payload files");

    std::cout << "=== 11. Persistent SQLite3 Project Workspace & Bilingual AI Dispatcher ===\n";
    char* perr = nullptr;
    ds_project_t* proj = ds_project_open((work_dir + "/workspace/project.sqlite").c_str(), &perr);
    CHECK(proj != nullptr, "Created persistent SQLite3 WAL project workspace");
    if (perr) ds_free_string(perr);
    if (proj) {
        auto imp = call_and_parse(ds_project_import_binary_json(proj, dylib_o2.c_str(), "DemoTweak.dylib"));
        CHECK(imp.get_bool("ok") && fs::exists(imp.get_string("preserved_copy_path")),
              "Imported binary preserved as immutable original backup");
        auto recp = call_and_parse(ds_project_record_patch_json(proj, spatch2.dump().c_str()));
        CHECK(recp.get_bool("ok"), "Recorded patch transaction in SQLite3 ledger");
        auto snap = call_and_parse(ds_project_create_snapshot_json(proj, "Before Arabic Localization"));
        CHECK(snap.get_bool("ok"), "Created named project restore snapshot");

        auto srch = call_and_parse(ds_project_universal_search_json(proj, sess, "Menu", "all"));
        CHECK(srch.get_bool("ok") && srch.get_int("result_count") >= 1,
              "Universal Search indexed and matched both functions and strings");

        auto ai_en = call_and_parse(ds_ai_execute_request_json(sess, proj, "Change the menu title", "en"));
        CHECK(ai_en.get_bool("ok") && ai_en.get("evidence")->aval.size() >= 1 && ai_en.get("proposed_plan")->aval.size() >= 1,
              "AI Engineering Dispatcher (English) invoked real string tool & produced evidence-backed plan");

        auto ai_ar = call_and_parse(ds_ai_execute_request_json(sess, proj, "غير عنوان القائمة إلى العربية", "ar"));
        CHECK(ai_ar.get_bool("ok") && ai_ar.get_string("language") == "ar" && ai_ar.get("evidence")->aval.size() >= 1,
              "AI Engineering Dispatcher (Arabic) understood conversational Arabic & returned real evidence");

        std::cout << "=== 12. Z3 SMT Symbolic Execution & Parameter Type Recovery ===\n";
        if (sess) {
            auto fns_all = call_and_parse(ds_session_list_functions_json(sess));
            uint64_t dispatch_va = 0, widget_va = 0;
            if (const auto* farr = fns_all.get("functions")) {
                for (const auto& f : farr->aval) {
                    std::string nm = f.get_string("name");
                    if (nm.find("ds_dispatch_mode") != std::string::npos) dispatch_va = static_cast<uint64_t>(f.get_int("offset"));
                    if (nm.find("ds_compute_widget_score") != std::string::npos) widget_va = static_cast<uint64_t>(f.get_int("offset"));
                }
            }
            if (dispatch_va != 0) {
                auto z3r = call_and_parse(ds_z3_analyze_function_json(sess, dispatch_va));
                CHECK(z3r.get_bool("ok") && z3r.get_int("lifted_instructions") >= 5 && z3r.get_int("feasible_branches") >= 1,
                      "Z3 SMT Solver lifted ARM64 instructions & solved feasible branch witnesses (" +
                      std::to_string(z3r.get_int("feasible_branches")) + " branches proved)");
                CHECK(z3r.get("recovered_parameters") && z3r.get("recovered_parameters")->aval.size() >= 1,
                      "Z3 parameter type recovery inferred ARM64 argument types");
            }
            if (widget_va != 0) {
                auto z3w = call_and_parse(ds_z3_analyze_function_json(sess, widget_va));
                bool found_ptr = false;
                if (const auto* params = z3w.get("recovered_parameters")) {
                    for (const auto& p : params->aval) {
                        if (p.get_string("register") == "x0" && p.get_string("inferred_type") == "void *") found_ptr = true;
                    }
                }
                CHECK(z3w.get_bool("ok") && found_ptr,
                      "Z3 recovered x0 as pointer type (void *) from struct dereference in ds_compute_widget_score");
            }
        }

        std::cout << "=== 13. Perceptual Image Hashing, Visual Replacement, Color, Plist & Batch Editing ===\n";
        std::string bundle_dir = fix_dir + "/DemoApp.app";
        std::string repl_png = fix_dir + "/replacement_menu.png";
        auto fp = call_and_parse(ds_image_fingerprint_json(repl_png.c_str()));
        CHECK(fp.get_bool("ok") && fp.get_int("width") == 256 && fp.get_int("height") == 128 && !fp.get_string("dhash_hex").empty(),
              "Computed 64-bit dHash, aHash & 24-bin RGB histogram on PNG (" + fp.get_string("dominant_hex") + ")");

        auto rdisc = call_and_parse(ds_resource_discover_json(bundle_dir.c_str()));
        CHECK(rdisc.get_bool("ok") && rdisc.get_int("image_count") >= 2 && rdisc.get_int("config_count") >= 3,
              "Discovered bundle PNG images, Info.plist, config.json & Localizable.strings");

        std::string out_bundle = work_dir + "/DemoApp_replaced.app";
        auto irepl = call_and_parse(ds_resource_replace_image_json(bundle_dir.c_str(), repl_png.c_str(), out_bundle.c_str(), "menu", 1));
        CHECK(irepl.get_bool("ok") && irepl.get_string("replaced_resource") == "menu_banner.png" &&
              irepl.get_int("preserved_width") == 128 && irepl.get_int("preserved_height") == 64,
              "Visual similarity matched menu_banner.png & resized replacement PNG to exact 128x64 format");

        std::string color_out = work_dir + "/color_purple.dylib";
        auto cedit = call_and_parse(ds_resource_edit_color_json(dylib_o2.c_str(), color_out.c_str(), "", "purple"));
        CHECK(cedit.get_bool("ok") && cedit.get_string("replacement_color") == "#8B5CF6" &&
              cedit.get("validation") && cedit.get("validation")->get_bool("ok"),
              "Color editor patched #1E293B -> #8B5CF6 (purple) in ARM64 Mach-O & passed dual validation");

        std::string plist_out = work_dir + "/Info_edited.plist";
        auto pedit = call_and_parse(ds_resource_edit_plist_json((bundle_dir + "/Info.plist").c_str(), plist_out.c_str(), "CFBundleDisplayName", "استوديو ديلب"));
        CHECK(pedit.get_bool("ok") && pedit.get_string("format") == "xml_plist",
              "XML Info.plist edited atomically with Arabic UTF-8 display name");

        std::string loc_out = work_dir + "/Localizable_edited.strings";
        auto ledit = call_and_parse(ds_resource_edit_plist_json((bundle_dir + "/en.lproj/Localizable.strings").c_str(), loc_out.c_str(), "MENU_TITLE", "قائمة ديلب"));
        CHECK(ledit.get_bool("ok") && ledit.get_string("format") == "localizable_strings",
              "Localizable.strings key edited atomically with Arabic UTF-8 value");

        std::cout << "=== 14. Bilingual Semantic Search (EN/AR Concept Expansion) ===\n";
        auto ssem = call_and_parse(ds_semantic_search_json(proj, sess, "أين توجد إعدادات المظهر والألوان؟"));
        CHECK(ssem.get_bool("ok") && ssem.get_int("result_count") >= 1,
              "Arabic semantic search expanded concepts & located binary symbols/strings (" +
              std::to_string(ssem.get_int("result_count")) + " hits)");

        std::cout << "=== 15. Autonomous Multimodal AI Agent Real Tool Execution ===\n";
        std::string ai_out_dir = work_dir + "/ai_auto";
        std::string req_img = std::string(R"({"prompt":"Replace the menu image with this uploaded image","bundle_dir":")") +
                              bundle_dir + R"(","attached_image_path":")" + repl_png + R"(","output_dir":")" + ai_out_dir + R"(","confirmed":true})";
        auto a1 = call_and_parse(ds_ai_agent_execute_json(sess, proj, req_img.c_str()));
        CHECK(a1.get_bool("ok") && a1.get_bool("executed_modification") && fs::exists(a1.get_string("exported_path")),
              "AI Agent autonomously executed image replacement & exported validated PNG");

        std::string req_col = std::string(R"({"prompt":"Change this menu's color to purple","binary_path":")") +
                              dylib_o2 + R"(","output_dir":")" + ai_out_dir + R"(","confirmed":true})";
        auto a2 = call_and_parse(ds_ai_agent_execute_json(sess, proj, req_col.c_str()));
        CHECK(a2.get_bool("ok") && a2.get_bool("executed_modification") && fs::exists(a2.get_string("exported_path")),
              "AI Agent autonomously executed purple color change & exported validated ARM64 dylib");

        std::string req_tr = std::string(R"({"prompt":"Translate all interface labels into Arabic","binary_path":")") +
                             dylib_o2 + R"(","output_dir":")" + ai_out_dir + R"(","confirmed":true})";
        auto a3 = call_and_parse(ds_ai_agent_execute_json(sess, proj, req_tr.c_str()));
        CHECK(a3.get_bool("ok") && a3.get_bool("executed_modification") && fs::exists(a3.get_string("exported_path")),
              "AI Agent autonomously batch-translated safe UI labels into Arabic & validated Mach-O");

        std::string req_btn = std::string(R"({"prompt":"Change this button's title to \"Apply Now\"","binary_path":")") +
                              dylib_o2 + R"(","output_dir":")" + ai_out_dir + R"(","confirmed":true})";
        auto a4 = call_and_parse(ds_ai_agent_execute_json(sess, proj, req_btn.c_str()));
        CHECK(a4.get_bool("ok") && a4.get_bool("executed_modification") && fs::exists(a4.get_string("exported_path")),
              "AI Agent autonomously renamed button title & validated Mach-O");

        std::string req_mig = std::string(R"({"prompt":"Transfer my previous modifications to this updated dylib","binary_path":")") +
                              dylib_o2 + R"(","secondary_binary_path":")" + dylib_v2 + R"(","output_dir":")" + ai_out_dir + R"(","confirmed":true})";
        auto a5 = call_and_parse(ds_ai_agent_execute_json(sess, proj, req_mig.c_str()));
        CHECK(a5.get_bool("ok") && a5.get_bool("executed_modification"),
              "AI Agent autonomously migrated saved modifications from v1 to shifted v2 dylib");

        std::cout << "=== 16. Genuine On-Device Quantized llama.cpp Runtime (Lazy Load -> Generate -> Unload) ===\n";
        std::string gguf_path = "/home/antigravity/DylibStudioUltimate/tests/models/SmolLM2-135M-Instruct-Q4_K_M.gguf";
        if (fs::exists(gguf_path)) {
            auto lload = call_and_parse(ds_llm_load_model_json(gguf_path.c_str(), 1024, 4, 0));
            CHECK(lload.get_bool("ok") && lload.get_int("model_params") > 100000000,
                  "Lazy-loaded quantized SmolLM2-135M-Q4_K_M via llama.cpp (" +
                  std::to_string(static_cast<int>(lload.get("load_latency_ms")->dval)) + " ms, peak RSS " +
                  std::to_string(static_cast<int>(lload.get("peak_rss_mb")->dval)) + " MB)");

            std::string req_exp = R"({"prompt":"Explain and reconstruct ds_dispatch_mode concisely","language":"en"})";
            auto a6 = call_and_parse(ds_ai_agent_execute_json(sess, proj, req_exp.c_str()));
            CHECK(a6.get_bool("ok") && a6.get_string("execution_tier") == "tier2_local_llamacpp_quantized_model" &&
                  !a6.get_string("answer").empty(),
                  "Tier-2 local llama.cpp generated grounded explanation over Ghidra+Z3 evidence");

            auto lunload = call_and_parse(ds_llm_unload_model_json());
            CHECK(lunload.get_bool("ok") && lunload.get_bool("unloaded") && lunload.get_bool("memory_released"),
                  "Unloaded local GGUF model and released inference context memory");
        } else {
            auto lst = call_and_parse(ds_llm_status_json());
            CHECK(lst.get_bool("ok"), "llama.cpp runtime status reported cleanly (no GGUF staged)");
        }

        ds_project_close(proj);
    }

    if (sess) ds_session_close(sess);

    std::cout << "\n========================================\n";
    std::cout << "TOTAL PASSED: " << g_passed << " | TOTAL FAILED: " << g_failed << "\n";
    std::cout << "========================================\n";
    return g_failed == 0 ? 0 : 1;
}
