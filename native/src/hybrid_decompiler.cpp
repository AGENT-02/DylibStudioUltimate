#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <rz_core.h>
#include <rz_analysis.h>
#include <rz_config.h>
#include <rz_cons.h>
#include <rz_list.h>
#include <rz_util.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct ds_session {
    RzCore* core = nullptr;
    std::string binary_path;
    std::string sleigh_home;
    bool analyzed = false;
    bool ghidra_plugin_loaded = false;
    ds_analysis_depth_t last_depth = DS_DEPTH_QUICK;
    std::mutex mtx;
};

namespace ds {

static std::string run_rz_cmd(RzCore* core, const std::string& cmd) {
    char* out = rz_core_cmd_str(core, cmd.c_str());
    if (!out) return "";
    std::string res(out);
    free(out);
    return res;
}

static std::string trim_str(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

static bool has_ghidra_decompiler(RzCore* core) {
    if (!core || !core->rcmd) return false;
    return rz_cmd_get_desc(core->rcmd, "pdg") != nullptr;
}

// Semantic reconstruction helper: reconstruct Objective-C style hints ONLY when evidence exists in calls/strings
static std::string build_objc_style_view(const std::string& fn_name, const std::string& ghidra_c, const std::vector<std::string>& called_syms) {
    std::ostringstream oss;
    oss << "// [Reconstructed Objective-C Style View — Derived from Native Ghidra Decompiler + Mach-O Metadata]\n";
    oss << "// NOTE: This is an evidence-backed reconstruction, NOT exact original source code.\n\n";

    std::string body = ghidra_c;
    // Detect Objective-C method naming pattern like method.ClassName.selector or -[Class sel]
    if (fn_name.find("-[") != std::string::npos || fn_name.find("+[") != std::string::npos) {
        oss << "// Recovered ObjC Method: " << fn_name << "\n";
    }
    bool has_msgsend = false;
    for (const auto& c : called_syms) {
        if (c.find("objc_msgSend") != std::string::npos) has_msgsend = true;
    }
    if (has_msgsend) {
        oss << "// Detected objc_msgSend runtime dispatch calls in this function.\n";
    }
    // Annotate objc_retain / objc_release ARC calls cleanly without altering recovered semantics
    std::istringstream iss(body);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find("objc_retain") != std::string::npos) {
            oss << line << "  // [ARC retain]\n";
        } else if (line.find("objc_release") != std::string::npos) {
            oss << line << "  // [ARC release]\n";
        } else if (line.find("objc_autoreleaseReturnValue") != std::string::npos) {
            oss << line << "  // [ARC autorelease return]\n";
        } else if (line.find("objc_msgSend") != std::string::npos) {
            oss << line << "  // [ObjC message send]\n";
        } else {
            oss << line << "\n";
        }
    }
    return oss.str();
}

static std::string build_swift_style_view(const std::string& fn_name, const std::string& ghidra_c) {
    std::ostringstream oss;
    oss << "// [Reconstructed Swift-Style View — Derived from Native Ghidra Decompiler + Swift Metadata]\n";
    oss << "// NOTE: Reconstructed from compiled machine code. Original variable names & declarations may not be recoverable.\n\n";
    char* dem = ds_swift_demangle(fn_name.c_str());
    std::string display_name = (dem && std::strlen(dem) > 0) ? std::string(dem) : fn_name;
    if (dem) ds_free_string(dem);

    oss << "/* Symbol: " << display_name << " */\n";
    oss << "func " << display_name << " {\n";
    std::istringstream iss(ghidra_c);
    std::string line;
    while (std::getline(iss, line)) {
        oss << "    // " << line << "\n";
    }
    oss << "}\n";
    return oss.str();
}

static std::pair<std::string, std::string> build_beginner_explanations(
    const std::string& fn_name,
    uint64_t addr,
    uint64_t size,
    size_t bb_count,
    size_t insn_count,
    const std::string& ghidra_c,
    const std::vector<std::string>& called_syms,
    const std::vector<std::string>& referenced_strs
) {
    bool has_loop = (ghidra_c.find("while (") != std::string::npos || ghidra_c.find("for (") != std::string::npos || ghidra_c.find("do {") != std::string::npos);
    bool has_branch = (ghidra_c.find("if (") != std::string::npos || ghidra_c.find("switch (") != std::string::npos);

    std::ostringstream en;
    en << "Function '" << fn_name << "' at " << hex_u64(addr) << " (" << size << " bytes, "
       << insn_count << " ARM64 instructions across " << bb_count << " code block" << (bb_count == 1 ? "" : "s") << "). ";
    if (has_loop && has_branch) en << "It performs repeated loop calculations with conditional decision checks. ";
    else if (has_loop) en << "It executes a loop to process values repeatedly. ";
    else if (has_branch) en << "It evaluates conditional checks to choose between execution paths. ";
    else en << "It runs straight-line computation without complex branching. ";

    if (!called_syms.empty()) {
        en << "Calls " << called_syms.size() << " helper/library routine(s): ";
        for (size_t i = 0; i < std::min<size_t>(called_syms.size(), 5); ++i) {
            if (i > 0) en << ", ";
            en << called_syms[i];
        }
        en << ". ";
    }
    if (!referenced_strs.empty()) {
        en << "References text string(s): ";
        for (size_t i = 0; i < std::min<size_t>(referenced_strs.size(), 3); ++i) {
            if (i > 0) en << ", ";
            en << "\"" << referenced_strs[i] << "\"";
        }
        en << ".";
    }

    std::ostringstream ar;
    ar << "الدالة '" << fn_name << "' عند العنوان " << hex_u64(addr) << " (الحجم " << size << " بايت، وتحتوي على "
       << insn_count << " تعليمة ARM64 موزعة على " << bb_count << " كتلة برمجية). ";
    if (has_loop && has_branch) ar << "تقوم هذه الدالة بتنفيذ حلقات تكرارية مع شروط منطقية لاتخاذ قرارات. ";
    else if (has_loop) ar << "تنفّذ هذه الدالة حلقة تكرار لمعالجة البيانات. ";
    else if (has_branch) ar << "تتحقق الدالة من شروط منطقية لاختيار مسار التنفيذ المناسب. ";
    else ar << "تنفّذ عمليات متسلسلة مباشرة دون تفرعات معقدة. ";

    if (!called_syms.empty()) {
        ar << "تستدعي " << called_syms.size() << " دالة مساعدة: ";
        for (size_t i = 0; i < std::min<size_t>(called_syms.size(), 5); ++i) {
            if (i > 0) ar << "، ";
            ar << called_syms[i];
        }
        ar << ". ";
    }
    if (!referenced_strs.empty()) {
        ar << "تشير إلى نصوص داخلية مثل: \"" << referenced_strs[0] << "\".";
    }

    return {en.str(), ar.str()};
}

} // namespace ds

#ifdef DS_STATIC_RZ_GHIDRA
extern RzCorePlugin rz_core_plugin_ghidra;
#endif

extern "C" {

ds_session_t* ds_session_open(const char* binary_path, const char* sleigh_home_dir, char** out_error) {
    if (!binary_path || std::strlen(binary_path) == 0) {
        if (out_error) *out_error = ds::dup_cstr("binary_path is null or empty");
        return nullptr;
    }
    if (!fs::exists(binary_path)) {
        if (out_error) *out_error = ds::dup_cstr(std::string("Binary file does not exist: ") + binary_path);
        return nullptr;
    }

    RzCore* core = rz_core_new();
    if (!core) {
        if (out_error) *out_error = ds::dup_cstr("Failed to initialize Rizin RzCore");
        return nullptr;
    }
    rz_core_loadlibs(core, RZ_CORE_LOADLIBS_ALL);
#ifdef DS_STATIC_RZ_GHIDRA
    rz_core_plugin_add(core, &rz_core_plugin_ghidra);
#endif

    // Configure non-interactive offline safe analysis settings
    rz_config_set_b(core->config, "scr.interactive", false);
    rz_config_set_b(core->config, "scr.prompt", false);
    rz_config_set_i(core->config, "scr.color", 0);
    rz_config_set_b(core->config, "bin.relocs.apply", true);
    rz_config_set_b(core->config, "bin.demangle", true);
    rz_config_set_b(core->config, "analysis.jmptbl", true);
    rz_config_set_b(core->config, "analysis.hasnext", true);

    if (sleigh_home_dir && std::strlen(sleigh_home_dir) > 0) {
        rz_config_set(core->config, "ghidra.sleighhome", sleigh_home_dir);
    }

    RzCoreFile* cf = rz_core_file_open(core, binary_path, RZ_PERM_R, 0);
    if (!cf) {
        rz_core_free(core);
        if (out_error) *out_error = ds::dup_cstr(std::string("Rizin could not open binary: ") + binary_path);
        return nullptr;
    }
    rz_core_bin_load(core, binary_path, UT64_MAX);

    auto* sess = new ds_session();
    sess->core = core;
    sess->binary_path = binary_path;
    sess->sleigh_home = sleigh_home_dir ? sleigh_home_dir : "";
    sess->ghidra_plugin_loaded = ds::has_ghidra_decompiler(core);
    return sess;
}

void ds_session_close(ds_session_t* session) {
    if (!session) return;
    {
        std::lock_guard<std::mutex> lk(session->mtx);
        if (session->core) {
            rz_core_free(session->core);
            session->core = nullptr;
        }
    }
    delete session;
}

char* ds_session_analyze_all_json(
    ds_session_t* session,
    ds_analysis_depth_t depth,
    ds_progress_cb progress_cb,
    void* user_data
) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    std::lock_guard<std::mutex> lk(session->mtx);

    auto t0 = std::chrono::steady_clock::now();
    auto report = [&](double p, const char* en, const char* ar) -> bool {
        if (progress_cb) {
            if (progress_cb(p, en, ar, user_data) != 0) return false;
        }
        return true;
    };

    if (!report(0.05, "Parsing Mach-O headers and load commands", "جاري تحليل ترويسة Mach-O وأوامر التحميل")) {
        return ds::make_error_json("CANCELLED", "Analysis cancelled by user");
    }

    // Run Rizin analysis according to requested depth (Quick / Deep / Maximum)
    if (!report(0.20, "Discovering functions and control flow graphs", "جاري اكتشاف الدوال وبناء مخططات التدفق")) {
        return ds::make_error_json("CANCELLED", "Analysis cancelled by user");
    }
    if (depth == DS_DEPTH_QUICK) {
        ds::run_rz_cmd(session->core, "aa");
    } else if (depth == DS_DEPTH_DEEP) {
        ds::run_rz_cmd(session->core, "aaa");
    } else {
        ds::run_rz_cmd(session->core, "aaaa");
    }
    session->analyzed = true;
    session->last_depth = depth;

    if (!report(0.55, "Analyzing symbols, cross-references, and strings", "جاري تحليل الرموز والمراجع المتقاطعة والنصوص")) {
        return ds::make_error_json("CANCELLED", "Analysis cancelled by user");
    }

    std::string fns_raw = ds::run_rz_cmd(session->core, "aflj");
    ds::JsonValue fns_json = ds::JsonValue::array();
    ds::JsonValue::parse(fns_raw, fns_json);

    if (!report(0.75, "Recovering Objective-C, Swift, and Crypto metadata", "جاري استعادة بيانات Objective-C و Swift والتشفير")) {
        return ds::make_error_json("CANCELLED", "Analysis cancelled by user");
    }

    char* macho_c = ds_macho_analyze_json(session->binary_path.c_str());
    char* objc_c = ds_objc_recover_json(session->binary_path.c_str());
    char* swift_c = ds_swift_recover_json(session->binary_path.c_str());
    char* strs_c = ds_strings_extract_json(session->binary_path.c_str(), 4);
    char* crypto_c = ds_crypto_analyze_json(session->binary_path.c_str(), 4096);

    ds::JsonValue macho_j, objc_j, swift_j, strs_j, crypto_j;
    if (macho_c) { ds::JsonValue::parse(macho_c, macho_j); ds_free_string(macho_c); }
    if (objc_c) { ds::JsonValue::parse(objc_c, objc_j); ds_free_string(objc_c); }
    if (swift_c) { ds::JsonValue::parse(swift_c, swift_j); ds_free_string(swift_c); }
    if (strs_c) { ds::JsonValue::parse(strs_c, strs_j); ds_free_string(strs_c); }
    if (crypto_c) { ds::JsonValue::parse(crypto_c, crypto_j); ds_free_string(crypto_c); }

    auto t1 = std::chrono::steady_clock::now();
    double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    report(1.0, "Analysis complete", "اكتمل التحليل بنجاح");

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("binary_path", session->binary_path);
    out.set("depth", depth == DS_DEPTH_QUICK ? "quick" : (depth == DS_DEPTH_DEEP ? "deep" : "maximum"));
    out.set("elapsed_ms", elapsed_ms);
    out.set("native_ghidra_decompiler_active", session->ghidra_plugin_loaded);
    out.set("function_count", fns_json.type == ds::JsonValue::Type::Array ? fns_json.aval.size() : 0);
    out.set("functions", std::move(fns_json));
    out.set("macho", std::move(macho_j));
    out.set("objc", std::move(objc_j));
    out.set("swift", std::move(swift_j));
    out.set("strings_summary", std::move(strs_j));
    out.set("crypto", std::move(crypto_j));
    return ds::dup_cstr(out.dump());
}

char* ds_session_list_functions_json(ds_session_t* session) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    std::lock_guard<std::mutex> lk(session->mtx);
    if (!session->analyzed) {
        ds::run_rz_cmd(session->core, "aaa");
        session->analyzed = true;
    }
    std::string raw = ds::run_rz_cmd(session->core, "aflj");
    ds::JsonValue fns = ds::JsonValue::array();
    ds::JsonValue::parse(raw, fns);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("count", fns.type == ds::JsonValue::Type::Array ? fns.aval.size() : 0);
    out.set("functions", std::move(fns));
    return ds::dup_cstr(out.dump());
}

char* ds_session_decompile_function_json(ds_session_t* session, uint64_t function_va) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    std::lock_guard<std::mutex> lk(session->mtx);

    auto t0 = std::chrono::steady_clock::now();
    if (!session->analyzed) {
        ds::run_rz_cmd(session->core, "aaa");
        session->analyzed = true;
    }

    std::string addr_hex = ds::hex_u64(function_va);
    ds::run_rz_cmd(session->core, "s " + addr_hex);

    // Ensure function exists at this VA
    RzAnalysisFunction* fcn = rz_analysis_get_fcn_in(session->core->analysis, function_va, 0);
    if (!fcn) {
        ds::run_rz_cmd(session->core, "af @ " + addr_hex);
        fcn = rz_analysis_get_fcn_in(session->core->analysis, function_va, 0);
    }
    if (!fcn) {
        return ds::make_error_json("FUNCTION_NOT_FOUND", "No function discovered at " + addr_hex);
    }

    std::string fn_name = fcn->name ? fcn->name : ("fcn_" + addr_hex);
    uint64_t fn_addr = fcn->addr;
    uint64_t fn_size = rz_analysis_function_linear_size(fcn);
    size_t bb_count = fcn->bbs ? rz_pvector_len(fcn->bbs) : 0;

    // 1. Native Ghidra C++ Decompiler via rz-ghidra (`pdg`, `pdgo`, `pdgs` SLEIGH P-code)
    std::string raw_ghidra_c;
    std::string annotated_ghidra;
    std::string sleigh_pcode;
    std::string decompiler_engine = "rz-ghidra v0.9.0 (Native Ghidra C++ Decompiler + SLEIGH)";

    if (session->ghidra_plugin_loaded) {
        raw_ghidra_c = ds::trim_str(ds::run_rz_cmd(session->core, "pdg @ " + ds::hex_u64(fn_addr)));
        annotated_ghidra = ds::trim_str(ds::run_rz_cmd(session->core, "pdgo @ " + ds::hex_u64(fn_addr)));
        sleigh_pcode = ds::trim_str(ds::run_rz_cmd(session->core, "pdgs @ " + ds::hex_u64(fn_addr)));
    }

    if (raw_ghidra_c.empty()) {
        return ds::make_error_json("DECOMPILE_FAILED", "Native rz-ghidra decompiler returned empty output for " + fn_name);
    }

    // 2. Original ARM64 disassembly, Rizin IL/op analysis, pdfj ops & CFG JSON (Rizin v0.9.1 syntax)
    std::string arm64_asm = ds::trim_str(ds::run_rz_cmd(session->core, "pdf @ " + ds::hex_u64(fn_addr)));
    std::string ir_esil = ds::trim_str(ds::run_rz_cmd(session->core, "ao 32 @ " + ds::hex_u64(fn_addr)));
    std::string cfg_raw = ds::run_rz_cmd(session->core, "agf json @ " + ds::hex_u64(fn_addr));
    std::string pdfj_raw = ds::run_rz_cmd(session->core, "pdfj @ " + ds::hex_u64(fn_addr));
    std::string xrefs_to_raw = ds::run_rz_cmd(session->core, "axtj @ " + ds::hex_u64(fn_addr));
    std::string xrefs_from_raw = ds::run_rz_cmd(session->core, "axfj @ " + ds::hex_u64(fn_addr));

    // Extract instruction count, edges, indirect branches, and called symbols from CFG + pdfj JSON
    ds::JsonValue cfg_j = ds::JsonValue::array();
    ds::JsonValue::parse(cfg_raw, cfg_j);
    ds::JsonValue pdf_j = ds::JsonValue::object();
    ds::JsonValue::parse(pdfj_raw, pdf_j);

    size_t insn_count = 0;
    size_t edge_count = 0;
    size_t unresolved_indirect = 0;
    size_t unsupported_insns = 0;
    std::vector<std::string> called_syms;
    std::vector<std::string> ref_strs;
    std::set<std::string> seen_calls;

    if (cfg_j.type == ds::JsonValue::Type::Array && !cfg_j.aval.empty()) {
        const auto* blocks = cfg_j.aval[0].get("blocks");
        if (blocks && blocks->type == ds::JsonValue::Type::Array) {
            for (const auto& blk : blocks->aval) {
                if (blk.get("jump")) ++edge_count;
                if (blk.get("fail")) ++edge_count;
            }
        }
    }

    if (const auto* ops = pdf_j.get("ops"); ops && ops->type == ds::JsonValue::Type::Array) {
        for (const auto& op : ops->aval) {
            ++insn_count;
            std::string type = op.get_string("type");
            std::string dis = op.get_string("disasm");
            if (type == "invalid" || dis == "invalid") ++unsupported_insns;
            if (type == "ucall" || type == "ujmp" || type == "ircall") ++unresolved_indirect;
            if (type == "call" || type == "ucall") {
                auto sp = dis.find(' ');
                if (sp != std::string::npos) {
                    std::string target = ds::trim_str(dis.substr(sp + 1));
                    if (!target.empty() && !seen_calls.count(target)) {
                        seen_calls.insert(target);
                        called_syms.push_back(target);
                    }
                }
            }
        }
    }
    if (insn_count == 0 && fn_size >= 4) {
        insn_count = static_cast<size_t>(fn_size / 4); // ARM64 fixed 4-byte instruction fallback
    }

    // Build synchronized multi-mode views
    std::string objc_view = ds::build_objc_style_view(fn_name, raw_ghidra_c, called_syms);
    std::string objcpp_view = "// [Reconstructed Objective-C++ View]\n" + objc_view;
    std::string swift_view = ds::build_swift_style_view(fn_name, raw_ghidra_c);
    auto [beginner_en, beginner_ar] = ds::build_beginner_explanations(
        fn_name, fn_addr, fn_size, bb_count, insn_count, raw_ghidra_c, called_syms, ref_strs
    );

    // Semantic validation & confidence report (Section 8)
    double coverage = (insn_count > 0) ? static_cast<double>(insn_count - unsupported_insns) / static_cast<double>(insn_count) : 0.0;
    std::string confidence = "high";
    if (unsupported_insns > 0 || unresolved_indirect > 2 || raw_ghidra_c.find("WARNING:") != std::string::npos) {
        confidence = "medium";
    }
    if (coverage < 0.8 || raw_ghidra_c.find("halt_baddata") != std::string::npos) {
        confidence = "low";
    }

    ds::JsonValue val = ds::JsonValue::object();
    val.set("address_start", ds::hex_u64(fn_addr));
    val.set("address_end", ds::hex_u64(fn_addr + fn_size));
    val.set("byte_size", fn_size);
    val.set("instruction_count", insn_count);
    val.set("basic_block_count", bb_count);
    val.set("known_control_flow_edges", edge_count);
    val.set("recovered_instruction_coverage", coverage);
    val.set("unresolved_indirect_branches", unresolved_indirect);
    val.set("unsupported_instructions", unsupported_insns);
    val.set("confidence", confidence);
    val.set("provenance", "Directly recovered from ARM64 machine code via Rizin v0.9.1 + native Ghidra C++ Decompiler (rz-ghidra v0.9.0 / SLEIGH)");
    val.set("reconstruction_disclaimer", "Reconstructed C/ObjC/Swift views are semantic approximations derived from compiled code, not exact original source.");

    ds::JsonValue xrefs_to_j = ds::JsonValue::array();
    ds::JsonValue xrefs_from_j = ds::JsonValue::array();
    ds::JsonValue::parse(xrefs_to_raw, xrefs_to_j);
    ds::JsonValue::parse(xrefs_from_raw, xrefs_from_j);

    auto t1 = std::chrono::steady_clock::now();
    double latency_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("engine", decompiler_engine);
    out.set("function_name", fn_name);
    out.set("address", ds::hex_u64(fn_addr));
    out.set("address_int", fn_addr);
    out.set("size", fn_size);
    out.set("latency_ms", latency_ms);
    out.set("raw_ghidra_c", raw_ghidra_c);
    out.set("c_pseudocode", raw_ghidra_c);
    out.set("annotated_c_with_offsets", annotated_ghidra);
    out.set("objc_style", objc_view);
    out.set("objcpp_style", objcpp_view);
    out.set("swift_style", swift_view);
    out.set("arm64_asm", arm64_asm);
    out.set("sleigh_pcode", sleigh_pcode);
    out.set("ir_esil", ir_esil);
    out.set("beginner_en", beginner_en);
    out.set("beginner_ar", beginner_ar);
    out.set("cfg", std::move(cfg_j));
    out.set("xrefs_to", std::move(xrefs_to_j));
    out.set("xrefs_from", std::move(xrefs_from_j));
    out.set("validation", std::move(val));
    return ds::dup_cstr(out.dump());
}

char* ds_session_get_cfg_json(ds_session_t* session, uint64_t function_va) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    std::lock_guard<std::mutex> lk(session->mtx);
    if (!session->analyzed) { ds::run_rz_cmd(session->core, "aaa"); session->analyzed = true; }
    std::string raw = ds::run_rz_cmd(session->core, "agf json @ " + ds::hex_u64(function_va));
    ds::JsonValue j = ds::JsonValue::array();
    ds::JsonValue::parse(raw, j);
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("address", ds::hex_u64(function_va));
    out.set("cfg", std::move(j));
    return ds::dup_cstr(out.dump());
}

char* ds_session_get_callgraph_json(ds_session_t* session) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    std::lock_guard<std::mutex> lk(session->mtx);
    if (!session->analyzed) { ds::run_rz_cmd(session->core, "aaa"); session->analyzed = true; }
    std::string raw = ds::run_rz_cmd(session->core, "agC json");
    ds::JsonValue j = ds::JsonValue::array();
    ds::JsonValue::parse(raw, j);
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("callgraph", std::move(j));
    return ds::dup_cstr(out.dump());
}

char* ds_session_get_xrefs_json(ds_session_t* session, uint64_t address) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    std::lock_guard<std::mutex> lk(session->mtx);
    if (!session->analyzed) { ds::run_rz_cmd(session->core, "aaa"); session->analyzed = true; }
    ds::JsonValue to_j = ds::JsonValue::array(), from_j = ds::JsonValue::array();
    ds::JsonValue::parse(ds::run_rz_cmd(session->core, "axtj @ " + ds::hex_u64(address)), to_j);
    ds::JsonValue::parse(ds::run_rz_cmd(session->core, "axfj @ " + ds::hex_u64(address)), from_j);
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("address", ds::hex_u64(address));
    out.set("xrefs_to", std::move(to_j));
    out.set("xrefs_from", std::move(from_j));
    return ds::dup_cstr(out.dump());
}

char* ds_deobfuscate_function_json(ds_session_t* session, uint64_t function_va) {
    if (!session || !session->core) return ds::make_error_json("INVALID_SESSION", "Session is null");
    char* dec_c = ds_session_decompile_function_json(session, function_va);
    if (!dec_c) return ds::make_error_json("DECOMPILE_ERROR", "Decompilation failed");

    ds::JsonValue dec;
    ds::JsonValue::parse(dec_c, dec);
    ds_free_string(dec_c);
    if (!dec.get_bool("ok")) return ds::dup_cstr(dec.dump());

    std::string orig_c = dec.get_string("raw_ghidra_c");
    std::string asm_txt = dec.get_string("arm64_asm");

    // Static deobfuscation analysis passes (authorized static analysis only)
    ds::JsonValue findings = ds::JsonValue::array();
    size_t opaque_predicates = 0;
    size_t redundant_nops = 0;
    size_t indirect_dispatches = 0;
    bool cff_suspected = false;

    // 1. Count redundant NOPs and indirect branches in disassembly
    std::istringstream aiss(asm_txt);
    std::string aline;
    while (std::getline(aiss, aline)) {
        if (aline.find("\tnop") != std::string::npos || aline.find(" nop") != std::string::npos) ++redundant_nops;
        if (aline.find(" br ") != std::string::npos || aline.find(" blr ") != std::string::npos) ++indirect_dispatches;
    }

    // 2. Detect opaque predicates & trivial constant branches in decompiled C
    std::string simplified_c = orig_c;
    if (orig_c.find("if (true)") != std::string::npos || orig_c.find("if (1 == 1)") != std::string::npos ||
        orig_c.find("if (false)") != std::string::npos || orig_c.find("if (0 != 0)") != std::string::npos) {
        ++opaque_predicates;
        findings.push_back("Detected constant/opaque predicate condition in decompiled control flow");
    }

    // 3. Detect control-flow flattening dispatcher heuristic (switch inside while loop over state var)
    if (orig_c.find("while (") != std::string::npos && orig_c.find("switch (") != std::string::npos) {
        cff_suspected = true;
        findings.push_back("Control-flow flattening (CFF) dispatcher pattern suspected: while + switch state loop");
    }

    // 4. Detect simple XOR constant decoding loops
    bool xor_loop_detected = (orig_c.find("^") != std::string::npos &&
                              (orig_c.find("while (") != std::string::npos || orig_c.find("for (") != std::string::npos));
    if (xor_loop_detected) {
        findings.push_back("Detected bitwise XOR loop pattern (possible reversible string/data encoding)");
    }

    // 5. Simple constant folding preview for hex/decimal XOR pairs like `0x41 ^ 0x20`
    std::regex xor_pair_re(R"(0x([0-9a-fA-F]+)\s*\^\s*0x([0-9a-fA-F]+))");
    std::smatch m;
    std::string folded = simplified_c;
    size_t folded_count = 0;
    std::string::const_iterator search_start(simplified_c.cbegin());
    std::ostringstream out_c;
    while (std::regex_search(search_start, simplified_c.cend(), m, xor_pair_re)) {
        out_c << m.prefix();
        uint64_t a = std::stoull(m[1].str(), nullptr, 16);
        uint64_t b = std::stoull(m[2].str(), nullptr, 16);
        out_c << ds::hex_u64(a ^ b) << " /* folded " << m[0].str() << " */";
        search_start = m.suffix().first;
        ++folded_count;
    }
    out_c << std::string(search_start, simplified_c.cend());
    simplified_c = out_c.str();

    if (redundant_nops > 0) findings.push_back("Identified " + std::to_string(redundant_nops) + " NOP padding/dead instructions");
    if (indirect_dispatches > 0) findings.push_back("Identified " + std::to_string(indirect_dispatches) + " indirect dispatch instruction(s) (br/blr)");
    if (folded_count > 0) findings.push_back("Folded " + std::to_string(folded_count) + " constant XOR expression(s)");

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("function_name", dec.get_string("function_name"));
    out.set("address", dec.get_string("address"));
    out.set("opaque_predicates_detected", opaque_predicates);
    out.set("redundant_nop_count", redundant_nops);
    out.set("indirect_dispatch_count", indirect_dispatches);
    out.set("control_flow_flattening_suspected", cff_suspected);
    out.set("xor_encoding_loop_detected", xor_loop_detected);
    out.set("constant_expressions_folded", folded_count);
    out.set("findings", std::move(findings));
    out.set("original_pseudocode", orig_c);
    out.set("simplified_pseudocode", simplified_c);
    out.set("semantic_uncertainty_preserved", true);
    return ds::dup_cstr(out.dump());
}

char* ds_recover_source_project_json(ds_session_t* session, const char* output_dir, const char* export_format) {
    if (!session || !session->core || !output_dir) {
        return ds::make_error_json("INVALID_ARG", "Missing session or output_dir");
    }
    std::string fmt = export_format ? export_format : "cmake";
    std::error_code ec;
    fs::path root(output_dir);
    fs::create_directories(root / "Sources", ec);
    fs::create_directories(root / "Headers", ec);
    fs::create_directories(root / "Reports", ec);

    // 1. Gather functions, ObjC, Swift, Mach-O metadata
    char* fns_c = ds_session_list_functions_json(session);
    char* objc_c = ds_objc_recover_json(session->binary_path.c_str());
    char* swift_c = ds_swift_recover_json(session->binary_path.c_str());
    char* macho_c = ds_macho_analyze_json(session->binary_path.c_str());

    ds::JsonValue fns_j, objc_j, swift_j, macho_j;
    if (fns_c) { ds::JsonValue::parse(fns_c, fns_j); ds_free_string(fns_c); }
    if (objc_c) { ds::JsonValue::parse(objc_c, objc_j); ds_free_string(objc_c); }
    if (swift_c) { ds::JsonValue::parse(swift_c, swift_j); ds_free_string(swift_c); }
    if (macho_c) { ds::JsonValue::parse(macho_c, macho_j); ds_free_string(macho_c); }

    std::vector<std::string> generated_files;

    // 2. Emit Objective-C headers from recovered metadata
    if (const auto* clss = objc_j.get("classes")) {
        for (const auto& cls : clss->aval) {
            std::string cname = cls.get_string("name");
            std::string sname = cls.get_string("superclass", "NSObject");
            if (cname.empty()) continue;
            fs::path hpath = root / "Headers" / (cname + ".h");
            std::ofstream hfs(hpath);
            hfs << "// Reconstructed Objective-C Header by Dylib Studio Ultimate\n"
                << "// Provenance: Directly recovered from Mach-O __DATA,__objc_classlist\n"
                << "// Disclaimer: Reconstructed metadata interface, not original source.\n\n"
                << "#import <Foundation/Foundation.h>\n\n"
                << "@interface " << cname << " : " << sname << "\n";
            if (const auto* props = cls.get("properties")) {
                for (const auto& p : props->aval) {
                    hfs << "@property /* " << p.get_string("attributes") << " */ id " << p.get_string("name") << ";\n";
                }
            }
            if (const auto* cms = cls.get("class_methods")) {
                for (const auto& m : cms->aval) hfs << m.get_string("signature") << "; // IMP: " << m.get_string("imp") << "\n";
            }
            if (const auto* ims = cls.get("instance_methods")) {
                for (const auto& m : ims->aval) hfs << m.get_string("signature") << "; // IMP: " << m.get_string("imp") << "\n";
            }
            hfs << "@end\n";
            generated_files.push_back(hpath.string());
        }
    }

    // 3. Emit Swift-style type declarations ONLY from recovered Swift metadata
    if (const auto* stypes = swift_j.get("types"); stypes && !stypes->aval.empty()) {
        fs::path spath = root / "Sources" / "RecoveredSwiftTypes.swift";
        std::ofstream sfs(spath);
        sfs << "// Reconstructed Swift Type Metadata by Dylib Studio Ultimate\n"
            << "// Provenance: Mach-O __TEXT,__swift5_types & __swift5_fieldmd\n"
            << "// Disclaimer: Approximate reconstruction; omitted details were absent from binary.\n\n";
        for (const auto& t : stypes->aval) {
            sfs << "// Descriptor VA: " << t.get_string("descriptor_va") << "\n";
            sfs << t.get_string("kind", "struct") << " " << t.get_string("name") << " {\n";
            if (const auto* flds = t.get("fields")) {
                for (const auto& f : flds->aval) {
                    sfs << "    " << (f.get_bool("is_var") ? "var " : "let ") << f.get_string("name")
                        << ": Any /* mangled: " << f.get_string("mangled_type") << " */\n";
                }
            }
            sfs << "}\n\n";
        }
        generated_files.push_back(spath.string());
    }

    // 4. Decompile every discovered function into Sources/ReconstructedFunctions.c + manifest.json
    fs::path cpath = root / "Sources" / "ReconstructedFunctions.c";
    std::ofstream cfs(cpath);
    cfs << "/*\n * Reconstructed C Pseudocode by Dylib Studio Ultimate\n"
        << " * Engine: Rizin v0.9.1 + Native Ghidra C++ Decompiler (rz-ghidra v0.9.0 / SLEIGH)\n"
        << " * Source Binary: " << session->binary_path << "\n"
        << " * Disclaimer: Reconstructed pseudocode for engineering comprehension, NOT exact original source.\n"
        << " */\n\n#include <stdint.h>\n#include <stdbool.h>\n\n";

    ds::JsonValue manifest_funcs = ds::JsonValue::array();
    size_t recovered_ok = 0;
    size_t unresolved_cnt = 0;

    if (const auto* farr = fns_j.get("functions")) {
        size_t limit = std::min<size_t>(farr->aval.size(), 200);
        for (size_t i = 0; i < limit; ++i) {
            const auto& f = farr->aval[i];
            uint64_t va = static_cast<uint64_t>(f.get_int("offset", 0));
            uint64_t sz = static_cast<uint64_t>(f.get_int("size", 0));
            std::string name = f.get_string("name", "fcn_" + ds::hex_u64(va));

            char* dec_c = ds_session_decompile_function_json(session, va);
            ds::JsonValue dec;
            bool ok = false;
            if (dec_c) {
                ok = ds::JsonValue::parse(dec_c, dec) && dec.get_bool("ok");
                ds_free_string(dec_c);
            }

            ds::JsonValue mf = ds::JsonValue::object();
            mf.set("name", name);
            mf.set("address", ds::hex_u64(va));
            mf.set("size", sz);
            mf.set("reconstructed_file", "Sources/ReconstructedFunctions.c");
            if (ok) {
                ++recovered_ok;
                const auto* val = dec.get("validation");
                mf.set("status", "recovered");
                mf.set("confidence", val ? val->get_string("confidence", "medium") : "medium");
                mf.set("unresolved_indirect_branches", val ? val->get_int("unresolved_indirect_branches", 0) : 0);
                mf.set("evidence", "Native Ghidra C++ Decompiler (rz-ghidra)");
                cfs << "// ============================================================\n"
                    << "// Function: " << name << " @ " << ds::hex_u64(va) << " (" << sz << " bytes)\n"
                    << "// Confidence: " << mf.get_string("confidence") << "\n"
                    << "// ============================================================\n"
                    << dec.get_string("raw_ghidra_c") << "\n\n";
            } else {
                ++unresolved_cnt;
                mf.set("status", "unresolved");
                mf.set("confidence", "none");
                mf.set("evidence", "Native decompiler could not recover function body; preserved explicitly as unresolved.");
                cfs << "// UNRESOLVED FUNCTION: " << name << " @ " << ds::hex_u64(va) << " (" << sz << " bytes)\n\n";
            }
            manifest_funcs.push_back(std::move(mf));
        }
    }
    cfs.close();
    generated_files.push_back(cpath.string());

    // 5. Write source_recovery_manifest.json
    ds::JsonValue manifest = ds::JsonValue::object();
    manifest.set("source_binary", session->binary_path);
    manifest.set("export_format", fmt);
    manifest.set("buildable_verified", false);
    manifest.set("buildable_note", "Reconstructed pseudocode is provided for analysis and manual refactoring; not verified as directly compilable.");
    manifest.set("recovered_function_count", recovered_ok);
    manifest.set("unresolved_function_count", unresolved_cnt);
    manifest.set("functions", std::move(manifest_funcs));

    fs::path mpath = root / "source_recovery_manifest.json";
    { std::ofstream mfs(mpath); mfs << manifest.dump(); }
    generated_files.push_back(mpath.string());

    // 6. Emit format-specific scaffold (CMake / Theos / Markdown / HTML)
    if (fmt == "theos") {
        fs::path mk = root / "Makefile";
        std::ofstream mfs(mk);
        mfs << "TARGET := iphone:clang:latest:17.0\n"
            << "ARCHS = arm64 arm64e\n"
            << "include $(THEOS)/makefiles/common.mk\n"
            << "TWEAK_NAME = RecoveredProject\n"
            << "RecoveredProject_FILES = Sources/ReconstructedFunctions.c\n"
            << "include $(THEOS_MAKE_PATH)/tweak.mk\n";
        generated_files.push_back(mk.string());
    } else if (fmt == "cmake" || fmt == "xcode") {
        fs::path cm = root / "CMakeLists.txt";
        std::ofstream cmfs(cm);
        cmfs << "cmake_minimum_required(VERSION 3.22)\n"
             << "project(RecoveredSource C)\n"
             << "# NOTE: Reconstructed pseudocode requires manual type/header review before compiling.\n"
             << "add_library(recovered_reference STATIC Sources/ReconstructedFunctions.c)\n";
        generated_files.push_back(cm.string());
    }

    // Markdown & HTML summary reports
    fs::path mdpath = root / "Reports" / "analysis_report.md";
    {
        std::ofstream mdfs(mdpath);
        mdfs << "# Dylib Studio Ultimate — Source Recovery Report\n\n"
             << "- **Binary:** `" << session->binary_path << "`\n"
             << "- **Recovered Functions:** " << recovered_ok << "\n"
             << "- **Unresolved Functions:** " << unresolved_cnt << "\n"
             << "- **Objective-C Classes:** " << objc_j.get_int("class_count", 0) << "\n"
             << "- **Swift Types:** " << swift_j.get_int("type_count", 0) << "\n";
    }
    generated_files.push_back(mdpath.string());

    fs::path htmlpath = root / "Reports" / "analysis_report.html";
    {
        std::ofstream hfs(htmlpath);
        hfs << "<!doctype html><html><head><meta charset='utf-8'><title>Dylib Studio Ultimate Report</title>"
            << "<style>body{font-family:-apple-system,sans-serif;background:#111;color:#eee;padding:24px;}code{color:#c4b5fd;}</style></head>"
            << "<body><h1>Dylib Studio Ultimate — Source Recovery Report</h1>"
            << "<p>Binary: <code>" << session->binary_path << "</code></p>"
            << "<p>Recovered Functions: <b>" << recovered_ok << "</b> | Unresolved: <b>" << unresolved_cnt << "</b></p>"
            << "</body></html>";
    }
    generated_files.push_back(htmlpath.string());

    std::string zip_path;
    if (fmt == "zip") {
        zip_path = root.string() + ".zip";
        char* zres = ds_archive_repack_zip_json(output_dir, zip_path.c_str());
        if (zres) ds_free_string(zres);
    }

    ds::JsonValue files_arr = ds::JsonValue::array();
    for (const auto& f : generated_files) files_arr.push_back(f);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("output_dir", output_dir);
    out.set("export_format", fmt);
    out.set("recovered_functions", recovered_ok);
    out.set("unresolved_functions", unresolved_cnt);
    out.set("manifest_path", mpath.string());
    if (!zip_path.empty()) out.set("zip_path", zip_path);
    out.set("generated_files", std::move(files_arr));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
