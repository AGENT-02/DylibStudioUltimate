#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <LIEF/MachO.hpp>
#include <archive.h>
#include <archive_entry.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace ds {

// Compute Jaccard similarity between two token sets
static double jaccard_similarity(const std::set<std::string>& a, const std::set<std::string>& b) {
    if (a.empty() && b.empty()) return 1.0;
    size_t inter = 0;
    for (const auto& x : a) if (b.count(x)) ++inter;
    size_t uni = a.size() + b.size() - inter;
    return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

static std::set<std::string> extract_string_set(const char* binary_path) {
    std::set<std::string> res;
    char* raw_json = ds_strings_extract_json(binary_path, 4);
    if (!raw_json) return res;
    JsonValue j;
    if (JsonValue::parse(raw_json, j)) {
        if (const auto* arr = j.get("strings")) {
            for (const auto& s : arr->aval) {
                std::string v = s.get_string("value");
                if (!v.empty()) res.insert(v);
            }
        }
    }
    ds_free_string(raw_json);
    return res;
}

static bool is_safe_archive_path(const std::string& p) {
    if (p.empty() || p[0] == '/' || p[0] == '\\') return false;
    if (p.find("..") != std::string::npos) {
        fs::path fp(p);
        for (const auto& part : fp) {
            if (part == "..") return false;
        }
    }
    return true;
}

} // namespace ds

extern "C" {

char* ds_compare_binaries_json(const char* binary_a_path, const char* binary_b_path) {
    if (!binary_a_path || !binary_b_path) {
        return ds::make_error_json("INVALID_ARG", "Both binary paths are required");
    }
    auto fat_a = LIEF::MachO::Parser::parse(binary_a_path);
    auto fat_b = LIEF::MachO::Parser::parse(binary_b_path);
    if (!fat_a || !fat_b || fat_a->size() == 0 || fat_b->size() == 0) {
        return ds::make_error_json("PARSE_ERROR", "Failed to parse one or both Mach-O binaries");
    }
    const auto* bin_a = fat_a->at(0);
    const auto* bin_b = fat_b->at(0);

    // Sections diff
    std::map<std::string, uint64_t> secs_a, secs_b;
    for (const auto& s : bin_a->sections()) secs_a[s.segment_name() + "," + s.name()] = s.size();
    for (const auto& s : bin_b->sections()) secs_b[s.segment_name() + "," + s.name()] = s.size();

    ds::JsonValue sec_diffs = ds::JsonValue::array();
    std::set<std::string> all_secs;
    for (const auto& kv : secs_a) all_secs.insert(kv.first);
    for (const auto& kv : secs_b) all_secs.insert(kv.first);
    for (const auto& name : all_secs) {
        bool in_a = secs_a.count(name) > 0;
        bool in_b = secs_b.count(name) > 0;
        if (!in_a || !in_b || secs_a[name] != secs_b[name]) {
            ds::JsonValue d = ds::JsonValue::object();
            d.set("section", name);
            d.set("status", !in_a ? "added" : (!in_b ? "removed" : "size_changed"));
            d.set("size_a", in_a ? secs_a[name] : 0);
            d.set("size_b", in_b ? secs_b[name] : 0);
            sec_diffs.push_back(std::move(d));
        }
    }

    // Dependencies diff
    std::set<std::string> deps_a, deps_b;
    for (const auto& l : bin_a->libraries()) deps_a.insert(l.name());
    for (const auto& l : bin_b->libraries()) deps_b.insert(l.name());
    ds::JsonValue deps_added = ds::JsonValue::array();
    ds::JsonValue deps_removed = ds::JsonValue::array();
    for (const auto& d : deps_b) if (!deps_a.count(d)) deps_added.push_back(d);
    for (const auto& d : deps_a) if (!deps_b.count(d)) deps_removed.push_back(d);

    // Symbols diff
    std::map<std::string, uint64_t> syms_a, syms_b;
    for (const auto& s : bin_a->symbols()) if (!s.name().empty()) syms_a[s.name()] = s.value();
    for (const auto& s : bin_b->symbols()) if (!s.name().empty()) syms_b[s.name()] = s.value();

    std::set<std::string> sym_names_a, sym_names_b;
    for (const auto& kv : syms_a) sym_names_a.insert(kv.first);
    for (const auto& kv : syms_b) sym_names_b.insert(kv.first);

    ds::JsonValue syms_added = ds::JsonValue::array();
    ds::JsonValue syms_removed = ds::JsonValue::array();
    ds::JsonValue syms_shifted = ds::JsonValue::array();
    for (const auto& kv : syms_b) {
        if (!syms_a.count(kv.first)) {
            if (syms_added.aval.size() < 500) syms_added.push_back(kv.first);
        } else if (syms_a[kv.first] != kv.second && syms_shifted.aval.size() < 500) {
            ds::JsonValue sh = ds::JsonValue::object();
            sh.set("name", kv.first);
            sh.set("old_address", ds::hex_u64(syms_a[kv.first]));
            sh.set("new_address", ds::hex_u64(kv.second));
            syms_shifted.push_back(std::move(sh));
        }
    }
    for (const auto& kv : syms_a) {
        if (!syms_b.count(kv.first) && syms_removed.aval.size() < 500) syms_removed.push_back(kv.first);
    }

    // Strings diff
    auto strs_a = ds::extract_string_set(binary_a_path);
    auto strs_b = ds::extract_string_set(binary_b_path);
    ds::JsonValue strs_added = ds::JsonValue::array();
    ds::JsonValue strs_removed = ds::JsonValue::array();
    for (const auto& s : strs_b) if (!strs_a.count(s) && strs_added.aval.size() < 500) strs_added.push_back(s);
    for (const auto& s : strs_a) if (!strs_b.count(s) && strs_removed.aval.size() < 500) strs_removed.push_back(s);

    double sym_sim = ds::jaccard_similarity(sym_names_a, sym_names_b);
    double str_sim = ds::jaccard_similarity(strs_a, strs_b);
    double overall_sim = 0.5 * sym_sim + 0.5 * str_sim;

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("binary_a_sha256", ds::sha256_file(binary_a_path));
    out.set("binary_b_sha256", ds::sha256_file(binary_b_path));
    out.set("symbol_similarity", sym_sim);
    out.set("string_similarity", str_sim);
    out.set("overall_similarity", overall_sim);
    out.set("header_a_ncmds", bin_a->header().nb_cmds());
    out.set("header_b_ncmds", bin_b->header().nb_cmds());
    out.set("section_differences", std::move(sec_diffs));
    out.set("dependencies_added", std::move(deps_added));
    out.set("dependencies_removed", std::move(deps_removed));
    out.set("symbols_added_count", syms_added.aval.size());
    out.set("symbols_removed_count", syms_removed.aval.size());
    out.set("symbols_shifted_count", syms_shifted.aval.size());
    out.set("symbols_added", std::move(syms_added));
    out.set("symbols_removed", std::move(syms_removed));
    out.set("symbols_shifted", std::move(syms_shifted));
    out.set("strings_added", std::move(strs_added));
    out.set("strings_removed", std::move(strs_removed));
    return ds::dup_cstr(out.dump());
}

char* ds_migrate_patches_json(const char* old_binary_path, const char* new_binary_path, const char* patches_json) {
    if (!old_binary_path || !new_binary_path || !patches_json) {
        return ds::make_error_json("INVALID_ARG", "Missing migration arguments");
    }
    ds::JsonValue patches;
    std::string err;
    if (!ds::JsonValue::parse(patches_json, patches, &err) || patches.type != ds::JsonValue::Type::Array) {
        return ds::make_error_json("INVALID_JSON", "patches_json must be a JSON array");
    }

    // Extract strings & symbols from new binary for multi-signal matching
    char* new_strs_c = ds_strings_extract_json(new_binary_path, 2);
    ds::JsonValue new_strs;
    if (new_strs_c) {
        ds::JsonValue::parse(new_strs_c, new_strs);
        ds_free_string(new_strs_c);
    }

    std::vector<uint8_t> new_raw;
    if (!ds::read_file_bytes(new_binary_path, new_raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read new binary");
    }

    auto fat_new = LIEF::MachO::Parser::parse(new_binary_path);
    std::map<std::string, uint64_t> new_syms;
    if (fat_new && fat_new->size() > 0) {
        for (const auto& s : fat_new->at(0)->symbols()) {
            if (!s.name().empty()) new_syms[s.name()] = s.value();
        }
    }

    ds::JsonValue proposals = ds::JsonValue::array();
    size_t exact_cnt = 0, high_cnt = 0, ambig_cnt = 0, unres_cnt = 0, incomp_cnt = 0;

    for (const auto& p : patches.aval) {
        std::string kind = p.get_string("kind", "string");
        std::string orig_text = p.get_string("original_utf8");
        std::string repl_text = p.get_string("replacement_utf8");
        std::string sym_name = p.get_string("symbol");
        uint64_t old_off = static_cast<uint64_t>(p.get_int("file_offset", 0));

        ds::JsonValue prop = ds::JsonValue::object();
        prop.set("kind", kind);
        prop.set("original_utf8", orig_text);
        prop.set("replacement_utf8", repl_text);
        prop.set("old_file_offset", old_off);

        if (kind == "string" && !orig_text.empty()) {
            std::vector<ds::JsonValue> matches;
            if (const auto* sarr = new_strs.get("strings")) {
                for (const auto& s : sarr->aval) {
                    if (s.get_string("value") == orig_text) {
                        matches.push_back(s);
                    }
                }
            }
            if (matches.size() == 1) {
                uint64_t new_off = static_cast<uint64_t>(matches[0].get_int("file_offset"));
                size_t cap = static_cast<size_t>(matches[0].get_int("byte_length"));
                if (repl_text.size() > cap) {
                    prop.set("classification", "incompatible");
                    prop.set("confidence", 0.9);
                    prop.set("reason", "Target string located at " + ds::hex_u64(new_off) +
                                       ", but replacement exceeds in-place capacity (" + std::to_string(repl_text.size()) +
                                       " > " + std::to_string(cap) + ").");
                    ++incomp_cnt;
                } else {
                    prop.set("classification", new_off == old_off ? "exact_match" : "high_confidence_match");
                    prop.set("confidence", new_off == old_off ? 1.0 : 0.95);
                    prop.set("new_file_offset", new_off);
                    prop.set("new_virtual_address", matches[0].get_string("virtual_address"));
                    prop.set("requires_review", false);
                    if (new_off == old_off) ++exact_cnt; else ++high_cnt;
                }
            } else if (matches.size() > 1) {
                prop.set("classification", "ambiguous_match");
                prop.set("confidence", 0.5);
                prop.set("requires_review", true);
                ds::JsonValue cands = ds::JsonValue::array();
                for (const auto& m : matches) cands.push_back(m);
                prop.set("candidates", std::move(cands));
                ++ambig_cnt;
            } else {
                // Fuzzy substring/prefix check
                ds::JsonValue fuzzy = ds::JsonValue::array();
                if (const auto* sarr = new_strs.get("strings")) {
                    for (const auto& s : sarr->aval) {
                        std::string v = s.get_string("value");
                        if (orig_text.size() >= 6 &&
                            (v.find(orig_text.substr(0, orig_text.size() / 2)) != std::string::npos)) {
                            fuzzy.push_back(s);
                            if (fuzzy.aval.size() >= 3) break;
                        }
                    }
                }
                if (!fuzzy.aval.empty()) {
                    prop.set("classification", "ambiguous_match");
                    prop.set("confidence", 0.45);
                    prop.set("requires_review", true);
                    prop.set("candidates", std::move(fuzzy));
                    ++ambig_cnt;
                } else {
                    prop.set("classification", "unresolved");
                    prop.set("confidence", 0.0);
                    prop.set("requires_review", true);
                    ++unres_cnt;
                }
            }
        } else if (!sym_name.empty() && new_syms.count(sym_name)) {
            prop.set("classification", "high_confidence_match");
            prop.set("confidence", 0.92);
            prop.set("new_virtual_address", ds::hex_u64(new_syms[sym_name]));
            prop.set("requires_review", true);
            ++high_cnt;
        } else {
            prop.set("classification", "unresolved");
            prop.set("confidence", 0.0);
            prop.set("requires_review", true);
            ++unres_cnt;
        }
        proposals.push_back(std::move(prop));
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("total_patches", proposals.aval.size());
    out.set("exact_matches", exact_cnt);
    out.set("high_confidence_matches", high_cnt);
    out.set("ambiguous_matches", ambig_cnt);
    out.set("incompatible_matches", incomp_cnt);
    out.set("unresolved_matches", unres_cnt);
    out.set("proposals", std::move(proposals));
    return ds::dup_cstr(out.dump());
}

char* ds_crash_analyze_json(const char* crash_report_text, const char* optional_binary_path, ds_session_t* optional_session) {
    if (!crash_report_text || std::strlen(crash_report_text) == 0) {
        return ds::make_error_json("INVALID_ARG", "crash_report_text is empty");
    }

    std::string text(crash_report_text);
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);

    std::string exception_type = "unknown";
    std::string termination_reason;
    int64_t faulting_thread = -1;
    std::string fault_address;
    ds::JsonValue frames = ds::JsonValue::array();
    ds::JsonValue images = ds::JsonValue::array();
    std::map<std::string, uint64_t> image_uuid_to_load_addr;

    // Detect Apple JSON .ips format (two concatenated JSON docs: header line + body)
    auto first_nl = text.find('\n');
    std::string body_str = text;
    if (first_nl != std::string::npos && text[0] == '{') {
        std::string rest = text.substr(first_nl + 1);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) rest.erase(rest.begin());
        if (!rest.empty() && rest[0] == '{') body_str = rest;
    }

    ds::JsonValue ips;
    if (ds::JsonValue::parse(body_str, ips) && ips.type == ds::JsonValue::Type::Object) {
        out.set("format", "apple_ips_json");
        if (const auto* exc = ips.get("exception")) {
            exception_type = exc->get_string("type", "unknown") + " (" + exc->get_string("signal", "") + ")";
            fault_address = exc->get_string("subtype", "");
        }
        if (const auto* term = ips.get("termination")) {
            termination_reason = term->get_string("indicator", "") + " " + term->get_string("namespace", "");
        }
        faulting_thread = ips.get_int("faultingThread", 0);

        if (const auto* used = ips.get("usedImages")) {
            for (size_t idx = 0; idx < used->aval.size(); ++idx) {
                const auto& img = used->aval[idx];
                ds::JsonValue ij = ds::JsonValue::object();
                std::string uuid = img.get_string("uuid");
                std::string name = img.get_string("name");
                uint64_t base = static_cast<uint64_t>(img.get_int("base", 0));
                ij.set("index", idx);
                ij.set("name", name);
                ij.set("uuid", uuid);
                ij.set("base", ds::hex_u64(base));
                images.push_back(std::move(ij));
                if (!uuid.empty()) {
                    std::string up = uuid;
                    std::transform(up.begin(), up.end(), up.begin(), ::toupper);
                    image_uuid_to_load_addr[up] = base;
                }
            }
        }

        if (const auto* threads = ips.get("threads")) {
            if (faulting_thread >= 0 && static_cast<size_t>(faulting_thread) < threads->aval.size()) {
                const auto& thr = threads->aval[static_cast<size_t>(faulting_thread)];
                if (const auto* frs = thr.get("frames")) {
                    for (size_t i = 0; i < frs->aval.size(); ++i) {
                        const auto& f = frs->aval[i];
                        ds::JsonValue fj = ds::JsonValue::object();
                        uint64_t img_off = static_cast<uint64_t>(f.get_int("imageOffset", 0));
                        int64_t img_idx = f.get_int("imageIndex", -1);
                        fj.set("frame_index", i);
                        fj.set("image_index", img_idx);
                        fj.set("image_offset", ds::hex_u64(img_off));
                        fj.set("image_offset_int", img_off);
                        fj.set("symbol", f.get_string("symbol"));
                        frames.push_back(std::move(fj));
                    }
                }
            }
        }
    } else {
        // Legacy Apple text .crash log parser
        out.set("format", "legacy_apple_crash");
        std::istringstream iss(text);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.rfind("Exception Type:", 0) == 0) exception_type = line.substr(15);
            else if (line.rfind("Termination Reason:", 0) == 0) termination_reason = line.substr(19);
            else if (line.rfind("Crashed Thread:", 0) == 0) {
                try { faulting_thread = std::stoll(line.substr(15)); } catch (...) {}
            } else if (line.find("0x") != std::string::npos && std::isdigit(static_cast<unsigned char>(line[0]))) {
                ds::JsonValue fj = ds::JsonValue::object();
                fj.set("raw_frame", line);
                frames.push_back(std::move(fj));
            }
        }
    }

    // Match imported Mach-O UUID and resolve image-relative addresses
    bool binary_uuid_matched = false;
    std::string matched_binary_uuid;
    ds::JsonValue symbolicated_frames = ds::JsonValue::array();

    if (optional_binary_path && std::strlen(optional_binary_path) > 0) {
        auto fat = LIEF::MachO::Parser::parse(optional_binary_path);
        if (fat && fat->size() > 0) {
            const auto* bin = fat->at(0);
            if (const auto* u = bin->uuid()) {
                std::ostringstream oss;
                for (size_t i = 0; i < u->uuid().size(); ++i) {
                    if (i == 4 || i == 6 || i == 8 || i == 10) oss << '-';
                    char b[4]; std::snprintf(b, sizeof(b), "%02X", u->uuid()[i]);
                    oss << b;
                }
                matched_binary_uuid = oss.str();
                if (image_uuid_to_load_addr.count(matched_binary_uuid)) {
                    binary_uuid_matched = true;
                }
            }
            uint64_t imagebase = bin->imagebase();
            for (const auto& f : frames.aval) {
                uint64_t rel = static_cast<uint64_t>(f.get_int("image_offset_int", 0));
                if (rel == 0) continue;
                uint64_t target_va = imagebase + rel;
                std::string best_sym;
                uint64_t best_addr = 0;
                for (const auto& s : bin->symbols()) {
                    if (s.value() != 0 && s.value() <= target_va && s.value() >= best_addr) {
                        best_addr = s.value();
                        best_sym = s.name();
                    }
                }
                if (!best_sym.empty()) {
                    ds::JsonValue sf = ds::JsonValue::object();
                    sf.set("target_va", ds::hex_u64(target_va));
                    sf.set("resolved_symbol", best_sym);
                    sf.set("symbol_offset", ds::hex_u64(target_va - best_addr));
                    if (optional_session) {
                        char* dec = ds_session_decompile_function_json(optional_session, best_addr);
                        if (dec) {
                            ds::JsonValue dj;
                            if (ds::JsonValue::parse(dec, dj) && dj.get_bool("ok")) {
                                sf.set("decompiled_preview", dj.get_string("c_pseudocode"));
                            }
                            ds_free_string(dec);
                        }
                    }
                    symbolicated_frames.push_back(std::move(sf));
                }
            }
        }
    }

    out.set("exception_type", exception_type);
    out.set("termination_reason", termination_reason);
    out.set("faulting_thread", faulting_thread);
    out.set("fault_address", fault_address);
    out.set("loaded_images", std::move(images));
    out.set("frames", std::move(frames));
    out.set("imported_binary_uuid", matched_binary_uuid);
    out.set("binary_uuid_matched", binary_uuid_matched);
    out.set("symbolicated_frames", std::move(symbolicated_frames));
    out.set("evidence_disclaimer",
            "Symbolicated addresses are confirmed structural evidence when UUID matches; "
            "root-cause hypotheses require runtime reproduction and validation.");
    return ds::dup_cstr(out.dump());
}

char* ds_archive_inspect_json(const char* archive_path) {
    if (!archive_path) return ds::make_error_json("INVALID_ARG", "archive_path is null");
    struct archive* a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    if (archive_read_open_filename(a, archive_path, 16384) != ARCHIVE_OK) {
        std::string err = archive_error_string(a) ? archive_error_string(a) : "Failed to open archive";
        archive_read_free(a);
        return ds::make_error_json("ARCHIVE_OPEN_ERROR", err);
    }

    ds::JsonValue entries = ds::JsonValue::array();
    ds::JsonValue machos = ds::JsonValue::array();
    ds::JsonValue security_warnings = ds::JsonValue::array();
    uint64_t total_uncompressed = 0;
    size_t entry_count = 0;

    struct archive_entry* entry = nullptr;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK && entry_count < 10000) {
        ++entry_count;
        const char* p = archive_entry_pathname(entry);
        std::string path = p ? p : "";
        int64_t sz = archive_entry_size(entry);
        if (sz > 0) total_uncompressed += static_cast<uint64_t>(sz);

        bool unsafe_path = !ds::is_safe_archive_path(path);
        bool is_symlink = (archive_entry_filetype(entry) == AE_IFLNK);
        if (unsafe_path) security_warnings.push_back("Blocked path-traversal entry: " + path);
        if (is_symlink) security_warnings.push_back("Flagged symbolic link entry: " + path);

        if (path.find(".dylib") != std::string::npos || path.find(".framework/") != std::string::npos) {
            machos.push_back(path);
        }

        if (entries.aval.size() < 2000) {
            ds::JsonValue ej = ds::JsonValue::object();
            ej.set("path", path);
            ej.set("size", sz);
            ej.set("is_symlink", is_symlink);
            ej.set("safe_path", !unsafe_path);
            entries.push_back(std::move(ej));
        }
        archive_read_data_skip(a);
    }
    archive_read_close(a);
    archive_read_free(a);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("entry_count", entry_count);
    out.set("total_uncompressed_bytes", total_uncompressed);
    out.set("discovered_binaries", std::move(machos));
    out.set("security_warnings", std::move(security_warnings));
    out.set("entries", std::move(entries));
    return ds::dup_cstr(out.dump());
}

char* ds_archive_extract_safe_json(const char* archive_path, const char* dest_dir, uint64_t max_total_bytes) {
    if (!archive_path || !dest_dir) return ds::make_error_json("INVALID_ARG", "Missing archive extract arguments");
    if (max_total_bytes == 0) max_total_bytes = 256ULL * 1024 * 1024; // 256MB default bomb limit

    std::error_code ec;
    fs::create_directories(dest_dir, ec);
    if (ec) return ds::make_error_json("IO_ERROR", "Cannot create destination directory");

    struct archive* a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    if (archive_read_open_filename(a, archive_path, 16384) != ARCHIVE_OK) {
        std::string err = archive_error_string(a) ? archive_error_string(a) : "Failed to open archive";
        archive_read_free(a);
        return ds::make_error_json("ARCHIVE_OPEN_ERROR", err);
    }

    uint64_t written_total = 0;
    size_t extracted_count = 0;
    size_t skipped_unsafe = 0;
    struct archive_entry* entry = nullptr;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        const char* p = archive_entry_pathname(entry);
        std::string rel = p ? p : "";
        if (!ds::is_safe_archive_path(rel) || archive_entry_filetype(entry) == AE_IFLNK) {
            ++skipped_unsafe;
            archive_read_data_skip(a);
            continue;
        }
        fs::path target = fs::path(dest_dir) / rel;
        if (archive_entry_filetype(entry) == AE_IFDIR) {
            fs::create_directories(target, ec);
            continue;
        }
        fs::create_directories(target.parent_path(), ec);
        std::ofstream ofs(target, std::ios::binary | std::ios::trunc);
        if (!ofs) { archive_read_data_skip(a); continue; }

        char buf[16384];
        la_ssize_t n = 0;
        bool bomb_hit = false;
        while ((n = archive_read_data(a, buf, sizeof(buf))) > 0) {
            written_total += static_cast<uint64_t>(n);
            if (written_total > max_total_bytes) {
                bomb_hit = true;
                break;
            }
            ofs.write(buf, n);
        }
        ofs.close();
        if (bomb_hit) {
            fs::remove(target, ec);
            archive_read_close(a);
            archive_read_free(a);
            return ds::make_error_json("DECOMPRESSION_BOMB_GUARD", "Archive exceeded max_total_bytes extraction limit");
        }
        ++extracted_count;
    }

    archive_read_close(a);
    archive_read_free(a);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("dest_dir", dest_dir);
    out.set("extracted_files", extracted_count);
    out.set("skipped_unsafe_entries", skipped_unsafe);
    out.set("total_bytes_written", written_total);
    return ds::dup_cstr(out.dump());
}

char* ds_archive_repack_zip_json(const char* source_dir, const char* output_zip_path) {
    if (!source_dir || !output_zip_path) return ds::make_error_json("INVALID_ARG", "Missing repack arguments");
    if (!fs::exists(source_dir)) return ds::make_error_json("NOT_FOUND", "source_dir does not exist");

    struct archive* a = archive_write_new();
    archive_write_set_format_zip(a);
    if (archive_write_open_filename(a, output_zip_path) != ARCHIVE_OK) {
        archive_write_free(a);
        return ds::make_error_json("ARCHIVE_WRITE_ERROR", "Cannot create output zip");
    }

    size_t file_count = 0;
    uint64_t total_bytes = 0;
    fs::path base(source_dir);
    for (const auto& dir_entry : fs::recursive_directory_iterator(base)) {
        if (!dir_entry.is_regular_file()) continue;
        std::string rel = fs::relative(dir_entry.path(), base).generic_string();
        std::vector<uint8_t> data;
        if (!ds::read_file_bytes(dir_entry.path().string(), data)) continue;

        struct archive_entry* ae = archive_entry_new();
        archive_entry_set_pathname(ae, rel.c_str());
        archive_entry_set_size(ae, static_cast<la_int64_t>(data.size()));
        archive_entry_set_filetype(ae, AE_IFREG);
        archive_entry_set_perm(ae, 0644);
        archive_write_header(a, ae);
        if (!data.empty()) archive_write_data(a, data.data(), data.size());
        archive_entry_free(ae);
        ++file_count;
        total_bytes += data.size();
    }

    archive_write_close(a);
    archive_write_free(a);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("output_zip_path", output_zip_path);
    out.set("files_packed", file_count);
    out.set("uncompressed_bytes", total_bytes);
    out.set("zip_sha256", ds::sha256_file(output_zip_path));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
