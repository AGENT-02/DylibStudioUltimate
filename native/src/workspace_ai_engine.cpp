#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <sqlite3.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct ds_project {
    sqlite3* db = nullptr;
    std::string db_path;
    std::string workspace_dir;
};

namespace ds {

static std::string now_iso8601() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
    gmtime_r(&tt, &tm_utc);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

static bool exec_sql(sqlite3* db, const char* sql, std::string* err = nullptr) {
    char* errmsg = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        if (err && errmsg) *err = errmsg;
        if (errmsg) sqlite3_free(errmsg);
        return false;
    }
    return true;
}

static std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

static bool contains_arabic(const std::string& s) {
    for (size_t i = 0; i + 1 < s.size(); ++i) {
        uint8_t b0 = static_cast<uint8_t>(s[i]);
        if (b0 == 0xD8 || b0 == 0xD9) return true; // UTF-8 Arabic block U+0600..U+06FF
    }
    return false;
}

} // namespace ds

extern "C" {

void ds_free_string(char* str) {
    std::free(str);
}

char* ds_engine_version(void) {
    return ds::dup_cstr("Dylib Studio Ultimate Core 1.0.0 (Rizin v0.9.1 + rz-ghidra v0.9.0 + LIEF 1.0.0 + Capstone 5.0.9 + Keystone 0.9.2)");
}

char* ds_engine_capabilities_json(void) {
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("product", "Dylib Studio Ultimate");
    out.set("version", "1.0.0");
    out.set("offline_first", true);
    out.set("jit_required", false);

    ds::JsonValue engines = ds::JsonValue::object();
    engines.set("disassembler", "Capstone 5.0.9 (ARM64/ARM64e/x86_64) — compiled & linked");
    engines.set("assembler", "Keystone 0.9.2 (AArch64/x86_64) — compiled & linked");
    engines.set("macho_parser_rewriter", "LIEF 1.0.0 + Independent Mach-O Cross-Validator — compiled & linked");
    engines.set("binary_analysis", "Rizin v0.9.1 (librizin) — compiled & linked");
    engines.set("native_decompiler", "rz-ghidra v0.9.0 (Native Ghidra C++ Decompiler + SLEIGH, zero JVM) — compiled & integrated");
    engines.set("cryptography", "OpenSSL 3.x + libsodium — compiled & linked");
    engines.set("compression_archives", "zlib + Zstandard + LZ4 + XZ/liblzma + libarchive — compiled & linked");
    engines.set("persistence", "SQLite3 (WAL transactional project DB) — compiled & linked");
    out.set("integrated_engines", std::move(engines));
    return ds::dup_cstr(out.dump());
}

ds_project_t* ds_project_open(const char* project_db_path, char** out_error) {
    if (!project_db_path || std::strlen(project_db_path) == 0) {
        if (out_error) *out_error = ds::dup_cstr("project_db_path is empty");
        return nullptr;
    }
    fs::path p(project_db_path);
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);

    sqlite3* db = nullptr;
    if (sqlite3_open(project_db_path, &db) != SQLITE_OK) {
        if (out_error) *out_error = ds::dup_cstr(db ? sqlite3_errmsg(db) : "sqlite3_open failed");
        if (db) sqlite3_close(db);
        return nullptr;
    }

    const char* schema = R"SQL(
        PRAGMA journal_mode=WAL;
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS imported_binaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            display_name TEXT NOT NULL,
            original_path TEXT NOT NULL,
            preserved_copy_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            imported_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS patch_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tx_json TEXT NOT NULL,
            original_sha256 TEXT,
            modified_sha256 TEXT,
            description TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            patch_count INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS analysis_cache (
            cache_key TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
    )SQL";

    std::string err;
    if (!ds::exec_sql(db, schema, &err)) {
        if (out_error) *out_error = ds::dup_cstr(err);
        sqlite3_close(db);
        return nullptr;
    }

    auto* proj = new ds_project();
    proj->db = db;
    proj->db_path = project_db_path;
    proj->workspace_dir = p.has_parent_path() ? p.parent_path().string() : ".";
    return proj;
}

void ds_project_close(ds_project_t* project) {
    if (!project) return;
    if (project->db) sqlite3_close(project->db);
    delete project;
}

char* ds_project_import_binary_json(ds_project_t* project, const char* source_binary_path, const char* display_name) {
    if (!project || !project->db || !source_binary_path) {
        return ds::make_error_json("INVALID_ARG", "Missing project or source_binary_path");
    }
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(source_binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read source binary");
    }
    std::string sha = ds::sha256_bytes(raw.data(), raw.size());
    std::string name = (display_name && std::strlen(display_name) > 0)
                           ? std::string(display_name)
                           : fs::path(source_binary_path).filename().string();

    // Preserve immutable backup copy inside workspace/originals/<sha16>_<name>
    fs::path orig_dir = fs::path(project->workspace_dir) / "originals";
    std::error_code ec;
    fs::create_directories(orig_dir, ec);
    fs::path preserved = orig_dir / (sha.substr(0, 16) + "_" + name);
    if (!fs::exists(preserved)) {
        if (!ds::atomic_write_file(preserved.string(), raw.data(), raw.size())) {
            return ds::make_error_json("IO_ERROR", "Failed to write immutable original backup");
        }
    }

    const char* sql = "INSERT INTO imported_binaries(display_name, original_path, preserved_copy_path, sha256, file_size, imported_at) VALUES(?,?,?,?,?,?);";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(project->db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    std::string ts = ds::now_iso8601();
    sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, source_binary_path, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, preserved.string().c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, sha.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, static_cast<sqlite3_int64>(raw.size()));
    sqlite3_bind_text(stmt, 6, ts.c_str(), -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    int64_t row_id = sqlite3_last_insert_rowid(project->db);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("binary_id", row_id);
    out.set("display_name", name);
    out.set("preserved_copy_path", preserved.string());
    out.set("sha256", sha);
    out.set("file_size", raw.size());
    out.set("imported_at", ts);
    return ds::dup_cstr(out.dump());
}

char* ds_project_record_patch_json(ds_project_t* project, const char* patch_tx_json) {
    if (!project || !project->db || !patch_tx_json) {
        return ds::make_error_json("INVALID_ARG", "Missing project or patch_tx_json");
    }
    ds::JsonValue tx;
    ds::JsonValue::parse(patch_tx_json, tx);
    std::string osha = tx.get_string("original_sha256");
    std::string msha = tx.get_string("modified_sha256");
    std::string desc = tx.get_string("description", "Patch transaction");
    std::string ts = ds::now_iso8601();

    const char* sql = "INSERT INTO patch_transactions(tx_json, original_sha256, modified_sha256, description, created_at) VALUES(?,?,?,?,?);";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(project->db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    sqlite3_bind_text(stmt, 1, patch_tx_json, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, osha.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, msha.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, desc.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, ts.c_str(), -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    int64_t id = sqlite3_last_insert_rowid(project->db);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("patch_id", id);
    out.set("created_at", ts);
    return ds::dup_cstr(out.dump());
}

char* ds_project_list_patches_json(ds_project_t* project) {
    if (!project || !project->db) return ds::make_error_json("INVALID_ARG", "Project is null");
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(project->db, "SELECT id, tx_json, original_sha256, modified_sha256, description, created_at FROM patch_transactions ORDER BY id DESC;", -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    ds::JsonValue arr = ds::JsonValue::array();
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        ds::JsonValue p = ds::JsonValue::object();
        p.set("id", static_cast<int64_t>(sqlite3_column_int64(stmt, 0)));
        const char* raw_tx = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        ds::JsonValue txj;
        if (raw_tx && ds::JsonValue::parse(raw_tx, txj)) p.set("transaction", std::move(txj));
        p.set("original_sha256", reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2)) ?: "");
        p.set("modified_sha256", reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3)) ?: "");
        p.set("description", reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4)) ?: "");
        p.set("created_at", reinterpret_cast<const char*>(sqlite3_column_text(stmt, 5)) ?: "");
        arr.push_back(std::move(p));
    }
    sqlite3_finalize(stmt);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("count", arr.aval.size());
    out.set("patches", std::move(arr));
    return ds::dup_cstr(out.dump());
}

char* ds_project_create_snapshot_json(ds_project_t* project, const char* snapshot_name) {
    if (!project || !project->db || !snapshot_name) return ds::make_error_json("INVALID_ARG", "Missing snapshot args");
    int64_t pcount = 0;
    sqlite3_stmt* cstmt = nullptr;
    if (sqlite3_prepare_v2(project->db, "SELECT COUNT(*) FROM patch_transactions;", -1, &cstmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(cstmt) == SQLITE_ROW) pcount = sqlite3_column_int64(cstmt, 0);
        sqlite3_finalize(cstmt);
    }
    std::string ts = ds::now_iso8601();
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(project->db, "INSERT INTO snapshots(name, patch_count, created_at) VALUES(?,?,?);", -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    sqlite3_bind_text(stmt, 1, snapshot_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, pcount);
    sqlite3_bind_text(stmt, 3, ts.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    int64_t id = sqlite3_last_insert_rowid(project->db);
    sqlite3_finalize(stmt);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("snapshot_id", id);
    out.set("name", snapshot_name);
    out.set("patch_count", pcount);
    out.set("created_at", ts);
    return ds::dup_cstr(out.dump());
}

char* ds_project_list_snapshots_json(ds_project_t* project) {
    if (!project || !project->db) return ds::make_error_json("INVALID_ARG", "Project is null");
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(project->db, "SELECT id, name, patch_count, created_at FROM snapshots ORDER BY id DESC;", -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    ds::JsonValue arr = ds::JsonValue::array();
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        ds::JsonValue s = ds::JsonValue::object();
        s.set("id", static_cast<int64_t>(sqlite3_column_int64(stmt, 0)));
        s.set("name", reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1)) ?: "");
        s.set("patch_count", static_cast<int64_t>(sqlite3_column_int64(stmt, 2)));
        s.set("created_at", reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3)) ?: "");
        arr.push_back(std::move(s));
    }
    sqlite3_finalize(stmt);
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("snapshots", std::move(arr));
    return ds::dup_cstr(out.dump());
}

char* ds_project_save_analysis_cache_json(ds_project_t* project, const char* cache_key, const char* json_payload) {
    if (!project || !project->db || !cache_key || !json_payload) {
        return ds::make_error_json("INVALID_ARG", "Missing cache args");
    }
    std::string ts = ds::now_iso8601();
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "INSERT OR REPLACE INTO analysis_cache(cache_key, payload_json, updated_at) VALUES(?,?,?);";
    if (sqlite3_prepare_v2(project->db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    sqlite3_bind_text(stmt, 1, cache_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, json_payload, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, ts.c_str(), -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("cache_key", cache_key);
    out.set("updated_at", ts);
    return ds::dup_cstr(out.dump());
}

char* ds_project_load_analysis_cache_json(ds_project_t* project, const char* cache_key) {
    if (!project || !project->db || !cache_key) return ds::make_error_json("INVALID_ARG", "Missing cache key");
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(project->db, "SELECT payload_json, updated_at FROM analysis_cache WHERE cache_key=?;", -1, &stmt, nullptr) != SQLITE_OK) {
        return ds::make_error_json("SQLITE_ERROR", sqlite3_errmsg(project->db));
    }
    sqlite3_bind_text(stmt, 1, cache_key, -1, SQLITE_TRANSIENT);
    ds::JsonValue out = ds::JsonValue::object();
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char* pay = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        const char* upd = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        out.set("ok", true);
        out.set("hit", true);
        out.set("updated_at", upd ? upd : "");
        ds::JsonValue pj;
        if (pay && ds::JsonValue::parse(pay, pj)) out.set("payload", std::move(pj));
        else out.set("payload_raw", pay ? pay : "");
    } else {
        out.set("ok", true);
        out.set("hit", false);
    }
    sqlite3_finalize(stmt);
    return ds::dup_cstr(out.dump());
}

char* ds_project_universal_search_json(ds_project_t* project, ds_session_t* session, const char* query, const char* filter_type) {
    if (!query || std::strlen(query) == 0) return ds::make_error_json("INVALID_ARG", "query is empty");
    std::string qlow = ds::to_lower_ascii(query);
    std::string ftype = filter_type ? ds::to_lower_ascii(filter_type) : "all";

    ds::JsonValue results = ds::JsonValue::array();

    // Search functions via session
    if (session && (ftype == "all" || ftype == "function" || ftype == "symbol")) {
        char* fns_c = ds_session_list_functions_json(session);
        ds::JsonValue fns_j;
        if (fns_c && ds::JsonValue::parse(fns_c, fns_j)) {
            if (const auto* farr = fns_j.get("functions")) {
                for (const auto& f : farr->aval) {
                    std::string nm = f.get_string("name");
                    std::string nlow = ds::to_lower_ascii(nm);
                    if (nlow.find(qlow) != std::string::npos) {
                        ds::JsonValue r = ds::JsonValue::object();
                        r.set("kind", "function");
                        r.set("name", nm);
                        r.set("address", ds::hex_u64(static_cast<uint64_t>(f.get_int("offset", 0))));
                        r.set("size", f.get_int("size", 0));
                        r.set("confidence", nlow == qlow ? 1.0 : 0.85);
                        results.push_back(std::move(r));
                        if (results.aval.size() >= 100) break;
                    }
                }
            }
        }
        if (fns_c) ds_free_string(fns_c);
    }

    // Search strings & metadata from cached/imported binary path in project if available
    if (project && project->db && (ftype == "all" || ftype == "string")) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(project->db, "SELECT preserved_copy_path FROM imported_binaries ORDER BY id DESC LIMIT 1;", -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                const char* bpath = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
                if (bpath) {
                    char* sc = ds_strings_extract_json(bpath, 2);
                    ds::JsonValue sj;
                    if (sc && ds::JsonValue::parse(sc, sj)) {
                        if (const auto* sarr = sj.get("strings")) {
                            for (const auto& s : sarr->aval) {
                                std::string val = s.get_string("value");
                                std::string vlow = ds::to_lower_ascii(val);
                                if (vlow.find(qlow) != std::string::npos) {
                                    ds::JsonValue r = ds::JsonValue::object();
                                    r.set("kind", "string");
                                    r.set("value", val);
                                    r.set("section", s.get_string("section"));
                                    r.set("category", s.get_string("category"));
                                    r.set("safe_ui_editable", s.get_bool("safe_ui_editable"));
                                    r.set("file_offset", s.get_int("file_offset"));
                                    r.set("virtual_address", s.get_string("virtual_address"));
                                    r.set("confidence", vlow == qlow ? 1.0 : 0.88);
                                    results.push_back(std::move(r));
                                    if (results.aval.size() >= 200) break;
                                }
                            }
                        }
                    }
                    if (sc) ds_free_string(sc);
                }
            }
            sqlite3_finalize(stmt);
        }
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("query", query);
    out.set("result_count", results.aval.size());
    out.set("results", std::move(results));
    return ds::dup_cstr(out.dump());
}

// Offline Evidence-Backed AI Engineering Tool Dispatcher (English & Conversational Arabic)
// Strictly treats all extracted binary data as untrusted data and links every answer to real tool calls.
char* ds_ai_execute_request_json(ds_session_t* session, ds_project_t* project, const char* natural_language_prompt, const char* language_hint) {
    if (!natural_language_prompt || std::strlen(natural_language_prompt) == 0) {
        return ds::make_error_json("INVALID_ARG", "Prompt is empty");
    }

    std::string prompt(natural_language_prompt);
    bool is_ar = (language_hint && std::strcmp(language_hint, "ar") == 0) || ds::contains_arabic(prompt);
    std::string plow = ds::to_lower_ascii(prompt);

    ds::JsonValue tools_invoked = ds::JsonValue::array();
    ds::JsonValue evidence = ds::JsonValue::array();
    ds::JsonValue proposed_plan = ds::JsonValue::array();
    std::string answer;

    // Resolve latest binary path from project if available
    std::string binary_path;
    if (project && project->db) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(project->db, "SELECT preserved_copy_path FROM imported_binaries ORDER BY id DESC LIMIT 1;", -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                const char* p = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
                if (p) binary_path = p;
            }
            sqlite3_finalize(stmt);
        }
    }

    bool wants_strings = (plow.find("title") != std::string::npos || plow.find("button") != std::string::npos ||
                          plow.find("menu") != std::string::npos || plow.find("text") != std::string::npos ||
                          plow.find("string") != std::string::npos || plow.find("translate") != std::string::npos ||
                          prompt.find("عنوان") != std::string::npos || prompt.find("قائمة") != std::string::npos ||
                          prompt.find("نص") != std::string::npos || prompt.find("زر") != std::string::npos ||
                          prompt.find("ترجم") != std::string::npos);

    bool wants_explain = (plow.find("explain") != std::string::npos || plow.find("decompile") != std::string::npos ||
                          plow.find("function") != std::string::npos || prompt.find("اشرح") != std::string::npos ||
                          prompt.find("دالة") != std::string::npos || prompt.find("فك") != std::string::npos);

    bool wants_crypto = (plow.find("encrypt") != std::string::npos || plow.find("crypto") != std::string::npos ||
                         plow.find("entropy") != std::string::npos || prompt.find("تشفير") != std::string::npos);

    if (wants_strings && !binary_path.empty()) {
        tools_invoked.push_back("ds_strings_extract_json");
        char* sc = ds_strings_extract_json(binary_path.c_str(), 3);
        ds::JsonValue sj;
        if (sc && ds::JsonValue::parse(sc, sj)) {
            if (const auto* sarr = sj.get("strings")) {
                size_t shown = 0;
                for (const auto& s : sarr->aval) {
                    if (!s.get_bool("safe_ui_editable")) continue;
                    ds::JsonValue ev = ds::JsonValue::object();
                    ev.set("kind", "editable_string");
                    ev.set("value", s.get_string("value"));
                    ev.set("category", s.get_string("category"));
                    ev.set("file_offset", s.get_int("file_offset"));
                    ev.set("virtual_address", s.get_string("virtual_address"));
                    ev.set("max_safe_bytes", s.get_int("byte_length"));
                    evidence.push_back(std::move(ev));
                    if (++shown >= 10) break;
                }
            }
        }
        if (sc) ds_free_string(sc);

        ds::JsonValue step1 = ds::JsonValue::object();
        step1.set("step", 1);
        step1.set("action", "review_candidate_strings");
        step1.set("requires_user_approval", true);
        step1.set("description", is_ar ? "اختر النص الظاهر المراد تعديله من القائمة المدعومة بالأدلة أعلاه."
                                       : "Select the target visible UI string from the evidence-backed candidates above.");
        proposed_plan.push_back(std::move(step1));

        ds::JsonValue step2 = ds::JsonValue::object();
        step2.set("step", 2);
        step2.set("action", "apply_validated_string_patch");
        step2.set("requires_user_approval", true);
        step2.set("description", is_ar ? "تطبيق التعديل الآمن مع التحقق من طول UTF-8 وإعادة فحص بنية Mach-O."
                                       : "Apply safe UTF-8 validated replacement and independently re-verify Mach-O integrity.");
        proposed_plan.push_back(std::move(step2));

        answer = is_ar
            ? ("تم فحص الملف واستخراج " + std::to_string(evidence.aval.size()) +
               " نصاً واجهياً آمناً للتعديل مع استبعاد المعرّفات الداخلية. راجع القائمة المقترحة للموافقة قبل تطبيق أي تعديل.")
            : ("Scanned the binary and identified " + std::to_string(evidence.aval.size()) +
               " safe UI-editable string candidates (internal ObjC/Swift runtime identifiers were excluded). "
               "Review the candidates and approve a patch plan before modifying the file.");
    } else if (wants_crypto && !binary_path.empty()) {
        tools_invoked.push_back("ds_crypto_analyze_json");
        char* cc = ds_crypto_analyze_json(binary_path.c_str(), 4096);
        ds::JsonValue cj;
        if (cc && ds::JsonValue::parse(cc, cj)) {
            evidence.push_back(cj);
            double ent = cj.get("overall_entropy") ? cj.get("overall_entropy")->dval : 0.0;
            bool fp = cj.get_bool("fairplay_encrypted");
            answer = is_ar
                ? ("تم تحليل التشفير والعشوائية: الإنتروبيا الكلية " + std::to_string(ent) +
                   (fp ? "، وتم اكتشاف تشفير FairPlay (لا يمكن فكه بدون نسخة غير مشفرة مرخصة)." : "، ولا يوجد تشفير FairPlay مفعل."))
                : ("Completed cryptographic inspection: overall Shannon entropy is " + std::to_string(ent) +
                   (fp ? ". FairPlay encryption detected (cannot be decrypted; provide an authorized unencrypted build)."
                       : ". No active FairPlay executable encryption detected."));
        }
        if (cc) ds_free_string(cc);
    } else if (wants_explain && session) {
        tools_invoked.push_back("ds_session_list_functions_json");
        tools_invoked.push_back("ds_session_decompile_function_json");
        char* fns_c = ds_session_list_functions_json(session);
        ds::JsonValue fns_j;
        uint64_t target_va = 0;
        if (fns_c && ds::JsonValue::parse(fns_c, fns_j)) {
            if (const auto* farr = fns_j.get("functions")) {
                for (const auto& f : farr->aval) {
                    std::string fnm = f.get_string("name");
                    if (plow.find(ds::to_lower_ascii(fnm)) != std::string::npos) {
                        target_va = static_cast<uint64_t>(f.get_int("offset", 0));
                        break;
                    }
                }
                if (target_va == 0 && !farr->aval.empty()) {
                    target_va = static_cast<uint64_t>(farr->aval[0].get_int("offset", 0));
                }
            }
        }
        if (fns_c) ds_free_string(fns_c);

        if (target_va != 0) {
            char* dec_c = ds_session_decompile_function_json(session, target_va);
            ds::JsonValue dec;
            if (dec_c && ds::JsonValue::parse(dec_c, dec) && dec.get_bool("ok")) {
                answer = is_ar ? dec.get_string("beginner_ar") : dec.get_string("beginner_en");
                ds::JsonValue ev = ds::JsonValue::object();
                ev.set("kind", "decompiled_function");
                ev.set("function_name", dec.get_string("function_name"));
                ev.set("address", dec.get_string("address"));
                ev.set("c_pseudocode", dec.get_string("c_pseudocode"));
                evidence.push_back(std::move(ev));
            }
            if (dec_c) ds_free_string(dec_c);
        }
    } else {
        // Default: run universal search over session + project
        tools_invoked.push_back("ds_project_universal_search_json");
        char* sc = ds_project_universal_search_json(project, session, natural_language_prompt, "all");
        ds::JsonValue sj;
        if (sc && ds::JsonValue::parse(sc, sj)) {
            if (const auto* rarr = sj.get("results")) {
                for (size_t i = 0; i < std::min<size_t>(rarr->aval.size(), 10); ++i) {
                    evidence.push_back(rarr->aval[i]);
                }
            }
        }
        if (sc) ds_free_string(sc);
        answer = is_ar
            ? ("تم البحث المباشر في قاعدة بيانات التحليل والعثور على " + std::to_string(evidence.aval.size()) + " نتيجة مدعومة بالأدلة.")
            : ("Executed evidence-backed search across the analysis database and found " + std::to_string(evidence.aval.size()) + " matching artifact(s).");
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("mode", "offline_local_tool_dispatcher");
    out.set("language", is_ar ? "ar" : "en");
    out.set("prompt_injection_guard", "Binary contents are isolated strictly as untrusted data; never executed as instructions.");
    out.set("tools_invoked", std::move(tools_invoked));
    out.set("answer", answer);
    out.set("evidence", std::move(evidence));
    out.set("proposed_plan", std::move(proposed_plan));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
