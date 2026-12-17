#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <LIEF/MachO.hpp>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace ds {

struct ExtractedString {
    std::string value;
    std::string encoding;
    std::string section;
    std::string category;
    bool safe_ui_editable = true;
    std::string safety_note;
    uint64_t file_offset = 0;
    uint64_t virtual_address = 0;
    size_t byte_length = 0;
};

static std::string classify_string(const std::string& val, const std::string& section, bool& safe_editable, std::string& safety_note) {
    safe_editable = true;
    safety_note = "Safe visible string candidate";

    if (section == "__objc_methname" || section == "__objc_classname" || section == "__objc_methtype" ||
        section == "__swift5_typeref" || section == "__swift5_reflstr") {
        safe_editable = false;
        safety_note = "Runtime metadata identifier (" + section + "): renaming breaks ObjC/Swift dispatch.";
        return "internal_identifier";
    }
    if (val.rfind("http://", 0) == 0 || val.rfind("https://", 0) == 0 || val.rfind("wss://", 0) == 0) {
        return "url";
    }
    if (val.rfind("_", 0) == 0 || val.rfind("$s", 0) == 0 || val.rfind("NS", 0) == 0 ||
        val.rfind("UI", 0) == 0 || val.rfind("CF", 0) == 0 || val.rfind("com.apple.", 0) == 0) {
        if (val.find(' ') == std::string::npos) {
            safe_editable = false;
            safety_note = "Likely internal symbol, class name, or bundle identifier.";
            return "internal_identifier";
        }
    }
    std::string lower = val;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.find("error") != std::string::npos || lower.find("failed") != std::string::npos || lower.find("invalid") != std::string::npos)
        return "error_message";
    if (lower.find("settings") != std::string::npos || lower.find("preferences") != std::string::npos || lower.find("theme") != std::string::npos)
        return "settings_label";
    if (lower.find("menu") != std::string::npos || lower.find("studio") != std::string::npos || lower.find("dashboard") != std::string::npos)
        return "menu_title";
    if (lower.find("alert") != std::string::npos || lower.find("warning") != std::string::npos || lower.find("confirm") != std::string::npos)
        return "alert_message";
    if (lower.find("ok") == 0 || lower.find("cancel") != std::string::npos || lower.find("save") != std::string::npos ||
        lower.find("apply") != std::string::npos || lower.find("export") != std::string::npos)
        return "button_label";
    if (lower.find("copyright") != std::string::npos || lower.find("by ") != std::string::npos || lower.find("version ") != std::string::npos)
        return "developer_branding";
    if (lower.find("debug") != std::string::npos || lower.find("assert") != std::string::npos || lower.find("[log]") != std::string::npos)
        return "debug_string";
    if (val.find(' ') != std::string::npos) return "ui_text";
    return "unknown";
}

static bool is_printable_utf8_string(const uint8_t* p, size_t len) {
    if (len == 0 || !is_valid_utf8(p, len)) return false;
    size_t printable = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = p[i];
        if ((c >= 0x20 && c < 0x7F) || c == '\n' || c == '\t' || c >= 0x80) ++printable;
        else return false;
    }
    return printable == len;
}

} // namespace ds

extern "C" {

char* ds_strings_extract_json(const char* binary_path, size_t min_length) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    if (min_length < 2) min_length = 2;

    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }

    auto fat = LIEF::MachO::Parser::parse(binary_path);
    const LIEF::MachO::Binary* bin = nullptr;
    if (fat && fat->size() > 0) {
        bin = fat->at(0);
        for (size_t i = 0; i < fat->size(); ++i) {
            if (static_cast<uint32_t>(fat->at(i)->header().cpu_type()) == 0x0100000C) {
                bin = fat->at(i);
                break;
            }
        }
    }

    std::vector<ds::ExtractedString> found;
    std::map<std::string, size_t> duplicate_counts;

    auto scan_range = [&](size_t start, size_t size, uint64_t base_va, const std::string& sec_name) {
        size_t end = std::min(raw.size(), start + size);
        // 1. Scan NUL-terminated UTF-8 / ASCII strings
        size_t i = start;
        while (i < end && found.size() < 8000) {
            size_t j = i;
            while (j < end && raw[j] != 0) ++j;
            size_t slen = j - i;
            if (slen >= min_length && slen <= 1024 && ds::is_printable_utf8_string(raw.data() + i, slen)) {
                ds::ExtractedString es;
                es.value.assign(reinterpret_cast<const char*>(raw.data() + i), slen);
                bool has_non_ascii = false;
                for (size_t k = 0; k < slen; ++k) if (raw[i + k] >= 0x80) has_non_ascii = true;
                es.encoding = has_non_ascii ? "UTF-8" : "ASCII";
                es.section = sec_name;
                es.file_offset = i;
                es.virtual_address = base_va + (i - start);
                es.byte_length = slen;
                es.category = ds::classify_string(es.value, sec_name, es.safe_ui_editable, es.safety_note);
                duplicate_counts[es.value]++;
                found.push_back(std::move(es));
            }
            i = j + 1;
        }
        // 2. Scan UTF-16LE strings (e.g. __ustring)
        if (sec_name == "__ustring" || sec_name == "__const" || sec_name == "__data") {
            size_t p = start;
            while (p + 4 <= end && found.size() < 8000) {
                std::string u8;
                size_t q = p;
                while (q + 2 <= end && u8.size() < 512) {
                    uint16_t ch = ds::read_u16_le(raw.data() + q);
                    if (ch == 0) break;
                    if (ch >= 0x20 && ch < 0x7F) {
                        u8.push_back(static_cast<char>(ch));
                    } else if (ch >= 0x0600 && ch <= 0x06FF) {
                        // Arabic BMP range -> UTF-8
                        u8.push_back(static_cast<char>(0xC0 | (ch >> 6)));
                        u8.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
                    } else {
                        u8.clear();
                        break;
                    }
                    q += 2;
                }
                if (u8.size() >= std::max<size_t>(min_length, 4) && q + 2 <= end && ds::read_u16_le(raw.data() + q) == 0) {
                    ds::ExtractedString es;
                    es.value = u8;
                    es.encoding = "UTF-16LE";
                    es.section = sec_name;
                    es.file_offset = p;
                    es.virtual_address = base_va + (p - start);
                    es.byte_length = q - p;
                    es.category = ds::classify_string(es.value, sec_name, es.safe_ui_editable, es.safety_note);
                    duplicate_counts[es.value]++;
                    found.push_back(std::move(es));
                    p = q + 2;
                } else {
                    p += 2;
                }
            }
        }
    };

    if (bin) {
        for (const auto& sec : bin->sections()) {
            const std::string& nm = sec.name();
            if (nm == "__cstring" || nm == "__ustring" || nm == "__const" || nm == "__data" ||
                nm == "__objc_methname" || nm == "__objc_classname" || nm == "__objc_methtype" ||
                nm == "__swift5_reflstr") {
                if (sec.offset() > 0 && sec.size() > 0) {
                    scan_range(sec.offset(), sec.size(), sec.virtual_address(), nm);
                }
            }
        }
    } else {
        scan_range(0, raw.size(), 0, "raw");
    }

    ds::JsonValue arr = ds::JsonValue::array();
    size_t ui_editable_count = 0;
    for (const auto& s : found) {
        if (s.safe_ui_editable) ++ui_editable_count;
        ds::JsonValue sj = ds::JsonValue::object();
        sj.set("value", s.value);
        sj.set("encoding", s.encoding);
        sj.set("section", s.section);
        sj.set("category", s.category);
        sj.set("safe_ui_editable", s.safe_ui_editable);
        sj.set("safety_note", s.safety_note);
        sj.set("file_offset", s.file_offset);
        sj.set("file_offset_hex", ds::hex_u64(s.file_offset));
        sj.set("virtual_address", ds::hex_u64(s.virtual_address));
        sj.set("byte_length", s.byte_length);
        sj.set("duplicate_count", duplicate_counts[s.value]);
        arr.push_back(std::move(sj));
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("total_strings", found.size());
    out.set("safe_ui_editable_count", ui_editable_count);
    out.set("strings", std::move(arr));
    return ds::dup_cstr(out.dump());
}

char* ds_string_patch_json(
    const char* input_binary_path,
    const char* output_binary_path,
    uint64_t file_offset,
    const char* original_utf8,
    const char* replacement_utf8,
    int allow_section_expansion
) {
    if (!input_binary_path || !output_binary_path || !original_utf8 || !replacement_utf8) {
        return ds::make_error_json("INVALID_ARG", "Missing arguments for string patch");
    }
    if (std::string(input_binary_path) == std::string(output_binary_path)) {
        return ds::make_error_json("PRESERVE_ORIGINAL", "Output path must differ from original input binary path");
    }

    std::string orig(original_utf8);
    std::string repl(replacement_utf8);
    if (!ds::is_valid_utf8(reinterpret_cast<const uint8_t*>(repl.data()), repl.size())) {
        return ds::make_error_json("INVALID_UTF8", "Replacement string is not valid UTF-8");
    }

    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(input_binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read input binary");
    }
    if (file_offset + orig.size() >= raw.size()) {
        return ds::make_error_json("OUT_OF_BOUNDS", "Target string offset out of bounds");
    }
    if (std::memcmp(raw.data() + file_offset, orig.data(), orig.size()) != 0 ||
        raw[file_offset + orig.size()] != 0) {
        return ds::make_error_json("MISMATCH", "Bytes at file_offset do not match NUL-terminated original_utf8; refusing unsafe overwrite");
    }

    // Measure available capacity (original length + any contiguous trailing NUL padding, leaving at least 1 NUL)
    size_t max_in_place = orig.size();
    while (file_offset + max_in_place + 1 < raw.size() &&
           raw[file_offset + max_in_place + 1] == 0 &&
           max_in_place < orig.size() + 64) {
        // Only consume trailing NULs if another NUL remains for termination
        if (file_offset + max_in_place + 2 < raw.size() && raw[file_offset + max_in_place + 2] == 0) {
            ++max_in_place;
        } else {
            break;
        }
    }

    std::string orig_sha = ds::sha256_bytes(raw.data(), raw.size());
    std::string strategy = "in_place";

    if (repl.size() <= max_in_place) {
        // Safe in-place replacement (equal, shorter with NUL padding, or UTF-8/Arabic fitting in slot)
        std::vector<uint8_t> orig_bytes(raw.begin() + file_offset, raw.begin() + file_offset + orig.size() + 1);
        std::memcpy(raw.data() + file_offset, repl.data(), repl.size());
        for (size_t k = repl.size(); k <= orig.size(); ++k) {
            raw[file_offset + k] = 0;
        }
        if (!ds::atomic_write_file(output_binary_path, raw.data(), raw.size())) {
            return ds::make_error_json("IO_ERROR", "Failed to write patched binary");
        }
        std::string mod_sha = ds::sha256_bytes(raw.data(), raw.size());

        char* val_cstr = ds_binary_validate_json(output_binary_path);
        ds::JsonValue val_json;
        if (val_cstr) {
            ds::JsonValue::parse(val_cstr, val_json);
            ds_free_string(val_cstr);
        }

        ds::JsonValue out = ds::JsonValue::object();
        out.set("ok", true);
        out.set("strategy", repl.size() == orig.size() ? "equal_length_in_place" : "shorter_nul_padded_in_place");
        out.set("file_offset", file_offset);
        out.set("original_utf8", orig);
        out.set("replacement_utf8", repl);
        out.set("original_byte_len", orig.size());
        out.set("replacement_byte_len", repl.size());
        out.set("available_capacity", max_in_place);
        out.set("original_sha256", orig_sha);
        out.set("modified_sha256", mod_sha);
        out.set("original_bytes_hex", ds::bytes_to_hex(orig_bytes.data(), orig_bytes.size()));
        out.set("code_signature_invalidated", true);
        out.set("validation", std::move(val_json));
        return ds::dup_cstr(out.dump());
    }

    // Replacement is longer than original slot
    if (!allow_section_expansion) {
        ds::JsonValue err = ds::JsonValue::object();
        err.set("ok", false);
        err.set("error_code", "STRING_TOO_LONG");
        err.set("error", "Replacement UTF-8 byte length (" + std::to_string(repl.size()) +
                         ") exceeds safe in-place capacity (" + std::to_string(max_in_place) +
                         "). Enable section expansion or shorten the text to avoid corrupting adjacent data.");
        err.set("original_byte_len", orig.size());
        err.set("replacement_byte_len", repl.size());
        err.set("available_capacity", max_in_place);
        return ds::dup_cstr(err.dump());
    }

    // Expanded string storage via LIEF: add a dedicated __DSTUDIO,__dstr segment with the new string
    // and check whether pointer-based references (e.g. __cfstring data pointers) point to this string.
    auto fat = LIEF::MachO::Parser::parse(input_binary_path);
    if (!fat || fat->size() == 0) {
        return ds::make_error_json("PARSE_ERROR", "LIEF could not parse Mach-O for expanded string reconstruction");
    }
    auto* bin = fat->at(0);
    // Find original VA of the string
    uint64_t orig_va = 0;
    for (const auto& seg : bin->segments()) {
        if (file_offset >= seg.file_offset() && file_offset < seg.file_offset() + seg.file_size()) {
            orig_va = seg.virtual_address() + (file_offset - seg.file_offset());
            break;
        }
    }
    if (orig_va == 0) {
        return ds::make_error_json("UNMAPPED_STRING", "Cannot resolve virtual address for string expansion");
    }

    // Check if any __cfstring or data pointer directly references orig_va that we can safely retarget
    std::vector<uint8_t> seg_data(repl.begin(), repl.end());
    seg_data.push_back(0);
    while (seg_data.size() < 4096) seg_data.push_back(0); // page aligned

    LIEF::MachO::SegmentCommand new_seg("__DSTR", seg_data);
    new_seg.init_protection(1); // VM_PROT_READ
    new_seg.max_protection(1);
    auto new_sec = LIEF::MachO::Section::create("__dstr_ext", seg_data);
    new_sec->segment_name("__DSTR");
    new_seg.add_section(*new_sec);
    auto* added_seg = static_cast<LIEF::MachO::SegmentCommand*>(bin->add(new_seg));
    if (!added_seg) {
        return ds::make_error_json("EXPANSION_FAILED", "LIEF could not allocate new __DSTR segment");
    }
    uint64_t new_str_va = added_seg->virtual_address();

    // Update any 64-bit data pointers (e.g., __cfstring entries) referencing orig_va
    size_t retargeted_refs = 0;
    for (auto& sec : bin->sections()) {
        if (sec.name() == "__cfstring" || sec.name() == "__const" || sec.name() == "__data") {
            auto span = sec.content();
            std::vector<uint8_t> content(span.begin(), span.end());
            bool modified_sec = false;
            for (size_t off = 0; off + 8 <= content.size(); off += 8) {
                uint64_t val = ds::read_u64_le(content.data() + off);
                if (val == orig_va) {
                    for (int b = 0; b < 8; ++b) content[off + b] = static_cast<uint8_t>((new_str_va >> (b * 8)) & 0xFF);
                    // Also update CFString length field if this is __cfstring (+8 bytes after data pointer)
                    if (sec.name() == "__cfstring" && off + 16 <= content.size()) {
                        uint64_t nlen = repl.size();
                        for (int b = 0; b < 8; ++b) content[off + 8 + b] = static_cast<uint8_t>((nlen >> (b * 8)) & 0xFF);
                    }
                    modified_sec = true;
                    ++retargeted_refs;
                }
            }
            if (modified_sec) sec.content(content);
        }
    }

    if (retargeted_refs == 0) {
        // PC-relative ADRP+ADD references in __TEXT cannot be blindly rewritten without full reloc verification
        return ds::make_error_json(
            "EXPANSION_REQUIRES_PC_REL_REWRITE",
            "Longer string (" + std::to_string(repl.size()) + " > " + std::to_string(max_in_place) +
            " bytes) has no pointer-table (__cfstring/__data) references to retarget safely; "
            "PC-relative __TEXT ADRP+ADD references are preserved uncorrupted. Use an equal/shorter string or a CFString target."
        );
    }

    fat->write(output_binary_path);
    std::string mod_sha = ds::sha256_file(output_binary_path);
    char* val_cstr = ds_binary_validate_json(output_binary_path);
    ds::JsonValue val_json;
    if (val_cstr) {
        ds::JsonValue::parse(val_cstr, val_json);
        ds_free_string(val_cstr);
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("strategy", "lief_expanded_segment_retargeted");
    out.set("original_va", ds::hex_u64(orig_va));
    out.set("new_va", ds::hex_u64(new_str_va));
    out.set("retargeted_references", retargeted_refs);
    out.set("original_utf8", orig);
    out.set("replacement_utf8", repl);
    out.set("original_sha256", orig_sha);
    out.set("modified_sha256", mod_sha);
    out.set("code_signature_invalidated", true);
    out.set("validation", std::move(val_json));
    return ds::dup_cstr(out.dump());
}

char* ds_hex_read_json(const char* binary_path, uint64_t offset, size_t length) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    if (length > 65536) length = 65536; // virtualized page cap
    struct stat st{};
    if (::stat(binary_path, &st) != 0) return ds::make_error_json("IO_ERROR", "Cannot stat file");
    uint64_t total = static_cast<uint64_t>(st.st_size);
    if (offset >= total) return ds::make_error_json("OUT_OF_BOUNDS", "Offset beyond EOF");

    size_t to_read = static_cast<size_t>(std::min<uint64_t>(length, total - offset));
    std::vector<uint8_t> buf(to_read);
    std::ifstream ifs(binary_path, std::ios::binary);
    ifs.seekg(static_cast<std::streamoff>(offset));
    ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(to_read));

    std::string ascii;
    ascii.reserve(to_read);
    for (uint8_t b : buf) ascii.push_back((b >= 0x20 && b < 0x7F) ? static_cast<char>(b) : '.');

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("file_size", total);
    out.set("offset", offset);
    out.set("length", to_read);
    out.set("hex", ds::bytes_to_hex(buf.data(), buf.size()));
    out.set("ascii", ascii);
    return ds::dup_cstr(out.dump());
}

char* ds_hex_inspect_types_json(const char* binary_path, uint64_t offset, int big_endian) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    struct stat st{};
    if (::stat(binary_path, &st) != 0) return ds::make_error_json("IO_ERROR", "Cannot stat file");
    uint64_t total = static_cast<uint64_t>(st.st_size);
    if (offset >= total) return ds::make_error_json("OUT_OF_BOUNDS", "Offset beyond EOF");

    uint8_t b[64] = {};
    size_t n = static_cast<size_t>(std::min<uint64_t>(64, total - offset));
    std::ifstream ifs(binary_path, std::ios::binary);
    ifs.seekg(static_cast<std::streamoff>(offset));
    ifs.read(reinterpret_cast<char*>(b), static_cast<std::streamsize>(n));

    auto get_u16 = [&]() -> uint16_t {
        return big_endian ? static_cast<uint16_t>((b[0] << 8) | b[1]) : ds::read_u16_le(b);
    };
    auto get_u32 = [&]() -> uint32_t {
        return big_endian ? ds::read_u32_be(b) : ds::read_u32_le(b);
    };
    auto get_u64 = [&]() -> uint64_t {
        if (!big_endian) return ds::read_u64_le(b);
        return (static_cast<uint64_t>(ds::read_u32_be(b)) << 32) | ds::read_u32_be(b + 4);
    };

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("offset", offset);
    out.set("endianness", big_endian ? "big" : "little");
    out.set("uint8", static_cast<int64_t>(b[0]));
    out.set("int8", static_cast<int64_t>(static_cast<int8_t>(b[0])));
    out.set("bool", b[0] != 0);
    if (n >= 2) {
        uint16_t u16 = get_u16();
        out.set("uint16", static_cast<int64_t>(u16));
        out.set("int16", static_cast<int64_t>(static_cast<int16_t>(u16)));
        // IEEE-754 float16 decode
        int sign = (u16 >> 15) & 1;
        int exp = (u16 >> 10) & 0x1F;
        int frac = u16 & 0x3FF;
        double f16 = (exp == 0) ? std::ldexp(static_cast<double>(frac), -24)
                                : (exp == 31 ? 0.0 : std::ldexp(1.0 + frac / 1024.0, exp - 15));
        if (sign) f16 = -f16;
        out.set("float16", f16);
    }
    if (n >= 4) {
        uint32_t u32 = get_u32();
        float f32 = 0.0f;
        std::memcpy(&f32, &u32, 4);
        out.set("uint32", static_cast<int64_t>(u32));
        out.set("int32", static_cast<int64_t>(static_cast<int32_t>(u32)));
        out.set("float32", static_cast<double>(f32));
    }
    if (n >= 8) {
        uint64_t u64 = get_u64();
        double f64 = 0.0;
        std::memcpy(&f64, &u64, 8);
        out.set("uint64", static_cast<int64_t>(u64));
        out.set("int64", static_cast<int64_t>(u64));
        out.set("pointer", ds::hex_u64(u64));
        out.set("float64", f64);
    }
    std::string utf8_preview;
    for (size_t i = 0; i < n && b[i] != 0; ++i) {
        if (b[i] >= 0x20 && b[i] < 0x7F) utf8_preview.push_back(static_cast<char>(b[i]));
        else break;
    }
    out.set("utf8_preview", utf8_preview);
    out.set("raw_hex_16", ds::bytes_to_hex(b, std::min<size_t>(n, 16)));
    return ds::dup_cstr(out.dump());
}

char* ds_hex_search_pattern_json(const char* binary_path, const char* hex_pattern_with_wildcards, size_t max_results) {
    if (!binary_path || !hex_pattern_with_wildcards) {
        return ds::make_error_json("INVALID_ARG", "Missing search arguments");
    }
    if (max_results == 0 || max_results > 5000) max_results = 500;

    std::vector<int> pattern; // -1 = wildcard ??
    std::istringstream iss(hex_pattern_with_wildcards);
    std::string tok;
    while (iss >> tok) {
        if (tok == "??" || tok == "?" || tok == "**") {
            pattern.push_back(-1);
        } else if (tok.size() == 2) {
            std::vector<uint8_t> b;
            if (!ds::hex_to_bytes(tok, b) || b.size() != 1) {
                return ds::make_error_json("INVALID_PATTERN", "Invalid hex token: " + tok);
            }
            pattern.push_back(b[0]);
        } else {
            return ds::make_error_json("INVALID_PATTERN", "Tokens must be 2 hex chars or ??");
        }
    }
    if (pattern.empty()) return ds::make_error_json("INVALID_PATTERN", "Empty pattern");

    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }

    ds::JsonValue matches = ds::JsonValue::array();
    if (raw.size() >= pattern.size()) {
        for (size_t i = 0; i <= raw.size() - pattern.size() && matches.aval.size() < max_results; ++i) {
            bool ok = true;
            for (size_t j = 0; j < pattern.size(); ++j) {
                if (pattern[j] != -1 && raw[i + j] != static_cast<uint8_t>(pattern[j])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                ds::JsonValue m = ds::JsonValue::object();
                m.set("file_offset", i);
                m.set("file_offset_hex", ds::hex_u64(i));
                m.set("matched_hex", ds::bytes_to_hex(raw.data() + i, pattern.size()));
                matches.push_back(std::move(m));
            }
        }
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("pattern", hex_pattern_with_wildcards);
    out.set("match_count", matches.aval.size());
    out.set("matches", std::move(matches));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
