#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <LIEF/MachO.hpp>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <vector>

namespace ds {

// Independent Mach-O header & code-signature parser for cross-validation against LIEF
struct IndependentMachOSummary {
    bool valid = false;
    bool is_fat = false;
    uint32_t magic = 0;
    uint32_t nfat_arch = 0;
    uint32_t cputype = 0;
    uint32_t cpusubtype = 0;
    uint32_t filetype = 0;
    uint32_t ncmds = 0;
    uint32_t sizeofcmds = 0;
    uint32_t flags = 0;
    bool has_encryption_info = false;
    uint32_t cryptid = 0;
    uint64_t cryptoff = 0;
    uint64_t cryptsize = 0;
    bool has_code_signature = false;
    uint32_t codesig_off = 0;
    uint32_t codesig_size = 0;
    std::string entitlements_xml;
    std::vector<std::string> warnings;
};

static std::string cpu_type_name(uint32_t cputype, uint32_t cpusubtype) {
    uint32_t masked_sub = cpusubtype & 0x00FFFFFF;
    if (cputype == 0x0100000C) { // CPU_TYPE_ARM64
        if (masked_sub == 2) return "arm64e";
        return "arm64";
    }
    if (cputype == 0x01000007) return "x86_64";
    if (cputype == 0x0000000C) return "arm";
    if (cputype == 0x00000007) return "x86";
    return "unknown(" + hex_u64(cputype) + ")";
}

static std::string filetype_name(uint32_t ft) {
    switch (ft) {
        case 1: return "MH_OBJECT";
        case 2: return "MH_EXECUTE";
        case 6: return "MH_DYLIB";
        case 7: return "MH_DYLINKER";
        case 8: return "MH_BUNDLE";
        case 10: return "MH_DSYM";
        case 11: return "MH_KEXT_BUNDLE";
        default: return "MH_UNKNOWN(" + std::to_string(ft) + ")";
    }
}

static IndependentMachOSummary parse_independent_macho(const std::vector<uint8_t>& buf) {
    IndependentMachOSummary res;
    if (buf.size() < 32) {
        res.warnings.push_back("File too small (<32 bytes) for Mach-O header");
        return res;
    }
    uint32_t magic = read_u32_le(buf.data());
    uint32_t magic_be = read_u32_be(buf.data());
    size_t slice_off = 0;
    size_t slice_len = buf.size();

    if (magic_be == 0xCAFEBABE || magic_be == 0xCAFEBABF) {
        res.is_fat = true;
        res.magic = magic_be;
        res.nfat_arch = read_u32_be(buf.data() + 4);
        if (res.nfat_arch == 0 || res.nfat_arch > 64) {
            res.warnings.push_back("Invalid or excessive FAT nfat_arch count");
            return res;
        }
        bool is_fat64 = (magic_be == 0xCAFEBABF);
        size_t entry_sz = is_fat64 ? 32 : 20;
        if (8 + res.nfat_arch * entry_sz > buf.size()) {
            res.warnings.push_back("Truncated FAT header");
            return res;
        }
        // Pick arm64/arm64e slice first if available, else first slice
        size_t chosen = 0;
        for (uint32_t i = 0; i < res.nfat_arch; ++i) {
            size_t eoff = 8 + i * entry_sz;
            uint32_t ct = read_u32_be(buf.data() + eoff);
            if (ct == 0x0100000C) {
                chosen = i;
                break;
            }
        }
        size_t eoff = 8 + chosen * entry_sz;
        if (is_fat64) {
            slice_off = (static_cast<uint64_t>(read_u32_be(buf.data() + eoff + 8)) << 32) |
                        read_u32_be(buf.data() + eoff + 12);
            slice_len = (static_cast<uint64_t>(read_u32_be(buf.data() + eoff + 16)) << 32) |
                        read_u32_be(buf.data() + eoff + 20);
        } else {
            slice_off = read_u32_be(buf.data() + eoff + 8);
            slice_len = read_u32_be(buf.data() + eoff + 12);
        }
        if (slice_off + 32 > buf.size() || slice_off + slice_len > buf.size()) {
            res.warnings.push_back("FAT slice out of file bounds");
            return res;
        }
        magic = read_u32_le(buf.data() + slice_off);
    }

    if (magic != 0xFEEDFACF) {
        res.warnings.push_back("Unsupported Mach-O magic (expected MH_MAGIC_64 0xfeedfacf): " + hex_u64(magic));
        return res;
    }

    const uint8_t* base = buf.data() + slice_off;
    res.magic = magic;
    res.cputype = read_u32_le(base + 4);
    res.cpusubtype = read_u32_le(base + 8);
    res.filetype = read_u32_le(base + 12);
    res.ncmds = read_u32_le(base + 16);
    res.sizeofcmds = read_u32_le(base + 20);
    res.flags = read_u32_le(base + 24);

    if (32ULL + res.sizeofcmds > slice_len) {
        res.warnings.push_back("Load commands exceed slice length");
        return res;
    }

    size_t pos = 32;
    for (uint32_t i = 0; i < res.ncmds; ++i) {
        if (pos + 8 > 32ULL + res.sizeofcmds) {
            res.warnings.push_back("Truncated load command at index " + std::to_string(i));
            return res;
        }
        uint32_t cmd = read_u32_le(base + pos);
        uint32_t cmdsize = read_u32_le(base + pos + 4);
        if (cmdsize < 8 || pos + cmdsize > 32ULL + res.sizeofcmds) {
            res.warnings.push_back("Invalid load command size at index " + std::to_string(i));
            return res;
        }
        if (cmd == 0x2C && cmdsize >= 24) { // LC_ENCRYPTION_INFO_64
            res.has_encryption_info = true;
            res.cryptoff = read_u32_le(base + pos + 8);
            res.cryptsize = read_u32_le(base + pos + 12);
            res.cryptid = read_u32_le(base + pos + 16);
        } else if (cmd == 0x1D && cmdsize >= 16) { // LC_CODE_SIGNATURE
            res.has_code_signature = true;
            res.codesig_off = read_u32_le(base + pos + 8);
            res.codesig_size = read_u32_le(base + pos + 12);
            if (static_cast<uint64_t>(res.codesig_off) + res.codesig_size <= slice_len && res.codesig_size >= 12) {
                // Parse Apple SuperBlob (0xFADE0CC0) for embedded entitlements (0xFADE7171)
                const uint8_t* sb = base + res.codesig_off;
                uint32_t sb_magic = read_u32_be(sb);
                if (sb_magic == 0xFADE0CC0) {
                    uint32_t count = read_u32_be(sb + 8);
                    if (count <= 64 && 12 + count * 8 <= res.codesig_size) {
                        for (uint32_t j = 0; j < count; ++j) {
                            uint32_t blob_off = read_u32_be(sb + 12 + j * 8 + 4);
                            if (blob_off + 8 <= res.codesig_size) {
                                uint32_t bmagic = read_u32_be(sb + blob_off);
                                uint32_t blen = read_u32_be(sb + blob_off + 4);
                                if (bmagic == 0xFADE7171 && blen > 8 && blob_off + blen <= res.codesig_size) {
                                    res.entitlements_xml.assign(
                                        reinterpret_cast<const char*>(sb + blob_off + 8),
                                        blen - 8
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        pos += cmdsize;
    }

    res.valid = true;
    return res;
}

static JsonValue build_slice_json(const LIEF::MachO::Binary& bin, size_t slice_idx) {
    JsonValue s = JsonValue::object();
    s.set("slice_index", slice_idx);

    const auto& hdr = bin.header();
    JsonValue hj = JsonValue::object();
    hj.set("magic", hex_u64(static_cast<uint32_t>(hdr.magic())));
    hj.set("cpu_type", static_cast<int64_t>(hdr.cpu_type()));
    hj.set("cpu_subtype", static_cast<int64_t>(hdr.cpu_subtype()));
    hj.set("architecture", cpu_type_name(static_cast<uint32_t>(hdr.cpu_type()), hdr.cpu_subtype()));
    hj.set("is_arm64e", (static_cast<uint32_t>(hdr.cpu_type()) == 0x0100000C) && ((hdr.cpu_subtype() & 0x00FFFFFF) == 2));
    hj.set("file_type", filetype_name(static_cast<uint32_t>(hdr.file_type())));
    hj.set("nb_cmds", hdr.nb_cmds());
    hj.set("sizeof_cmds", hdr.sizeof_cmds());
    hj.set("flags", hex_u64(hdr.flags()));
    hj.set("is_pie", bin.is_pie());
    hj.set("imagebase", hex_u64(bin.imagebase()));
    hj.set("virtual_size", bin.virtual_size());
    s.set("header", std::move(hj));

    // UUID
    if (const auto* uuid = bin.uuid()) {
        std::ostringstream oss;
        const auto& u = uuid->uuid();
        for (size_t i = 0; i < u.size(); ++i) {
            if (i == 4 || i == 6 || i == 8 || i == 10) oss << '-';
            char b[4];
            std::snprintf(b, sizeof(b), "%02X", u[i]);
            oss << b;
        }
        s.set("uuid", oss.str());
    } else {
        s.set("uuid", "");
    }

    // Build version / deployment target
    if (const auto* bv = bin.build_version()) {
        JsonValue bvj = JsonValue::object();
        bvj.set("platform", static_cast<int64_t>(bv->platform()));
        auto m = bv->minos();
        auto sdk = bv->sdk();
        bvj.set("minos", std::to_string(m[0]) + "." + std::to_string(m[1]) + "." + std::to_string(m[2]));
        bvj.set("sdk", std::to_string(sdk[0]) + "." + std::to_string(sdk[1]) + "." + std::to_string(sdk[2]));
        s.set("build_version", std::move(bvj));
    }

    // Segments & Sections
    JsonValue segs = JsonValue::array();
    JsonValue secs = JsonValue::array();
    for (const auto& seg : bin.segments()) {
        JsonValue sj = JsonValue::object();
        sj.set("name", seg.name());
        sj.set("virtual_address", hex_u64(seg.virtual_address()));
        sj.set("virtual_size", seg.virtual_size());
        sj.set("file_offset", seg.file_offset());
        sj.set("file_size", seg.file_size());
        sj.set("max_protection", seg.max_protection());
        sj.set("init_protection", seg.init_protection());
        sj.set("numberof_sections", seg.numberof_sections());
        segs.push_back(std::move(sj));

        for (const auto& sec : seg.sections()) {
            JsonValue cj = JsonValue::object();
            cj.set("segment", seg.name());
            cj.set("name", sec.name());
            cj.set("virtual_address", hex_u64(sec.virtual_address()));
            cj.set("virtual_address_int", sec.virtual_address());
            cj.set("size", sec.size());
            cj.set("offset", sec.offset());
            cj.set("alignment", sec.alignment());
            cj.set("flags", hex_u64(static_cast<uint64_t>(sec.flags())));
            cj.set("entropy", sec.entropy());
            secs.push_back(std::move(cj));
        }
    }
    s.set("segments", std::move(segs));
    s.set("sections", std::move(secs));

    // Load commands summary
    JsonValue cmds = JsonValue::array();
    for (const auto& cmd : bin.commands()) {
        JsonValue cj = JsonValue::object();
        cj.set("command_id", static_cast<int64_t>(cmd.command()));
        cj.set("size", cmd.size());
        cj.set("offset", cmd.command_offset());
        cmds.push_back(std::move(cj));
    }
    s.set("load_commands", std::move(cmds));

    // Dependencies (libraries)
    JsonValue deps = JsonValue::array();
    for (const auto& lib : bin.libraries()) {
        JsonValue lj = JsonValue::object();
        lj.set("name", lib.name());
        lj.set("current_version", std::to_string(lib.current_version()[0]) + "." +
                                  std::to_string(lib.current_version()[1]) + "." +
                                  std::to_string(lib.current_version()[2]));
        lj.set("compatibility_version", std::to_string(lib.compatibility_version()[0]) + "." +
                                        std::to_string(lib.compatibility_version()[1]) + "." +
                                        std::to_string(lib.compatibility_version()[2]));
        deps.push_back(std::move(lj));
    }
    s.set("dependencies", std::move(deps));

    // RPATHs
    JsonValue rpaths = JsonValue::array();
    for (const auto& rp : bin.rpaths()) {
        rpaths.push_back(rp.path());
    }
    s.set("rpaths", std::move(rpaths));

    // Symbols (imported + exported + local)
    JsonValue imports = JsonValue::array();
    JsonValue exports = JsonValue::array();
    JsonValue symbols = JsonValue::array();
    size_t sym_count = 0;
    for (const auto& sym : bin.symbols()) {
        ++sym_count;
        if (symbols.aval.size() < 4000) {
            JsonValue y = JsonValue::object();
            y.set("name", sym.name());
            y.set("value", hex_u64(sym.value()));
            y.set("value_int", sym.value());
            y.set("type", static_cast<int64_t>(sym.type()));
            y.set("is_external", sym.is_external());
            y.set("has_export_info", sym.has_export_info());
            y.set("has_binding_info", sym.has_binding_info());
            symbols.push_back(std::move(y));
        }
        if (sym.has_export_info() && exports.aval.size() < 2000) {
            JsonValue e = JsonValue::object();
            e.set("name", sym.name());
            e.set("address", hex_u64(sym.value()));
            exports.push_back(std::move(e));
        }
        if (sym.has_binding_info() && imports.aval.size() < 2000) {
            JsonValue im = JsonValue::object();
            im.set("name", sym.name());
            im.set("address", hex_u64(sym.binding_info()->address()));
            imports.push_back(std::move(im));
        }
    }
    s.set("total_symbol_count", sym_count);
    s.set("symbols", std::move(symbols));
    s.set("imports", std::move(imports));
    s.set("exports", std::move(exports));

    // Function starts
    JsonValue fstarts = JsonValue::array();
    if (const auto* fs = bin.function_starts()) {
        uint64_t base = bin.imagebase();
        for (uint64_t off : fs->functions()) {
            fstarts.push_back(hex_u64(base + off));
        }
    }
    s.set("function_starts", std::move(fstarts));

    // Data in code
    JsonValue dic = JsonValue::array();
    if (const auto* d = bin.data_in_code()) {
        for (const auto& entry : d->entries()) {
            JsonValue ej = JsonValue::object();
            ej.set("offset", entry.offset());
            ej.set("length", entry.length());
            ej.set("type", static_cast<int64_t>(entry.type()));
            dic.push_back(std::move(ej));
        }
    }
    s.set("data_in_code", std::move(dic));

    // Chained fixups & dyld info
    s.set("has_chained_fixups", bin.has_dyld_chained_fixups());
    s.set("has_exports_trie", bin.has_dyld_exports_trie());
    s.set("has_dyld_info", bin.has_dyld_info());
    s.set("has_code_signature", bin.has_code_signature());
    s.set("has_encryption_info", bin.has_encryption_info());
    if (const auto* enc = bin.encryption_info()) {
        JsonValue ej = JsonValue::object();
        ej.set("crypt_id", enc->crypt_id());
        ej.set("crypt_offset", enc->crypt_offset());
        ej.set("crypt_size", enc->crypt_size());
        ej.set("is_fairplay_encrypted", enc->crypt_id() != 0);
        s.set("encryption_info", std::move(ej));
    }

    return s;
}

} // namespace ds

extern "C" {

char* ds_macho_analyze_json(const char* binary_path) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", std::string("Cannot read binary file: ") + binary_path);
    }

    auto indep = ds::parse_independent_macho(raw);
    auto fat = LIEF::MachO::Parser::parse(binary_path);

    ds::JsonValue root = ds::JsonValue::object();
    root.set("path", binary_path);
    root.set("file_size", raw.size());
    root.set("sha256", ds::sha256_bytes(raw.data(), raw.size()));
    root.set("is_fat", indep.is_fat);
    root.set("independent_parser_valid", indep.valid);
    root.set("lief_parser_valid", fat != nullptr && fat->size() > 0);
    root.set("entitlements_xml", indep.entitlements_xml);

    ds::JsonValue warnings = ds::JsonValue::array();
    for (const auto& w : indep.warnings) warnings.push_back(w);
    if (indep.has_encryption_info && indep.cryptid != 0) {
        warnings.push_back("FairPlay / LC_ENCRYPTION_INFO_64 encrypted region detected (cryptid=" +
                           std::to_string(indep.cryptid) +
                           "). Executable bytes in encrypted range cannot be decrypted; use an authorized unencrypted build.");
    }

    if (!fat || fat->size() == 0) {
        root.set("ok", false);
        root.set("error", "LIEF failed to parse Mach-O structure");
        root.set("warnings", std::move(warnings));
        return ds::dup_cstr(root.dump());
    }

    ds::JsonValue slices = ds::JsonValue::array();
    for (size_t i = 0; i < fat->size(); ++i) {
        slices.push_back(ds::build_slice_json(*fat->at(i), i));
    }
    root.set("ok", true);
    root.set("slice_count", fat->size());
    root.set("slices", std::move(slices));
    root.set("warnings", std::move(warnings));
    return ds::dup_cstr(root.dump());
}

char* ds_macho_va_to_offset_json(const char* binary_path, uint64_t virtual_address, int slice_index) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    auto fat = LIEF::MachO::Parser::parse(binary_path);
    if (!fat || slice_index < 0 || static_cast<size_t>(slice_index) >= fat->size()) {
        return ds::make_error_json("PARSE_ERROR", "Invalid Mach-O or slice index");
    }
    const auto* bin = fat->at(static_cast<size_t>(slice_index));
    auto res = bin->virtual_address_to_offset(virtual_address);
    ds::JsonValue obj = ds::JsonValue::object();
    obj.set("virtual_address", ds::hex_u64(virtual_address));
    if (res) {
        obj.set("ok", true);
        obj.set("file_offset", *res);
        obj.set("file_offset_hex", ds::hex_u64(*res));
    } else {
        obj.set("ok", false);
        obj.set("error", "Virtual address does not map to a file-backed segment");
    }
    return ds::dup_cstr(obj.dump());
}

char* ds_macho_offset_to_va_json(const char* binary_path, uint64_t file_offset, int slice_index) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    auto fat = LIEF::MachO::Parser::parse(binary_path);
    if (!fat || slice_index < 0 || static_cast<size_t>(slice_index) >= fat->size()) {
        return ds::make_error_json("PARSE_ERROR", "Invalid Mach-O or slice index");
    }
    const auto* bin = fat->at(static_cast<size_t>(slice_index));
    for (const auto& seg : bin->segments()) {
        if (file_offset >= seg.file_offset() && file_offset < seg.file_offset() + seg.file_size()) {
            uint64_t va = seg.virtual_address() + (file_offset - seg.file_offset());
            ds::JsonValue obj = ds::JsonValue::object();
            obj.set("ok", true);
            obj.set("file_offset", file_offset);
            obj.set("virtual_address", ds::hex_u64(va));
            obj.set("virtual_address_int", va);
            obj.set("segment", seg.name());
            return ds::dup_cstr(obj.dump());
        }
    }
    return ds::make_error_json("NOT_MAPPED", "File offset does not fall inside any mapped Mach-O segment");
}

char* ds_binary_validate_json(const char* binary_path) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }
    auto indep = ds::parse_independent_macho(raw);
    auto fat = LIEF::MachO::Parser::parse(binary_path);

    bool lief_ok = (fat != nullptr && fat->size() > 0);
    bool segments_valid = true;
    ds::JsonValue issues = ds::JsonValue::array();
    for (const auto& w : indep.warnings) issues.push_back(w);

    if (lief_ok) {
        for (size_t i = 0; i < fat->size(); ++i) {
            const auto* bin = fat->at(i);
            for (const auto& seg : bin->segments()) {
                if (seg.file_offset() + seg.file_size() > raw.size()) {
                    segments_valid = false;
                    issues.push_back("Segment " + seg.name() + " file range exceeds file size");
                }
            }
        }
    } else {
        issues.push_back("LIEF Mach-O parser rejected binary");
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", indep.valid && lief_ok && segments_valid);
    out.set("sha256", ds::sha256_bytes(raw.data(), raw.size()));
    out.set("file_size", raw.size());
    out.set("independent_macho_valid", indep.valid);
    out.set("lief_macho_valid", lief_ok);
    out.set("segments_bounds_valid", segments_valid);
    out.set("has_code_signature", indep.has_code_signature);
    out.set("signature_notice",
            "Structural validation verifies Mach-O headers, load commands, and segment bounds only. "
            "Any modification invalidates existing Apple code signatures and requires authorized re-signing; "
            "structural validity alone does not guarantee runtime compatibility.");
    out.set("issues", std::move(issues));
    return ds::dup_cstr(out.dump());
}

char* ds_binary_patch_bytes_json(
    const char* input_binary_path,
    const char* output_binary_path,
    uint64_t file_offset,
    const uint8_t* replacement_bytes,
    size_t replacement_len,
    const char* description
) {
    if (!input_binary_path || !output_binary_path || (!replacement_bytes && replacement_len > 0)) {
        return ds::make_error_json("INVALID_ARG", "Invalid patch arguments");
    }
    if (std::string(input_binary_path) == std::string(output_binary_path)) {
        return ds::make_error_json("PRESERVE_ORIGINAL", "Output path must differ from original input binary path to preserve the original file");
    }
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(input_binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read input binary");
    }
    if (file_offset > raw.size() || replacement_len > raw.size() - file_offset) {
        return ds::make_error_json("OUT_OF_BOUNDS", "Patch range exceeds file bounds");
    }

    std::string orig_sha = ds::sha256_bytes(raw.data(), raw.size());
    std::vector<uint8_t> orig_slice(raw.begin() + file_offset, raw.begin() + file_offset + replacement_len);

    std::memcpy(raw.data() + file_offset, replacement_bytes, replacement_len);
    std::string mod_sha = ds::sha256_bytes(raw.data(), raw.size());

    if (!ds::atomic_write_file(output_binary_path, raw.data(), raw.size())) {
        return ds::make_error_json("IO_ERROR", "Failed to atomically write patched binary");
    }

    char* val_cstr = ds_binary_validate_json(output_binary_path);
    ds::JsonValue val_json;
    if (val_cstr) {
        ds::JsonValue::parse(val_cstr, val_json);
        ds_free_string(val_cstr);
    }

    ds::JsonValue tx = ds::JsonValue::object();
    tx.set("ok", true);
    tx.set("input_path", input_binary_path);
    tx.set("output_path", output_binary_path);
    tx.set("original_sha256", orig_sha);
    tx.set("modified_sha256", mod_sha);
    tx.set("file_offset", file_offset);
    tx.set("length", replacement_len);
    tx.set("original_bytes_hex", ds::bytes_to_hex(orig_slice.data(), orig_slice.size()));
    tx.set("replacement_bytes_hex", ds::bytes_to_hex(replacement_bytes, replacement_len));
    tx.set("description", description ? description : "Byte range patch");
    tx.set("code_signature_invalidated", true);
    tx.set("validation", std::move(val_json));
    return ds::dup_cstr(tx.dump());
}

char* ds_binary_patch_rpath_json(
    const char* input_binary_path,
    const char* output_binary_path,
    const char* old_rpath,
    const char* new_rpath
) {
    if (!input_binary_path || !output_binary_path || !new_rpath) {
        return ds::make_error_json("INVALID_ARG", "Missing RPATH arguments");
    }
    if (std::string(input_binary_path) == std::string(output_binary_path)) {
        return ds::make_error_json("PRESERVE_ORIGINAL", "Output path must differ from original input binary path");
    }
    std::string orig_sha = ds::sha256_file(input_binary_path);
    auto fat = LIEF::MachO::Parser::parse(input_binary_path);
    if (!fat || fat->size() == 0) {
        return ds::make_error_json("PARSE_ERROR", "LIEF could not parse Mach-O");
    }
    bool changed = false;
    for (size_t i = 0; i < fat->size(); ++i) {
        auto* bin = fat->at(i);
        if (old_rpath && std::strlen(old_rpath) > 0) {
            for (auto& rp : bin->rpaths()) {
                if (rp.path() == old_rpath) {
                    rp.path(new_rpath);
                    changed = true;
                }
            }
        } else {
            LIEF::MachO::RPathCommand cmd(new_rpath);
            bin->add(cmd);
            changed = true;
        }
    }
    if (!changed) {
        return ds::make_error_json("NOT_FOUND", "Specified old_rpath was not found in binary");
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
    out.set("original_sha256", orig_sha);
    out.set("modified_sha256", mod_sha);
    out.set("old_rpath", old_rpath ? old_rpath : "");
    out.set("new_rpath", new_rpath);
    out.set("code_signature_invalidated", true);
    out.set("validation", std::move(val_json));
    return ds::dup_cstr(out.dump());
}

char* ds_binary_patch_dylib_json(
    const char* input_binary_path,
    const char* output_binary_path,
    const char* old_dylib_name,
    const char* new_dylib_name
) {
    if (!input_binary_path || !output_binary_path || !old_dylib_name || !new_dylib_name) {
        return ds::make_error_json("INVALID_ARG", "Missing dylib dependency arguments");
    }
    if (std::string(input_binary_path) == std::string(output_binary_path)) {
        return ds::make_error_json("PRESERVE_ORIGINAL", "Output path must differ from original input binary path");
    }
    std::string orig_sha = ds::sha256_file(input_binary_path);
    auto fat = LIEF::MachO::Parser::parse(input_binary_path);
    if (!fat || fat->size() == 0) {
        return ds::make_error_json("PARSE_ERROR", "LIEF could not parse Mach-O");
    }
    bool changed = false;
    for (size_t i = 0; i < fat->size(); ++i) {
        auto* bin = fat->at(i);
        for (auto& lib : bin->libraries()) {
            if (lib.name() == old_dylib_name) {
                lib.name(new_dylib_name);
                changed = true;
            }
        }
    }
    if (!changed) {
        return ds::make_error_json("NOT_FOUND", "Specified dylib dependency was not found");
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
    out.set("original_sha256", orig_sha);
    out.set("modified_sha256", mod_sha);
    out.set("old_dylib", old_dylib_name);
    out.set("new_dylib", new_dylib_name);
    out.set("code_signature_invalidated", true);
    out.set("validation", std::move(val_json));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
