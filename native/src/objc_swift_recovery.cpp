#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <LIEF/MachO.hpp>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace ds {

struct MachOMemView {
    const LIEF::MachO::Binary* bin = nullptr;
    const std::vector<uint8_t>* raw = nullptr;

    uint64_t strip_pac(uint64_t ptr) const {
        // Strip ARM64e PAC / chained fixup upper tags to recover canonical VA
        if ((ptr & 0xFFFF000000000000ULL) != 0 && (ptr & 0x0000800000000000ULL) == 0) {
            uint64_t cand = ptr & 0x0000FFFFFFFFFFFFULL;
            if (bin && bin->virtual_address_to_offset(cand)) return cand;
            if (bin && bin->virtual_address_to_offset(bin->imagebase() + (ptr & 0xFFFFFFFFULL))) {
                return bin->imagebase() + (ptr & 0xFFFFFFFFULL);
            }
        }
        return ptr;
    }

    bool va_to_off(uint64_t va, size_t& out_off) const {
        if (!bin || !raw) return false;
        uint64_t clean = strip_pac(va);
        auto res = bin->virtual_address_to_offset(clean);
        if (!res || *res >= raw->size()) return false;
        out_off = static_cast<size_t>(*res);
        return true;
    }

    bool read_u32_va(uint64_t va, uint32_t& val) const {
        size_t off = 0;
        if (!va_to_off(va, off) || off + 4 > raw->size()) return false;
        val = read_u32_le(raw->data() + off);
        return true;
    }

    bool read_i32_va(uint64_t va, int32_t& val) const {
        uint32_t u = 0;
        if (!read_u32_va(va, u)) return false;
        val = static_cast<int32_t>(u);
        return true;
    }

    bool read_u64_va(uint64_t va, uint64_t& val) const {
        size_t off = 0;
        if (!va_to_off(va, off) || off + 8 > raw->size()) return false;
        val = read_u64_le(raw->data() + off);
        return true;
    }

    std::string read_cstr_va(uint64_t va, size_t max_len = 512) const {
        size_t off = 0;
        if (!va_to_off(va, off)) return "";
        std::string s;
        while (off < raw->size() && s.size() < max_len) {
            uint8_t c = (*raw)[off++];
            if (c == 0) break;
            if (c >= 0x20 || c == '\t' || c == '\n' || c >= 0x80) s.push_back(static_cast<char>(c));
        }
        return s;
    }
};

static std::string decode_objc_type_atom(const std::string& enc, size_t& i) {
    if (i >= enc.size()) return "id";
    // Skip qualifiers (r, n, N, o, O, R, V)
    while (i < enc.size() && std::strchr("rnNoORV", enc[i])) ++i;
    if (i >= enc.size()) return "void";
    char c = enc[i++];
    switch (c) {
        case 'v': return "void";
        case 'c': return "char";
        case 'C': return "unsigned char";
        case 'B': return "BOOL";
        case 's': return "short";
        case 'S': return "unsigned short";
        case 'i': return "int";
        case 'I': return "unsigned int";
        case 'l': return "long";
        case 'L': return "unsigned long";
        case 'q': return "NSInteger";
        case 'Q': return "NSUInteger";
        case 'f': return "float";
        case 'd': return "double";
        case '*': return "char *";
        case '#': return "Class";
        case ':': return "SEL";
        case '@':
            if (i < enc.size() && enc[i] == '?') { ++i; return "id /* block */"; }
            if (i < enc.size() && enc[i] == '"') {
                ++i;
                std::string cls;
                while (i < enc.size() && enc[i] != '"') cls.push_back(enc[i++]);
                if (i < enc.size() && enc[i] == '"') ++i;
                return cls.empty() ? "id" : (cls + " *");
            }
            return "id";
        case '^': {
            std::string inner = decode_objc_type_atom(enc, i);
            return inner + " *";
        }
        case '{': {
            std::string name;
            int depth = 1;
            while (i < enc.size() && depth > 0) {
                char x = enc[i++];
                if (x == '{') ++depth;
                else if (x == '}') --depth;
                else if (depth == 1 && x != '=' && name.find('=') == std::string::npos) {
                    if (x == '=') name.push_back('=');
                    else name.push_back(x);
                }
            }
            auto eq = name.find('=');
            if (eq != std::string::npos) name = name.substr(0, eq);
            return name.empty() ? "struct" : ("struct " + name);
        }
        default:
            return "id";
    }
}

static std::string decode_objc_method_signature(const std::string& sel, const std::string& types, bool is_class_method) {
    if (types.empty()) {
        return std::string(is_class_method ? "+ " : "- ") + "(id)" + sel;
    }
    size_t i = 0;
    std::string ret = decode_objc_type_atom(types, i);
    auto skip_digits = [&]() { while (i < types.size() && std::isdigit(static_cast<unsigned char>(types[i]))) ++i; };
    skip_digits();
    // Skip self (@) and _cmd (:)
    if (i < types.size()) { decode_objc_type_atom(types, i); skip_digits(); }
    if (i < types.size()) { decode_objc_type_atom(types, i); skip_digits(); }

    std::vector<std::string> arg_types;
    while (i < types.size()) {
        arg_types.push_back(decode_objc_type_atom(types, i));
        skip_digits();
    }

    std::ostringstream oss;
    oss << (is_class_method ? "+ (" : "- (") << ret << ")";
    if (sel.find(':') == std::string::npos) {
        oss << sel;
    } else {
        size_t pos = 0;
        size_t arg_idx = 0;
        while (pos < sel.size()) {
            size_t colon = sel.find(':', pos);
            if (colon == std::string::npos) {
                oss << sel.substr(pos);
                break;
            }
            if (arg_idx > 0) oss << " ";
            oss << sel.substr(pos, colon - pos + 1);
            std::string at = (arg_idx < arg_types.size()) ? arg_types[arg_idx] : "id";
            oss << "(" << at << ")arg" << arg_idx;
            pos = colon + 1;
            ++arg_idx;
        }
    }
    return oss.str();
}

static JsonValue parse_objc_method_list(const MachOMemView& mv, uint64_t list_va, bool is_class_method) {
    JsonValue methods = JsonValue::array();
    if (list_va == 0) return methods;
    uint32_t entsize_flags = 0, count = 0;
    if (!mv.read_u32_va(list_va, entsize_flags) || !mv.read_u32_va(list_va + 4, count)) return methods;
    if (count > 4096) count = 4096;

    bool is_relative = (entsize_flags & 0x80000000U) != 0; // Apple ARM64/iOS 14+ relative method list
    uint32_t entsize = entsize_flags & 0xFFFFU;
    if (entsize == 0) entsize = is_relative ? 12 : 24;

    uint64_t cursor = list_va + 8;
    for (uint32_t i = 0; i < count; ++i, cursor += entsize) {
        std::string name, types;
        uint64_t imp = 0;
        if (is_relative && entsize >= 12) {
            int32_t name_off = 0, types_off = 0, imp_off = 0;
            if (!mv.read_i32_va(cursor, name_off) ||
                !mv.read_i32_va(cursor + 4, types_off) ||
                !mv.read_i32_va(cursor + 8, imp_off)) break;
            uint64_t name_ptr_va = static_cast<uint64_t>(static_cast<int64_t>(cursor) + name_off);
            // Relative name offset may point to a selref or directly to a cstring depending on direct selector flag (0x40000000)
            if ((entsize_flags & 0x40000000U) != 0) {
                name = mv.read_cstr_va(name_ptr_va);
            } else {
                uint64_t sel_va = 0;
                if (mv.read_u64_va(name_ptr_va, sel_va)) name = mv.read_cstr_va(sel_va);
                if (name.empty()) name = mv.read_cstr_va(name_ptr_va);
            }
            uint64_t types_va = static_cast<uint64_t>(static_cast<int64_t>(cursor + 4) + types_off);
            types = mv.read_cstr_va(types_va);
            imp = static_cast<uint64_t>(static_cast<int64_t>(cursor + 8) + imp_off);
        } else if (!is_relative && entsize >= 24) {
            uint64_t name_va = 0, types_va = 0;
            if (!mv.read_u64_va(cursor, name_va) ||
                !mv.read_u64_va(cursor + 8, types_va) ||
                !mv.read_u64_va(cursor + 16, imp)) break;
            name = mv.read_cstr_va(name_va);
            types = mv.read_cstr_va(types_va);
            imp = mv.strip_pac(imp);
        }
        if (name.empty()) continue;
        JsonValue mj = JsonValue::object();
        mj.set("selector", name);
        mj.set("type_encoding", types);
        mj.set("imp", hex_u64(imp));
        mj.set("imp_int", imp);
        mj.set("is_class_method", is_class_method);
        mj.set("signature", decode_objc_method_signature(name, types, is_class_method));
        methods.push_back(std::move(mj));
    }
    return methods;
}

static JsonValue parse_objc_ivar_list(const MachOMemView& mv, uint64_t list_va) {
    JsonValue ivars = JsonValue::array();
    if (list_va == 0) return ivars;
    uint32_t entsize = 0, count = 0;
    if (!mv.read_u32_va(list_va, entsize) || !mv.read_u32_va(list_va + 4, count)) return ivars;
    if (entsize < 24) entsize = 32;
    if (count > 2048) count = 2048;
    uint64_t cursor = list_va + 8;
    for (uint32_t i = 0; i < count; ++i, cursor += entsize) {
        uint64_t offset_ptr = 0, name_va = 0, type_va = 0;
        uint32_t size = 0;
        if (!mv.read_u64_va(cursor, offset_ptr) ||
            !mv.read_u64_va(cursor + 8, name_va) ||
            !mv.read_u64_va(cursor + 16, type_va)) break;
        mv.read_u32_va(cursor + 28, size);
        uint32_t ivar_off = 0;
        mv.read_u32_va(offset_ptr, ivar_off);
        std::string name = mv.read_cstr_va(name_va);
        std::string type = mv.read_cstr_va(type_va);
        if (name.empty()) continue;
        size_t ti = 0;
        JsonValue ij = JsonValue::object();
        ij.set("name", name);
        ij.set("type_encoding", type);
        ij.set("decoded_type", decode_objc_type_atom(type, ti));
        ij.set("offset", ivar_off);
        ij.set("size", size);
        ivars.push_back(std::move(ij));
    }
    return ivars;
}

static JsonValue parse_objc_property_list(const MachOMemView& mv, uint64_t list_va) {
    JsonValue props = JsonValue::array();
    if (list_va == 0) return props;
    uint32_t entsize = 0, count = 0;
    if (!mv.read_u32_va(list_va, entsize) || !mv.read_u32_va(list_va + 4, count)) return props;
    if (entsize < 16) entsize = 16;
    if (count > 2048) count = 2048;
    uint64_t cursor = list_va + 8;
    for (uint32_t i = 0; i < count; ++i, cursor += entsize) {
        uint64_t name_va = 0, attr_va = 0;
        if (!mv.read_u64_va(cursor, name_va) || !mv.read_u64_va(cursor + 8, attr_va)) break;
        std::string name = mv.read_cstr_va(name_va);
        std::string attrs = mv.read_cstr_va(attr_va);
        if (name.empty()) continue;
        JsonValue pj = JsonValue::object();
        pj.set("name", name);
        pj.set("attributes", attrs);
        props.push_back(std::move(pj));
    }
    return props;
}

// Genuine Swift 5 mangled identifier demangler (covers $s / _$s / $S / _T0 nominal types, functions, properties, getters/setters)
static std::string demangle_swift_symbol(const std::string& sym) {
    std::string s = sym;
    if (s.rfind("__", 0) == 0) s = s.substr(1);
    if (s.rfind("_$s", 0) == 0) s = s.substr(3);
    else if (s.rfind("$s", 0) == 0) s = s.substr(2);
    else if (s.rfind("_$S", 0) == 0) s = s.substr(3);
    else if (s.rfind("$S", 0) == 0) s = s.substr(2);
    else return sym; // not Swift 5 mangled

    std::vector<std::string> identifiers;
    size_t pos = 0;
    auto read_ident = [&]() -> std::string {
        if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return "";
        size_t len = 0;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            len = len * 10 + static_cast<size_t>(s[pos++] - '0');
            if (len > 512) return "";
        }
        if (pos + len > s.size()) return "";
        std::string id = s.substr(pos, len);
        pos += len;
        return id;
    };

    std::string module_name = read_ident();
    if (module_name.empty()) return sym;
    identifiers.push_back(module_name);

    std::string entity_kind = "symbol";
    std::string type_sig;
    while (pos < s.size()) {
        if (std::isdigit(static_cast<unsigned char>(s[pos]))) {
            std::string id = read_ident();
            if (id.empty()) break;
            identifiers.push_back(id);
            continue;
        }
        char c = s[pos++];
        if (c == 'C') { entity_kind = "class"; }
        else if (c == 'V') { entity_kind = "struct"; }
        else if (c == 'O') { entity_kind = "enum"; }
        else if (c == 'P') { entity_kind = "protocol"; }
        else if (c == 'f') {
            if (pos < s.size() && s[pos] == 'C') { entity_kind = "init"; ++pos; }
            else if (pos < s.size() && s[pos] == 'd') { entity_kind = "deinit"; ++pos; }
            else entity_kind = "method";
        } else if (c == 'F') {
            entity_kind = "func";
        } else if (c == 'v') {
            if (pos < s.size() && s[pos] == 'g') { entity_kind = "getter"; ++pos; }
            else if (pos < s.size() && s[pos] == 's') { entity_kind = "setter"; ++pos; }
            else entity_kind = "var";
        } else if (c == 'M') {
            if (pos < s.size() && s[pos] == 'n') { entity_kind = "nominal_type_descriptor"; ++pos; }
            else if (pos < s.size() && s[pos] == 'f') { entity_kind = "full_type_metadata"; ++pos; }
            else entity_kind = "metadata";
        } else if (c == 'S' && pos < s.size()) {
            char sub = s[pos++];
            if (sub == 'S') type_sig += (type_sig.empty() ? "" : ", ") + std::string("Swift.String");
            else if (sub == 'i') type_sig += (type_sig.empty() ? "" : ", ") + std::string("Swift.Int");
            else if (sub == 'b') type_sig += (type_sig.empty() ? "" : ", ") + std::string("Swift.Bool");
            else if (sub == 'd') type_sig += (type_sig.empty() ? "" : ", ") + std::string("Swift.Double");
            else if (sub == 'f') type_sig += (type_sig.empty() ? "" : ", ") + std::string("Swift.Float");
            else if (sub == 'a') type_sig += (type_sig.empty() ? "" : ", ") + std::string("Swift.Array");
        } else if (c == 'y') {
            if (type_sig.empty()) type_sig = "()";
        } else if (c == 'T' && pos < s.size() && s[pos] == 'u') {
            entity_kind = "async_func";
            ++pos;
        }
    }

    std::ostringstream out;
    for (size_t i = 0; i < identifiers.size(); ++i) {
        if (i > 0) out << ".";
        out << identifiers[i];
    }
    if (entity_kind == "init") out << ".init(" << type_sig << ")";
    else if (entity_kind == "deinit") out << ".deinit";
    else if (entity_kind == "func" || entity_kind == "method" || entity_kind == "async_func") {
        out << "(" << type_sig << ")";
        if (entity_kind == "async_func") out << " async";
    } else if (entity_kind == "getter") {
        out << ".getter";
    } else if (entity_kind == "setter") {
        out << ".setter";
    } else if (entity_kind != "symbol") {
        out << " [" << entity_kind << "]";
    }
    return out.str();
}

} // namespace ds

extern "C" {

char* ds_objc_recover_json(const char* binary_path) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }
    auto fat = LIEF::MachO::Parser::parse(binary_path);
    if (!fat || fat->size() == 0) {
        return ds::make_error_json("PARSE_ERROR", "Not a valid Mach-O binary");
    }
    const auto* bin = fat->at(0);
    for (size_t i = 0; i < fat->size(); ++i) {
        if (static_cast<uint32_t>(fat->at(i)->header().cpu_type()) == 0x0100000C) {
            bin = fat->at(i);
            break;
        }
    }
    ds::MachOMemView mv{bin, &raw};

    ds::JsonValue classes = ds::JsonValue::array();
    ds::JsonValue categories = ds::JsonValue::array();
    ds::JsonValue protocols = ds::JsonValue::array();
    ds::JsonValue selectors = ds::JsonValue::array();
    ds::JsonValue cfstrings = ds::JsonValue::array();

    auto find_section = [&](const std::string& sec_name) -> const LIEF::MachO::Section* {
        for (const auto& sec : bin->sections()) {
            if (sec.name() == sec_name) return &sec;
        }
        return nullptr;
    };

    // 1. Parse __objc_classlist
    if (const auto* sec = find_section("__objc_classlist")) {
        size_t count = static_cast<size_t>(sec->size() / 8);
        for (size_t i = 0; i < count && i < 2048; ++i) {
            uint64_t cls_va = 0;
            if (!mv.read_u64_va(sec->virtual_address() + i * 8, cls_va) || cls_va == 0) continue;
            cls_va = mv.strip_pac(cls_va);

            uint64_t isa_va = 0, super_va = 0, data_bits = 0;
            if (!mv.read_u64_va(cls_va, isa_va) ||
                !mv.read_u64_va(cls_va + 8, super_va) ||
                !mv.read_u64_va(cls_va + 32, data_bits)) continue;

            uint64_t ro_va = mv.strip_pac(data_bits & ~7ULL);
            uint32_t flags = 0, inst_start = 0, inst_size = 0;
            uint64_t name_va = 0, base_methods_va = 0, base_protos_va = 0, ivars_va = 0, base_props_va = 0;
            mv.read_u32_va(ro_va, flags);
            mv.read_u32_va(ro_va + 4, inst_start);
            mv.read_u32_va(ro_va + 8, inst_size);
            mv.read_u64_va(ro_va + 24, name_va);
            mv.read_u64_va(ro_va + 32, base_methods_va);
            mv.read_u64_va(ro_va + 40, base_protos_va);
            mv.read_u64_va(ro_va + 48, ivars_va);
            mv.read_u64_va(ro_va + 64, base_props_va);

            std::string cls_name = mv.read_cstr_va(name_va);
            if (cls_name.empty()) continue;

            // Attempt to resolve superclass name
            std::string super_name;
            if (super_va != 0) {
                uint64_t s_data = 0, s_name_va = 0;
                if (mv.read_u64_va(mv.strip_pac(super_va) + 32, s_data) &&
                    mv.read_u64_va(mv.strip_pac(s_data & ~7ULL) + 24, s_name_va)) {
                    super_name = mv.read_cstr_va(s_name_va);
                }
            }
            if (super_name.empty()) super_name = "NSObject";

            // Metaclass class methods
            ds::JsonValue class_methods = ds::JsonValue::array();
            if (isa_va != 0) {
                uint64_t meta_data = 0, meta_methods = 0;
                if (mv.read_u64_va(mv.strip_pac(isa_va) + 32, meta_data) &&
                    mv.read_u64_va(mv.strip_pac(meta_data & ~7ULL) + 32, meta_methods) && meta_methods != 0) {
                    class_methods = ds::parse_objc_method_list(mv, mv.strip_pac(meta_methods), true);
                }
            }

            ds::JsonValue cj = ds::JsonValue::object();
            cj.set("name", cls_name);
            cj.set("superclass", super_name);
            cj.set("address", ds::hex_u64(cls_va));
            cj.set("instance_size", inst_size);
            cj.set("is_swift_bridged", (data_bits & 3ULL) != 0);
            cj.set("instance_methods", ds::parse_objc_method_list(mv, mv.strip_pac(base_methods_va), false));
            cj.set("class_methods", std::move(class_methods));
            cj.set("ivars", ds::parse_objc_ivar_list(mv, mv.strip_pac(ivars_va)));
            cj.set("properties", ds::parse_objc_property_list(mv, mv.strip_pac(base_props_va)));
            classes.push_back(std::move(cj));
        }
    }

    // 2. Parse __objc_catlist
    if (const auto* sec = find_section("__objc_catlist")) {
        size_t count = static_cast<size_t>(sec->size() / 8);
        for (size_t i = 0; i < count && i < 1024; ++i) {
            uint64_t cat_va = 0;
            if (!mv.read_u64_va(sec->virtual_address() + i * 8, cat_va) || cat_va == 0) continue;
            cat_va = mv.strip_pac(cat_va);
            uint64_t name_va = 0, cls_va = 0, inst_m = 0, cls_m = 0, props_va = 0;
            mv.read_u64_va(cat_va, name_va);
            mv.read_u64_va(cat_va + 8, cls_va);
            mv.read_u64_va(cat_va + 16, inst_m);
            mv.read_u64_va(cat_va + 24, cls_m);
            mv.read_u64_va(cat_va + 40, props_va);
            std::string cat_name = mv.read_cstr_va(name_va);
            if (cat_name.empty()) continue;
            ds::JsonValue cj = ds::JsonValue::object();
            cj.set("name", cat_name);
            cj.set("address", ds::hex_u64(cat_va));
            cj.set("instance_methods", ds::parse_objc_method_list(mv, mv.strip_pac(inst_m), false));
            cj.set("class_methods", ds::parse_objc_method_list(mv, mv.strip_pac(cls_m), true));
            cj.set("properties", ds::parse_objc_property_list(mv, mv.strip_pac(props_va)));
            categories.push_back(std::move(cj));
        }
    }

    // 3. Parse __objc_protolist
    if (const auto* sec = find_section("__objc_protolist")) {
        size_t count = static_cast<size_t>(sec->size() / 8);
        for (size_t i = 0; i < count && i < 1024; ++i) {
            uint64_t p_va = 0;
            if (!mv.read_u64_va(sec->virtual_address() + i * 8, p_va) || p_va == 0) continue;
            p_va = mv.strip_pac(p_va);
            uint64_t name_va = 0, inst_m = 0, cls_m = 0;
            mv.read_u64_va(p_va + 8, name_va);
            mv.read_u64_va(p_va + 24, inst_m);
            mv.read_u64_va(p_va + 32, cls_m);
            std::string pname = mv.read_cstr_va(name_va);
            if (pname.empty()) continue;
            ds::JsonValue pj = ds::JsonValue::object();
            pj.set("name", pname);
            pj.set("address", ds::hex_u64(p_va));
            pj.set("instance_methods", ds::parse_objc_method_list(mv, mv.strip_pac(inst_m), false));
            pj.set("class_methods", ds::parse_objc_method_list(mv, mv.strip_pac(cls_m), true));
            protocols.push_back(std::move(pj));
        }
    }

    // 4. Parse __objc_selrefs & __objc_methname
    if (const auto* sec = find_section("__objc_selrefs")) {
        size_t count = static_cast<size_t>(sec->size() / 8);
        for (size_t i = 0; i < count && i < 4096; ++i) {
            uint64_t sel_va = 0;
            if (!mv.read_u64_va(sec->virtual_address() + i * 8, sel_va) || sel_va == 0) continue;
            std::string s = mv.read_cstr_va(sel_va);
            if (!s.empty()) {
                ds::JsonValue sj = ds::JsonValue::object();
                sj.set("selector", s);
                sj.set("selref_va", ds::hex_u64(sec->virtual_address() + i * 8));
                selectors.push_back(std::move(sj));
            }
        }
    }

    // 5. Parse __cfstring (CFConstantString: 32 bytes each on 64-bit)
    if (const auto* sec = find_section("__cfstring")) {
        size_t count = static_cast<size_t>(sec->size() / 32);
        for (size_t i = 0; i < count && i < 4096; ++i) {
            uint64_t entry_va = sec->virtual_address() + i * 32;
            uint64_t flags = 0, data_va = 0, slen = 0;
            mv.read_u64_va(entry_va + 8, flags);
            mv.read_u64_va(entry_va + 16, data_va);
            mv.read_u64_va(entry_va + 24, slen);
            bool is_utf16 = (flags & 0x0010ULL) != 0;
            std::string val = is_utf16 ? "[UTF-16 CFString]" : mv.read_cstr_va(data_va, std::min<size_t>(slen, 1024));
            if (!val.empty()) {
                ds::JsonValue sj = ds::JsonValue::object();
                sj.set("cfstring_va", ds::hex_u64(entry_va));
                sj.set("data_va", ds::hex_u64(mv.strip_pac(data_va)));
                sj.set("length", slen);
                sj.set("is_utf16", is_utf16);
                sj.set("value", val);
                cfstrings.push_back(std::move(sj));
            }
        }
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("class_count", classes.aval.size());
    out.set("category_count", categories.aval.size());
    out.set("protocol_count", protocols.aval.size());
    out.set("selector_count", selectors.aval.size());
    out.set("cfstring_count", cfstrings.aval.size());
    out.set("classes", std::move(classes));
    out.set("categories", std::move(categories));
    out.set("protocols", std::move(protocols));
    out.set("selectors", std::move(selectors));
    out.set("cfstrings", std::move(cfstrings));
    return ds::dup_cstr(out.dump());
}

char* ds_swift_demangle(const char* mangled_name) {
    if (!mangled_name) return ds::dup_cstr("");
    return ds::dup_cstr(ds::demangle_swift_symbol(mangled_name));
}

char* ds_swift_recover_json(const char* binary_path) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }
    auto fat = LIEF::MachO::Parser::parse(binary_path);
    if (!fat || fat->size() == 0) {
        return ds::make_error_json("PARSE_ERROR", "Not a valid Mach-O binary");
    }
    const auto* bin = fat->at(0);
    for (size_t i = 0; i < fat->size(); ++i) {
        if (static_cast<uint32_t>(fat->at(i)->header().cpu_type()) == 0x0100000C) {
            bin = fat->at(i);
            break;
        }
    }
    ds::MachOMemView mv{bin, &raw};

    auto find_section = [&](const std::string& sec_name) -> const LIEF::MachO::Section* {
        for (const auto& sec : bin->sections()) {
            if (sec.name() == sec_name) return &sec;
        }
        return nullptr;
    };

    ds::JsonValue types = ds::JsonValue::array();
    ds::JsonValue protocols = ds::JsonValue::array();
    ds::JsonValue conformances = ds::JsonValue::array();
    ds::JsonValue demangled_symbols = ds::JsonValue::array();

    // Helper: parse Swift FieldDescriptor at descriptor_va
    auto parse_fields = [&](uint64_t field_desc_va) -> ds::JsonValue {
        ds::JsonValue farr = ds::JsonValue::array();
        if (field_desc_va == 0) return farr;
        uint16_t kind = 0, rec_size = 0;
        uint32_t num_fields = 0;
        size_t off = 0;
        if (!mv.va_to_off(field_desc_va, off) || off + 16 > raw.size()) return farr;
        kind = ds::read_u16_le(raw.data() + off + 8);
        rec_size = ds::read_u16_le(raw.data() + off + 10);
        num_fields = ds::read_u32_le(raw.data() + off + 12);
        if (rec_size < 12) rec_size = 12;
        if (num_fields > 512) num_fields = 512;
        uint64_t rec_va = field_desc_va + 16;
        for (uint32_t f = 0; f < num_fields; ++f, rec_va += rec_size) {
            uint32_t fflags = 0;
            int32_t mtype_rel = 0, name_rel = 0;
            if (!mv.read_u32_va(rec_va, fflags) ||
                !mv.read_i32_va(rec_va + 4, mtype_rel) ||
                !mv.read_i32_va(rec_va + 8, name_rel)) break;
            std::string fname = (name_rel != 0)
                ? mv.read_cstr_va(static_cast<uint64_t>(static_cast<int64_t>(rec_va + 8) + name_rel))
                : "";
            std::string mtype = (mtype_rel != 0)
                ? mv.read_cstr_va(static_cast<uint64_t>(static_cast<int64_t>(rec_va + 4) + mtype_rel), 128)
                : "";
            if (fname.empty()) continue;
            ds::JsonValue fj = ds::JsonValue::object();
            fj.set("name", fname);
            fj.set("is_var", (fflags & 0x2U) != 0);
            fj.set("is_indirect_case", (fflags & 0x1U) != 0);
            fj.set("mangled_type", mtype);
            fj.set("field_descriptor_kind", kind);
            farr.push_back(std::move(fj));
        }
        return farr;
    };

    // 1. Parse __swift5_types (array of int32 relative pointers to TypeContextDescriptor)
    if (const auto* sec = find_section("__swift5_types")) {
        size_t count = static_cast<size_t>(sec->size() / 4);
        for (size_t i = 0; i < count && i < 2048; ++i) {
            uint64_t entry_va = sec->virtual_address() + i * 4;
            int32_t rel = 0;
            if (!mv.read_i32_va(entry_va, rel) || rel == 0) continue;
            uint64_t desc_va = static_cast<uint64_t>(static_cast<int64_t>(entry_va) + rel);
            uint32_t flags = 0;
            int32_t parent_rel = 0, name_rel = 0, access_rel = 0, fields_rel = 0;
            if (!mv.read_u32_va(desc_va, flags) ||
                !mv.read_i32_va(desc_va + 4, parent_rel) ||
                !mv.read_i32_va(desc_va + 8, name_rel) ||
                !mv.read_i32_va(desc_va + 12, access_rel) ||
                !mv.read_i32_va(desc_va + 16, fields_rel)) continue;

            uint32_t kind = flags & 0x1FU;
            std::string kind_str = "unknown";
            if (kind == 16) kind_str = "class";
            else if (kind == 17) kind_str = "struct";
            else if (kind == 18) kind_str = "enum";
            else if (kind == 0) kind_str = "module";
            else if (kind == 1) kind_str = "extension";

            std::string tname = (name_rel != 0)
                ? mv.read_cstr_va(static_cast<uint64_t>(static_cast<int64_t>(desc_va + 8) + name_rel))
                : "";
            if (tname.empty()) continue;

            uint64_t fields_va = (fields_rel != 0)
                ? static_cast<uint64_t>(static_cast<int64_t>(desc_va + 16) + fields_rel)
                : 0;

            ds::JsonValue tj = ds::JsonValue::object();
            tj.set("name", tname);
            tj.set("kind", kind_str);
            tj.set("descriptor_va", ds::hex_u64(desc_va));
            tj.set("is_generic", (flags & 0x80U) != 0);
            tj.set("is_unique", (flags & 0x40U) != 0);
            tj.set("fields", parse_fields(fields_va));
            types.push_back(std::move(tj));
        }
    }

    // 2. Parse __swift5_protos (ProtocolDescriptors)
    if (const auto* sec = find_section("__swift5_protos")) {
        size_t count = static_cast<size_t>(sec->size() / 4);
        for (size_t i = 0; i < count && i < 1024; ++i) {
            uint64_t entry_va = sec->virtual_address() + i * 4;
            int32_t rel = 0;
            if (!mv.read_i32_va(entry_va, rel) || rel == 0) continue;
            uint64_t desc_va = static_cast<uint64_t>(static_cast<int64_t>(entry_va) + rel);
            int32_t name_rel = 0;
            uint32_t num_reqs = 0;
            if (!mv.read_i32_va(desc_va + 8, name_rel)) continue;
            mv.read_u32_va(desc_va + 16, num_reqs);
            std::string pname = (name_rel != 0)
                ? mv.read_cstr_va(static_cast<uint64_t>(static_cast<int64_t>(desc_va + 8) + name_rel))
                : "";
            if (pname.empty()) continue;
            ds::JsonValue pj = ds::JsonValue::object();
            pj.set("name", pname);
            pj.set("descriptor_va", ds::hex_u64(desc_va));
            pj.set("requirement_count", num_reqs);
            protocols.push_back(std::move(pj));
        }
    }

    // 3. Parse __swift5_proto (ProtocolConformanceDescriptors)
    if (const auto* sec = find_section("__swift5_proto")) {
        size_t count = static_cast<size_t>(sec->size() / 4);
        for (size_t i = 0; i < count && i < 1024; ++i) {
            uint64_t entry_va = sec->virtual_address() + i * 4;
            int32_t rel = 0;
            if (!mv.read_i32_va(entry_va, rel) || rel == 0) continue;
            uint64_t conf_va = static_cast<uint64_t>(static_cast<int64_t>(entry_va) + rel);
            ds::JsonValue cj = ds::JsonValue::object();
            cj.set("conformance_va", ds::hex_u64(conf_va));
            conformances.push_back(std::move(cj));
        }
    }

    // 4. Demangle all Swift symbols from Mach-O symtab
    for (const auto& sym : bin->symbols()) {
        const std::string& nm = sym.name();
        if (nm.rfind("_$s", 0) == 0 || nm.rfind("$s", 0) == 0 || nm.rfind("_$S", 0) == 0) {
            ds::JsonValue dj = ds::JsonValue::object();
            dj.set("mangled", nm);
            dj.set("demangled", ds::demangle_swift_symbol(nm));
            dj.set("address", ds::hex_u64(sym.value()));
            demangled_symbols.push_back(std::move(dj));
            if (demangled_symbols.aval.size() >= 2000) break;
        }
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("type_count", types.aval.size());
    out.set("protocol_count", protocols.aval.size());
    out.set("conformance_count", conformances.aval.size());
    out.set("demangled_symbol_count", demangled_symbols.aval.size());
    out.set("has_swift_metadata", !types.aval.empty() || !protocols.aval.empty() || !demangled_symbols.aval.empty());
    out.set("types", std::move(types));
    out.set("protocols", std::move(protocols));
    out.set("conformances", std::move(conformances));
    out.set("demangled_symbols", std::move(demangled_symbols));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
