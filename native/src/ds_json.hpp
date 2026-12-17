#ifndef DS_JSON_HPP
#define DS_JSON_HPP

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

namespace ds {

struct JsonValue {
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Type type = Type::Null;
    bool bval = false;
    int64_t ival = 0;
    double dval = 0.0;
    std::string sval;
    std::vector<JsonValue> aval;
    std::vector<std::pair<std::string, JsonValue>> oval; // preserves insertion order

    JsonValue() = default;
    JsonValue(std::nullptr_t) : type(Type::Null) {}
    JsonValue(bool b) : type(Type::Bool), bval(b) {}
    template <typename T, typename = std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<T, bool>>>
    JsonValue(T v) : type(Type::Int), ival(static_cast<int64_t>(v)) {}
    JsonValue(double v) : type(Type::Double), dval(v) {}
    JsonValue(const char* s) : type(Type::String), sval(s ? s : "") {}
    JsonValue(std::string s) : type(Type::String), sval(std::move(s)) {}

    static JsonValue array() {
        JsonValue v;
        v.type = Type::Array;
        return v;
    }

    static JsonValue object() {
        JsonValue v;
        v.type = Type::Object;
        return v;
    }

    void push_back(JsonValue v) {
        if (type != Type::Array) type = Type::Array;
        aval.push_back(std::move(v));
    }

    void set(const std::string& k, JsonValue v) {
        if (type != Type::Object) type = Type::Object;
        for (auto& kv : oval) {
            if (kv.first == k) {
                kv.second = std::move(v);
                return;
            }
        }
        oval.emplace_back(k, std::move(v));
    }

    const JsonValue* get(const std::string& k) const {
        if (type != Type::Object) return nullptr;
        for (const auto& kv : oval) {
            if (kv.first == k) return &kv.second;
        }
        return nullptr;
    }

    std::string get_string(const std::string& k, const std::string& def = "") const {
        const auto* v = get(k);
        return (v && v->type == Type::String) ? v->sval : def;
    }

    int64_t get_int(const std::string& k, int64_t def = 0) const {
        const auto* v = get(k);
        if (!v) return def;
        if (v->type == Type::Int) return v->ival;
        if (v->type == Type::Double) return static_cast<int64_t>(v->dval);
        return def;
    }

    bool get_bool(const std::string& k, bool def = false) const {
        const auto* v = get(k);
        return (v && v->type == Type::Bool) ? v->bval : def;
    }

    static std::string escape_string(const std::string& s) {
        std::string out;
        out.reserve(s.size() + 8);
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out.push_back('"');
        return out;
    }

    void dump_to(std::string& out) const {
        switch (type) {
            case Type::Null:
                out += "null";
                break;
            case Type::Bool:
                out += bval ? "true" : "false";
                break;
            case Type::Int:
                out += std::to_string(ival);
                break;
            case Type::Double: {
                char buf[64];
                if (dval != dval) {
                    out += "null";
                } else {
                    std::snprintf(buf, sizeof(buf), "%.6g", dval);
                    out += buf;
                }
                break;
            }
            case Type::String:
                out += escape_string(sval);
                break;
            case Type::Array:
                out.push_back('[');
                for (size_t i = 0; i < aval.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    aval[i].dump_to(out);
                }
                out.push_back(']');
                break;
            case Type::Object:
                out.push_back('{');
                for (size_t i = 0; i < oval.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    out += escape_string(oval[i].first);
                    out.push_back(':');
                    oval[i].second.dump_to(out);
                }
                out.push_back('}');
                break;
        }
    }

    std::string dump() const {
        std::string out;
        out.reserve(256);
        dump_to(out);
        return out;
    }

    static bool parse(const std::string& text, JsonValue& out, std::string* err = nullptr) {
        size_t pos = 0;
        auto skip_ws = [&]() {
            while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\n' || text[pos] == '\r')) {
                ++pos;
            }
        };
        auto parse_str = [&](std::string& s) -> bool {
            if (pos >= text.size() || text[pos] != '"') return false;
            ++pos;
            s.clear();
            while (pos < text.size()) {
                char c = text[pos++];
                if (c == '"') return true;
                if (c == '\\') {
                    if (pos >= text.size()) return false;
                    char e = text[pos++];
                    switch (e) {
                        case '"': s.push_back('"'); break;
                        case '\\': s.push_back('\\'); break;
                        case '/': s.push_back('/'); break;
                        case 'b': s.push_back('\b'); break;
                        case 'f': s.push_back('\f'); break;
                        case 'n': s.push_back('\n'); break;
                        case 'r': s.push_back('\r'); break;
                        case 't': s.push_back('\t'); break;
                        case 'u': {
                            if (pos + 4 > text.size()) return false;
                            unsigned cp = 0;
                            for (int i = 0; i < 4; ++i) {
                                char h = text[pos++];
                                cp <<= 4;
                                if (h >= '0' && h <= '9') cp |= (h - '0');
                                else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                                else return false;
                            }
                            if (cp < 0x80) {
                                s.push_back(static_cast<char>(cp));
                            } else if (cp < 0x800) {
                                s.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                                s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            } else {
                                s.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                                s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                                s.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            }
                            break;
                        }
                        default: return false;
                    }
                } else {
                    s.push_back(c);
                }
            }
            return false;
        };

        auto parse_val = [&](auto& self, JsonValue& v, int depth) -> bool {
            if (depth > 64) {
                if (err) *err = "JSON recursion limit exceeded";
                return false;
            }
            skip_ws();
            if (pos >= text.size()) return false;
            char c = text[pos];
            if (c == 'n' && text.compare(pos, 4, "null") == 0) {
                pos += 4;
                v = JsonValue(nullptr);
                return true;
            }
            if (c == 't' && text.compare(pos, 4, "true") == 0) {
                pos += 4;
                v = JsonValue(true);
                return true;
            }
            if (c == 'f' && text.compare(pos, 5, "false") == 0) {
                pos += 5;
                v = JsonValue(false);
                return true;
            }
            if (c == '"') {
                std::string s;
                if (!parse_str(s)) return false;
                v = JsonValue(std::move(s));
                return true;
            }
            if (c == '[') {
                ++pos;
                v = JsonValue::array();
                skip_ws();
                if (pos < text.size() && text[pos] == ']') {
                    ++pos;
                    return true;
                }
                while (pos < text.size()) {
                    JsonValue elem;
                    if (!self(self, elem, depth + 1)) return false;
                    v.push_back(std::move(elem));
                    skip_ws();
                    if (pos < text.size() && text[pos] == ',') {
                        ++pos;
                        continue;
                    }
                    if (pos < text.size() && text[pos] == ']') {
                        ++pos;
                        return true;
                    }
                    return false;
                }
                return false;
            }
            if (c == '{') {
                ++pos;
                v = JsonValue::object();
                skip_ws();
                if (pos < text.size() && text[pos] == '}') {
                    ++pos;
                    return true;
                }
                while (pos < text.size()) {
                    skip_ws();
                    std::string key;
                    if (!parse_str(key)) return false;
                    skip_ws();
                    if (pos >= text.size() || text[pos] != ':') return false;
                    ++pos;
                    JsonValue val;
                    if (!self(self, val, depth + 1)) return false;
                    v.set(key, std::move(val));
                    skip_ws();
                    if (pos < text.size() && text[pos] == ',') {
                        ++pos;
                        continue;
                    }
                    if (pos < text.size() && text[pos] == '}') {
                        ++pos;
                        return true;
                    }
                    return false;
                }
                return false;
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                size_t start = pos;
                bool is_float = false;
                if (text[pos] == '-') ++pos;
                while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') ++pos;
                if (pos < text.size() && text[pos] == '.') {
                    is_float = true;
                    ++pos;
                    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') ++pos;
                }
                if (pos < text.size() && (text[pos] == 'e' || text[pos] == 'E')) {
                    is_float = true;
                    ++pos;
                    if (pos < text.size() && (text[pos] == '+' || text[pos] == '-')) ++pos;
                    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') ++pos;
                }
                std::string num = text.substr(start, pos - start);
                try {
                    if (is_float) v = JsonValue(std::stod(num));
                    else v = JsonValue(static_cast<int64_t>(std::stoll(num)));
                } catch (...) {
                    return false;
                }
                return true;
            }
            return false;
        };

        if (!parse_val(parse_val, out, 0)) {
            if (err && err->empty()) *err = "Invalid JSON syntax at offset " + std::to_string(pos);
            return false;
        }
        return true;
    }
};

} // namespace ds

#endif // DS_JSON_HPP
