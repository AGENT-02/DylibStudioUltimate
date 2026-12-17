#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <LIEF/MachO.hpp>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#include <sodium.h>
#include <zlib.h>
#include <zstd.h>
#include <lz4.h>
#include <lzma.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace ds {

static double shannon_entropy(const uint8_t* data, size_t len) {
    if (len == 0) return 0.0;
    size_t freq[256] = {};
    for (size_t i = 0; i < len; ++i) freq[data[i]]++;
    double h = 0.0;
    double inv = 1.0 / static_cast<double>(len);
    for (int i = 0; i < 256; ++i) {
        if (freq[i] == 0) continue;
        double p = static_cast<double>(freq[i]) * inv;
        h -= p * std::log2(p);
    }
    return h;
}

static bool search_bytes(const std::vector<uint8_t>& hay, const uint8_t* needle, size_t nlen, uint64_t& out_off) {
    if (nlen == 0 || hay.size() < nlen) return false;
    auto it = std::search(hay.begin(), hay.end(), needle, needle + nlen);
    if (it == hay.end()) return false;
    out_off = static_cast<uint64_t>(std::distance(hay.begin(), it));
    return true;
}

static bool base64_decode(const std::string& in, std::vector<uint8_t>& out, bool url_safe) {
    std::string s;
    for (char c : in) {
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        if (url_safe) {
            if (c == '-') c = '+';
            else if (c == '_') c = '/';
        }
        s.push_back(c);
    }
    if (s.size() < 4) return false;
    while (s.size() % 4 != 0) s.push_back('=');
    for (char c : s) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '+' && c != '/' && c != '=') return false;
    }
    out.resize((s.size() / 4) * 3 + 4);
    int decoded = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(s.data()), static_cast<int>(s.size()));
    if (decoded < 0) return false;
    size_t pad = 0;
    if (!s.empty() && s[s.size() - 1] == '=') ++pad;
    if (s.size() >= 2 && s[s.size() - 2] == '=') ++pad;
    if (static_cast<size_t>(decoded) < pad) return false;
    out.resize(static_cast<size_t>(decoded) - pad);
    return !out.empty();
}

static std::string base64_encode(const uint8_t* data, size_t len) {
    if (len == 0) return "";
    std::vector<unsigned char> out(((len + 2) / 3) * 4 + 4);
    int n = EVP_EncodeBlock(out.data(), data, static_cast<int>(len));
    if (n < 0) return "";
    return std::string(reinterpret_cast<char*>(out.data()), static_cast<size_t>(n));
}

static bool base32_decode(const std::string& in, std::vector<uint8_t>& out) {
    std::string s;
    for (char c : in) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == '=') continue;
        char u = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        if (!((u >= 'A' && u <= 'Z') || (u >= '2' && u <= '7'))) return false;
        s.push_back(u);
    }
    if (s.size() < 8) return false;
    out.clear();
    uint32_t buf = 0;
    int bits = 0;
    for (char c : s) {
        int val = (c >= 'A' && c <= 'Z') ? (c - 'A') : (c - '2' + 26);
        buf = (buf << 5) | static_cast<uint32_t>(val);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return !out.empty();
}

static bool base58_decode(const std::string& in, std::vector<uint8_t>& out) {
    static const char* ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (in.size() < 4 || in.size() > 512) return false;
    std::vector<uint8_t> digits(1, 0);
    for (char c : in) {
        const char* p = std::strchr(ALPH, c);
        if (!p) return false;
        int carry = static_cast<int>(p - ALPH);
        for (auto& d : digits) {
            carry += d * 58;
            d = static_cast<uint8_t>(carry & 0xFF);
            carry >>= 8;
        }
        while (carry > 0) {
            digits.push_back(static_cast<uint8_t>(carry & 0xFF));
            carry >>= 8;
        }
    }
    size_t leading_ones = 0;
    while (leading_ones < in.size() && in[leading_ones] == '1') ++leading_ones;
    out.assign(leading_ones, 0);
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) out.push_back(*it);
    return !out.empty();
}

static bool url_decode(const std::string& in, std::string& out) {
    if (in.find('%') == std::string::npos) return false;
    out.clear();
    bool changed = false;
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            std::vector<uint8_t> b;
            if (hex_to_bytes(in.substr(i + 1, 2), b) && b.size() == 1) {
                out.push_back(static_cast<char>(b[0]));
                i += 2;
                changed = true;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return changed;
}

static bool safe_zlib_or_gzip_decompress(const uint8_t* data, size_t len, std::vector<uint8_t>& out, size_t max_out = 2 * 1024 * 1024) {
    z_stream strm{};
    if (inflateInit2(&strm, 15 + 32) != Z_OK) return false;
    strm.next_in = const_cast<Bytef*>(data);
    strm.avail_in = static_cast<uInt>(len);
    out.clear();
    uint8_t chunk[16384];
    int ret = Z_OK;
    while (ret == Z_OK) {
        strm.next_out = chunk;
        strm.avail_out = sizeof(chunk);
        ret = inflate(&strm, Z_NO_FLUSH);
        size_t produced = sizeof(chunk) - strm.avail_out;
        if (out.size() + produced > max_out) {
            inflateEnd(&strm);
            return false; // decompression bomb guard
        }
        out.insert(out.end(), chunk, chunk + produced);
    }
    inflateEnd(&strm);
    return ret == Z_STREAM_END && !out.empty();
}

static bool safe_zstd_decompress(const uint8_t* data, size_t len, std::vector<uint8_t>& out, size_t max_out = 2 * 1024 * 1024) {
    unsigned long long csize = ZSTD_getFrameContentSize(data, len);
    if (csize == ZSTD_CONTENTSIZE_ERROR) return false;
    if (csize != ZSTD_CONTENTSIZE_UNKNOWN && csize <= max_out) {
        out.resize(static_cast<size_t>(csize));
        size_t res = ZSTD_decompress(out.data(), out.size(), data, len);
        if (ZSTD_isError(res)) return false;
        out.resize(res);
        return !out.empty();
    }
    ZSTD_DStream* ds = ZSTD_createDStream();
    if (!ds) return false;
    ZSTD_initDStream(ds);
    ZSTD_inBuffer inb{data, len, 0};
    out.clear();
    uint8_t chunk[16384];
    while (inb.pos < inb.size) {
        ZSTD_outBuffer outb{chunk, sizeof(chunk), 0};
        size_t r = ZSTD_decompressStream(ds, &outb, &inb);
        if (ZSTD_isError(r)) { ZSTD_freeDStream(ds); return false; }
        if (out.size() + outb.pos > max_out) { ZSTD_freeDStream(ds); return false; }
        out.insert(out.end(), chunk, chunk + outb.pos);
    }
    ZSTD_freeDStream(ds);
    return !out.empty();
}

static bool safe_xz_decompress(const uint8_t* data, size_t len, std::vector<uint8_t>& out, size_t max_out = 2 * 1024 * 1024) {
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&strm, 32 * 1024 * 1024, 0) != LZMA_OK) return false;
    strm.next_in = data;
    strm.avail_in = len;
    out.clear();
    uint8_t chunk[16384];
    lzma_ret ret = LZMA_OK;
    while (ret == LZMA_OK) {
        strm.next_out = chunk;
        strm.avail_out = sizeof(chunk);
        ret = lzma_code(&strm, LZMA_FINISH);
        size_t produced = sizeof(chunk) - strm.avail_out;
        if (out.size() + produced > max_out) { lzma_end(&strm); return false; }
        out.insert(out.end(), chunk, chunk + produced);
    }
    lzma_end(&strm);
    return ret == LZMA_STREAM_END && !out.empty();
}

} // namespace ds

extern "C" {

char* ds_crypto_analyze_json(const char* binary_path, size_t window_size) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    if (window_size < 256) window_size = 4096;

    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }

    double overall_entropy = ds::shannon_entropy(raw.data(), raw.size());

    // Sliding-window entropy map
    ds::JsonValue windows = ds::JsonValue::array();
    size_t step = std::max<size_t>(window_size, raw.size() / 256);
    if (step == 0) step = 256;
    size_t high_entropy_regions = 0;
    for (size_t off = 0; off < raw.size() && windows.aval.size() < 256; off += step) {
        size_t n = std::min(window_size, raw.size() - off);
        double h = ds::shannon_entropy(raw.data() + off, n);
        std::string cls = "low_structured";
        if (h >= 7.5) { cls = "very_high_compressed_or_encrypted_or_random"; ++high_entropy_regions; }
        else if (h >= 6.2) cls = "elevated_code_or_packed";
        else if (h >= 4.0) cls = "normal_executable_or_text";
        ds::JsonValue w = ds::JsonValue::object();
        w.set("offset", off);
        w.set("size", n);
        w.set("entropy", h);
        w.set("classification", cls);
        windows.push_back(std::move(w));
    }

    // Known cryptographic constant signatures
    static const uint8_t AES_SBOX[16] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
    };
    static const uint8_t AES_INV_SBOX[16] = {
        0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb
    };
    static const uint8_t SHA256_K_LE[16] = {
        0x98,0x2f,0x8a,0x42,0x91,0x44,0x37,0x71,0xcf,0xfb,0xc0,0xb5,0xa5,0xdb,0xb5,0xe9
    };
    static const uint8_t CHACHA_SIGMA[16] = {
        'e','x','p','a','n','d',' ','3','2','-','b','y','t','e',' ','k'
    };

    ds::JsonValue constants = ds::JsonValue::array();
    auto check_const = [&](const char* name, const char* algo, const uint8_t* sig, size_t len) {
        uint64_t off = 0;
        if (ds::search_bytes(raw, sig, len, off)) {
            ds::JsonValue c = ds::JsonValue::object();
            c.set("name", name);
            c.set("algorithm", algo);
            c.set("file_offset", off);
            c.set("file_offset_hex", ds::hex_u64(off));
            constants.push_back(std::move(c));
        }
    };
    check_const("AES Forward S-Box", "AES", AES_SBOX, sizeof(AES_SBOX));
    check_const("AES Inverse S-Box", "AES", AES_INV_SBOX, sizeof(AES_INV_SBOX));
    check_const("SHA-256 Round Constants (K0..K3)", "SHA-256", SHA256_K_LE, sizeof(SHA256_K_LE));
    check_const("ChaCha20 Sigma Constant", "ChaCha20 / Salsa20", CHACHA_SIGMA, sizeof(CHACHA_SIGMA));

    // Embedded compression magic signatures
    ds::JsonValue comp_sigs = ds::JsonValue::array();
    auto check_magic = [&](const char* fmt, const uint8_t* sig, size_t len) {
        uint64_t off = 0;
        if (ds::search_bytes(raw, sig, len, off)) {
            ds::JsonValue m = ds::JsonValue::object();
            m.set("format", fmt);
            m.set("file_offset", off);
            m.set("file_offset_hex", ds::hex_u64(off));
            comp_sigs.push_back(std::move(m));
        }
    };
    const uint8_t m_zip[4]  = {0x50,0x4B,0x03,0x04};
    const uint8_t m_gzip[3] = {0x1F,0x8B,0x08};
    const uint8_t m_zstd[4] = {0x28,0xB5,0x2F,0xFD};
    const uint8_t m_lz4[4]  = {0x04,0x22,0x4D,0x18};
    const uint8_t m_xz[6]   = {0xFD,0x37,0x7A,0x58,0x5A,0x00};
    const uint8_t m_lzfse[4]= {'b','v','x','2'};
    check_magic("ZIP", m_zip, 4);
    check_magic("GZIP", m_gzip, 3);
    check_magic("Zstandard", m_zstd, 4);
    check_magic("LZ4", m_lz4, 4);
    check_magic("XZ/LZMA", m_xz, 6);
    check_magic("Apple LZFSE", m_lzfse, 4);

    // Crypto API imports & FairPlay check via LIEF
    ds::JsonValue crypto_imports = ds::JsonValue::array();
    bool fairplay_encrypted = false;
    auto fat = LIEF::MachO::Parser::parse(binary_path);
    if (fat && fat->size() > 0) {
        const auto* bin = fat->at(0);
        if (const auto* enc = bin->encryption_info()) {
            if (enc->crypt_id() != 0) fairplay_encrypted = true;
        }
        static const char* CRYPTO_PATTERNS[] = {
            "CCCrypt", "CC_SHA", "CCHmac", "CCKeyDerivation", "SecKey", "SecItem",
            "EVP_", "AES_", "SHA256", "CryptoKit", "sodium_", "crypto_aead"
        };
        for (const auto& sym : bin->symbols()) {
            const std::string& nm = sym.name();
            for (const char* pat : CRYPTO_PATTERNS) {
                if (nm.find(pat) != std::string::npos) {
                    crypto_imports.push_back(nm);
                    break;
                }
            }
        }
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("overall_entropy", overall_entropy);
    out.set("high_entropy_window_count", high_entropy_regions);
    out.set("fairplay_encrypted", fairplay_encrypted);
    out.set("classification_note",
            "High entropy alone does not prove encryption; it may indicate compressed assets, "
            "random tables, or packed sections. Strong encryption without authorized key material "
            "is reported as unresolved.");
    out.set("crypto_constants", std::move(constants));
    out.set("compression_signatures", std::move(comp_sigs));
    out.set("crypto_imports", std::move(crypto_imports));
    out.set("entropy_windows", std::move(windows));
    return ds::dup_cstr(out.dump());
}

char* ds_crypto_transform_json(const char* request_json) {
    if (!request_json) return ds::make_error_json("INVALID_ARG", "request_json is null");
    if (sodium_init() < 0) return ds::make_error_json("SODIUM_INIT", "libsodium failed to initialize");

    ds::JsonValue req;
    std::string err;
    if (!ds::JsonValue::parse(request_json, req, &err)) {
        return ds::make_error_json("INVALID_JSON", err);
    }

    std::string op = req.get_string("operation"); // encrypt | decrypt | hash | hmac | pbkdf2 | hkdf
    std::string algo = req.get_string("algorithm");
    std::string input_hex = req.get_string("input_hex");
    std::string key_hex = req.get_string("key_hex");
    std::string iv_hex = req.get_string("iv_hex");
    std::string aad_hex = req.get_string("aad_hex");
    std::string tag_hex = req.get_string("tag_hex");
    std::string salt_hex = req.get_string("salt_hex");

    std::vector<uint8_t> input, key, iv, aad, tag, salt;
    if (!input_hex.empty() && !ds::hex_to_bytes(input_hex, input)) return ds::make_error_json("BAD_HEX", "Invalid input_hex");
    if (!key_hex.empty() && !ds::hex_to_bytes(key_hex, key)) return ds::make_error_json("BAD_HEX", "Invalid key_hex");
    if (!iv_hex.empty() && !ds::hex_to_bytes(iv_hex, iv)) return ds::make_error_json("BAD_HEX", "Invalid iv_hex");
    if (!aad_hex.empty() && !ds::hex_to_bytes(aad_hex, aad)) return ds::make_error_json("BAD_HEX", "Invalid aad_hex");
    if (!tag_hex.empty() && !ds::hex_to_bytes(tag_hex, tag)) return ds::make_error_json("BAD_HEX", "Invalid tag_hex");
    if (!salt_hex.empty() && !ds::hex_to_bytes(salt_hex, salt)) return ds::make_error_json("BAD_HEX", "Invalid salt_hex");

    ds::JsonValue out = ds::JsonValue::object();

    if (op == "hash") {
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned int md_len = 0;
        const EVP_MD* evp_md = (algo == "sha512") ? EVP_sha512() : EVP_sha256();
        if (EVP_Digest(input.data(), input.size(), md, &md_len, evp_md, nullptr) != 1) {
            return ds::make_error_json("CRYPTO_ERROR", "EVP_Digest failed");
        }
        out.set("ok", true);
        out.set("algorithm", algo == "sha512" ? "SHA-512" : "SHA-256");
        out.set("output_hex", ds::bytes_to_hex(md, md_len));
        return ds::dup_cstr(out.dump());
    }

    if (op == "hmac") {
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned int md_len = 0;
        const EVP_MD* evp_md = (algo == "sha512") ? EVP_sha512() : EVP_sha256();
        if (!HMAC(evp_md, key.data(), static_cast<int>(key.size()), input.data(), input.size(), md, &md_len)) {
            return ds::make_error_json("CRYPTO_ERROR", "HMAC failed");
        }
        out.set("ok", true);
        out.set("algorithm", algo == "sha512" ? "HMAC-SHA512" : "HMAC-SHA256");
        out.set("output_hex", ds::bytes_to_hex(md, md_len));
        return ds::dup_cstr(out.dump());
    }

    if (op == "pbkdf2") {
        int iter = static_cast<int>(req.get_int("iterations", 100000));
        int out_len = static_cast<int>(req.get_int("output_length", 32));
        if (iter < 1 || out_len < 1 || out_len > 256) return ds::make_error_json("INVALID_PARAM", "Invalid PBKDF2 params");
        std::vector<uint8_t> derived(static_cast<size_t>(out_len));
        if (PKCS5_PBKDF2_HMAC(reinterpret_cast<const char*>(input.data()), static_cast<int>(input.size()),
                              salt.data(), static_cast<int>(salt.size()), iter, EVP_sha256(), out_len, derived.data()) != 1) {
            return ds::make_error_json("CRYPTO_ERROR", "PBKDF2 failed");
        }
        out.set("ok", true);
        out.set("algorithm", "PBKDF2-HMAC-SHA256");
        out.set("output_hex", ds::bytes_to_hex(derived.data(), derived.size()));
        return ds::dup_cstr(out.dump());
    }

    if (op == "hkdf") {
        int out_len = static_cast<int>(req.get_int("output_length", 32));
        if (out_len < 1 || out_len > 256) return ds::make_error_json("INVALID_PARAM", "Invalid HKDF length");
        std::vector<uint8_t> derived(static_cast<size_t>(out_len));
        EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
        if (!pctx) return ds::make_error_json("CRYPTO_ERROR", "HKDF ctx error");
        size_t dlen = derived.size();
        bool ok = EVP_PKEY_derive_init(pctx) > 0 &&
                  EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0 &&
                  EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt.data(), static_cast<int>(salt.size())) > 0 &&
                  EVP_PKEY_CTX_set1_hkdf_key(pctx, key.data(), static_cast<int>(key.size())) > 0 &&
                  EVP_PKEY_CTX_add1_hkdf_info(pctx, aad.data(), static_cast<int>(aad.size())) > 0 &&
                  EVP_PKEY_derive(pctx, derived.data(), &dlen) > 0;
        EVP_PKEY_CTX_free(pctx);
        if (!ok) return ds::make_error_json("CRYPTO_ERROR", "HKDF derive failed");
        out.set("ok", true);
        out.set("algorithm", "HKDF-SHA256");
        out.set("output_hex", ds::bytes_to_hex(derived.data(), dlen));
        return ds::dup_cstr(out.dump());
    }

    if (algo == "chacha20-poly1305") {
        if (key.size() != crypto_aead_chacha20poly1305_ietf_KEYBYTES ||
            iv.size() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES) {
            return ds::make_error_json("INVALID_KEY_OR_NONCE", "ChaCha20-Poly1305 IETF requires 32-byte key and 12-byte nonce");
        }
        if (op == "encrypt") {
            std::vector<uint8_t> ct(input.size() + crypto_aead_chacha20poly1305_ietf_ABYTES);
            unsigned long long ct_len = 0;
            crypto_aead_chacha20poly1305_ietf_encrypt(
                ct.data(), &ct_len, input.data(), input.size(),
                aad.data(), aad.size(), nullptr, iv.data(), key.data()
            );
            ct.resize(static_cast<size_t>(ct_len));
            out.set("ok", true);
            out.set("algorithm", "ChaCha20-Poly1305 (libsodium)");
            out.set("output_hex", ds::bytes_to_hex(ct.data(), ct.size()));
            return ds::dup_cstr(out.dump());
        } else if (op == "decrypt") {
            if (input.size() < crypto_aead_chacha20poly1305_ietf_ABYTES) {
                return ds::make_error_json("INVALID_CIPHERTEXT", "Ciphertext shorter than Poly1305 tag");
            }
            std::vector<uint8_t> pt(input.size());
            unsigned long long pt_len = 0;
            if (crypto_aead_chacha20poly1305_ietf_decrypt(
                    pt.data(), &pt_len, nullptr, input.data(), input.size(),
                    aad.data(), aad.size(), iv.data(), key.data()) != 0) {
                return ds::make_error_json("AUTH_TAG_FAILED", "ChaCha20-Poly1305 authentication failed");
            }
            pt.resize(static_cast<size_t>(pt_len));
            out.set("ok", true);
            out.set("algorithm", "ChaCha20-Poly1305 (libsodium)");
            out.set("output_hex", ds::bytes_to_hex(pt.data(), pt.size()));
            return ds::dup_cstr(out.dump());
        }
    }

    // OpenSSL EVP AES-GCM / AES-CBC / AES-CTR / AES-ECB
    const EVP_CIPHER* cipher = nullptr;
    bool is_gcm = false;
    if (algo == "aes-256-gcm") { cipher = EVP_aes_256_gcm(); is_gcm = true; }
    else if (algo == "aes-128-gcm") { cipher = EVP_aes_128_gcm(); is_gcm = true; }
    else if (algo == "aes-256-cbc") cipher = EVP_aes_256_cbc();
    else if (algo == "aes-256-ctr") cipher = EVP_aes_256_ctr();
    else if (algo == "aes-256-ecb") cipher = EVP_aes_256_ecb();
    else return ds::make_error_json("UNSUPPORTED_ALGO", "Unsupported algorithm: " + algo);

    if (static_cast<int>(key.size()) != EVP_CIPHER_key_length(cipher)) {
        return ds::make_error_json("INVALID_KEY_LENGTH", "Key length mismatch for " + algo);
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return ds::make_error_json("CRYPTO_ERROR", "EVP_CIPHER_CTX_new failed");

    bool enc = (op == "encrypt");
    std::vector<uint8_t> outbuf(input.size() + 64);
    int len1 = 0, len2 = 0;
    bool ok = false;

    if (enc) {
        ok = EVP_EncryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) == 1;
        if (ok && is_gcm && !iv.empty()) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) == 1;
        if (ok) ok = EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.empty() ? nullptr : iv.data()) == 1;
        if (ok && is_gcm && !aad.empty()) {
            int tmp = 0;
            ok = EVP_EncryptUpdate(ctx, nullptr, &tmp, aad.data(), static_cast<int>(aad.size())) == 1;
        }
        if (ok) ok = EVP_EncryptUpdate(ctx, outbuf.data(), &len1, input.data(), static_cast<int>(input.size())) == 1;
        if (ok) ok = EVP_EncryptFinal_ex(ctx, outbuf.data() + len1, &len2) == 1;
        if (ok && is_gcm) {
            uint8_t gcm_tag[16];
            ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, gcm_tag) == 1;
            out.set("tag_hex", ds::bytes_to_hex(gcm_tag, 16));
        }
    } else {
        ok = EVP_DecryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) == 1;
        if (ok && is_gcm && !iv.empty()) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) == 1;
        if (ok) ok = EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.empty() ? nullptr : iv.data()) == 1;
        if (ok && is_gcm && !aad.empty()) {
            int tmp = 0;
            ok = EVP_DecryptUpdate(ctx, nullptr, &tmp, aad.data(), static_cast<int>(aad.size())) == 1;
        }
        if (ok) ok = EVP_DecryptUpdate(ctx, outbuf.data(), &len1, input.data(), static_cast<int>(input.size())) == 1;
        if (ok && is_gcm) {
            if (tag.size() != 16) { EVP_CIPHER_CTX_free(ctx); return ds::make_error_json("MISSING_TAG", "AES-GCM decrypt requires 16-byte tag_hex"); }
            ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag.data()) == 1;
        }
        if (ok) ok = EVP_DecryptFinal_ex(ctx, outbuf.data() + len1, &len2) == 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return ds::make_error_json("CRYPTO_FAILED", "Cipher operation or authentication tag verification failed");

    outbuf.resize(static_cast<size_t>(len1 + len2));
    out.set("ok", true);
    out.set("algorithm", algo);
    out.set("operation", op);
    out.set("output_hex", ds::bytes_to_hex(outbuf.data(), outbuf.size()));
    return ds::dup_cstr(out.dump());
}

char* ds_encoding_decode_chain_json(const char* input_data, size_t input_len, int max_depth) {
    if (!input_data) return ds::make_error_json("INVALID_ARG", "input_data is null");
    if (max_depth < 1) max_depth = 1;
    if (max_depth > 8) max_depth = 8;

    std::vector<uint8_t> cur(reinterpret_cast<const uint8_t*>(input_data),
                             reinterpret_cast<const uint8_t*>(input_data) + input_len);
    std::set<std::string> visited_hashes;
    visited_hashes.insert(ds::sha256_bytes(cur.data(), cur.size()));

    ds::JsonValue steps = ds::JsonValue::array();

    for (int depth = 0; depth < max_depth; ++depth) {
        std::vector<uint8_t> next;
        std::string detected;

        // 1. Check compression signatures first
        if (cur.size() >= 4 && cur[0] == 0x28 && cur[1] == 0xB5 && cur[2] == 0x2F && cur[3] == 0xFD) {
            if (ds::safe_zstd_decompress(cur.data(), cur.size(), next)) detected = "zstd";
        } else if (cur.size() >= 6 && cur[0] == 0xFD && cur[1] == 0x37 && cur[2] == 0x7A && cur[3] == 0x58 && cur[4] == 0x5A && cur[5] == 0x00) {
            if (ds::safe_xz_decompress(cur.data(), cur.size(), next)) detected = "xz";
        } else if (cur.size() >= 2 && ((cur[0] == 0x1F && cur[1] == 0x8B) || (cur[0] == 0x78 && (cur[1] == 0x9C || cur[1] == 0xDA || cur[1] == 0x01)))) {
            if (ds::safe_zlib_or_gzip_decompress(cur.data(), cur.size(), next)) {
                detected = (cur[0] == 0x1F) ? "gzip" : "zlib";
            }
        }

        // 2. Check text encodings
        if (detected.empty() && cur.size() <= 262144 && ds::is_valid_utf8(cur.data(), cur.size())) {
            std::string str(reinterpret_cast<const char*>(cur.data()), cur.size());
            while (!str.empty() && std::isspace(static_cast<unsigned char>(str.back()))) str.pop_back();

            std::string url_out;
            if (ds::url_decode(str, url_out)) {
                next.assign(url_out.begin(), url_out.end());
                detected = "url_percent";
            } else if (str.size() >= 8 && str.size() % 2 == 0 &&
                       std::all_of(str.begin(), str.end(), [](unsigned char c) { return std::isxdigit(c); })) {
                if (ds::hex_to_bytes(str, next) && !next.empty()) detected = "hex";
            } else if (str.size() >= 8 && ds::base32_decode(str, next) &&
                       std::all_of(str.begin(), str.end(), [](unsigned char c) {
                           return (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7') || c == '=';
                       })) {
                detected = "base32";
            } else if (str.size() >= 4 && ds::base64_decode(str, next, str.find('-') != std::string::npos || str.find('_') != std::string::npos)) {
                // Only accept base64 decode if result is valid UTF-8 or recognizable compressed/binary header
                bool looks_valid = ds::is_valid_utf8(next.data(), next.size()) ||
                                   (next.size() >= 2 && (next[0] == 0x1F || next[0] == 0x78 || next[0] == 0x28 || next[0] == 0x50));
                if (looks_valid) detected = (str.find('-') != std::string::npos || str.find('_') != std::string::npos) ? "base64url" : "base64";
                else next.clear();
            } else if (str.size() >= 6 && str.find(' ') == std::string::npos && ds::base58_decode(str, next) &&
                       ds::is_valid_utf8(next.data(), next.size())) {
                detected = "base58";
            }
        }

        if (detected.empty() || next.empty()) break;
        std::string h = ds::sha256_bytes(next.data(), next.size());
        if (visited_hashes.count(h)) break; // cycle detection
        visited_hashes.insert(h);

        ds::JsonValue sj = ds::JsonValue::object();
        sj.set("depth", depth + 1);
        sj.set("layer", detected);
        sj.set("output_size", next.size());
        sj.set("output_sha256", h);
        if (ds::is_valid_utf8(next.data(), next.size()) && next.size() <= 4096) {
            sj.set("preview_utf8", std::string(reinterpret_cast<const char*>(next.data()), next.size()));
        } else {
            sj.set("preview_hex", ds::bytes_to_hex(next.data(), std::min<size_t>(next.size(), 64)));
        }
        steps.push_back(std::move(sj));
        cur = std::move(next);
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("layers_decoded", steps.aval.size());
    out.set("steps", std::move(steps));
    out.set("final_size", cur.size());
    out.set("final_is_utf8", ds::is_valid_utf8(cur.data(), cur.size()));
    if (ds::is_valid_utf8(cur.data(), cur.size()) && cur.size() <= 8192) {
        out.set("final_utf8", std::string(reinterpret_cast<const char*>(cur.data()), cur.size()));
    }
    out.set("final_hex", ds::bytes_to_hex(cur.data(), std::min<size_t>(cur.size(), 256)));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
