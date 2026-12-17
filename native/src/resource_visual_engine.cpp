#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <png.h>
#include <jpeglib.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace ds {

struct RgbaImage {
    int width = 0;
    int height = 0;
    std::string format; // "png" or "jpeg"
    std::vector<uint8_t> rgba; // width * height * 4
};

struct ImageFingerprint {
    bool valid = false;
    int width = 0;
    int height = 0;
    std::string format;
    uint64_t dhash = 0;
    uint64_t ahash = 0;
    std::array<double, 24> rgb_hist{}; // 8 bins R, 8 bins G, 8 bins B
    std::string dominant_hex;
};

static bool decode_png_bytes(const uint8_t* data, size_t len, RgbaImage& out) {
    if (len < 8 || png_sig_cmp(data, 0, 8) != 0) return false;
    png_image img{};
    img.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&img, data, len)) return false;
    if (img.width == 0 || img.height == 0 || img.width > 8192 || img.height > 8192) {
        png_image_free(&img);
        return false;
    }
    img.format = PNG_FORMAT_RGBA;
    out.width = static_cast<int>(img.width);
    out.height = static_cast<int>(img.height);
    out.format = "png";
    out.rgba.resize(PNG_IMAGE_SIZE(img));
    int ok = png_image_finish_read(&img, nullptr, out.rgba.data(), 0, nullptr);
    png_image_free(&img);
    return ok != 0;
}

static bool encode_png_bytes(const RgbaImage& img, std::vector<uint8_t>& out_bytes) {
    if (img.width <= 0 || img.height <= 0 || img.rgba.size() < static_cast<size_t>(img.width * img.height * 4)) return false;
    png_image pi{};
    pi.version = PNG_IMAGE_VERSION;
    pi.width = static_cast<png_uint_32>(img.width);
    pi.height = static_cast<png_uint_32>(img.height);
    pi.format = PNG_FORMAT_RGBA;

    png_alloc_size_t sz = 0;
    if (!png_image_write_to_memory(&pi, nullptr, &sz, 0, img.rgba.data(), 0, nullptr)) return false;
    out_bytes.resize(sz);
    int ok = png_image_write_to_memory(&pi, out_bytes.data(), &sz, 0, img.rgba.data(), 0, nullptr);
    out_bytes.resize(sz);
    return ok != 0;
}

static bool decode_jpeg_bytes(const uint8_t* data, size_t len, RgbaImage& out) {
    if (len < 4 || data[0] != 0xFF || data[1] != 0xD8) return false;
    struct jpeg_decompress_struct cinfo{};
    struct jpeg_error_mgr jerr{};
    cinfo.err = jpeg_std_error(&jerr);
    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, data, static_cast<unsigned long>(len));
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return false;
    }
    cinfo.out_color_space = JCS_RGB;
    jpeg_start_decompress(&cinfo);
    if (cinfo.output_width == 0 || cinfo.output_height == 0 || cinfo.output_width > 8192 || cinfo.output_height > 8192) {
        jpeg_destroy_decompress(&cinfo);
        return false;
    }
    out.width = static_cast<int>(cinfo.output_width);
    out.height = static_cast<int>(cinfo.output_height);
    out.format = "jpeg";
    out.rgba.resize(static_cast<size_t>(out.width * out.height * 4));

    std::vector<uint8_t> row(static_cast<size_t>(out.width * 3));
    while (cinfo.output_scanline < cinfo.output_height) {
        int y = static_cast<int>(cinfo.output_scanline);
        JSAMPROW rp[1] = { row.data() };
        jpeg_read_scanlines(&cinfo, rp, 1);
        for (int x = 0; x < out.width; ++x) {
            size_t di = static_cast<size_t>((y * out.width + x) * 4);
            out.rgba[di + 0] = row[x * 3 + 0];
            out.rgba[di + 1] = row[x * 3 + 1];
            out.rgba[di + 2] = row[x * 3 + 2];
            out.rgba[di + 3] = 255;
        }
    }
    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    return true;
}

static bool encode_jpeg_bytes(const RgbaImage& img, std::vector<uint8_t>& out_bytes, int quality = 90) {
    struct jpeg_compress_struct cinfo{};
    struct jpeg_error_mgr jerr{};
    cinfo.err = jpeg_std_error(&jerr);
    jpeg_create_compress(&cinfo);
    unsigned char* mem = nullptr;
    unsigned long mem_size = 0;
    jpeg_mem_dest(&cinfo, &mem, &mem_size);

    cinfo.image_width = static_cast<JDIMENSION>(img.width);
    cinfo.image_height = static_cast<JDIMENSION>(img.height);
    cinfo.input_components = 3;
    cinfo.in_color_space = JCS_RGB;
    jpeg_set_defaults(&cinfo);
    jpeg_set_quality(&cinfo, quality, TRUE);
    jpeg_start_compress(&cinfo, TRUE);

    std::vector<uint8_t> row(static_cast<size_t>(img.width * 3));
    while (cinfo.next_scanline < cinfo.image_height) {
        int y = static_cast<int>(cinfo.next_scanline);
        for (int x = 0; x < img.width; ++x) {
            size_t si = static_cast<size_t>((y * img.width + x) * 4);
            row[x * 3 + 0] = img.rgba[si + 0];
            row[x * 3 + 1] = img.rgba[si + 1];
            row[x * 3 + 2] = img.rgba[si + 2];
        }
        JSAMPROW rp[1] = { row.data() };
        jpeg_write_scanlines(&cinfo, rp, 1);
    }
    jpeg_finish_compress(&cinfo);
    jpeg_destroy_compress(&cinfo);
    if (mem && mem_size > 0) {
        out_bytes.assign(mem, mem + mem_size);
        free(mem);
        return true;
    }
    if (mem) free(mem);
    return false;
}

static bool decode_image_bytes(const uint8_t* data, size_t len, RgbaImage& out) {
    if (decode_png_bytes(data, len, out)) return true;
    if (decode_jpeg_bytes(data, len, out)) return true;
    return false;
}

static RgbaImage resize_bilinear(const RgbaImage& src, int dst_w, int dst_h) {
    RgbaImage dst;
    dst.width = dst_w;
    dst.height = dst_h;
    dst.format = src.format;
    dst.rgba.resize(static_cast<size_t>(dst_w * dst_h * 4));
    for (int y = 0; y < dst_h; ++y) {
        double sy = (dst_h > 1) ? (static_cast<double>(y) * (src.height - 1) / (dst_h - 1)) : 0.0;
        int y0 = static_cast<int>(sy);
        int y1 = std::min(y0 + 1, src.height - 1);
        double fy = sy - y0;
        for (int x = 0; x < dst_w; ++x) {
            double sx = (dst_w > 1) ? (static_cast<double>(x) * (src.width - 1) / (dst_w - 1)) : 0.0;
            int x0 = static_cast<int>(sx);
            int x1 = std::min(x0 + 1, src.width - 1);
            double fx = sx - x0;
            for (int c = 0; c < 4; ++c) {
                double p00 = src.rgba[(y0 * src.width + x0) * 4 + c];
                double p10 = src.rgba[(y0 * src.width + x1) * 4 + c];
                double p01 = src.rgba[(y1 * src.width + x0) * 4 + c];
                double p11 = src.rgba[(y1 * src.width + x1) * 4 + c];
                double v = (1 - fy) * ((1 - fx) * p00 + fx * p10) + fy * ((1 - fx) * p01 + fx * p11);
                dst.rgba[(y * dst_w + x) * 4 + c] = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(v)), 0, 255));
            }
        }
    }
    return dst;
}

static ImageFingerprint compute_fingerprint(const RgbaImage& img) {
    ImageFingerprint fp;
    if (img.width <= 0 || img.height <= 0) return fp;
    fp.valid = true;
    fp.width = img.width;
    fp.height = img.height;
    fp.format = img.format;

    // 1. 9x8 grayscale for 64-bit dHash
    RgbaImage small9x8 = resize_bilinear(img, 9, 8);
    uint64_t dhash = 0;
    int bit = 0;
    for (int y = 0; y < 8; ++y) {
        for (int x = 0; x < 8; ++x) {
            auto luma = [&](int px, int py) {
                size_t i = static_cast<size_t>((py * 9 + px) * 4);
                return 0.299 * small9x8.rgba[i] + 0.587 * small9x8.rgba[i + 1] + 0.114 * small9x8.rgba[i + 2];
            };
            if (luma(x, y) < luma(x + 1, y)) dhash |= (1ULL << bit);
            ++bit;
        }
    }
    fp.dhash = dhash;

    // 2. 8x8 grayscale for 64-bit aHash
    RgbaImage small8x8 = resize_bilinear(img, 8, 8);
    double lumas[64];
    double mean = 0.0;
    for (int i = 0; i < 64; ++i) {
        lumas[i] = 0.299 * small8x8.rgba[i * 4] + 0.587 * small8x8.rgba[i * 4 + 1] + 0.114 * small8x8.rgba[i * 4 + 2];
        mean += lumas[i];
    }
    mean /= 64.0;
    uint64_t ahash = 0;
    for (int i = 0; i < 64; ++i) if (lumas[i] >= mean) ahash |= (1ULL << i);
    fp.ahash = ahash;

    // 3. 24-bin RGB histogram + dominant color
    fp.rgb_hist.fill(0.0);
    double sum_r = 0, sum_g = 0, sum_b = 0;
    size_t pix_cnt = static_cast<size_t>(img.width * img.height);
    for (size_t i = 0; i < pix_cnt; ++i) {
        uint8_t r = img.rgba[i * 4 + 0];
        uint8_t g = img.rgba[i * 4 + 1];
        uint8_t b = img.rgba[i * 4 + 2];
        fp.rgb_hist[r / 32] += 1.0;
        fp.rgb_hist[8 + g / 32] += 1.0;
        fp.rgb_hist[16 + b / 32] += 1.0;
        sum_r += r; sum_g += g; sum_b += b;
    }
    double norm = 0.0;
    for (double v : fp.rgb_hist) norm += v * v;
    norm = std::sqrt(norm);
    if (norm > 0.0) for (double& v : fp.rgb_hist) v /= norm;

    char hbuf[16];
    std::snprintf(hbuf, sizeof(hbuf), "#%02X%02X%02X",
                  static_cast<int>(sum_r / pix_cnt),
                  static_cast<int>(sum_g / pix_cnt),
                  static_cast<int>(sum_b / pix_cnt));
    fp.dominant_hex = hbuf;
    return fp;
}

static double fingerprint_similarity(const ImageFingerprint& a, const ImageFingerprint& b) {
    if (!a.valid || !b.valid) return 0.0;
    int d_hamm = __builtin_popcountll(a.dhash ^ b.dhash);
    int a_hamm = __builtin_popcountll(a.ahash ^ b.ahash);
    double d_sim = 1.0 - (static_cast<double>(d_hamm) / 64.0);
    double a_sim = 1.0 - (static_cast<double>(a_hamm) / 64.0);
    double cos_sim = 0.0;
    for (size_t i = 0; i < 24; ++i) cos_sim += a.rgb_hist[i] * b.rgb_hist[i];
    return 0.45 * d_sim + 0.20 * a_sim + 0.35 * std::clamp(cos_sim, 0.0, 1.0);
}

static bool resolve_color_spec(const std::string& spec, std::string& out_hex, uint8_t& r, uint8_t& g, uint8_t& b) {
    std::string s = spec;
    std::string low = s;
    std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    static const std::map<std::string, std::string> NAMED = {
        {"purple", "#8B5CF6"}, {"بنفسجي", "#8B5CF6"}, {"البنفسجي", "#8B5CF6"},
        {"violet", "#7C3AED"}, {"blue", "#3B82F6"}, {"أزرق", "#3B82F6"}, {"الأزرق", "#3B82F6"},
        {"red", "#EF4444"}, {"أحمر", "#EF4444"}, {"الأحمر", "#EF4444"},
        {"green", "#22C55E"}, {"أخضر", "#22C55E"}, {"الأخضر", "#22C55E"},
        {"gold", "#F59E0B"}, {"ذهبي", "#F59E0B"}, {"orange", "#F97316"},
        {"pink", "#EC4899"}, {"cyan", "#06B6D4"}, {"teal", "#14B8A6"},
        {"black", "#111111"}, {"أسود", "#111111"}, {"white", "#FFFFFF"}, {"أبيض", "#FFFFFF"},
        {"graphite", "#2C2C2E"}, {"gray", "#6B7280"}
    };

    std::string hex;
    for (const auto& kv : NAMED) {
        if (low.find(kv.first) != std::string::npos || spec.find(kv.first) != std::string::npos) {
            hex = kv.second;
            break;
        }
    }
    if (hex.empty()) {
        std::regex hre(R"((?:#|0x)([0-9a-fA-F]{6}))");
        std::smatch m;
        if (std::regex_search(spec, m, hre)) hex = "#" + m[1].str();
    }
    if (hex.size() != 7) return false;
    std::transform(hex.begin(), hex.end(), hex.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    unsigned rv = 0, gv = 0, bv = 0;
    if (std::sscanf(hex.c_str() + 1, "%02X%02X%02X", &rv, &gv, &bv) != 3) return false;
    out_hex = hex;
    r = static_cast<uint8_t>(rv);
    g = static_cast<uint8_t>(gv);
    b = static_cast<uint8_t>(bv);
    return true;
}

} // namespace ds

extern "C" {

char* ds_image_fingerprint_json(const char* image_path) {
    if (!image_path) return ds::make_error_json("INVALID_ARG", "image_path is null");
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(image_path, raw)) return ds::make_error_json("IO_ERROR", "Cannot read image file");
    ds::RgbaImage img;
    if (!ds::decode_image_bytes(raw.data(), raw.size(), img)) {
        return ds::make_error_json("UNSUPPORTED_IMAGE", "Could not decode PNG or JPEG image");
    }
    auto fp = ds::compute_fingerprint(img);
    ds::JsonValue hist = ds::JsonValue::array();
    for (double v : fp.rgb_hist) hist.push_back(v);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("path", image_path);
    out.set("format", fp.format);
    out.set("width", fp.width);
    out.set("height", fp.height);
    out.set("dhash_hex", ds::hex_u64(fp.dhash));
    out.set("ahash_hex", ds::hex_u64(fp.ahash));
    out.set("dominant_hex", fp.dominant_hex);
    out.set("rgb_histogram_24", std::move(hist));
    return ds::dup_cstr(out.dump());
}

char* ds_resource_discover_json(const char* target_path) {
    if (!target_path) return ds::make_error_json("INVALID_ARG", "target_path is null");
    fs::path p(target_path);
    if (!fs::exists(p)) return ds::make_error_json("NOT_FOUND", "Target path does not exist");

    ds::JsonValue images = ds::JsonValue::array();
    ds::JsonValue configs = ds::JsonValue::array();
    ds::JsonValue colors = ds::JsonValue::array();

    if (fs::is_directory(p)) {
        for (const auto& entry : fs::recursive_directory_iterator(p)) {
            if (!entry.is_regular_file()) continue;
            std::string ext = entry.path().extension().string();
            std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
            std::string rel = fs::relative(entry.path(), p).generic_string();
            if (ext == ".png" || ext == ".jpg" || ext == ".jpeg") {
                std::vector<uint8_t> raw;
                ds::RgbaImage img;
                if (ds::read_file_bytes(entry.path().string(), raw) && ds::decode_image_bytes(raw.data(), raw.size(), img)) {
                    auto fp = ds::compute_fingerprint(img);
                    ds::JsonValue ij = ds::JsonValue::object();
                    ij.set("location", "bundle_file");
                    ij.set("path", entry.path().string());
                    ij.set("relative_path", rel);
                    ij.set("format", fp.format);
                    ij.set("width", fp.width);
                    ij.set("height", fp.height);
                    ij.set("file_size", raw.size());
                    ij.set("dhash_hex", ds::hex_u64(fp.dhash));
                    ij.set("dominant_hex", fp.dominant_hex);
                    images.push_back(std::move(ij));
                }
            } else if (ext == ".plist" || ext == ".json" || ext == ".strings" || ext == ".stringsdict") {
                ds::JsonValue cj = ds::JsonValue::object();
                cj.set("path", entry.path().string());
                cj.set("relative_path", rel);
                cj.set("type", ext.substr(1));
                cj.set("file_size", fs::file_size(entry.path()));
                configs.push_back(std::move(cj));
            }
        }
    } else {
        // Scan single Mach-O binary for embedded PNG signatures (`89 50 4E 47 0D 0A 1A 0A ... IEND`) and `#RRGGBB` colors
        std::vector<uint8_t> raw;
        if (!ds::read_file_bytes(target_path, raw)) return ds::make_error_json("IO_ERROR", "Cannot read file");
        const uint8_t png_sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
        const uint8_t iend_sig[8] = {0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D'};
        size_t pos = 0;
        while (pos + 24 < raw.size() && images.aval.size() < 64) {
            auto it = std::search(raw.begin() + pos, raw.end(), png_sig, png_sig + 8);
            if (it == raw.end()) break;
            size_t start = static_cast<size_t>(std::distance(raw.begin(), it));
            auto end_it = std::search(raw.begin() + start + 8, raw.end(), iend_sig, iend_sig + 8);
            if (end_it == raw.end()) break;
            size_t end = static_cast<size_t>(std::distance(raw.begin(), end_it)) + 12; // include 4-byte CRC
            if (end <= raw.size() && end - start <= 16 * 1024 * 1024) {
                ds::RgbaImage img;
                if (ds::decode_png_bytes(raw.data() + start, end - start, img)) {
                    auto fp = ds::compute_fingerprint(img);
                    ds::JsonValue ij = ds::JsonValue::object();
                    ij.set("location", "embedded_macho_png");
                    ij.set("path", target_path);
                    ij.set("file_offset", start);
                    ij.set("byte_length", end - start);
                    ij.set("format", "png");
                    ij.set("width", fp.width);
                    ij.set("height", fp.height);
                    ij.set("dhash_hex", ds::hex_u64(fp.dhash));
                    ij.set("dominant_hex", fp.dominant_hex);
                    images.push_back(std::move(ij));
                }
            }
            pos = end;
        }

        // Scan embedded #RRGGBB hex color strings
        for (size_t i = 0; i + 7 <= raw.size() && colors.aval.size() < 128; ++i) {
            if (raw[i] == '#') {
                bool hex6 = true;
                for (size_t k = 1; k <= 6; ++k) {
                    if (!std::isxdigit(raw[i + k])) { hex6 = false; break; }
                }
                if (hex6 && (i + 7 == raw.size() || !std::isxdigit(raw[i + 7]))) {
                    std::string col(reinterpret_cast<const char*>(raw.data() + i), 7);
                    ds::JsonValue cj = ds::JsonValue::object();
                    cj.set("hex", col);
                    cj.set("file_offset", i);
                    cj.set("file_offset_hex", ds::hex_u64(i));
                    colors.push_back(std::move(cj));
                    i += 6;
                }
            }
        }
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("target_path", target_path);
    out.set("image_count", images.aval.size());
    out.set("config_count", configs.aval.size());
    out.set("color_count", colors.aval.size());
    out.set("images", std::move(images));
    out.set("configs", std::move(configs));
    out.set("colors", std::move(colors));
    return ds::dup_cstr(out.dump());
}

char* ds_resource_replace_image_json(
    const char* target_binary_or_dir,
    const char* replacement_image_path,
    const char* output_path,
    const char* hint_query,
    int auto_select
) {
    if (!target_binary_or_dir || !replacement_image_path || !output_path) {
        return ds::make_error_json("INVALID_ARG", "Missing image replacement arguments");
    }
    std::vector<uint8_t> repl_raw;
    if (!ds::read_file_bytes(replacement_image_path, repl_raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read replacement image");
    }
    ds::RgbaImage repl_img;
    if (!ds::decode_image_bytes(repl_raw.data(), repl_raw.size(), repl_img)) {
        return ds::make_error_json("UNSUPPORTED_IMAGE", "Replacement file is not a valid PNG or JPEG");
    }
    auto repl_fp = ds::compute_fingerprint(repl_img);

    std::string hint_low = hint_query ? hint_query : "";
    std::transform(hint_low.begin(), hint_low.end(), hint_low.begin(), ::tolower);

    struct Candidate {
        std::string location; // bundle_file | embedded_macho_png
        std::string path;
        std::string rel;
        size_t offset = 0;
        size_t length = 0;
        ds::ImageFingerprint fp;
        double score = 0.0;
    };
    std::vector<Candidate> cands;

    fs::path tp(target_binary_or_dir);
    if (fs::is_directory(tp)) {
        for (const auto& entry : fs::recursive_directory_iterator(tp)) {
            if (!entry.is_regular_file()) continue;
            std::string ext = entry.path().extension().string();
            std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
            if (ext != ".png" && ext != ".jpg" && ext != ".jpeg") continue;
            std::vector<uint8_t> r;
            ds::RgbaImage im;
            if (ds::read_file_bytes(entry.path().string(), r) && ds::decode_image_bytes(r.data(), r.size(), im)) {
                Candidate c;
                c.location = "bundle_file";
                c.path = entry.path().string();
                c.rel = fs::relative(entry.path(), tp).generic_string();
                c.length = r.size();
                c.fp = ds::compute_fingerprint(im);
                double vsim = ds::fingerprint_similarity(repl_fp, c.fp);
                double hboost = 0.0;
                std::string rlow = c.rel;
                std::transform(rlow.begin(), rlow.end(), rlow.begin(), ::tolower);
                if (!hint_low.empty()) {
                    if (rlow.find(hint_low) != std::string::npos) hboost = 0.40;
                    else if ((hint_low.find("menu") != std::string::npos || hint_low.find("قائمة") != std::string::npos) &&
                             (rlow.find("menu") != std::string::npos || rlow.find("banner") != std::string::npos || rlow.find("header") != std::string::npos)) hboost = 0.35;
                    else if ((hint_low.find("logo") != std::string::npos || hint_low.find("icon") != std::string::npos || hint_low.find("شعار") != std::string::npos) &&
                             (rlow.find("logo") != std::string::npos || rlow.find("icon") != std::string::npos)) hboost = 0.35;
                }
                c.score = std::min(1.0, vsim * 0.65 + hboost);
                cands.push_back(std::move(c));
            }
        }
    } else {
        // Embedded PNGs inside Mach-O binary
        char* disc = ds_resource_discover_json(target_binary_or_dir);
        ds::JsonValue dj;
        if (disc && ds::JsonValue::parse(disc, dj)) {
            std::vector<uint8_t> bin_raw;
            ds::read_file_bytes(target_binary_or_dir, bin_raw);
            if (const auto* imgs = dj.get("images")) {
                for (const auto& ij : imgs->aval) {
                    size_t off = static_cast<size_t>(ij.get_int("file_offset"));
                    size_t len = static_cast<size_t>(ij.get_int("byte_length"));
                    ds::RgbaImage im;
                    if (off + len <= bin_raw.size() && ds::decode_png_bytes(bin_raw.data() + off, len, im)) {
                        Candidate c;
                        c.location = "embedded_macho_png";
                        c.path = target_binary_or_dir;
                        c.offset = off;
                        c.length = len;
                        c.fp = ds::compute_fingerprint(im);
                        c.score = ds::fingerprint_similarity(repl_fp, c.fp);
                        cands.push_back(std::move(c));
                    }
                }
            }
        }
        if (disc) ds_free_string(disc);
    }

    if (cands.empty()) {
        return ds::make_error_json("NO_IMAGE_FOUND", "No replaceable PNG/JPEG resources discovered in target");
    }

    std::sort(cands.begin(), cands.end(), [](const Candidate& a, const Candidate& b) { return a.score > b.score; });

    bool ambiguous = (cands.size() >= 2 && (cands[0].score - cands[1].score) < 0.05 && !auto_select);
    if (ambiguous) {
        ds::JsonValue out = ds::JsonValue::object();
        out.set("ok", false);
        out.set("ambiguous_requires_confirmation", true);
        out.set("error", "Multiple image candidates scored similarly; confirm target selection.");
        ds::JsonValue arr = ds::JsonValue::array();
        for (size_t i = 0; i < std::min<size_t>(cands.size(), 5); ++i) {
            ds::JsonValue cj = ds::JsonValue::object();
            cj.set("relative_path", cands[i].rel);
            cj.set("location", cands[i].location);
            cj.set("score", cands[i].score);
            cj.set("width", cands[i].fp.width);
            cj.set("height", cands[i].fp.height);
            arr.push_back(std::move(cj));
        }
        out.set("candidates", std::move(arr));
        return ds::dup_cstr(out.dump());
    }

    const Candidate& best = cands[0];
    // Preserve exact target dimensions and encoding format!
    ds::RgbaImage resized = (repl_img.width == best.fp.width && repl_img.height == best.fp.height)
                                ? repl_img
                                : ds::resize_bilinear(repl_img, best.fp.width, best.fp.height);
    std::vector<uint8_t> encoded;
    bool enc_ok = (best.fp.format == "jpeg") ? ds::encode_jpeg_bytes(resized, encoded, 88)
                                             : ds::encode_png_bytes(resized, encoded);
    if (!enc_ok) return ds::make_error_json("ENCODE_ERROR", "Failed to encode resized replacement image");

    ds::JsonValue out = ds::JsonValue::object();
    if (best.location == "bundle_file") {
        // Copy bundle directory to output_path (preserving original!) and replace target image file
        std::error_code ec;
        if (fs::exists(output_path)) fs::remove_all(output_path, ec);
        fs::copy(tp, output_path, fs::copy_options::recursive, ec);
        if (ec) return ds::make_error_json("IO_ERROR", "Failed to clone bundle directory to output_path");

        fs::path target_file = fs::path(output_path) / best.rel;
        std::string orig_sha = ds::sha256_file(best.path);
        if (!ds::atomic_write_file(target_file.string(), encoded.data(), encoded.size())) {
            return ds::make_error_json("IO_ERROR", "Failed to write replacement image");
        }
        // Re-verify encoded image decodes cleanly at exact dimensions
        ds::RgbaImage check_img;
        bool valid_img = ds::decode_image_bytes(encoded.data(), encoded.size(), check_img) &&
                         check_img.width == best.fp.width && check_img.height == best.fp.height;
        out.set("ok", valid_img);
        out.set("strategy", "bundle_resource_image_replaced");
        out.set("replaced_resource", best.rel);
        out.set("output_path", target_file.string());
        out.set("preserved_format", best.fp.format);
        out.set("preserved_width", best.fp.width);
        out.set("preserved_height", best.fp.height);
        out.set("similarity_score", best.score);
        out.set("original_sha256", orig_sha);
        out.set("modified_sha256", ds::sha256_bytes(encoded.data(), encoded.size()));
        out.set("code_signature_invalidated", true);
        return ds::dup_cstr(out.dump());
    } else {
        // Embedded Mach-O PNG replacement (must fit inside original PNG byte slot to avoid shifting executable offsets)
        if (encoded.size() > best.length) {
            return ds::make_error_json(
                "EMBEDDED_IMAGE_TOO_LARGE",
                "Encoded PNG (" + std::to_string(encoded.size()) + " bytes) exceeds embedded Mach-O slot (" +
                std::to_string(best.length) + " bytes). Supply a simpler/smaller image to fit safely without shifting code."
            );
        }
        std::vector<uint8_t> raw;
        if (!ds::read_file_bytes(target_binary_or_dir, raw)) return ds::make_error_json("IO_ERROR", "Cannot read binary");
        std::string orig_sha = ds::sha256_bytes(raw.data(), raw.size());
        std::memcpy(raw.data() + best.offset, encoded.data(), encoded.size());
        for (size_t k = encoded.size(); k < best.length; ++k) raw[best.offset + k] = 0;
        if (!ds::atomic_write_file(output_path, raw.data(), raw.size())) {
            return ds::make_error_json("IO_ERROR", "Failed to write patched binary");
        }
        char* vc = ds_binary_validate_json(output_path);
        ds::JsonValue vj;
        if (vc) { ds::JsonValue::parse(vc, vj); ds_free_string(vc); }

        out.set("ok", true);
        out.set("strategy", "embedded_macho_png_replaced_in_place");
        out.set("file_offset", best.offset);
        out.set("original_byte_size", best.length);
        out.set("replacement_byte_size", encoded.size());
        out.set("preserved_width", best.fp.width);
        out.set("preserved_height", best.fp.height);
        out.set("similarity_score", best.score);
        out.set("original_sha256", orig_sha);
        out.set("modified_sha256", ds::sha256_bytes(raw.data(), raw.size()));
        out.set("code_signature_invalidated", true);
        out.set("validation", std::move(vj));
        return ds::dup_cstr(out.dump());
    }
}

char* ds_resource_edit_color_json(
    const char* input_path,
    const char* output_path,
    const char* old_color_or_hint,
    const char* new_color_spec
) {
    if (!input_path || !output_path || !new_color_spec) {
        return ds::make_error_json("INVALID_ARG", "Missing color edit arguments");
    }
    if (std::string(input_path) == std::string(output_path)) {
        return ds::make_error_json("PRESERVE_ORIGINAL", "Output path must differ from original input path");
    }
    std::string new_hex;
    uint8_t nr = 0, ng = 0, nb = 0;
    if (!ds::resolve_color_spec(new_color_spec, new_hex, nr, ng, nb)) {
        return ds::make_error_json("INVALID_COLOR", std::string("Unrecognized color spec: ") + new_color_spec);
    }

    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(input_path, raw)) return ds::make_error_json("IO_ERROR", "Cannot read input file");
    std::string orig_sha = ds::sha256_bytes(raw.data(), raw.size());

    // Locate target #RRGGBB color string (either matching old_color_or_hint or first valid #RRGGBB color constant)
    std::string wanted_old;
    uint8_t or_ = 0, og_ = 0, ob_ = 0;
    bool has_explicit_old = (old_color_or_hint && std::strlen(old_color_or_hint) > 0 &&
                             ds::resolve_color_spec(old_color_or_hint, wanted_old, or_, og_, ob_));

    size_t match_off = std::string::npos;
    std::string found_old_hex;
    for (size_t i = 0; i + 7 <= raw.size(); ++i) {
        if (raw[i] == '#') {
            bool hex6 = true;
            for (size_t k = 1; k <= 6; ++k) if (!std::isxdigit(raw[i + k])) { hex6 = false; break; }
            if (!hex6) continue;
            if (i + 7 < raw.size() && std::isxdigit(raw[i + 7])) continue;
            std::string cand(reinterpret_cast<const char*>(raw.data() + i), 7);
            std::string cup = cand;
            std::transform(cup.begin(), cup.end(), cup.begin(), ::toupper);
            if (!has_explicit_old || cup == wanted_old) {
                match_off = i;
                found_old_hex = cand;
                break;
            }
        }
    }

    if (match_off == std::string::npos) {
        return ds::make_error_json("COLOR_NOT_FOUND", "No editable #RRGGBB color constant matched in file");
    }

    std::memcpy(raw.data() + match_off, new_hex.data(), 7);
    if (!ds::atomic_write_file(output_path, raw.data(), raw.size())) {
        return ds::make_error_json("IO_ERROR", "Failed to write color-patched output");
    }

    std::string mod_sha = ds::sha256_bytes(raw.data(), raw.size());
    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("file_offset", match_off);
    out.set("original_color", found_old_hex);
    out.set("replacement_color", new_hex);
    out.set("rgb", std::to_string(nr) + "," + std::to_string(ng) + "," + std::to_string(nb));
    out.set("original_sha256", orig_sha);
    out.set("modified_sha256", mod_sha);
    out.set("output_path", output_path);
    out.set("code_signature_invalidated", true);

    // If Mach-O binary, independently cross-validate!
    if (raw.size() >= 4 && ds::read_u32_le(raw.data()) == 0xFEEDFACFU) {
        char* vc = ds_binary_validate_json(output_path);
        ds::JsonValue vj;
        if (vc) { ds::JsonValue::parse(vc, vj); ds_free_string(vc); }
        out.set("validation", std::move(vj));
    }
    return ds::dup_cstr(out.dump());
}

char* ds_resource_edit_plist_json(const char* file_path, const char* output_path, const char* key, const char* new_value) {
    if (!file_path || !output_path || !key || !new_value) {
        return ds::make_error_json("INVALID_ARG", "Missing plist/resource edit arguments");
    }
    if (!ds::is_valid_utf8(reinterpret_cast<const uint8_t*>(new_value), std::strlen(new_value))) {
        return ds::make_error_json("INVALID_UTF8", "new_value is not valid UTF-8");
    }
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(file_path, raw)) return ds::make_error_json("IO_ERROR", "Cannot read resource file");
    std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
    std::string k(key), v(new_value);
    std::string updated = text;
    std::string format_used;

    // 1. XML Plist: <key>K</key> ... <string>OLD</string>
    std::string plist_needle = "<key>" + k + "</key>";
    auto kpos = updated.find(plist_needle);
    if (kpos != std::string::npos) {
        auto s_open = updated.find("<string>", kpos + plist_needle.size());
        auto s_close = (s_open != std::string::npos) ? updated.find("</string>", s_open) : std::string::npos;
        if (s_open != std::string::npos && s_close != std::string::npos) {
            updated.replace(s_open + 8, s_close - (s_open + 8), v);
            format_used = "xml_plist";
        }
    }

    // 2. Localizable.strings: "K" = "OLD";
    if (format_used.empty()) {
        std::regex sre("\"" + k + "\"\\s*=\\s*\"([^\"]*)\"\\s*;");
        std::smatch m;
        if (std::regex_search(updated, m, sre)) {
            updated = std::regex_replace(updated, sre, "\"" + k + "\" = \"" + v + "\";", std::regex_constants::format_first_only);
            format_used = "localizable_strings";
        }
    }

    // 3. JSON: "K": "OLD"
    if (format_used.empty()) {
        ds::JsonValue j;
        if (ds::JsonValue::parse(updated, j) && j.type == ds::JsonValue::Type::Object && j.get(k) != nullptr) {
            j.set(k, v);
            updated = j.dump();
            format_used = "json";
        }
    }

    if (format_used.empty()) {
        return ds::make_error_json("KEY_NOT_FOUND", "Key '" + k + "' was not found in XML plist, JSON, or .strings format");
    }

    if (!ds::atomic_write_file(output_path, reinterpret_cast<const uint8_t*>(updated.data()), updated.size())) {
        return ds::make_error_json("IO_ERROR", "Failed to write updated resource file");
    }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("format", format_used);
    out.set("key", k);
    out.set("new_value", v);
    out.set("output_path", output_path);
    out.set("original_sha256", ds::sha256_bytes(raw.data(), raw.size()));
    out.set("modified_sha256", ds::sha256_bytes(reinterpret_cast<const uint8_t*>(updated.data()), updated.size()));
    return ds::dup_cstr(out.dump());
}

char* ds_batch_process_json(const char* input_path, const char* output_path, const char* operations_json) {
    if (!input_path || !output_path || !operations_json) {
        return ds::make_error_json("INVALID_ARG", "Missing batch process arguments");
    }
    if (std::string(input_path) == std::string(output_path)) {
        return ds::make_error_json("PRESERVE_ORIGINAL", "Output path must differ from original input binary");
    }
    ds::JsonValue ops;
    std::string err;
    if (!ds::JsonValue::parse(operations_json, ops, &err) || ops.type != ds::JsonValue::Type::Array) {
        return ds::make_error_json("INVALID_JSON", "operations_json must be a JSON array");
    }

    std::string orig_sha = ds::sha256_file(input_path);
    std::string cur_in = input_path;
    std::string stage_a = std::string(output_path) + ".stage_a";
    std::string stage_b = std::string(output_path) + ".stage_b";

    ds::JsonValue results = ds::JsonValue::array();
    size_t applied = 0, skipped = 0;

    for (size_t i = 0; i < ops.aval.size(); ++i) {
        const auto& op = ops.aval[i];
        std::string kind = op.get_string("kind", "string");
        std::string next_out = (i % 2 == 0) ? stage_a : stage_b;
        char* r_cstr = nullptr;

        if (kind == "string") {
            uint64_t off = static_cast<uint64_t>(op.get_int("file_offset", 0));
            std::string o = op.get_string("original_utf8");
            std::string r = op.get_string("replacement_utf8");
            int exp = op.get_bool("allow_section_expansion", false) ? 1 : 0;
            r_cstr = ds_string_patch_json(cur_in.c_str(), next_out.c_str(), off, o.c_str(), r.c_str(), exp);
        } else if (kind == "color") {
            std::string oc = op.get_string("original_color");
            std::string nc = op.get_string("new_color");
            r_cstr = ds_resource_edit_color_json(cur_in.c_str(), next_out.c_str(), oc.c_str(), nc.c_str());
        } else if (kind == "rpath") {
            std::string orp = op.get_string("old_rpath");
            std::string nrp = op.get_string("new_rpath");
            r_cstr = ds_binary_patch_rpath_json(cur_in.c_str(), next_out.c_str(), orp.c_str(), nrp.c_str());
        }

        ds::JsonValue rj;
        if (r_cstr) {
            ds::JsonValue::parse(r_cstr, rj);
            ds_free_string(r_cstr);
        }
        if (rj.get_bool("ok")) {
            cur_in = next_out;
            ++applied;
        } else {
            ++skipped;
        }
        results.push_back(std::move(rj));
    }

    if (applied == 0) {
        ::unlink(stage_a.c_str());
        ::unlink(stage_b.c_str());
        ds::JsonValue fail = ds::JsonValue::object();
        fail.set("ok", false);
        fail.set("applied_count", 0);
        fail.set("skipped_count", skipped);
        fail.set("results", std::move(results));
        return ds::dup_cstr(fail.dump());
    }

    // Atomically commit final stage to output_path
    std::vector<uint8_t> final_bytes;
    ds::read_file_bytes(cur_in, final_bytes);
    ds::atomic_write_file(output_path, final_bytes.data(), final_bytes.size());
    ::unlink(stage_a.c_str());
    ::unlink(stage_b.c_str());

    char* vc = ds_binary_validate_json(output_path);
    ds::JsonValue vj;
    if (vc) { ds::JsonValue::parse(vc, vj); ds_free_string(vc); }

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("output_path", output_path);
    out.set("applied_count", applied);
    out.set("skipped_count", skipped);
    out.set("original_sha256", orig_sha);
    out.set("modified_sha256", ds::sha256_bytes(final_bytes.data(), final_bytes.size()));
    out.set("code_signature_invalidated", true);
    out.set("validation", std::move(vj));
    out.set("results", std::move(results));
    return ds::dup_cstr(out.dump());
}

char* ds_semantic_search_json(ds_project_t* project, ds_session_t* session, const char* query) {
    if (!query || std::strlen(query) == 0) return ds::make_error_json("INVALID_ARG", "query is empty");
    std::string q(query);
    std::string qlow = q;
    std::transform(qlow.begin(), qlow.end(), qlow.begin(), ::tolower);

    // Bilingual Arabic <-> English concept expansion for reverse engineering semantics
    static const std::vector<std::pair<std::vector<std::string>, std::vector<std::string>>> CONCEPTS = {
        {{"color", "colour", "theme", "accent", "purple", "لون", "ألوان", "مظهر", "ثيم"},
         {"color", "theme", "accent", "appearance", "dark", "tint", "#"}},
        {{"menu", "title", "banner", "screen", "header", "قائمة", "عنوان", "شاشة"},
         {"menu", "title", "banner", "header", "show", "controller", "view"}},
        {{"button", "save", "apply", "cancel", "ok", "زر", "حفظ", "تطبيق"},
         {"button", "save", "apply", "cancel", "action", "tap"}},
        {{"settings", "preferences", "config", "options", "إعدادات", "خيارات"},
         {"settings", "appearance", "config", "pref", "option", "widget"}},
        {{"crypto", "encrypt", "decrypt", "hash", "aes", "sha", "xor", "تشفير", "فك"},
         {"aes", "sha", "xor", "crypt", "decode", "hmac", "sbox"}},
        {{"image", "logo", "icon", "photo", "picture", "صورة", "شعار", "أيقونة"},
         {"logo", "icon", "image", "banner", "png", "jpg"}},
        {{"matrix", "loop", "dispatch", "math", "callback", "دالة", "حساب"},
         {"matrix", "dispatch", "compute", "callback", "add", "mul", "run"}}
    };

    std::set<std::string> expanded_terms;
    // Split ASCII words from query
    std::istringstream iss(qlow);
    std::string tok;
    while (iss >> tok) {
        if (tok.size() >= 3) expanded_terms.insert(tok);
    }
    for (const auto& pair : CONCEPTS) {
        for (const auto& trigger : pair.first) {
            if (qlow.find(trigger) != std::string::npos || q.find(trigger) != std::string::npos) {
                for (const auto& exp : pair.second) expanded_terms.insert(exp);
            }
        }
    }

    // Query universal search across expanded semantic terms and merge deduplicated ranked hits
    std::map<std::string, ds::JsonValue> merged;
    std::map<std::string, double> scores;

    for (const auto& term : expanded_terms) {
        char* raw = ds_project_universal_search_json(project, session, term.c_str(), "all");
        ds::JsonValue rj;
        if (raw && ds::JsonValue::parse(raw, rj)) {
            if (const auto* arr = rj.get("results")) {
                for (const auto& item : arr->aval) {
                    std::string key = item.get_string("kind") + ":" +
                                      item.get_string("name", item.get_string("value")) + ":" +
                                      item.get_string("address", item.get_string("virtual_address"));
                    double sc = item.get("confidence") ? item.get("confidence")->dval : 0.7;
                    scores[key] += sc;
                    if (!merged.count(key)) merged[key] = item;
                }
            }
        }
        if (raw) ds_free_string(raw);
    }

    std::vector<std::pair<double, std::string>> ranked;
    for (const auto& kv : scores) ranked.emplace_back(kv.second, kv.first);
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first > b.first; });

    ds::JsonValue out_hits = ds::JsonValue::array();
    for (size_t i = 0; i < std::min<size_t>(ranked.size(), 50); ++i) {
        auto item = merged[ranked[i].second];
        item.set("semantic_score", std::min(1.0, ranked[i].first / 2.0));
        out_hits.push_back(std::move(item));
    }

    ds::JsonValue exp_arr = ds::JsonValue::array();
    for (const auto& t : expanded_terms) exp_arr.push_back(t);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("query", q);
    out.set("expanded_concepts", std::move(exp_arr));
    out.set("result_count", out_hits.aval.size());
    out.set("results", std::move(out_hits));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
