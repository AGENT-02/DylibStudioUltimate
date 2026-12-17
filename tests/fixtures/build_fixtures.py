#!/usr/bin/env python3
"""
Builds genuine ARM64 & ARM64e Mach-O 64-bit .dylib test fixtures directly using
clang (--target=arm64-apple-ios17.0 / arm64e-apple-ios17.0) and ld64.lld-18,
plus FAT universal binaries, Objective-C & Swift metadata Mach-O binaries,
v1/v2 diff & patch-migration binaries, malformed Mach-O fixtures, .ips crash
reports, and safe/malicious ZIP/IPA archives.
"""
import os
import struct
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "generated")
os.makedirs(OUT, exist_ok=True)

MAIN_C_SOURCE = r"""
typedef unsigned char uint8_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;

// Visible UI strings & branding for String Editor / Visual Tweak Editor tests
const char* kMenuTitle = "Dylib Studio Demo Menu";
const char* kButtonSave = "Save Changes";
const char* kSettingsLabel = "Appearance Settings";
const char* kAlertWarning = "Warning: Confirm Action";
const char* kDeveloperBrand = "Copyright 2026 Dylib Studio Team";
const char* kApiUrl = "https://api.example.org/v1/status";
const char* kMenuAccentHex = "#1E293B";
const char* kArabicGreeting = "\xd9\x85\xd8\xb1\xd8\xad\xd8\xa8\xd8\xa7 \xd8\xa8\xd9\x83\xd9\x85"; // مرحبا بكم

// Embedded AES forward S-box prefix & SHA-256 K constants for Crypto Analysis detection
const uint8_t kAesSboxSample[16] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
};
const uint32_t kSha256K[4] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u
};

struct WidgetConfig {
    int width;
    int height;
    float opacity;
    int flags;
};

typedef int (*MathOpFn)(int, int);

int ds_add_values(int a, int b) {
    return a + b;
}

int ds_mul_values(int a, int b) {
    return a * b;
}

// Nested loop + array accumulation
int ds_nested_matrix_sum(const int* data, int rows, int cols) {
    int total = 0;
    for (int r = 0; r < rows; ++r) {
        for (int c = 0; c < cols; ++c) {
            total += data[r * cols + c] * (r + 1);
        }
    }
    return total;
}

// Switch statement / jump table candidate
int ds_dispatch_mode(int mode, int x, int y) {
    switch (mode) {
        case 0: return x + y;
        case 1: return x - y;
        case 2: return x * y;
        case 3: return (y != 0) ? (x / y) : -1;
        case 4: return (x ^ y) + 17;
        case 5: return (x << 2) | (y & 3);
        default: return -99;
    }
}

// Struct & floating-point computation
float ds_compute_widget_score(const struct WidgetConfig* cfg) {
    if (!cfg || cfg->width <= 0 || cfg->height <= 0) {
        return 0.0f;
    }
    float area = (float)(cfg->width * cfg->height);
    float factor = (cfg->flags & 1) ? 1.5f : 1.0f;
    return area * cfg->opacity * factor;
}

// Function pointer indirect call
int ds_apply_callback(MathOpFn fn, int a, int b) {
    if (!fn) return 0;
    return fn(a, b) + 1;
}

// Reversible XOR decoding loop for static deobfuscation test
void ds_decode_xor_buffer(uint8_t* buf, int len, uint8_t key) {
    for (int i = 0; i < len; ++i) {
        buf[i] ^= (uint8_t)(key ^ 0x5Au);
    }
}

// Entry summary calling helpers (for Call Graph & Xref verification)
int ds_run_diagnostics(int mode) {
    int grid[4] = {1, 2, 3, 4};
    int s = ds_nested_matrix_sum(grid, 2, 2);
    int d = ds_dispatch_mode(mode, s, 7);
    int cb = ds_apply_callback(ds_add_values, d, 3);
    return cb + (int)kAesSboxSample[0] + (int)(kSha256K[0] & 0xFF);
}

// Swift-mangled exported symbols for Swift demangler verification
int _$s11DylibStudio12MenuSettingsV5titleSSvg(void) { return 42; }
int _$s11DylibStudio14ThemePresenterC11applyDarkModeyyF(int enabled) { return enabled ? 1 : 0; }
"""

MAIN_V2_EXTRA = r"""
// Extra padding function inserted in v2 so offsets shift relative to v1!
int ds_v2_new_feature_banner(int x) {
    int acc = 0;
    for (int i = 0; i < 16; ++i) acc += (x + i) * 3;
    return acc;
}
const char* kV2ReleaseLabel = "Version 26.0 Feature Pack";
"""

# Realistic Mach-O Objective-C & Swift 5 metadata binary built in C with exact Apple ABI section layouts
OBJC_SWIFT_META_C = r"""
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long long uint64_t;

// ---- Objective-C Runtime ABI Structures (64-bit) ----
struct objc_method_t {
    const char* name;
    const char* types;
    void* imp;
};

struct objc_method_list_t {
    uint32_t entsize;
    uint32_t count;
    struct objc_method_t methods[2];
};

struct objc_property_t {
    const char* name;
    const char* attributes;
};

struct objc_property_list_t {
    uint32_t entsize;
    uint32_t count;
    struct objc_property_t props[2];
};

struct objc_ivar_t {
    uint32_t* offset;
    const char* name;
    const char* type;
    uint32_t alignment;
    uint32_t size;
};

struct objc_ivar_list_t {
    uint32_t entsize;
    uint32_t count;
    struct objc_ivar_t ivars[1];
};

struct class_ro_t {
    uint32_t flags;
    uint32_t instanceStart;
    uint32_t instanceSize;
    uint32_t reserved;
    const void* ivarLayout;
    const char* name;
    const struct objc_method_list_t* baseMethods;
    const void* baseProtocols;
    const struct objc_ivar_list_t* ivars;
    const void* weakIvarLayout;
    const struct objc_property_list_t* baseProperties;
};

struct objc_class_t {
    struct objc_class_t* isa;
    struct objc_class_t* superclass;
    void* cache_buckets;
    uint64_t cache_mask;
    const struct class_ro_t* bits;
};

struct cfstring_t {
    uint64_t isa;
    uint64_t flags;
    const char* data;
    uint64_t length;
};

int impl_showMenu(void* self, void* cmd) { (void)self; (void)cmd; return 1; }
int impl_setTitle(void* self, void* cmd, void* title) { (void)self; (void)cmd; (void)title; return 0; }

static uint32_t ivar_offset_theme = 16;

static const char sel_showMenu[] __attribute__((section("__TEXT,__objc_methname"))) = "showSettingsMenu";
static const char sel_setTitle[] __attribute__((section("__TEXT,__objc_methname"))) = "updateMenuTitle:";
static const char type_showMenu[] __attribute__((section("__TEXT,__objc_methtype"))) = "i16@0:8";
static const char type_setTitle[] __attribute__((section("__TEXT,__objc_methtype"))) = "v24@0:8@16";
static const char cls_name_menu[] __attribute__((section("__TEXT,__objc_classname"))) = "DSAppearanceMenuController";
static const char str_menu_banner[] __attribute__((section("__TEXT,__cstring"))) = "Dylib Studio Appearance Banner";

const char* selref_0 __attribute__((section("__DATA,__objc_selrefs"))) = sel_showMenu;
const char* selref_1 __attribute__((section("__DATA,__objc_selrefs"))) = sel_setTitle;

struct cfstring_t cfstr_banner __attribute__((section("__DATA,__cfstring"))) = {
    0, 0x07c8, str_menu_banner, 30
};

static const struct objc_method_list_t method_list_menu = {
    24, 2, {
        { sel_showMenu, type_showMenu, (void*)impl_showMenu },
        { sel_setTitle, type_setTitle, (void*)impl_setTitle }
    }
};

static const struct objc_property_list_t prop_list_menu = {
    16, 2, {
        { "menuTitle", "T@\"NSString\",C,N,V_menuTitle" },
        { "darkModeEnabled", "TB,N,V_darkModeEnabled" }
    }
};

static const struct objc_ivar_list_t ivar_list_menu = {
    32, 1, {
        { &ivar_offset_theme, "_themeAccentColor", "@\"UIColor\"", 3, 8 }
    }
};

static const struct class_ro_t ro_menu = {
    0, 8, 32, 0, 0, cls_name_menu, &method_list_menu, 0, &ivar_list_menu, 0, &prop_list_menu
};

struct objc_class_t OBJC_CLASS_DSAppearanceMenuController = {
    0, 0, 0, 0, &ro_menu
};

struct objc_class_t* classlist_entry __attribute__((section("__DATA,__objc_classlist"))) = &OBJC_CLASS_DSAppearanceMenuController;

// ---- Swift 5 Metadata ABI Structures (Relative Pointers in __TEXT,__swift5_*) ----
static const char swift_struct_name[] __attribute__((section("__TEXT,__swift5_reflstr"))) = "BinaryPatchConfig";
static const char swift_field_0[] __attribute__((section("__TEXT,__swift5_reflstr"))) = "targetAddress";
static const char swift_field_1[] __attribute__((section("__TEXT,__swift5_reflstr"))) = "replacementText";
static const char swift_proto_name[] __attribute__((section("__TEXT,__swift5_reflstr"))) = "BinaryAnalyzable";

struct swift5_field_record {
    uint32_t flags;
    int32_t mangled_type_rel;
    int32_t field_name_rel;
};

struct swift5_field_descriptor {
    int32_t mangled_type_rel;
    int32_t superclass_rel;
    uint16_t kind;
    uint16_t field_record_size;
    uint32_t num_fields;
    struct swift5_field_record records[2];
};

// Emit relative-pointer Swift5 descriptors using inline assembly so the Mach-O linker resolves exact PC-relative deltas!
__asm__(
    ".section __TEXT,__swift5_fieldmd,regular,no_dead_strip\n"
    ".p2align 2\n"
    "_ds_swift_fields:\n"
    "  .long 0\n"
    "  .long 0\n"
    "  .short 0\n"
    "  .short 12\n"
    "  .long 2\n"
    "  .long 2\n"
    "  .long 0\n"
    "  .long _swift_field_0 - .\n"
    "  .long 2\n"
    "  .long 0\n"
    "  .long _swift_field_1 - .\n"

    ".section __TEXT,__const\n"
    ".p2align 2\n"
    "_ds_swift_struct_desc:\n"
    "  .long 0x00000011\n"  // kind=17 (Struct)
    "  .long 0\n"
    "  .long _swift_struct_name - .\n"
    "  .long 0\n"
    "  .long _ds_swift_fields - .\n"

    "_ds_swift_proto_desc:\n"
    "  .long 0x00000003\n"
    "  .long 0\n"
    "  .long _swift_proto_name - .\n"
    "  .long 0\n"
    "  .long 3\n"

    ".section __TEXT,__swift5_types,regular,no_dead_strip\n"
    ".p2align 2\n"
    "  .long _ds_swift_struct_desc - .\n"

    ".section __TEXT,__swift5_protos,regular,no_dead_strip\n"
    ".p2align 2\n"
    "  .long _ds_swift_proto_desc - .\n"
);
"""


def run(cmd):
    subprocess.run(cmd, check=True)


def compile_dylib(c_src, out_dylib, arch="arm64", opt="-O2", strip_syms=False, rpath="@loader_path/Frameworks"):
    c_path = out_dylib + ".c"
    o_path = out_dylib + ".o"
    with open(c_path, "w", encoding="utf-8") as f:
        f.write(c_src)

    target = f"{arch}-apple-ios17.0" if arch in ("arm64", "arm64e") else "x86_64-apple-ios17.0-simulator"
    cflags = ["clang", f"--target={target}", "-ffreestanding", opt, "-c", c_path, "-o", o_path]
    if arch == "arm64e":
        cflags.insert(2, "-mbranch-protection=pac-ret")
    run(cflags)

    ld_cmd = [
        "ld64.lld-18",
        "-arch", arch,
        "-platform_version", "ios" if arch != "x86_64" else "ios-simulator", "17.0", "17.0",
        "-dylib",
        "-install_name", f"@rpath/{os.path.basename(out_dylib)}",
        "-rpath", rpath,
        "-undefined", "dynamic_lookup",
        "-o", out_dylib,
        o_path,
    ]
    if strip_syms:
        ld_cmd.append("-x")
    run(ld_cmd)
    if arch == "arm64e":
        # Ensure Mach-O header cpusubtype carries CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI (0x80000002)
        with open(out_dylib, "r+b") as f:
            f.seek(8)
            f.write(struct.pack("<I", 0x80000002))
    os.remove(c_path)
    os.remove(o_path)


def make_fat_universal(slice_paths, out_fat):
    """Packs multiple Mach-O slices into a valid Apple FAT (0xCAFEBABE) universal binary."""
    align_pow = 14  # 16KB alignment (Apple ARM64 page size)
    align = 1 << align_pow
    slices = []
    for p in slice_paths:
        with open(p, "rb") as f:
            data = f.read()
        cputype, cpusubtype = struct.unpack_from("<II", data, 4)
        slices.append((cputype, cpusubtype, data))

    header_sz = 8 + len(slices) * 20
    offset = ((header_sz + align - 1) // align) * align
    fat_header = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    body = bytearray()
    cur = offset
    for cputype, cpusubtype, data in slices:
        fat_header += struct.pack(">IIIII", cputype, cpusubtype, cur, len(data), align_pow)
        pad = cur - (header_sz + len(body))
        if pad > 0:
            body += b"\x00" * pad
        body += data
        cur = ((cur + len(data) + align - 1) // align) * align

    with open(out_fat, "wb") as f:
        f.write(fat_header)
        f.write(body)


def main():
    print("Building controlled ARM64/ARM64e Mach-O fixtures in:", OUT)

    # 1. Optimization matrix: O0, O1, O2, O3, Os, stripped
    for opt_name, flag in [("O0", "-O0"), ("O1", "-O1"), ("O2", "-O2"), ("O3", "-O3"), ("Os", "-Os")]:
        compile_dylib(MAIN_C_SOURCE, os.path.join(OUT, f"fixture_arm64_{opt_name}.dylib"), arch="arm64", opt=flag)

    compile_dylib(MAIN_C_SOURCE, os.path.join(OUT, "fixture_arm64_stripped.dylib"), arch="arm64", opt="-O2", strip_syms=True)

    # 2. ARM64e fixture
    compile_dylib(MAIN_C_SOURCE, os.path.join(OUT, "fixture_arm64e_O2.dylib"), arch="arm64e", opt="-O2")

    # 3. v2 shifted-offset dylib for Binary Comparison & Smart Patch Migration
    compile_dylib(MAIN_V2_EXTRA + "\n" + MAIN_C_SOURCE, os.path.join(OUT, "fixture_arm64_v2.dylib"), arch="arm64", opt="-O2")

    # 4. Objective-C + Swift 5 Metadata fixture
    compile_dylib(OBJC_SWIFT_META_C, os.path.join(OUT, "fixture_objc_swift_arm64.dylib"), arch="arm64", opt="-O1")

    # 5. FAT Universal binary (ARM64 + x86_64 simulator)
    x64_slice = os.path.join(OUT, "fixture_x86_64_sim.dylib")
    compile_dylib(MAIN_C_SOURCE, x64_slice, arch="x86_64", opt="-O2")
    make_fat_universal(
        [os.path.join(OUT, "fixture_arm64_O2.dylib"), x64_slice],
        os.path.join(OUT, "fixture_universal_fat.dylib"),
    )

    # 6. Malformed Mach-O fixture (truncated header & corrupt load command size)
    malformed = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 5, 999999, 0, 0) + b"\x00" * 32
    with open(os.path.join(OUT, "fixture_malformed.dylib"), "wb") as f:
        f.write(malformed)

    # 7. Sample IPA/ZIP archive with normal payload + path traversal entry (to test security guard)
    ipa_path = os.path.join(OUT, "fixture_sample.ipa")
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(os.path.join(OUT, "fixture_arm64_O2.dylib"), "Payload/DemoApp.app/Frameworks/DemoTweak.dylib")
        zf.writestr("Payload/DemoApp.app/Info.plist", '<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.dylibstudio.demo</string><key>CFBundleDisplayName</key><string>Demo Menu App</string></dict></plist>')
        zf.writestr("Payload/DemoApp.app/en.lproj/Localizable.strings", '"MENU_TITLE" = "Dylib Studio Demo";\n"SAVE_BTN" = "Save Changes";\n')
        zf.writestr("../../malicious_traversal.txt", "SHOULD_BE_BLOCKED")

    # 8. Real app bundle directory with PNG images, XML plist, JSON, and Localizable.strings
    from PIL import Image, ImageDraw
    bundle_dir = os.path.join(OUT, "DemoApp.app")
    os.makedirs(os.path.join(bundle_dir, "en.lproj"), exist_ok=True)
    with open(os.path.join(bundle_dir, "Info.plist"), "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleDisplayName</key><string>Demo Menu App</string><key>AccentColorHex</key><string>#1E293B</string></dict></plist>\n')
    with open(os.path.join(bundle_dir, "config.json"), "w", encoding="utf-8") as f:
        f.write('{"theme":"dark","menuTitle":"Demo Menu","accent":"#1E293B"}\n')
    with open(os.path.join(bundle_dir, "en.lproj", "Localizable.strings"), "w", encoding="utf-8") as f:
        f.write('"MENU_TITLE" = "Dylib Studio Demo";\n"BUTTON_SAVE" = "Save Changes";\n')

    # Distinct visual PNGs: menu_banner.png (128x64 purple/indigo horizontal gradient) & app_logo.png (64x64 green circle)
    menu_img = Image.new("RGBA", (128, 64), (30, 41, 59, 255))
    d1 = ImageDraw.Draw(menu_img)
    for x in range(128):
        d1.line([(x, 0), (x, 64)], fill=(60 + x, 40, 140 + (x // 2), 255))
    menu_img.save(os.path.join(bundle_dir, "menu_banner.png"), "PNG")

    logo_img = Image.new("RGBA", (64, 64), (16, 185, 129, 255))
    d2 = ImageDraw.Draw(logo_img)
    d2.ellipse([10, 10, 54, 54], fill=(255, 255, 255, 255))
    logo_img.save(os.path.join(bundle_dir, "app_logo.png"), "PNG")

    # Replacement menu image (larger 256x128 purple gradient -> must match menu_banner.png & resize to 128x64!)
    repl_img = Image.new("RGBA", (256, 128), (139, 92, 246, 255))
    d3 = ImageDraw.Draw(repl_img)
    for x in range(256):
        d3.line([(x, 0), (x, 128)], fill=(80 + (x // 2), 45, 180 + (x // 4), 255))
    repl_img.save(os.path.join(OUT, "replacement_menu.png"), "PNG")

    print("SUCCESS: Built all controlled Mach-O, PNG, Plist & IPA test fixtures.")
    for fn in sorted(os.listdir(OUT)):
        p = os.path.join(OUT, fn)
        if os.path.isfile(p):
            print(f"  {fn:36s} {os.path.getsize(p):8d} bytes")


if __name__ == "__main__":
    main()
