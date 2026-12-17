#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <capstone/capstone.h>
#include <keystone/keystone.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace ds {

static std::string explain_arm64_instruction(const std::string& mnem, const std::string& op_str) {
    if (mnem == "bl" || mnem == "blr" || mnem == "blraa" || mnem == "blrab")
        return "Calls subroutine / function at " + op_str + " and stores return address in LR (x30)";
    if (mnem == "ret" || mnem == "retaa" || mnem == "retab")
        return (mnem == "ret") ? "Returns from current function to caller (LR / x30)"
                               : "Authenticates PAC-signed return pointer and returns to caller (ARM64e)";
    if (mnem == "pacibsp" || mnem == "paciasp")
        return "ARM64e Pointer Authentication: signs LR (x30) using SP as context";
    if (mnem == "autibsp" || mnem == "autiasp")
        return "ARM64e Pointer Authentication: authenticates signed LR (x30) using SP";
    if (mnem == "stp")
        return "Stores a pair of registers onto memory/stack (" + op_str + ")";
    if (mnem == "ldp")
        return "Loads a pair of registers from memory/stack (" + op_str + ")";
    if (mnem == "str" || mnem == "strb" || mnem == "strh" || mnem == "stur")
        return "Writes register value to memory (" + op_str + ")";
    if (mnem == "ldr" || mnem == "ldrb" || mnem == "ldrh" || mnem == "ldur")
        return "Loads value from memory into register (" + op_str + ")";
    if (mnem == "adrp")
        return "Computes 4KB-aligned PC-relative page address (" + op_str + ")";
    if (mnem == "adr")
        return "Computes PC-relative address (" + op_str + ")";
    if (mnem == "add" || mnem == "adds")
        return "Adds operands (" + op_str + ")";
    if (mnem == "sub" || mnem == "subs")
        return "Subtracts operands (" + op_str + ")";
    if (mnem == "mul" || mnem == "madd" || mnem == "msub")
        return "Integer multiply operation (" + op_str + ")";
    if (mnem == "mov" || mnem == "movz" || mnem == "movk" || mnem == "movn")
        return "Moves or constructs immediate/register value (" + op_str + ")";
    if (mnem == "cmp" || mnem == "cmn" || mnem == "tst")
        return "Compares operands and updates NZCV condition flags (" + op_str + ")";
    if (mnem == "cbz")
        return "Branches if register equals zero (" + op_str + ")";
    if (mnem == "cbnz")
        return "Branches if register is non-zero (" + op_str + ")";
    if (mnem == "tbz" || mnem == "tbnz")
        return "Tests a single bit and branches (" + op_str + ")";
    if (mnem == "b")
        return "Unconditional jump (or tail call) to " + op_str;
    if (mnem.rfind("b.", 0) == 0)
        return "Conditional branch (" + mnem + ") to " + op_str;
    if (mnem == "csel" || mnem == "cset" || mnem == "csinc")
        return "Branchless conditional selection (" + op_str + ")";
    if (mnem == "nop")
        return "No operation (4-byte alignment/padding)";
    if (mnem == "and" || mnem == "orr" || mnem == "eor" || mnem == "lsl" || mnem == "lsr" || mnem == "asr")
        return "Bitwise/shift operation (" + mnem + " " + op_str + ")";
    if (mnem.rfind("f", 0) == 0 && mnem.size() >= 3)
        return "Floating-point / NEON SIMD instruction (" + mnem + " " + op_str + ")";
    return "ARM64 instruction: " + mnem + (op_str.empty() ? "" : " " + op_str);
}

static bool is_pac_mnemonic(const std::string& m) {
    return m.rfind("pac", 0) == 0 || m.rfind("aut", 0) == 0 ||
           m == "retaa" || m == "retab" || m == "blraa" || m == "blrab" ||
           m == "braa" || m == "brab" || m == "xpacd" || m == "xpaci";
}

} // namespace ds

extern "C" {

__attribute__((visibility("default")))
char* ds_disassemble_range_json(
    const char* binary_path,
    uint64_t file_offset,
    size_t byte_length,
    uint64_t base_va,
    int is_arm64e
) {
    if (!binary_path) return ds::make_error_json("INVALID_ARG", "binary_path is null");
    std::vector<uint8_t> raw;
    if (!ds::read_file_bytes(binary_path, raw)) {
        return ds::make_error_json("IO_ERROR", "Cannot read binary");
    }
    if (file_offset >= raw.size()) {
        return ds::make_error_json("OUT_OF_BOUNDS", "file_offset beyond EOF");
    }
    size_t avail = raw.size() - static_cast<size_t>(file_offset);
    size_t len = std::min(byte_length, avail);
    if (len > 4 * 1024 * 1024) len = 4 * 1024 * 1024; // bounded single disassembly request

    csh handle = 0;
    cs_err err = cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle);
    if (err != CS_ERR_OK) {
        return ds::make_error_json("CAPSTONE_ERROR", cs_strerror(err));
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);

    cs_insn* insn = nullptr;
    size_t count = cs_disasm(handle, raw.data() + file_offset, len, base_va, 0, &insn);

    ds::JsonValue arr = ds::JsonValue::array();
    size_t pac_count = 0;
    size_t branch_count = 0;
    size_t call_count = 0;

    for (size_t i = 0; i < count; ++i) {
        ds::JsonValue ij = ds::JsonValue::object();
        std::string mnem(insn[i].mnemonic);
        std::string ops(insn[i].op_str);
        ij.set("address", ds::hex_u64(insn[i].address));
        ij.set("address_int", insn[i].address);
        ij.set("size", insn[i].size);
        ij.set("bytes", ds::bytes_to_hex(insn[i].bytes, insn[i].size));
        ij.set("mnemonic", mnem);
        ij.set("operands", ops);
        ij.set("explanation", ds::explain_arm64_instruction(mnem, ops));

        bool is_pac = ds::is_pac_mnemonic(mnem);
        if (is_pac) ++pac_count;
        ij.set("is_pac", is_pac);

        bool is_call = (mnem == "bl" || mnem == "blr" || mnem == "blraa" || mnem == "blrab");
        bool is_ret = (mnem == "ret" || mnem == "retaa" || mnem == "retab");
        bool is_branch = is_call || is_ret || mnem == "b" || mnem == "br" ||
                         mnem.rfind("b.", 0) == 0 || mnem == "cbz" || mnem == "cbnz" ||
                         mnem == "tbz" || mnem == "tbnz";
        if (is_branch) ++branch_count;
        if (is_call) ++call_count;
        ij.set("is_branch", is_branch);
        ij.set("is_call", is_call);
        ij.set("is_ret", is_ret);

        // Extract branch target & operand metadata via Capstone detail
        if (insn[i].detail) {
            const cs_arm64& a64 = insn[i].detail->arm64;
            ds::JsonValue op_arr = ds::JsonValue::array();
            for (uint8_t k = 0; k < a64.op_count; ++k) {
                const cs_arm64_op& op = a64.operands[k];
                ds::JsonValue oj = ds::JsonValue::object();
                if (op.type == ARM64_OP_REG) {
                    oj.set("type", "reg");
                    oj.set("reg", cs_reg_name(handle, op.reg) ? cs_reg_name(handle, op.reg) : "");
                } else if (op.type == ARM64_OP_IMM) {
                    oj.set("type", "imm");
                    oj.set("imm", op.imm);
                    oj.set("imm_hex", ds::hex_u64(static_cast<uint64_t>(op.imm)));
                    if (is_branch) ij.set("branch_target", ds::hex_u64(static_cast<uint64_t>(op.imm)));
                } else if (op.type == ARM64_OP_MEM) {
                    oj.set("type", "mem");
                    oj.set("base", op.mem.base != ARM64_REG_INVALID && cs_reg_name(handle, op.mem.base)
                                       ? cs_reg_name(handle, op.mem.base)
                                       : "");
                    oj.set("disp", op.mem.disp);
                } else {
                    oj.set("type", "other");
                }
                op_arr.push_back(std::move(oj));
            }
            ij.set("operand_details", std::move(op_arr));
        }

        arr.push_back(std::move(ij));
    }

    if (insn) cs_free(insn, count);
    cs_close(&handle);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("engine", "Capstone 5.0.9 (AArch64/ARM64e)");
    out.set("architecture", is_arm64e ? "arm64e" : "arm64");
    out.set("instruction_count", count);
    out.set("pac_instruction_count", pac_count);
    out.set("branch_count", branch_count);
    out.set("call_count", call_count);
    out.set("instructions", std::move(arr));
    return ds::dup_cstr(out.dump());
}

__attribute__((visibility("default")))
char* ds_assemble_arm64_json(const char* asm_text, uint64_t base_va) {
    if (!asm_text || std::strlen(asm_text) == 0) {
        return ds::make_error_json("INVALID_ARG", "asm_text is empty");
    }
    if ((base_va & 3ULL) != 0) {
        return ds::make_error_json("ALIGNMENT_ERROR", "ARM64 base_va must be 4-byte aligned");
    }

    ks_engine* ks = nullptr;
    ks_err err = ks_open(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, &ks);
    if (err != KS_ERR_OK) {
        return ds::make_error_json("KEYSTONE_ERROR", ks_strerror(err));
    }

    unsigned char* encode = nullptr;
    size_t size = 0;
    size_t count = 0;
    if (ks_asm(ks, asm_text, base_va, &encode, &size, &count) != 0) {
        ks_err aerr = ks_errno(ks);
        std::string msg = ks_strerror(aerr);
        ks_close(ks);
        return ds::make_error_json("ASSEMBLE_FAILED", msg);
    }

    bool aligned = (size % 4 == 0);
    std::string hex_str = ds::bytes_to_hex(encode, size);

    // Round-trip verify encoded bytes through Capstone!
    ds::JsonValue verified = ds::JsonValue::array();
    csh cs = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &cs) == CS_ERR_OK) {
        cs_insn* insn = nullptr;
        size_t dcnt = cs_disasm(cs, encode, size, base_va, 0, &insn);
        for (size_t i = 0; i < dcnt; ++i) {
            verified.push_back(std::string(insn[i].mnemonic) + " " + std::string(insn[i].op_str));
        }
        if (insn) cs_free(insn, dcnt);
        cs_close(&cs);
    }

    ks_free(encode);
    ks_close(ks);

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", aligned);
    out.set("engine", "Keystone 0.9.2 (AArch64)");
    out.set("base_va", ds::hex_u64(base_va));
    out.set("statement_count", count);
    out.set("byte_size", size);
    out.set("aligned_4bytes", aligned);
    out.set("bytes_hex", hex_str);
    out.set("capstone_roundtrip", std::move(verified));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
