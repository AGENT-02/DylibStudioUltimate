#include "dylib_studio_core.h"
#include "ds_common.hpp"
#include "ds_json.hpp"

#include <z3++.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace ds {

static std::string normalize_arm64_reg(std::string tok) {
    // Strip whitespace, commas, brackets
    std::string r;
    for (char c : tok) {
        if (std::isalnum(static_cast<unsigned char>(c))) r.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (r == "wzr" || r == "xzr") return "xzr";
    if (!r.empty() && r[0] == 'w' && r.size() >= 2 && std::isdigit(static_cast<unsigned char>(r[1]))) {
        return "x" + r.substr(1);
    }
    if (r == "fp") return "x29";
    if (r == "lr") return "x30";
    return r;
}

static bool parse_imm_val(const std::string& tok, int64_t& out) {
    std::string s = tok;
    s.erase(std::remove_if(s.begin(), s.end(), [](unsigned char c) { return c == '#' || c == ',' || std::isspace(c); }), s.end());
    if (s.empty()) return false;
    try {
        size_t idx = 0;
        int base = (s.rfind("0x", 0) == 0 || s.rfind("-0x", 0) == 0) ? 16 : 10;
        out = std::stoll(s, &idx, base);
        return idx == s.size();
    } catch (...) {
        return false;
    }
}

static std::vector<std::string> split_operands(const std::string& ops) {
    std::vector<std::string> out;
    std::string cur;
    int bracket = 0;
    for (char c : ops) {
        if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        if (c == ',' && bracket == 0) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

} // namespace ds

extern "C" {

char* ds_z3_analyze_function_json(ds_session_t* session, uint64_t function_va) {
    if (!session) return ds::make_error_json("INVALID_SESSION", "Session is null");
    auto t0 = std::chrono::steady_clock::now();

    // Retrieve genuine disassembly & CFG from the active session
    char* dec_c = ds_session_decompile_function_json(session, function_va);
    if (!dec_c) return ds::make_error_json("DECOMPILE_ERROR", "Cannot fetch function instructions");

    ds::JsonValue dec;
    ds::JsonValue::parse(dec_c, dec);
    ds_free_string(dec_c);
    if (!dec.get_bool("ok")) return ds::dup_cstr(dec.dump());

    std::string fn_name = dec.get_string("function_name");
    std::string asm_text = dec.get_string("arm64_asm");

    // Initialize Z3 SMT context with strict mobile-safe timeout (500ms)
    z3::context ctx;
    z3::params params(ctx);
    params.set("timeout", 500U);

    // Symbolic register file (64-bit ARM64 bit-vectors)
    std::map<std::string, z3::expr> regs;
    auto get_reg = [&](const std::string& r) -> z3::expr {
        if (r == "xzr") return ctx.bv_val(0, 64);
        auto it = regs.find(r);
        if (it != regs.end()) return it->second;
        z3::expr sym = ctx.bv_const(("init_" + r).c_str(), 64);
        regs.emplace(r, sym);
        return sym;
    };

    auto set_reg = [&](const std::string& r, const z3::expr& val) {
        if (r.empty() || r == "xzr") return;
        regs.insert_or_assign(r, val.simplify());
    };

    // Track recovered parameter types (x0..x7)
    std::map<std::string, std::string> inferred_types;
    std::set<std::string> used_32bit;
    std::set<std::string> deref_pointer_regs;
    std::set<std::string> read_before_write_args;
    std::set<std::string> written_regs;

    auto note_arg_read = [&](const std::string& r, bool is_w_reg) {
        if (r.size() == 2 && r[0] == 'x' && r[1] >= '0' && r[1] <= '7') {
            if (!written_regs.count(r)) read_before_write_args.insert(r);
            if (is_w_reg) used_32bit.insert(r);
        }
    };

    // Last CMP / TST flag operands
    bool has_cmp = false;
    z3::expr cmp_lhs = ctx.bv_val(0, 64);
    z3::expr cmp_rhs = ctx.bv_val(0, 64);

    ds::JsonValue branch_proofs = ds::JsonValue::array();
    size_t opaque_true_count = 0;
    size_t opaque_false_count = 0;
    size_t feasible_branches = 0;
    size_t lifted_instructions = 0;

    // Parse ARM64 instructions line-by-line from Rizin `pdf` output (format: 0x000040d8  mov w8, -0x63)
    std::istringstream iss(asm_text);
    std::string line;
    std::regex insn_re(R"(0x([0-9a-fA-F]{4,16})\s+([a-zA-Z][a-zA-Z0-9\.]*)\s*(.*))");

    while (std::getline(iss, line) && lifted_instructions < 256) {
        // Strip inline comments ';'
        auto semi = line.find(';');
        if (semi != std::string::npos) line = line.substr(0, semi);
        std::smatch m;
        if (!std::regex_search(line, m, insn_re)) continue;

        std::string addr_hex = "0x" + m[1].str();
        std::string mnem = m[2].str();
        std::string ops_str = m[3].str();
        auto ops = ds::split_operands(ops_str);

        auto eval_operand = [&](const std::string& raw_tok) -> z3::expr {
            int64_t imm = 0;
            if (ds::parse_imm_val(raw_tok, imm)) return ctx.bv_val(static_cast<uint64_t>(imm), 64);
            bool is_w = (raw_tok.find('w') != std::string::npos && raw_tok.find("wzr") == std::string::npos);
            std::string rn = ds::normalize_arm64_reg(raw_tok);
            note_arg_read(rn, is_w);
            z3::expr v = get_reg(rn);
            if (is_w) return z3::zext(v.extract(31, 0), 32);
            return v;
        };

        // Detect pointer dereference in memory operand `[xN, ...]`
        auto lb = ops_str.find('[');
        if (lb != std::string::npos) {
            auto rb = ops_str.find(']', lb);
            if (rb != std::string::npos) {
                std::string inside = ops_str.substr(lb + 1, rb - lb - 1);
                auto parts = ds::split_operands(inside);
                if (!parts.empty()) {
                    std::string base = ds::normalize_arm64_reg(parts[0]);
                    if (base.size() == 2 && base[0] == 'x' && base[1] >= '0' && base[1] <= '7' && !written_regs.count(base)) {
                        deref_pointer_regs.insert(base);
                        read_before_write_args.insert(base);
                    }
                }
            }
        }

        if ((mnem == "mov" || mnem == "movz") && ops.size() >= 2) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            z3::expr src = eval_operand(ops[1]);
            set_reg(dst, src);
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if ((mnem == "add" || mnem == "adds") && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            z3::expr a = eval_operand(ops[1]);
            z3::expr b = eval_operand(ops[2]);
            set_reg(dst, a + b);
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if ((mnem == "sub" || mnem == "subs") && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            z3::expr a = eval_operand(ops[1]);
            z3::expr b = eval_operand(ops[2]);
            set_reg(dst, a - b);
            written_regs.insert(dst);
            if (mnem == "subs") { has_cmp = true; cmp_lhs = a; cmp_rhs = b; }
            ++lifted_instructions;
        } else if (mnem == "mul" && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            set_reg(dst, eval_operand(ops[1]) * eval_operand(ops[2]));
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if ((mnem == "and" || mnem == "ands") && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            z3::expr res = eval_operand(ops[1]) & eval_operand(ops[2]);
            set_reg(dst, res);
            written_regs.insert(dst);
            if (mnem == "ands") { has_cmp = true; cmp_lhs = res; cmp_rhs = ctx.bv_val(0, 64); }
            ++lifted_instructions;
        } else if (mnem == "orr" && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            set_reg(dst, eval_operand(ops[1]) | eval_operand(ops[2]));
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if (mnem == "eor" && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            set_reg(dst, eval_operand(ops[1]) ^ eval_operand(ops[2]));
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if (mnem == "lsl" && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            set_reg(dst, z3::shl(eval_operand(ops[1]), eval_operand(ops[2])));
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if (mnem == "lsr" && ops.size() >= 3) {
            std::string dst = ds::normalize_arm64_reg(ops[0]);
            set_reg(dst, z3::lshr(eval_operand(ops[1]), eval_operand(ops[2])));
            written_regs.insert(dst);
            ++lifted_instructions;
        } else if (mnem == "cmp" && ops.size() >= 2) {
            cmp_lhs = eval_operand(ops[0]);
            cmp_rhs = eval_operand(ops[1]);
            has_cmp = true;
            ++lifted_instructions;
        } else if (mnem == "tst" && ops.size() >= 2) {
            cmp_lhs = eval_operand(ops[0]) & eval_operand(ops[1]);
            cmp_rhs = ctx.bv_val(0, 64);
            has_cmp = true;
            ++lifted_instructions;
        } else if ((mnem == "cbz" || mnem == "cbnz" || mnem.rfind("b.", 0) == 0) && branch_proofs.aval.size() < 24) {
            ++lifted_instructions;
            z3::expr cond = ctx.bool_val(true);
            bool valid_cond = false;
            if ((mnem == "cbz" || mnem == "cbnz") && !ops.empty()) {
                z3::expr v = eval_operand(ops[0]);
                cond = (mnem == "cbz") ? (v == ctx.bv_val(0, 64)) : (v != ctx.bv_val(0, 64));
                valid_cond = true;
            } else if (has_cmp) {
                if (mnem == "b.eq") { cond = (cmp_lhs == cmp_rhs); valid_cond = true; }
                else if (mnem == "b.ne") { cond = (cmp_lhs != cmp_rhs); valid_cond = true; }
                else if (mnem == "b.lt") { cond = z3::slt(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.le") { cond = z3::sle(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.gt") { cond = z3::sgt(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.ge") { cond = z3::sge(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.lo" || mnem == "b.cc") { cond = z3::ult(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.hs" || mnem == "b.cs") { cond = z3::uge(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.hi") { cond = z3::ugt(cmp_lhs, cmp_rhs); valid_cond = true; }
                else if (mnem == "b.ls") { cond = z3::ule(cmp_lhs, cmp_rhs); valid_cond = true; }
            }

            if (valid_cond) {
                z3::solver s_true(ctx), s_false(ctx);
                s_true.set(params);
                s_false.set(params);
                s_true.add(cond);
                s_false.add(!cond);

                auto r_true = s_true.check();
                auto r_false = s_false.check();

                ds::JsonValue bp = ds::JsonValue::object();
                bp.set("address", addr_hex);
                bp.set("instruction", mnem + " " + ops_str);
                bp.set("z3_condition", cond.simplify().to_string());

                if (r_true == z3::sat && r_false == z3::unsat) {
                    bp.set("classification", "opaque_always_taken");
                    ++opaque_true_count;
                } else if (r_true == z3::unsat && r_false == z3::sat) {
                    bp.set("classification", "opaque_never_taken_dead_branch");
                    ++opaque_false_count;
                } else if (r_true == z3::sat && r_false == z3::sat) {
                    bp.set("classification", "feasible_conditional");
                    ++feasible_branches;
                    // Extract concrete witness model for taken branch
                    z3::model mdl = s_true.get_model();
                    ds::JsonValue witness = ds::JsonValue::object();
                    for (unsigned i = 0; i < mdl.size() && i < 6; ++i) {
                        z3::func_decl d = mdl[i];
                        witness.set(d.name().str(), mdl.get_const_interp(d).to_string());
                    }
                    bp.set("taken_witness_inputs", std::move(witness));
                } else {
                    bp.set("classification", "unknown_timeout");
                }
                branch_proofs.push_back(std::move(bp));
            }
        }
    }

    // Build symbolic return expression (x0) & recovered parameter types
    ds::JsonValue recovered_params = ds::JsonValue::array();
    for (int i = 0; i < 8; ++i) {
        std::string r = "x" + std::to_string(i);
        if (!read_before_write_args.count(r)) continue;
        std::string t = "int64_t";
        std::string reason = "64-bit general-purpose argument register";
        if (deref_pointer_regs.count(r)) {
            t = "void *";
            reason = "Dereferenced as base pointer in memory load/store";
        } else if (used_32bit.count(r)) {
            t = "int32_t";
            reason = "Accessed via 32-bit w" + std::to_string(i) + " register operations";
        }
        ds::JsonValue pj = ds::JsonValue::object();
        pj.set("register", r);
        pj.set("inferred_type", t);
        pj.set("evidence", reason);
        recovered_params.push_back(std::move(pj));
    }

    std::string ret_expr_str = regs.count("x0") ? regs.at("x0").simplify().to_string() : "symbolic(init_x0)";
    auto t1 = std::chrono::steady_clock::now();
    double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    ds::JsonValue out = ds::JsonValue::object();
    out.set("ok", true);
    out.set("engine", std::string("Z3 SMT Solver ") + Z3_get_full_version());
    out.set("function_name", fn_name);
    out.set("address", ds::hex_u64(function_va));
    out.set("elapsed_ms", elapsed_ms);
    out.set("lifted_instructions", lifted_instructions);
    out.set("symbolic_return_x0", ret_expr_str);
    out.set("feasible_branches", feasible_branches);
    out.set("opaque_always_taken_count", opaque_true_count);
    out.set("opaque_never_taken_count", opaque_false_count);
    out.set("recovered_parameters", std::move(recovered_params));
    out.set("branch_proofs", std::move(branch_proofs));
    return ds::dup_cstr(out.dump());
}

} // extern "C"
