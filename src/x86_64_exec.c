#include "x86_64_internal.h"

pthread_mutex_t g_atomic_rmw_lock = PTHREAD_MUTEX_INITIALIZER;

static int exec_step_inner(R3_GuestImage *img,
                           R3_X86_64_CPU *cpu,
                           const R3_Prefixes *pfx_in,
                           uint8_t op,
                           uint64_t start_rip,
                           char *err_buf,
                           size_t err_sz) {
    R3_Prefixes pfx = *pfx_in;
    unsigned op_size = pfx.rex_w ? 8 : (pfx.op_size_16 ? 2 : 4);

    /* ALU r/m, r and r, r/m and AL/rAX, imm (0x00..0x3D) */
    if (op <= 0x3D && (op & 7) <= 5) {
        unsigned alu = (op >> 3) & 7;
        unsigned sub = op & 7;
        unsigned size = (sub == 0 || sub == 2 || sub == 4) ? 1 : op_size;
        bool wb = true;

        if (sub == 4 || sub == 5) {
            uint64_t imm = 0;
            if (!fetch_imm_sext(img, cpu, (size == 8 ? 4 : size), &imm)) return -1;
            uint64_t a = read_reg(cpu, R3_REG_RAX, size, pfx.has_rex);
            uint64_t res = alu_op(cpu, alu, a, imm, size, &wb);
            if (wb) write_reg(cpu, R3_REG_RAX, size, res, pfx.has_rex);
            return 0;
        }

        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false;
        unsigned rm_reg = 0;
        uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;

        uint64_t rm_val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &rm_val)) return -1;
        uint64_t reg_val = read_reg(cpu, reg, size, pfx.has_rex);

        if (sub == 0 || sub == 1) {
            uint64_t res = alu_op(cpu, alu, rm_val, reg_val, size, &wb);
            if (wb && !write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, res)) return -1;
        } else {
            uint64_t res = alu_op(cpu, alu, reg_val, rm_val, size, &wb);
            if (wb) write_reg(cpu, reg, size, res, pfx.has_rex);
        }
        return 0;
    }

    /* 32-bit x86 INC r32/r16 (0x40..0x47) and DEC r32/r16 (0x48..0x4F) */
    if (cpu->mode_32 && op >= 0x40 && op <= 0x4F) {
        unsigned reg = op & 7;
        unsigned sz = pfx.op_size_16 ? 2 : 4;
        uint64_t old_cf = cpu->rflags & R3_CF;
        uint64_t val = read_reg(cpu, reg, sz, false);
        uint64_t res;
        if (op < 0x48) {
            res = val + 1;
            update_flags_add(cpu, val, 1, res, sz);
        } else {
            res = val - 1;
            update_flags_sub(cpu, val, 1, res, sz);
        }
        cpu->rflags = (cpu->rflags & ~R3_CF) | old_cf;
        write_reg(cpu, reg, sz, res, false);
        return 0;
    }

    /* PUSH r64/r32 (0x50..0x57) */
    if (op >= 0x50 && op <= 0x57) {
        unsigned reg = (op - 0x50) | (pfx.rex_b ? 8 : 0);
        if (!push_u64(img, cpu, cpu->gpr[reg])) return -1;
        return 0;
    }

    /* POP r64/r32 (0x58..0x5F) */
    if (op >= 0x58 && op <= 0x5F) {
        unsigned reg = (op - 0x58) | (pfx.rex_b ? 8 : 0);
        uint64_t val = 0;
        if (!pop_u64(img, cpu, &val)) return -1;
        cpu->gpr[reg] = val;
        return 0;
    }

    /* MOV r64/r32/r16, imm (0xB8..0xBF) */
    if (op >= 0xB8 && op <= 0xBF) {
        unsigned reg = (op - 0xB8) | (pfx.rex_b ? 8 : 0);
        uint64_t imm = 0;
        if (pfx.rex_w) {
            if (!fetch_u64(img, cpu, &imm)) return -1;
        } else if (pfx.op_size_16) {
            uint16_t v = 0;
            if (!fetch_u16(img, cpu, &v)) return -1;
            imm = v;
        } else {
            uint32_t v = 0;
            if (!fetch_u32(img, cpu, &v)) return -1;
            imm = v;
        }
        write_reg(cpu, reg, op_size, imm, pfx.has_rex);
        return 0;
    }

    /* MOV r8, imm8 (0xB0..0xB7) */
    if (op >= 0xB0 && op <= 0xB7) {
        unsigned reg = (op - 0xB0) | (pfx.rex_b ? 8 : 0);
        uint8_t v = 0;
        if (!fetch_u8(img, cpu, &v)) return -1;
        write_reg(cpu, reg, 1, v, pfx.has_rex);
        return 0;
    }

    /* XCHG rAX, r (0x91..0x97; 0x90 with REX.B = XCHG rAX, r8) */
    if (op >= 0x90 && op <= 0x97) {
        unsigned reg = (op - 0x90) | (pfx.rex_b ? 8 : 0);
        if (reg == 0) return 0; /* NOP */
        uint64_t a = read_reg(cpu, R3_REG_RAX, op_size, pfx.has_rex);
        uint64_t b = read_reg(cpu, reg, op_size, pfx.has_rex);
        write_reg(cpu, R3_REG_RAX, op_size, b, pfx.has_rex);
        write_reg(cpu, reg, op_size, a, pfx.has_rex);
        return 0;
    }

    /* Short Jcc (0x70..0x7F) */
    if (op >= 0x70 && op <= 0x7F) {
        uint8_t rel = 0;
        if (!fetch_u8(img, cpu, &rel)) return -1;
        if (eval_cond(cpu, op & 0xF)) {
            cpu->rip += (uint64_t)(int64_t)(int8_t)rel;
            if (cpu->mode_32) cpu->rip &= 0xFFFFFFFFULL;
        }
        return 0;
    }

    /* x87 FPU escape opcodes (0xD8..0xDF) */
    if (op >= 0xD8 && op <= 0xDF) {
        return r3_exec_x87(img, cpu, &pfx, op, start_rip, err_buf, err_sz);
    }

    switch (op) {
        case 0x9B: /* FWAIT */
            return 0;
        case 0x63: { /* MOVSXD r, r/m32 (or ARPL in 32-bit, rarely used in userland) */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, 4, pfx.has_rex, &val)) return -1;
            write_reg(cpu, reg, op_size, (uint64_t)(int64_t)(int32_t)val, pfx.has_rex);
            return 0;
        }
        case 0x68: { /* PUSH imm32 */
            uint32_t imm = 0;
            if (!fetch_u32(img, cpu, &imm)) return -1;
            return push_u64(img, cpu, (uint64_t)(int64_t)(int32_t)imm) ? 0 : -1;
        }
        case 0x6A: { /* PUSH imm8 */
            uint8_t imm = 0;
            if (!fetch_u8(img, cpu, &imm)) return -1;
            return push_u64(img, cpu, (uint64_t)(int64_t)(int8_t)imm) ? 0 : -1;
        }
        case 0x69:
        case 0x6B: { /* IMUL r, r/m, imm */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            unsigned imm_sz = (op == 0x6B) ? 1 : (op_size == 8 ? 4 : op_size);
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, imm_sz, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t a = 0, imm = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &a)) return -1;
            if (!fetch_imm_sext(img, cpu, imm_sz, &imm)) return -1;
            bool ov = false;
            uint64_t res = 0;
            if (op_size == 8) {
                res = r3_mul_i64((int64_t)a, (int64_t)imm, NULL, &ov);
            } else if (op_size == 4) {
                int64_t prod = (int64_t)(int32_t)a * (int64_t)(int32_t)imm;
                res = (uint64_t)(uint32_t)prod;
                ov = ((int64_t)(int32_t)prod != prod);
            } else {
                int32_t prod = (int32_t)(int16_t)a * (int32_t)(int16_t)imm;
                res = (uint64_t)(uint16_t)prod;
                ov = ((int32_t)(int16_t)prod != prod);
            }
            write_reg(cpu, reg, op_size, res, pfx.has_rex);
            if (ov) cpu->rflags |= (R3_CF | R3_OF);
            else cpu->rflags &= ~(R3_CF | R3_OF);
            return 0;
        }
        case 0x80:
        case 0x82: /* 0x82 is alias for 0x80 in 32-bit x86! */
        case 0x81:
        case 0x83: { /* Group 1 ALU r/m, imm */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned alu = (modrm >> 3) & 7;
            unsigned size = (op == 0x80 || op == 0x82) ? 1 : op_size;
            unsigned imm_sz = (op == 0x81) ? (size == 8 ? 4 : size) : 1;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, imm_sz, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t rm_val = 0, imm = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &rm_val)) return -1;
            if (!fetch_imm_sext(img, cpu, imm_sz, &imm)) return -1;
            bool wb = true;
            uint64_t res = alu_op(cpu, alu, rm_val, imm, size, &wb);
            if (wb && !write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, res)) return -1;
            return 0;
        }
        case 0x84:
        case 0x85: { /* TEST r/m, r */
            unsigned size = (op == 0x84) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t rm_val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &rm_val)) return -1;
            update_flags_logic(cpu, rm_val & read_reg(cpu, reg, size, pfx.has_rex), size);
            return 0;
        }
        case 0x86:
        case 0x87: { /* XCHG r/m, r */
            unsigned size = (op == 0x86) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            if (!is_reg) pthread_mutex_lock(&g_atomic_rmw_lock);
            uint64_t rm_val = 0;
            bool ok = read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &rm_val);
            uint64_t reg_val = read_reg(cpu, reg, size, pfx.has_rex);
            if (ok) ok = write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, reg_val);
            if (!is_reg) pthread_mutex_unlock(&g_atomic_rmw_lock);
            if (!ok) return -1;
            write_reg(cpu, reg, size, rm_val, pfx.has_rex);
            return 0;
        }
        case 0x88:
        case 0x89: { /* MOV r/m, r */
            unsigned size = (op == 0x88) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            return write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex,
                            read_reg(cpu, reg, size, pfx.has_rex)) ? 0 : -1;
        }
        case 0x8A:
        case 0x8B: { /* MOV r, r/m */
            unsigned size = (op == 0x8A) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &val)) return -1;
            write_reg(cpu, reg, size, val, pfx.has_rex);
            return 0;
        }
        case 0x8C: { /* MOV r/m16, Sreg */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned sreg = (modrm >> 3) & 7;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            uint16_t sel = 0x2B;
            if (sreg == 1) sel = cpu->mode_32 ? 0x23 : 0x33; /* CS */
            else if (sreg == 4) sel = cpu->fs_sel;
            else if (sreg == 5) sel = cpu->gs_sel;
            return write_rm(img, cpu, is_reg, rm_reg, addr, is_reg ? op_size : 2, pfx.has_rex, sel) ? 0 : -1;
        }
        case 0x8E: { /* MOV Sreg, r/m16 */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned sreg = (modrm >> 3) & 7;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t raw = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, 2, pfx.has_rex, &raw)) return -1;
            uint16_t sel = (uint16_t)raw;
            uint32_t entry = sel >> 3;
            uint64_t base = 0;
            if (sel != 0) {
                for (int i = 0; i < R3_TLS_SLOTS; i++) {
                    if (cpu->tls_slots[i].present && cpu->tls_slots[i].entry_number == entry) {
                        base = cpu->tls_slots[i].base_addr;
                        break;
                    }
                }
            }
            if (sreg == 4) { cpu->fs_sel = sel; if (sel == 0 || base != 0) cpu->fs_base = base; }
            else if (sreg == 5) { cpu->gs_sel = sel; if (sel == 0 || base != 0) cpu->gs_base = base; }
            return 0;
        }
        case 0x8D: { /* LEA r, m */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            R3_Prefixes clean_pfx = pfx;
            clean_pfx.seg_fs = false;
            clean_pfx.seg_gs = false;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &clean_pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            write_reg(cpu, reg, op_size, addr, pfx.has_rex);
            return 0;
        }
        case 0x8F: { /* POP r/m */
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            uint64_t val = 0;
            if (!pop_u64(img, cpu, &val)) return -1;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            unsigned sz = cpu->mode_32 ? (pfx.op_size_16 ? 2 : 4) : 8;
            return write_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, val) ? 0 : -1;
        }
        case 0x98: { /* CBW / CWDE / CDQE */
            if (pfx.rex_w) {
                cpu->gpr[R3_REG_RAX] = (uint64_t)(int64_t)(int32_t)cpu->gpr[R3_REG_RAX];
            } else if (pfx.op_size_16) {
                write_reg(cpu, R3_REG_RAX, 2, (uint16_t)(int16_t)(int8_t)cpu->gpr[R3_REG_RAX], pfx.has_rex);
            } else {
                write_reg(cpu, R3_REG_RAX, 4, (uint32_t)(int32_t)(int16_t)cpu->gpr[R3_REG_RAX], pfx.has_rex);
            }
            return 0;
        }
        case 0x99: { /* CWD / CDQ / CQO */
            if (pfx.rex_w) {
                cpu->gpr[R3_REG_RDX] = ((int64_t)cpu->gpr[R3_REG_RAX] < 0) ? ~0ULL : 0ULL;
            } else if (pfx.op_size_16) {
                write_reg(cpu, R3_REG_RDX, 2, ((int16_t)cpu->gpr[R3_REG_RAX] < 0) ? 0xFFFFU : 0U, pfx.has_rex);
            } else {
                cpu->gpr[R3_REG_RDX] = ((int32_t)cpu->gpr[R3_REG_RAX] < 0) ? 0xFFFFFFFFULL : 0ULL;
            }
            return 0;
        }
        case 0x9C: /* PUSHF / PUSHFD / PUSHFQ */
            return push_u64(img, cpu, cpu->rflags | 0x2ULL) ? 0 : -1;
        case 0x9D: { /* POPF / POPFD / POPFQ */
            uint64_t fl = 0;
            if (!pop_u64(img, cpu, &fl)) return -1;
            cpu->rflags = (fl & (R3_CF | R3_PF | R3_AF | R3_ZF | R3_SF | R3_DF | R3_OF)) | 0x2ULL;
            return 0;
        }
        case 0x9E: { /* SAHF */
            uint8_t ah = (uint8_t)((cpu->gpr[R3_REG_RAX] >> 8) & 0xFF);
            cpu->rflags = (cpu->rflags & ~(R3_CF | R3_PF | R3_AF | R3_ZF | R3_SF))
                        | (ah & (R3_CF | R3_PF | R3_AF | R3_ZF | R3_SF)) | 0x2ULL;
            return 0;
        }
        case 0x9F: { /* LAHF */
            uint8_t ah = (uint8_t)((cpu->rflags & (R3_CF | R3_PF | R3_AF | R3_ZF | R3_SF)) | 0x2U);
            cpu->gpr[R3_REG_RAX] = (cpu->gpr[R3_REG_RAX] & ~0xFF00ULL) | ((uint64_t)ah << 8);
            return 0;
        }
        case 0xA0:
        case 0xA1:
        case 0xA2:
        case 0xA3: { /* MOV AL/eAX/rAX, moffs and MOV moffs, AL/eAX/rAX (essential for %gs:0x0 / %gs:0x14!) */
            unsigned sz = (op == 0xA0 || op == 0xA2) ? 1 : op_size;
            bool addr32 = cpu->mode_32 || pfx.addr_size_override;
            uint64_t addr = 0;
            if (addr32) {
                uint32_t off32 = 0;
                if (!fetch_u32(img, cpu, &off32)) return -1;
                addr = off32;
            } else {
                if (!fetch_u64(img, cpu, &addr)) return -1;
            }
            if (pfx.seg_fs) addr += cpu->fs_base;
            else if (pfx.seg_gs) addr += cpu->gs_base;
            if (addr32) addr &= 0xFFFFFFFFULL;

            if (op == 0xA0 || op == 0xA1) {
                uint64_t val = 0;
                if (!r3_mem_read(img, addr, &val, sz)) return -1;
                write_reg(cpu, R3_REG_RAX, sz, val, pfx.has_rex);
            } else {
                uint64_t val = read_reg(cpu, R3_REG_RAX, sz, pfx.has_rex);
                if (!r3_mem_write(img, addr, &val, sz)) return -1;
            }
            return 0;
        }
        case 0xA8:
        case 0xA9: { /* TEST AL/rAX, imm */
            unsigned size = (op == 0xA8) ? 1 : op_size;
            uint64_t imm = 0;
            if (!fetch_imm_sext(img, cpu, (size == 8 ? 4 : size), &imm)) return -1;
            update_flags_logic(cpu, read_reg(cpu, R3_REG_RAX, size, pfx.has_rex) & imm, size);
            return 0;
        }
        case 0xA4:
        case 0xA5: { /* MOVSB / MOVSW / MOVSD / MOVSQ */
            unsigned sz = (op == 0xA4) ? 1 : op_size;
            bool rep_on = pfx.rep || pfx.repne;
            uint64_t count = rep_on ? (cpu->mode_32 ? (cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RCX]) : 1;
            int64_t step = (cpu->rflags & R3_DF) ? -(int64_t)sz : (int64_t)sz;
            while (count > 0) {
                uint64_t v = 0;
                uint64_t si = cpu->mode_32 ? (cpu->gpr[R3_REG_RSI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RSI];
                uint64_t di = cpu->mode_32 ? (cpu->gpr[R3_REG_RDI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RDI];
                if (!r3_mem_read(img, si, &v, sz) || !r3_mem_write(img, di, &v, sz)) return -1;
                si += (uint64_t)step;
                di += (uint64_t)step;
                write_reg(cpu, R3_REG_RSI, cpu->mode_32 ? 4 : 8, si, true);
                write_reg(cpu, R3_REG_RDI, cpu->mode_32 ? 4 : 8, di, true);
                count--;
                if (rep_on) write_reg(cpu, R3_REG_RCX, cpu->mode_32 ? 4 : 8, count, true);
            }
            return 0;
        }
        case 0xA6:
        case 0xA7: { /* CMPSB / CMPSW / CMPSD / CMPSQ */
            unsigned sz = (op == 0xA6) ? 1 : op_size;
            bool rep_on = pfx.rep || pfx.repne;
            uint64_t count = rep_on ? (cpu->mode_32 ? (cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RCX]) : 1;
            int64_t step = (cpu->rflags & R3_DF) ? -(int64_t)sz : (int64_t)sz;
            while (count > 0) {
                uint64_t a = 0, b = 0;
                uint64_t si = cpu->mode_32 ? (cpu->gpr[R3_REG_RSI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RSI];
                uint64_t di = cpu->mode_32 ? (cpu->gpr[R3_REG_RDI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RDI];
                if (!r3_mem_read(img, si, &a, sz) || !r3_mem_read(img, di, &b, sz)) return -1;
                update_flags_sub(cpu, a, b, a - b, sz);
                write_reg(cpu, R3_REG_RSI, cpu->mode_32 ? 4 : 8, si + (uint64_t)step, true);
                write_reg(cpu, R3_REG_RDI, cpu->mode_32 ? 4 : 8, di + (uint64_t)step, true);
                count--;
                if (rep_on) {
                    write_reg(cpu, R3_REG_RCX, cpu->mode_32 ? 4 : 8, count, true);
                    bool zf = (cpu->rflags & R3_ZF) != 0;
                    if (pfx.rep && !zf) break;
                    if (pfx.repne && zf) break;
                }
            }
            return 0;
        }
        case 0xAA:
        case 0xAB: { /* STOSB / STOSW / STOSD / STOSQ */
            unsigned sz = (op == 0xAA) ? 1 : op_size;
            bool rep_on = pfx.rep || pfx.repne;
            uint64_t count = rep_on ? (cpu->mode_32 ? (cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RCX]) : 1;
            int64_t step = (cpu->rflags & R3_DF) ? -(int64_t)sz : (int64_t)sz;
            uint64_t v = cpu->gpr[R3_REG_RAX] & mask_for_size(sz);
            while (count > 0) {
                uint64_t di = cpu->mode_32 ? (cpu->gpr[R3_REG_RDI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RDI];
                if (!r3_mem_write(img, di, &v, sz)) return -1;
                write_reg(cpu, R3_REG_RDI, cpu->mode_32 ? 4 : 8, di + (uint64_t)step, true);
                count--;
                if (rep_on) write_reg(cpu, R3_REG_RCX, cpu->mode_32 ? 4 : 8, count, true);
            }
            return 0;
        }
        case 0xAC:
        case 0xAD: { /* LODSB / LODSW / LODSD / LODSQ */
            unsigned sz = (op == 0xAC) ? 1 : op_size;
            bool rep_on = pfx.rep || pfx.repne;
            uint64_t count = rep_on ? (cpu->mode_32 ? (cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RCX]) : 1;
            int64_t step = (cpu->rflags & R3_DF) ? -(int64_t)sz : (int64_t)sz;
            while (count > 0) {
                uint64_t v = 0;
                uint64_t si = cpu->mode_32 ? (cpu->gpr[R3_REG_RSI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RSI];
                if (!r3_mem_read(img, si, &v, sz)) return -1;
                write_reg(cpu, R3_REG_RAX, sz, v, pfx.has_rex);
                write_reg(cpu, R3_REG_RSI, cpu->mode_32 ? 4 : 8, si + (uint64_t)step, true);
                count--;
                if (rep_on) write_reg(cpu, R3_REG_RCX, cpu->mode_32 ? 4 : 8, count, true);
            }
            return 0;
        }
        case 0xAE:
        case 0xAF: { /* SCASB / SCASW / SCASD / SCASQ */
            unsigned sz = (op == 0xAE) ? 1 : op_size;
            bool rep_on = pfx.rep || pfx.repne;
            uint64_t count = rep_on ? (cpu->mode_32 ? (cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RCX]) : 1;
            int64_t step = (cpu->rflags & R3_DF) ? -(int64_t)sz : (int64_t)sz;
            uint64_t acc = read_reg(cpu, R3_REG_RAX, sz, pfx.has_rex);
            while (count > 0) {
                uint64_t b = 0;
                uint64_t di = cpu->mode_32 ? (cpu->gpr[R3_REG_RDI] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RDI];
                if (!r3_mem_read(img, di, &b, sz)) return -1;
                update_flags_sub(cpu, acc, b, acc - b, sz);
                write_reg(cpu, R3_REG_RDI, cpu->mode_32 ? 4 : 8, di + (uint64_t)step, true);
                count--;
                if (rep_on) {
                    write_reg(cpu, R3_REG_RCX, cpu->mode_32 ? 4 : 8, count, true);
                    bool zf = (cpu->rflags & R3_ZF) != 0;
                    if (pfx.rep && !zf) break;
                    if (pfx.repne && zf) break;
                }
            }
            return 0;
        }
        case 0xC0:
        case 0xC1:
        case 0xD0:
        case 0xD1:
        case 0xD2:
        case 0xD3: { /* Shift/rotate r/m by imm8 / 1 / CL */
            unsigned sz = (op == 0xC0 || op == 0xD0 || op == 0xD2) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned sop = (modrm >> 3) & 7;
            unsigned imm_sz = (op == 0xC0 || op == 0xC1) ? 1 : 0;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, imm_sz, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, &val)) return -1;
            uint8_t cnt = 1;
            if (op == 0xC0 || op == 0xC1) { if (!fetch_u8(img, cpu, &cnt)) return -1; }
            else if (op == 0xD2 || op == 0xD3) { cnt = (uint8_t)(cpu->gpr[R3_REG_RCX] & 0x3F); }
            cnt &= (sz == 8 ? 63 : 31);
            if (cnt > 0) {
                unsigned bits = sz * 8;
                uint64_t m = mask_for_size(sz);
                val &= m;
                if (sop == 0) { /* ROL */
                    unsigned r = cnt % bits;
                    if (r > 0) val = ((val << r) | (val >> (bits - r))) & m;
                    bool cf = (val & 1ULL) != 0;
                    if (cf) cpu->rflags |= R3_CF; else cpu->rflags &= ~R3_CF;
                    if (cnt == 1) {
                        if (((val >> (bits - 1)) & 1ULL) ^ (cf ? 1ULL : 0ULL)) cpu->rflags |= R3_OF;
                        else cpu->rflags &= ~R3_OF;
                    }
                } else if (sop == 1) { /* ROR */
                    unsigned r = cnt % bits;
                    if (r > 0) val = ((val >> r) | (val << (bits - r))) & m;
                    bool cf = (val & sign_bit(sz)) != 0;
                    if (cf) cpu->rflags |= R3_CF; else cpu->rflags &= ~R3_CF;
                    if (cnt == 1) {
                        if (((val >> (bits - 1)) & 1ULL) ^ ((val >> (bits - 2)) & 1ULL)) cpu->rflags |= R3_OF;
                        else cpu->rflags &= ~R3_OF;
                    }
                } else if (sop == 2) { /* RCL */
                    unsigned r = cnt % (bits + 1);
                    bool cf = (cpu->rflags & R3_CF) != 0;
                    for (unsigned i = 0; i < r; i++) {
                        bool new_cf = ((val >> (bits - 1)) & 1ULL) != 0;
                        val = ((val << 1) | (cf ? 1ULL : 0ULL)) & m;
                        cf = new_cf;
                    }
                    if (cf) cpu->rflags |= R3_CF; else cpu->rflags &= ~R3_CF;
                    if (cnt == 1) {
                        if (((val >> (bits - 1)) & 1ULL) ^ (cf ? 1ULL : 0ULL)) cpu->rflags |= R3_OF;
                        else cpu->rflags &= ~R3_OF;
                    }
                } else if (sop == 3) { /* RCR */
                    unsigned r = cnt % (bits + 1);
                    bool cf = (cpu->rflags & R3_CF) != 0;
                    uint64_t orig_msb = (val >> (bits - 1)) & 1ULL;
                    for (unsigned i = 0; i < r; i++) {
                        bool new_cf = (val & 1ULL) != 0;
                        val = (val >> 1) | (cf ? (1ULL << (bits - 1)) : 0ULL);
                        cf = new_cf;
                    }
                    val &= m;
                    if (cf) cpu->rflags |= R3_CF; else cpu->rflags &= ~R3_CF;
                    if (cnt == 1) {
                        if (((val >> (bits - 1)) & 1ULL) ^ orig_msb) cpu->rflags |= R3_OF;
                        else cpu->rflags &= ~R3_OF;
                    }
                } else if (sop == 4 || sop == 6) { /* SHL / SAL */
                    bool cf = ((val >> (bits - cnt)) & 1ULL) != 0;
                    val = (val << cnt) & m;
                    update_flags_logic(cpu, val, sz);
                    if (cf) cpu->rflags |= R3_CF;
                    if (cnt == 1 && (((val >> (bits - 1)) & 1ULL) ^ (cf ? 1ULL : 0ULL))) cpu->rflags |= R3_OF;
                } else if (sop == 5) { /* SHR */
                    uint64_t orig_msb = (val >> (bits - 1)) & 1ULL;
                    bool cf = ((val >> (cnt - 1)) & 1ULL) != 0;
                    val = (val >> cnt);
                    update_flags_logic(cpu, val, sz);
                    if (cf) cpu->rflags |= R3_CF;
                    if (cnt == 1 && orig_msb) cpu->rflags |= R3_OF;
                } else if (sop == 7) { /* SAR */
                    bool cf = ((val >> (cnt - 1)) & 1ULL) != 0;
                    if (sz == 8) val = (uint64_t)((int64_t)val >> cnt);
                    else if (sz == 4) val = (uint64_t)(uint32_t)((int32_t)val >> cnt);
                    else if (sz == 2) val = (uint64_t)(uint16_t)((int16_t)val >> cnt);
                    else val = (uint64_t)(uint8_t)((int8_t)val >> cnt);
                    update_flags_logic(cpu, val, sz);
                    if (cf) cpu->rflags |= R3_CF;
                }
                if (!write_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, val)) return -1;
            } else if (sz == 4 && is_reg) {
                cpu->gpr[rm_reg] &= 0xFFFFFFFFULL;
            }
            return 0;
        }
        case 0xC2: { /* RET imm16 */
            uint16_t pop_bytes = 0;
            if (!fetch_u16(img, cpu, &pop_bytes)) return -1;
            uint64_t target = 0;
            if (!pop_u64(img, cpu, &target)) return -1;
            cpu->gpr[R3_REG_RSP] += pop_bytes;
            if (cpu->mode_32) {
                cpu->gpr[R3_REG_RSP] &= 0xFFFFFFFFULL;
                target &= 0xFFFFFFFFULL;
            }
            cpu->rip = target;
            return 0;
        }
        case 0xC3: { /* RET */
            uint64_t target = 0;
            if (!pop_u64(img, cpu, &target)) return -1;
            cpu->rip = cpu->mode_32 ? (target & 0xFFFFFFFFULL) : target;
            return 0;
        }
        case 0xC6:
        case 0xC7: { /* MOV r/m, imm */
            unsigned size = (op == 0xC6) ? 1 : op_size;
            unsigned imm_sz = (size == 8 ? 4 : size);
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, imm_sz, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t imm = 0;
            if (!fetch_imm_sext(img, cpu, imm_sz, &imm)) return -1;
            return write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, imm) ? 0 : -1;
        }
        case 0xC9: { /* LEAVE */
            cpu->gpr[R3_REG_RSP] = cpu->mode_32 ? (cpu->gpr[R3_REG_RBP] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RBP];
            return pop_u64(img, cpu, &cpu->gpr[R3_REG_RBP]) ? 0 : -1;
        }
        case 0xCC: { /* INT3 */
            cpu->halted = true;
            cpu->exit_code = 133;
            return 0;
        }
        case 0xCD: { /* INT imm8 (Linux i386 32-bit INT 0x80 -> 64-bit syscall bridge) */
            uint8_t vec = 0;
            if (!fetch_u8(img, cpu, &vec)) return -1;
            if (vec == 0x80) {
                R3_SyscallContext sctx;
                memset(&sctx, 0, sizeof(sctx));
                sctx.number  = cpu->gpr[R3_REG_RAX] & 0xFFFFFFFFULL;
                sctx.args[0] = cpu->gpr[R3_REG_RBX] & 0xFFFFFFFFULL;
                sctx.args[1] = cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL;
                sctx.args[2] = cpu->gpr[R3_REG_RDX] & 0xFFFFFFFFULL;
                sctx.args[3] = cpu->gpr[R3_REG_RSI] & 0xFFFFFFFFULL;
                sctx.args[4] = cpu->gpr[R3_REG_RDI] & 0xFFFFFFFFULL;
                sctx.args[5] = cpu->gpr[R3_REG_RBP] & 0xFFFFFFFFULL;
                sctx.fs_base = cpu->fs_base;
                sctx.gs_base = cpu->gs_base;
                sctx.cpu     = cpu;
                sctx.trace   = cpu->trace;

                int64_t ret = r3_syscall_i386(img, &sctx);
                write_reg(cpu, R3_REG_RAX, 4, (uint64_t)ret, false);
                cpu->fs_base = sctx.fs_base;
                cpu->gs_base = sctx.gs_base;
                if (sctx.exited) {
                    cpu->halted = true;
                    cpu->exit_code = sctx.exit_code;
                }
                return 0;
            }
            if (vec == 0xFE && img->pe_imports) {
                if (r3_win32_dispatch(img, cpu, (R3_PEImports *)img->pe_imports, start_rip)) {
                    return 0;
                }
            }
            snprintf(err_buf, err_sz, "Unsupported software interrupt INT 0x%02x at RIP=0x%llx",
                     vec, (unsigned long long)start_rip);
            return -1;
        }
        case 0xD7: { /* XLATB */
            uint64_t bx = cpu->mode_32 ? (cpu->gpr[R3_REG_RBX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RBX];
            uint8_t al = (uint8_t)(cpu->gpr[R3_REG_RAX] & 0xFF);
            uint8_t v = 0;
            if (!r3_mem_read_u8(img, bx + al, &v)) return -1;
            write_reg(cpu, R3_REG_RAX, 1, v, true);
            return 0;
        }
        case 0xE0:
        case 0xE1:
        case 0xE2:
        case 0xE3: { /* LOOPNE / LOOPE / LOOP / JECXZ/JRCXZ */
            uint8_t rel = 0;
            if (!fetch_u8(img, cpu, &rel)) return -1;
            bool addr32 = cpu->mode_32 || pfx.addr_size_override;
            uint64_t cx = addr32 ? (cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) : cpu->gpr[R3_REG_RCX];
            bool take = false;
            if (op == 0xE3) {
                take = (cx == 0);
            } else {
                cx = (cx - 1) & (addr32 ? 0xFFFFFFFFULL : ~0ULL);
                write_reg(cpu, R3_REG_RCX, addr32 ? 4 : 8, cx, true);
                bool zf = (cpu->rflags & R3_ZF) != 0;
                if (op == 0xE2) take = (cx != 0);
                else if (op == 0xE1) take = (cx != 0 && zf);
                else take = (cx != 0 && !zf);
            }
            if (take) {
                cpu->rip += (uint64_t)(int64_t)(int8_t)rel;
                if (cpu->mode_32) cpu->rip &= 0xFFFFFFFFULL;
            }
            return 0;
        }
        case 0xE8: { /* CALL rel32 */
            uint32_t rel = 0;
            if (!fetch_u32(img, cpu, &rel)) return -1;
            if (!push_u64(img, cpu, cpu->rip)) return -1;
            cpu->rip += (uint64_t)(int64_t)(int32_t)rel;
            if (cpu->mode_32) cpu->rip &= 0xFFFFFFFFULL;
            return 0;
        }
        case 0xE9: { /* JMP rel32 */
            uint32_t rel = 0;
            if (!fetch_u32(img, cpu, &rel)) return -1;
            cpu->rip += (uint64_t)(int64_t)(int32_t)rel;
            if (cpu->mode_32) cpu->rip &= 0xFFFFFFFFULL;
            return 0;
        }
        case 0xEB: { /* JMP rel8 */
            uint8_t rel = 0;
            if (!fetch_u8(img, cpu, &rel)) return -1;
            cpu->rip += (uint64_t)(int64_t)(int8_t)rel;
            if (cpu->mode_32) cpu->rip &= 0xFFFFFFFFULL;
            return 0;
        }
        case 0xF5: /* CMC */
            cpu->rflags ^= R3_CF;
            return 0;
        case 0xF8: /* CLC */
            cpu->rflags &= ~R3_CF;
            return 0;
        case 0xF9: /* STC */
            cpu->rflags |= R3_CF;
            return 0;
        case 0xFC: /* CLD */
            cpu->rflags &= ~R3_DF;
            return 0;
        case 0xFD: /* STD */
            cpu->rflags |= R3_DF;
            return 0;
        case 0xF4: { /* HLT */
            cpu->halted = true;
            return 0;
        }
        case 0xF6:
        case 0xF7: { /* Group 3: TEST/NOT/NEG/MUL/IMUL/DIV/IDIV */
            unsigned size = (op == 0xF6) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned gop = (modrm >> 3) & 7;
            unsigned imm_sz = (gop == 0 || gop == 1) ? (size == 8 ? 4 : size) : 0;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, imm_sz, &is_reg, &rm_reg, &addr)) return -1;
            uint64_t val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &val)) return -1;
            switch (gop) {
                case 0:
                case 1: { /* TEST r/m, imm */
                    uint64_t imm = 0;
                    if (!fetch_imm_sext(img, cpu, (size == 8 ? 4 : size), &imm)) return -1;
                    update_flags_logic(cpu, val & imm, size);
                    return 0;
                }
                case 2: /* NOT */
                    return write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, ~val) ? 0 : -1;
                case 3: { /* NEG */
                    uint64_t res = 0 - val;
                    update_flags_sub(cpu, 0, val, res, size);
                    return write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, res) ? 0 : -1;
                }
                case 4: { /* MUL unsigned */
                    bool ov = false;
                    if (size == 8) {
                        uint64_t hi = 0;
                        cpu->gpr[R3_REG_RAX] = r3_mul_u64(cpu->gpr[R3_REG_RAX], val, &hi);
                        cpu->gpr[R3_REG_RDX] = hi;
                        ov = (hi != 0);
                    } else if (size == 4) {
                        uint64_t prod = (cpu->gpr[R3_REG_RAX] & 0xFFFFFFFFULL) * (val & 0xFFFFFFFFULL);
                        write_reg(cpu, R3_REG_RAX, 4, prod & 0xFFFFFFFFULL, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 4, prod >> 32, pfx.has_rex);
                        ov = ((prod >> 32) != 0);
                    } else if (size == 2) {
                        uint32_t prod = (uint32_t)(cpu->gpr[R3_REG_RAX] & 0xFFFFULL) * (uint32_t)(val & 0xFFFFULL);
                        write_reg(cpu, R3_REG_RAX, 2, prod & 0xFFFFU, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 2, prod >> 16, pfx.has_rex);
                        ov = ((prod >> 16) != 0);
                    } else {
                        uint16_t prod = (uint16_t)(cpu->gpr[R3_REG_RAX] & 0xFFULL) * (uint16_t)(val & 0xFFULL);
                        write_reg(cpu, R3_REG_RAX, 2, prod, pfx.has_rex);
                        ov = ((prod >> 8) != 0);
                    }
                    if (ov) cpu->rflags |= (R3_CF | R3_OF);
                    else cpu->rflags &= ~(R3_CF | R3_OF);
                    return 0;
                }
                case 5: { /* IMUL signed 1-operand */
                    bool ov = false;
                    if (size == 8) {
                        int64_t hi = 0;
                        cpu->gpr[R3_REG_RAX] = r3_mul_i64((int64_t)cpu->gpr[R3_REG_RAX], (int64_t)val, &hi, &ov);
                        cpu->gpr[R3_REG_RDX] = (uint64_t)hi;
                    } else if (size == 4) {
                        int64_t prod = (int64_t)(int32_t)cpu->gpr[R3_REG_RAX] * (int64_t)(int32_t)val;
                        write_reg(cpu, R3_REG_RAX, 4, (uint64_t)prod & 0xFFFFFFFFULL, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 4, ((uint64_t)prod >> 32) & 0xFFFFFFFFULL, pfx.has_rex);
                        ov = ((int64_t)(int32_t)prod != prod);
                    } else if (size == 2) {
                        int32_t prod = (int32_t)(int16_t)cpu->gpr[R3_REG_RAX] * (int32_t)(int16_t)val;
                        write_reg(cpu, R3_REG_RAX, 2, (uint64_t)prod & 0xFFFFULL, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 2, ((uint64_t)prod >> 16) & 0xFFFFULL, pfx.has_rex);
                        ov = ((int32_t)(int16_t)prod != prod);
                    } else {
                        int16_t prod = (int16_t)(int8_t)cpu->gpr[R3_REG_RAX] * (int16_t)(int8_t)val;
                        write_reg(cpu, R3_REG_RAX, 2, (uint16_t)prod, pfx.has_rex);
                        ov = ((int16_t)(int8_t)prod != prod);
                    }
                    if (ov) cpu->rflags |= (R3_CF | R3_OF);
                    else cpu->rflags &= ~(R3_CF | R3_OF);
                    return 0;
                }
                case 6: { /* DIV unsigned */
                    if (val == 0) goto raise_fpe;
                    if (size == 8) {
                        uint64_t rdx = cpu->gpr[R3_REG_RDX];
                        if (rdx >= val) goto raise_fpe;
                        uint64_t rem = 0;
                        cpu->gpr[R3_REG_RAX] = r3_udiv128(rdx, cpu->gpr[R3_REG_RAX], val, &rem);
                        cpu->gpr[R3_REG_RDX] = rem;
                    } else if (size == 4) {
                        uint64_t num = ((cpu->gpr[R3_REG_RDX] & 0xFFFFFFFFULL) << 32) | (cpu->gpr[R3_REG_RAX] & 0xFFFFFFFFULL);
                        uint64_t q = num / val;
                        if (q > 0xFFFFFFFFULL) goto raise_fpe;
                        write_reg(cpu, R3_REG_RAX, 4, q, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 4, num % val, pfx.has_rex);
                    } else if (size == 2) {
                        uint32_t num = (uint32_t)(((cpu->gpr[R3_REG_RDX] & 0xFFFFULL) << 16) | (cpu->gpr[R3_REG_RAX] & 0xFFFFULL));
                        uint32_t q = num / (uint32_t)val;
                        if (q > 0xFFFFU) goto raise_fpe;
                        write_reg(cpu, R3_REG_RAX, 2, q, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 2, num % (uint32_t)val, pfx.has_rex);
                    } else {
                        uint16_t num = (uint16_t)(cpu->gpr[R3_REG_RAX] & 0xFFFFULL);
                        uint16_t q = num / (uint16_t)val;
                        if (q > 0xFFU) goto raise_fpe;
                        write_reg(cpu, R3_REG_RAX, 1, q, false);
                        cpu->gpr[R3_REG_RAX] = (cpu->gpr[R3_REG_RAX] & ~0xFF00ULL) | ((uint64_t)(num % (uint16_t)val) << 8);
                    }
                    return 0;
                }
                case 7: { /* IDIV signed */
                    if (val == 0) goto raise_fpe;
                    if (size == 8) {
                        int64_t rdx = (int64_t)cpu->gpr[R3_REG_RDX];
                        int64_t den = (int64_t)val;
                        if (den == -1 && rdx == -1 && cpu->gpr[R3_REG_RAX] == 0x8000000000000000ULL) goto raise_fpe;
                        int64_t rem = 0;
                        cpu->gpr[R3_REG_RAX] = r3_idiv128(rdx, cpu->gpr[R3_REG_RAX], den, &rem);
                        cpu->gpr[R3_REG_RDX] = (uint64_t)rem;
                    } else if (size == 4) {
                        int64_t num = ((int64_t)(int32_t)cpu->gpr[R3_REG_RDX] << 32) | (uint32_t)cpu->gpr[R3_REG_RAX];
                        int64_t den = (int64_t)(int32_t)val;
                        int64_t q = num / den;
                        if (q < INT32_MIN || q > INT32_MAX) goto raise_fpe;
                        write_reg(cpu, R3_REG_RAX, 4, (uint32_t)(int32_t)q, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 4, (uint32_t)(int32_t)(num % den), pfx.has_rex);
                    } else if (size == 2) {
                        int32_t num = ((int32_t)(int16_t)cpu->gpr[R3_REG_RDX] << 16) | (uint16_t)cpu->gpr[R3_REG_RAX];
                        int32_t den = (int32_t)(int16_t)val;
                        int32_t q = num / den;
                        if (q < INT16_MIN || q > INT16_MAX) goto raise_fpe;
                        write_reg(cpu, R3_REG_RAX, 2, (uint16_t)(int16_t)q, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 2, (uint16_t)(int16_t)(num % den), pfx.has_rex);
                    } else {
                        int16_t num = (int16_t)(cpu->gpr[R3_REG_RAX] & 0xFFFFULL);
                        int16_t den = (int16_t)(int8_t)val;
                        int16_t q = num / den;
                        if (q < INT8_MIN || q > INT8_MAX) goto raise_fpe;
                        write_reg(cpu, R3_REG_RAX, 1, (uint8_t)(int8_t)q, false);
                        cpu->gpr[R3_REG_RAX] = (cpu->gpr[R3_REG_RAX] & ~0xFF00ULL) | (((uint64_t)(uint8_t)(int8_t)(num % den)) << 8);
                    }
                    return 0;
                }
                raise_fpe: {
                    if (img->sig_lock_init) pthread_mutex_lock(&img->sig_lock);
                    uint64_t h = img->sigactions[8].handler;
                    if (img->sig_lock_init) pthread_mutex_unlock(&img->sig_lock);
                    if (h > 1) {
                        cpu->rip = start_rip;
                        atomic_fetch_or(&cpu->pending_signals, (1ULL << 8));
                        return 0;
                    }
                    cpu->halted = true;
                    cpu->exit_code = 128 + 8;
                    return 0;
                }
                default:
                    snprintf(err_buf, err_sz, "Unsupported Group3 op %u at RIP=0x%llx", gop, (unsigned long long)start_rip);
                    return -1;
            }
        }
        case 0xFE:
        case 0xFF: { /* Group 4/5: INC/DEC/CALL/JMP/PUSH */
            unsigned size = (op == 0xFE) ? 1 : op_size;
            uint8_t modrm = 0;
            if (!fetch_u8(img, cpu, &modrm)) return -1;
            unsigned gop = (modrm >> 3) & 7;
            bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
            if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
            unsigned target_sz = cpu->mode_32 ? (pfx.op_size_16 ? 2 : 4) : 8;
            uint64_t val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, gop >= 2 ? target_sz : size, pfx.has_rex, &val)) return -1;
            switch (gop) {
                case 0: { /* INC */
                    uint64_t old_cf = cpu->rflags & R3_CF;
                    uint64_t res = val + 1;
                    update_flags_add(cpu, val, 1, res, size);
                    cpu->rflags = (cpu->rflags & ~R3_CF) | old_cf;
                    return write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, res) ? 0 : -1;
                }
                case 1: { /* DEC */
                    uint64_t old_cf = cpu->rflags & R3_CF;
                    uint64_t res = val - 1;
                    update_flags_sub(cpu, val, 1, res, size);
                    cpu->rflags = (cpu->rflags & ~R3_CF) | old_cf;
                    return write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, res) ? 0 : -1;
                }
                case 2: /* CALL r/m */
                    if (!push_u64(img, cpu, cpu->rip)) return -1;
                    cpu->rip = cpu->mode_32 ? (val & 0xFFFFFFFFULL) : val;
                    return 0;
                case 4: /* JMP r/m */
                    cpu->rip = cpu->mode_32 ? (val & 0xFFFFFFFFULL) : val;
                    return 0;
                case 6: /* PUSH r/m */
                    return push_u64(img, cpu, val) ? 0 : -1;
                default:
                    snprintf(err_buf, err_sz, "Unsupported Group5 op %u at RIP=0x%llx", gop, (unsigned long long)start_rip);
                    return -1;
            }
        }
        case 0x0F: /* Two-byte opcodes */
            return r3_exec_0f(img, cpu, pfx, op_size, start_rip, err_buf, err_sz);
        default:
            snprintf(err_buf, err_sz, "Unsupported opcode 0x%02x at RIP=0x%llx",
                     op, (unsigned long long)start_rip);
            return -1;
    }
}

static int exec_step(R3_GuestImage *img, R3_X86_64_CPU *cpu, char *err_buf, size_t err_sz) {
    uint64_t start_rip = cpu->rip;
    R3_Prefixes pfx;
    memset(&pfx, 0, sizeof(pfx));

    uint8_t op = 0;
    for (;;) {
        if (!fetch_u8(img, cpu, &op)) {
            snprintf(err_buf, err_sz, "Instruction fetch fault at RIP=0x%llx", (unsigned long long)cpu->rip);
            return -1;
        }
        if (op == 0x66)      { pfx.op_size_16 = true; }
        else if (op == 0x67) { pfx.addr_size_override = true; }
        else if (op == 0xF0) { pfx.lock_pfx = true; }
        else if (op == 0xF3) { pfx.rep = true; }
        else if (op == 0xF2) { pfx.repne = true; }
        else if (op == 0x64) { pfx.seg_fs = true; pfx.seg_gs = false; }
        else if (op == 0x65) { pfx.seg_gs = true; pfx.seg_fs = false; }
        else if (op == 0x2E || op == 0x3E || op == 0x26 || op == 0x36) { /* branch hints / DS/ES/CS/SS */ }
        else if (!cpu->mode_32 && op >= 0x40 && op <= 0x4F) {
            pfx.has_rex = true;
            pfx.rex_w = (op & 0x8) != 0;
            pfx.rex_r = (op & 0x4) != 0;
            pfx.rex_x = (op & 0x2) != 0;
            pfx.rex_b = (op & 0x1) != 0;
        } else {
            break;
        }
    }

    if (pfx.lock_pfx) {
        pthread_mutex_lock(&g_atomic_rmw_lock);
        int rc = exec_step_inner(img, cpu, &pfx, op, start_rip, err_buf, err_sz);
        pthread_mutex_unlock(&g_atomic_rmw_lock);
        return rc;
    }
    return exec_step_inner(img, cpu, &pfx, op, start_rip, err_buf, err_sz);
}

static int run_cpu_loop(R3_GuestImage *image,
                        R3_X86_64_CPU *cpu,
                        char *err_buf,
                        size_t err_buf_size) {
    R3_JitContext jit;
    bool use_jit = (getenv("R3_NO_JIT") == NULL);
    bool show_jit_stats = (getenv("R3_JIT_STATS") != NULL);
    if (use_jit) {
        r3_jit_init(&jit, 8ULL * 1024ULL * 1024ULL);
    } else {
        memset(&jit, 0, sizeof(jit));
    }

    const char *max_env = getenv("R3_MAX_INSNS");
    const uint64_t max_insns = (max_env && max_env[0] != '\0') ? (uint64_t)strtoull(max_env, NULL, 10) : 0ULL;
    const char *trace_env = getenv("R3_TRACE_INSN");
    bool trace_insn = (trace_env != NULL);
    uint64_t trace_start = trace_env ? (uint64_t)strtoull(trace_env, NULL, 10) : 0;

    while (!cpu->halted && !atomic_load(&image->process_exited)) {
        if (cpu->rip == R3_SIG_TRAMPOLINE_RIP) {
            R3_SigFrame64 frame;
            if (r3_mem_read(image, cpu->gpr[R3_REG_RSP], &frame, sizeof(frame))) {
                cpu->rip = frame.rip;
                cpu->rflags = frame.rflags;
                for (int g = 0; g < 16; g++) cpu->gpr[g] = frame.gpr[g];
                memcpy(cpu->xmm, frame.xmm, sizeof(cpu->xmm));
                memcpy(cpu->fpu_st, frame.fpu_st, sizeof(cpu->fpu_st));
                cpu->fpu_top = frame.fpu_top;
                cpu->fpu_cw = frame.fpu_cw;
                cpu->fpu_sw = frame.fpu_sw;
                continue;
            }
        }
        uint64_t tsig = atomic_load(&cpu->pending_signals);
        uint64_t psig = atomic_load(&image->pending_signals);
        uint64_t all_sig = tsig | psig;
        if (all_sig != 0 && !cpu->mode_32) {
            for (int sig = 1; sig < 64; sig++) {
                if (all_sig & (1ULL << sig)) {
                    uint64_t mask = ~(1ULL << sig);
                    bool got = ((atomic_fetch_and(&cpu->pending_signals, mask) & (1ULL << sig)) != 0) ||
                               ((atomic_fetch_and(&image->pending_signals, mask) & (1ULL << sig)) != 0);
                    if (got) {
                        R3_SigAction sa = {0, 0, 0, 0};
                        if (image->sig_lock_init) pthread_mutex_lock(&image->sig_lock);
                        sa = image->sigactions[sig];
                        if (sa.handler > 1 && (sa.flags & 0x80000000ULL /* SA_RESETHAND */)) {
                            image->sigactions[sig].handler = 0;
                        }
                        if (image->sig_lock_init) pthread_mutex_unlock(&image->sig_lock);
                        if (sa.handler > 1) {
                            R3_SigFrame64 frame;
                            frame.rip = cpu->rip;
                            frame.rflags = cpu->rflags;
                            for (int g = 0; g < 16; g++) frame.gpr[g] = cpu->gpr[g];
                            memcpy(frame.xmm, cpu->xmm, sizeof(frame.xmm));
                            memcpy(frame.fpu_st, cpu->fpu_st, sizeof(frame.fpu_st));
                            frame.fpu_top = cpu->fpu_top;
                            frame.fpu_cw = cpu->fpu_cw;
                            frame.fpu_sw = cpu->fpu_sw;

                            /* Respect 128-byte System V AMD64 Red Zone and 16-byte stack alignment */
                            uint64_t sp_base = cpu->gpr[R3_REG_RSP] - 128ULL;
                            uint64_t si_va = 0, uc_va = 0;
                            if (sa.flags & 0x04ULL /* SA_SIGINFO */) {
                                sp_base = (sp_base - 128ULL) & ~15ULL;
                                si_va = sp_base;
                                uint8_t si_buf[128] = {0};
                                int32_t s32 = sig;
                                memcpy(si_buf, &s32, sizeof(s32));
                                (void)r3_mem_write(image, si_va, si_buf, sizeof(si_buf));
                                sp_base = (sp_base - 960ULL) & ~15ULL;
                                uc_va = sp_base;
                                uint8_t uc_buf[960] = {0};
                                (void)r3_mem_write(image, uc_va, uc_buf, sizeof(uc_buf));
                            }
                            uint64_t new_sp = ((sp_base - sizeof(frame) - 8ULL) & ~15ULL) - 8ULL;
                            uint64_t restorer = sa.restorer ? sa.restorer : R3_SIG_TRAMPOLINE_RIP;
                            if (r3_mem_write(image, new_sp + 8ULL, &frame, sizeof(frame)) &&
                                r3_mem_write_u64(image, new_sp, restorer)) {
                                cpu->gpr[R3_REG_RSP] = new_sp;
                                cpu->gpr[R3_REG_RDI] = (uint64_t)sig;
                                cpu->gpr[R3_REG_RSI] = si_va;
                                cpu->gpr[R3_REG_RDX] = uc_va;
                                cpu->rip = sa.handler;
                            }
                        }
                        break;
                    }
                }
            }
        }
        if (max_insns > 0 && cpu->instructions_executed >= max_insns) {
            if (err_buf && err_buf_size > 0) {
                snprintf(err_buf, err_buf_size, "Execution aborted: instruction limit reached");
            }
            r3_jit_free(&jit);
            return -1;
        }
        if (!trace_insn && use_jit && r3_jit_try_exec(&jit, image, cpu)) {
            continue;
        }
        if (trace_insn && cpu->instructions_executed >= trace_start) {
            uint8_t b[8] = {0};
            r3_mem_read(image, cpu->rip, b, 6);
            fprintf(stderr, "[tid=%d #%llu] RIP=0x%llx %02x %02x %02x %02x %02x %02x RAX=%llx RCX=%llx RDX=%llx RSI=%llx RDI=%llx RSP=%llx\n",
                    cpu->tid,
                    (unsigned long long)cpu->instructions_executed, (unsigned long long)cpu->rip,
                    b[0], b[1], b[2], b[3], b[4], b[5],
                    (unsigned long long)cpu->gpr[R3_REG_RAX], (unsigned long long)cpu->gpr[R3_REG_RCX],
                    (unsigned long long)cpu->gpr[R3_REG_RDX], (unsigned long long)cpu->gpr[R3_REG_RSI],
                    (unsigned long long)cpu->gpr[R3_REG_RDI], (unsigned long long)cpu->gpr[R3_REG_RSP]);
        }
        if (exec_step(image, cpu, err_buf, err_buf_size) != 0) {
            if (err_buf && err_buf_size > 0 && err_buf[0] == '\0') {
                uint8_t b[8] = {0};
                r3_mem_read(image, cpu->rip, b, sizeof(b));
                snprintf(err_buf, err_buf_size,
                         "Memory/decode fault at RIP=0x%llx (tid=%d insn #%llu) bytes=%02x %02x %02x %02x %02x %02x "
                         "RAX=0x%llx RBX=0x%llx RCX=0x%llx RDX=0x%llx RSI=0x%llx RDI=0x%llx RBP=0x%llx RSP=0x%llx",
                         (unsigned long long)cpu->rip,
                         cpu->tid,
                         (unsigned long long)cpu->instructions_executed,
                         b[0], b[1], b[2], b[3], b[4], b[5],
                         (unsigned long long)cpu->gpr[R3_REG_RAX],
                         (unsigned long long)cpu->gpr[R3_REG_RBX],
                         (unsigned long long)cpu->gpr[R3_REG_RCX],
                         (unsigned long long)cpu->gpr[R3_REG_RDX],
                         (unsigned long long)cpu->gpr[R3_REG_RSI],
                         (unsigned long long)cpu->gpr[R3_REG_RDI],
                         (unsigned long long)cpu->gpr[R3_REG_RBP],
                         (unsigned long long)cpu->gpr[R3_REG_RSP]);
            }
            r3_jit_free(&jit);
            return -1;
        }
        cpu->instructions_executed++;
    }

    if (!cpu->is_thread && (show_jit_stats || cpu->trace)) {
        r3_jit_print_stats(&jit);
    }
    r3_jit_free(&jit);
    return 0;
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            done;
} R3_VforkSync;

typedef struct {
    R3_GuestImage *image;
    R3_X86_64_CPU  cpu;
    R3_VforkSync  *vfork_sync;
} R3_ThreadBoot;

static void *guest_pthread_entry(void *arg) {
    R3_ThreadBoot *boot = (R3_ThreadBoot *)arg;
    R3_GuestImage *image = boot->image;
    char err_buf[512] = {0};

    r3_thread_register(boot->cpu.tid, &boot->cpu);
    int rc = run_cpu_loop(image, &boot->cpu, err_buf, sizeof(err_buf));
    r3_thread_unregister(boot->cpu.tid);
    if (rc != 0 && err_buf[0] != '\0') {
        fprintf(stderr, "[rosetta3:thread:%d] %s\n", boot->cpu.tid, err_buf);
    }

    /* Linux CLONE_CHILD_CLEARTID semantics: write 0 to *ctid and futex_wake(ctid, 1) */
    if (boot->cpu.clear_child_tid != 0 && !atomic_load(&image->process_exited)) {
        r3_mem_write_u32(image, boot->cpu.clear_child_tid, 0);
        r3_futex_wake(image, boot->cpu.clear_child_tid, 1);
    }

    if (boot->vfork_sync) {
        pthread_mutex_lock(&boot->vfork_sync->mu);
        boot->vfork_sync->done = true;
        pthread_cond_signal(&boot->vfork_sync->cv);
        pthread_mutex_unlock(&boot->vfork_sync->mu);
    }

    atomic_fetch_sub(&image->active_threads, 1);
    free(boot);
    return NULL;
}

int r3_spawn_guest_thread(R3_GuestImage *image,
                          const R3_X86_64_CPU *parent_cpu,
                          uint64_t child_sp,
                          uint64_t child_rip,
                          uint64_t new_fs_base,
                          uint64_t new_gs_base,
                          bool set_fs,
                          bool set_gs,
                          const R3_TlsDesc *new_tls_slot,
                          uint64_t clear_tid_addr,
                          int child_tid,
                          bool wait_vfork,
                          int *out_spawned_pid) {
    R3_ThreadBoot *boot = calloc(1, sizeof(R3_ThreadBoot));
    if (!boot) return -1;

    R3_VforkSync vfork_sync;
    R3_VforkState vfork_state;
    memset(&vfork_state, 0, sizeof(vfork_state));
    if (wait_vfork) {
        pthread_mutex_init(&vfork_sync.mu, NULL);
        pthread_cond_init(&vfork_sync.cv, NULL);
        vfork_sync.done = false;
        boot->vfork_sync = &vfork_sync;
    }

    boot->image = image;
    boot->cpu = *parent_cpu;
    boot->cpu.gpr[R3_REG_RAX] = 0; /* clone() returns 0 in child thread */
    boot->cpu.gpr[R3_REG_RSP] = parent_cpu->mode_32 ? (child_sp & 0xFFFFFFFFULL) : child_sp;
    boot->cpu.rip = parent_cpu->mode_32 ? (child_rip & 0xFFFFFFFFULL) : child_rip;
    if (set_fs) boot->cpu.fs_base = new_fs_base;
    if (set_gs) boot->cpu.gs_base = new_gs_base;
    if (new_tls_slot && new_tls_slot->present) {
        uint32_t entry = new_tls_slot->entry_number;
        uint32_t slot = (entry >= 6 && entry < 6 + R3_TLS_SLOTS) ? (entry - 6) : (entry % R3_TLS_SLOTS);
        boot->cpu.tls_slots[slot] = *new_tls_slot;
        boot->cpu.gs_sel = (uint16_t)((entry << 3) | 3U);
    }
    boot->cpu.tid = child_tid;
    boot->cpu.is_thread = true;
    boot->cpu.is_vfork = wait_vfork;
    boot->cpu.vfork_state = wait_vfork ? &vfork_state : NULL;
    boot->cpu.clear_child_tid = clear_tid_addr;
    boot->cpu.instructions_executed = 0;
    boot->cpu.halted = false;

    atomic_fetch_add(&image->active_threads, 1);

    pthread_t pt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&pt, &attr, guest_pthread_entry, boot);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        atomic_fetch_sub(&image->active_threads, 1);
        if (wait_vfork) {
            pthread_cond_destroy(&vfork_sync.cv);
            pthread_mutex_destroy(&vfork_sync.mu);
        }
        free(boot);
        return -1;
    }

    if (wait_vfork) {
        pthread_mutex_lock(&vfork_sync.mu);
        while (!vfork_sync.done) {
            pthread_cond_wait(&vfork_sync.cv, &vfork_sync.mu);
        }
        pthread_mutex_unlock(&vfork_sync.mu);
        pthread_cond_destroy(&vfork_sync.cv);
        pthread_mutex_destroy(&vfork_sync.mu);
        if (out_spawned_pid) *out_spawned_pid = vfork_state.spawned_pid;
    }
    return 0;
}

int r3_x86_64_run(R3_GuestImage *image,
                  bool trace,
                  int *out_exit_code,
                  char *err_buf,
                  size_t err_buf_size) {
    if (!image || (image->header.e_machine != EM_X86_64 && image->header.e_machine != EM_386)) {
        if (err_buf && err_buf_size > 0) {
            snprintf(err_buf, err_buf_size, "Expected an x86_64 or i386 ELF image");
        }
        return -1;
    }

    R3_X86_64_CPU cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.rip = image->interp_entry ? image->interp_entry : image->entry_point;
    cpu.gpr[R3_REG_RSP] = image->initial_sp;
    cpu.rflags = 0x2;
    cpu.fpu_cw = 0x037F;
    cpu.tid = (int)getpid();
    cpu.mode_32 = image->is_32bit;
    cpu.trace = trace;

    r3_thread_register(cpu.tid, &cpu);
    int rc = run_cpu_loop(image, &cpu, err_buf, err_buf_size);
    r3_thread_unregister(cpu.tid);

    /* Drain all detached worker threads before returning so r3_elf_free() is UAF-safe */
    if (rc != 0) {
        atomic_store(&image->process_exited, true);
        r3_futex_wake_all(image);
    } else if (cpu.clear_child_tid != 0 && !atomic_load(&image->process_exited)) {
        r3_mem_write_u32(image, cpu.clear_child_tid, 0);
        r3_futex_wake(image, cpu.clear_child_tid, 1);
    }
    atomic_fetch_sub(&image->active_threads, 1);
    while (atomic_load(&image->active_threads) > 0) {
        if (rc == 0 && atomic_load(&image->process_exited)) break;
        usleep(1000);
    }

    int final_code = atomic_load(&image->process_exited)
        ? atomic_load(&image->process_exit_code)
        : cpu.exit_code;

    if (out_exit_code) {
        *out_exit_code = final_code;
    }
    if (trace && rc == 0) {
        fprintf(stderr, "[rosetta3:exec] Exited with code %d after %llu translated instructions\n",
                final_code, (unsigned long long)cpu.instructions_executed);
    }
    return rc;
}
