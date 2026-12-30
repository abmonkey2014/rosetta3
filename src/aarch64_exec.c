#include "aarch64_exec.h"
#include "syscall_translator.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NZCV_N (1U << 31)
#define NZCV_Z (1U << 30)
#define NZCV_C (1U << 29)
#define NZCV_V (1U << 28)

static inline uint64_t sign_extend(uint64_t val, unsigned bits) {
    uint64_t m = 1ULL << (bits - 1);
    val &= (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    return (val ^ m) - m;
}

static inline uint64_t read_gpr_or_zr(const R3_AArch64_CPU *cpu, unsigned r, bool is64) {
    if (r == 31) return 0;
    uint64_t v = cpu->x[r];
    return is64 ? v : (uint32_t)v;
}

static inline uint64_t read_gpr_or_sp(const R3_AArch64_CPU *cpu, unsigned r, bool is64) {
    uint64_t v = (r == 31) ? cpu->sp : cpu->x[r];
    return is64 ? v : (uint32_t)v;
}

static inline void write_gpr_or_zr(R3_AArch64_CPU *cpu, unsigned r, uint64_t val, bool is64) {
    if (r == 31) return;
    cpu->x[r] = is64 ? val : (uint32_t)val;
}

static inline void write_gpr_or_sp(R3_AArch64_CPU *cpu, unsigned r, uint64_t val, bool is64) {
    if (r == 31) cpu->sp = val;
    else cpu->x[r] = is64 ? val : (uint32_t)val;
}

static inline bool eval_cond_a64(uint32_t nzcv, unsigned cond) {
    bool N = (nzcv & NZCV_N) != 0;
    bool Z = (nzcv & NZCV_Z) != 0;
    bool C = (nzcv & NZCV_C) != 0;
    bool V = (nzcv & NZCV_V) != 0;
    bool res = false;
    switch (cond >> 1) {
        case 0: res = Z; break;             /* EQ / NE */
        case 1: res = C; break;             /* CS / CC */
        case 2: res = N; break;             /* MI / PL */
        case 3: res = V; break;             /* VS / VC */
        case 4: res = C && !Z; break;       /* HI / LS */
        case 5: res = (N == V); break;      /* GE / LT */
        case 6: res = (N == V) && !Z; break;/* GT / LE */
        case 7: res = true; break;          /* AL / NV */
    }
    if ((cond & 1) && (cond >> 1) != 7) res = !res;
    return res;
}

static uint64_t add_with_carry(uint64_t x, uint64_t y, bool carry_in, bool is64, uint32_t *nzcv_out) {
    uint64_t mask = is64 ? ~0ULL : 0xFFFFFFFFULL;
    uint64_t ux = x & mask;
    uint64_t uy = y & mask;
    uint64_t s1 = ux + uy;
    uint64_t s2 = s1 + (carry_in ? 1ULL : 0ULL);
    uint64_t res = s2 & mask;

    unsigned bits = is64 ? 64 : 32;
    bool n = ((res >> (bits - 1)) & 1) != 0;
    bool z = (res == 0);
    bool c = is64 ? ((s1 < ux) || (s2 < s1)) : ((s2 >> 32) != 0);
    bool sx = ((ux >> (bits - 1)) & 1) != 0;
    bool sy = ((uy >> (bits - 1)) & 1) != 0;
    bool sr = n;
    bool v = (sx == sy) && (sr != sx);

    if (nzcv_out) {
        *nzcv_out = (n ? NZCV_N : 0) | (z ? NZCV_Z : 0) | (c ? NZCV_C : 0) | (v ? NZCV_V : 0);
    }
    return res;
}

static uint64_t shift_reg(uint64_t val, unsigned stype, unsigned amt, bool is64) {
    unsigned bits = is64 ? 64 : 32;
    if (!is64) val = (uint32_t)val;
    amt &= (bits - 1);
    if (amt == 0) return val;
    switch (stype) {
        case 0: return is64 ? (val << amt) : (uint32_t)(val << amt); /* LSL */
        case 1: return val >> amt;                                   /* LSR */
        case 2: return is64 ? (uint64_t)((int64_t)val >> amt)
                            : (uint32_t)((int32_t)val >> amt);       /* ASR */
        case 3: return is64 ? ((val >> amt) | (val << (64 - amt)))
                            : (uint32_t)(((uint32_t)val >> amt) | ((uint32_t)val << (32 - amt))); /* ROR */
    }
    return val;
}

static uint64_t extend_reg(uint64_t val, unsigned option, unsigned shift, bool is64) {
    uint64_t ext = 0;
    switch (option & 7) {
        case 0: ext = (uint8_t)val; break;                  /* UXTB */
        case 1: ext = (uint16_t)val; break;                 /* UXTH */
        case 2: ext = (uint32_t)val; break;                 /* UXTW */
        case 3: ext = val; break;                           /* UXTX */
        case 4: ext = (uint64_t)(int64_t)(int8_t)val; break;/* SXTB */
        case 5: ext = (uint64_t)(int64_t)(int16_t)val; break;/* SXTH */
        case 6: ext = (uint64_t)(int64_t)(int32_t)val; break;/* SXTW */
        case 7: ext = val; break;                           /* SXTX */
    }
    ext <<= shift;
    return is64 ? ext : (uint32_t)ext;
}

static bool decode_bit_masks(unsigned N, unsigned imms, unsigned immr, bool is64, uint64_t *out_wmask) {
    int len = 0;
    unsigned combined = (N << 6) | (~imms & 0x3F);
    for (int i = 6; i >= 0; i--) {
        if ((combined >> i) & 1) { len = i; break; }
    }
    if (len < 1) return false;
    unsigned esize = 1U << len;
    unsigned levels = esize - 1U;
    unsigned s = imms & levels;
    unsigned r = immr & levels;
    if (s == levels) return false;
    uint64_t welem = (s + 1 == 64) ? ~0ULL : ((1ULL << (s + 1)) - 1ULL);
    if (r > 0) {
        uint64_t emask = (esize == 64) ? ~0ULL : ((1ULL << esize) - 1ULL);
        welem = ((welem >> r) | (welem << (esize - r))) & emask;
    }
    uint64_t result = 0;
    for (unsigned pos = 0; pos < (is64 ? 64U : 32U); pos += esize) {
        result |= (welem << pos);
    }
    *out_wmask = is64 ? result : (uint32_t)result;
    return true;
}

static bool exec_a64_step(R3_GuestImage *img, R3_AArch64_CPU *cpu, char *err_buf, size_t err_sz) {
    uint64_t cur_pc = cpu->pc;
    uint32_t insn = 0;
    if (!r3_mem_read_u32(img, cur_pc, &insn)) {
        snprintf(err_buf, err_sz, "AArch64 instruction fetch fault at PC=0x%llx", (unsigned long long)cur_pc);
        return false;
    }
    cpu->pc += 4;
    cpu->instructions_executed++;

    /* ---- 1. Data Processing - Immediate ---- */
    if ((insn & 0x1C000000U) == 0x10000000U) {
        unsigned op0 = (insn >> 23) & 7;

        /* ADR / ADRP */
        if ((op0 & 6) == 0) {
            bool is_adrp = (insn >> 31) & 1;
            unsigned rd = insn & 31;
            int64_t imm = (int64_t)sign_extend((((uint64_t)((insn >> 5) & 0x7FFFFU)) << 2) | ((insn >> 29) & 3U), 21);
            uint64_t base = is_adrp ? (cur_pc & ~0xFFFULL) : cur_pc;
            uint64_t res = is_adrp ? (base + (uint64_t)(imm << 12)) : (base + (uint64_t)imm);
            write_gpr_or_zr(cpu, rd, res, true);
            return true;
        }

        /* ADD/SUB (immediate) */
        if (op0 == 2 || op0 == 3) {
            bool is64 = (insn >> 31) & 1;
            bool sub  = (insn >> 30) & 1;
            bool setf = (insn >> 29) & 1;
            unsigned sh = (insn >> 22) & 1;
            uint64_t imm12 = (insn >> 10) & 0xFFFU;
            if (sh) imm12 <<= 12;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            uint64_t lhs = read_gpr_or_sp(cpu, rn, is64);
            uint32_t nzcv = 0;
            uint64_t res = add_with_carry(lhs, sub ? ~imm12 : imm12, sub, is64, &nzcv);
            if (setf) {
                cpu->nzcv = nzcv;
                write_gpr_or_zr(cpu, rd, res, is64);
            } else {
                write_gpr_or_sp(cpu, rd, res, is64);
            }
            return true;
        }

        /* Logical (immediate) */
        if (op0 == 4) {
            bool is64 = (insn >> 31) & 1;
            unsigned opc = (insn >> 29) & 3;
            unsigned N = (insn >> 22) & 1;
            unsigned immr = (insn >> 16) & 0x3F;
            unsigned imms = (insn >> 10) & 0x3F;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            uint64_t imm = 0;
            if (!decode_bit_masks(N, imms, immr, is64, &imm)) goto unsupported;
            uint64_t lhs = read_gpr_or_zr(cpu, rn, is64);
            uint64_t res = 0;
            if (opc == 0 || opc == 3) res = lhs & imm;
            else if (opc == 1) res = lhs | imm;
            else res = lhs ^ imm;
            if (opc == 3) {
                unsigned bits = is64 ? 64 : 32;
                cpu->nzcv = (((res >> (bits - 1)) & 1) ? NZCV_N : 0) | (res == 0 ? NZCV_Z : 0);
                write_gpr_or_zr(cpu, rd, res, is64);
            } else {
                write_gpr_or_sp(cpu, rd, res, is64);
            }
            return true;
        }

        /* Move wide (MOVN / MOVZ / MOVK) */
        if (op0 == 5) {
            bool is64 = (insn >> 31) & 1;
            unsigned opc = (insn >> 29) & 3;
            unsigned hw = (insn >> 21) & 3;
            uint64_t imm16 = (insn >> 5) & 0xFFFFU;
            unsigned rd = insn & 31;
            unsigned shift = hw * 16;
            uint64_t res = 0;
            if (opc == 0) { /* MOVN */
                res = ~(imm16 << shift);
            } else if (opc == 2) { /* MOVZ */
                res = imm16 << shift;
            } else if (opc == 3) { /* MOVK */
                uint64_t cur = read_gpr_or_zr(cpu, rd, is64);
                res = (cur & ~(0xFFFFULL << shift)) | (imm16 << shift);
            } else {
                goto unsupported;
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Bitfield (SBFM / BFM / UBFM) */
        if (op0 == 6) {
            bool is64 = (insn >> 31) & 1;
            unsigned opc = (insn >> 29) & 3;
            unsigned immr = (insn >> 16) & 0x3F;
            unsigned imms = (insn >> 10) & 0x3F;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            unsigned bits = is64 ? 64 : 32;
            uint64_t src = read_gpr_or_zr(cpu, rn, is64);
            uint64_t dst = (opc == 1) ? read_gpr_or_zr(cpu, rd, is64) : 0;
            uint64_t res = 0;

            if (imms >= immr) {
                unsigned width = imms - immr + 1;
                uint64_t mask = (width >= 64) ? ~0ULL : ((1ULL << width) - 1ULL);
                uint64_t field = (src >> immr) & mask;
                if (opc == 0) { /* SBFM */
                    res = sign_extend(field, width);
                } else if (opc == 1) { /* BFM */
                    res = (dst & ~mask) | field;
                } else { /* UBFM */
                    res = field;
                }
            } else {
                unsigned lsb = bits - immr;
                unsigned width = imms + 1;
                uint64_t mask = (width >= 64) ? ~0ULL : ((1ULL << width) - 1ULL);
                uint64_t field = (src & mask) << lsb;
                if (opc == 0) { /* SBFM */
                    uint64_t s = sign_extend(src, width);
                    res = s << lsb;
                } else if (opc == 1) { /* BFM */
                    res = (dst & ~(mask << lsb)) | field;
                } else { /* UBFM */
                    res = field;
                }
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Extract (EXTR) */
        if (op0 == 7) {
            bool is64 = (insn >> 31) & 1;
            unsigned rm = (insn >> 16) & 31;
            unsigned imms = (insn >> 10) & 0x3F;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            uint64_t hi = read_gpr_or_zr(cpu, rn, is64);
            uint64_t lo = read_gpr_or_zr(cpu, rm, is64);
            uint64_t res = 0;
            if (is64) {
                res = (imms == 0) ? lo : ((lo >> imms) | (hi << (64 - imms)));
            } else {
                uint32_t h32 = (uint32_t)hi, l32 = (uint32_t)lo;
                res = (imms == 0) ? l32 : ((l32 >> imms) | (h32 << (32 - imms)));
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }
    }

    /* ---- 2. Branches, Exception Generating & System ---- */
    if ((insn & 0x1C000000U) == 0x14000000U) {
        unsigned op0 = (insn >> 29) & 7;

        /* B / BL */
        if ((op0 & 3) == 0) {
            bool link = (insn >> 31) & 1;
            int64_t imm26 = (int64_t)sign_extend(insn & 0x03FFFFFFU, 26) << 2;
            if (link) cpu->x[30] = cpu->pc;
            cpu->pc = cur_pc + (uint64_t)imm26;
            return true;
        }

        /* CBZ / CBNZ */
        if ((op0 & 3) == 1 && ((insn >> 25) & 1) == 0) {
            bool is64 = (insn >> 31) & 1;
            bool is_nz = (insn >> 24) & 1;
            int64_t imm19 = (int64_t)sign_extend((insn >> 5) & 0x7FFFFU, 19) << 2;
            unsigned rt = insn & 31;
            uint64_t v = read_gpr_or_zr(cpu, rt, is64);
            if ((v != 0) == is_nz) cpu->pc = cur_pc + (uint64_t)imm19;
            return true;
        }

        /* TBZ / TBNZ */
        if ((op0 & 3) == 1 && ((insn >> 25) & 1) == 1) {
            unsigned b5 = (insn >> 31) & 1;
            bool is_nz = (insn >> 24) & 1;
            unsigned b40 = (insn >> 19) & 0x1F;
            unsigned bit = (b5 << 5) | b40;
            int64_t imm14 = (int64_t)sign_extend((insn >> 5) & 0x3FFFU, 14) << 2;
            unsigned rt = insn & 31;
            uint64_t v = read_gpr_or_zr(cpu, rt, true);
            if (((v >> bit) & 1) == (uint64_t)is_nz) cpu->pc = cur_pc + (uint64_t)imm14;
            return true;
        }

        /* B.cond */
        if (op0 == 2 && ((insn >> 24) & 3) == 0) {
            int64_t imm19 = (int64_t)sign_extend((insn >> 5) & 0x7FFFFU, 19) << 2;
            unsigned cond = insn & 0xF;
            if (eval_cond_a64(cpu->nzcv, cond)) cpu->pc = cur_pc + (uint64_t)imm19;
            return true;
        }

        /* SVC / BRK / HLT */
        if (op0 == 6 && ((insn >> 24) & 3) == 0) {
            if ((insn & 0xFFE0001FU) == 0xD4000001U) { /* SVC */
                R3_SyscallContext sc;
                memset(&sc, 0, sizeof(sc));
                sc.number = cpu->x[8];
                for (int i = 0; i < 6; i++) sc.args[i] = cpu->x[i];
                sc.trace = cpu->trace;
                int64_t ret = r3_syscall_aarch64(img, &sc);
                cpu->x[0] = (uint64_t)ret;
                if (sc.exited || sc.exit_group) {
                    cpu->halted = true;
                    cpu->exit_code = sc.exit_code;
                }
                return true;
            }
            if ((insn & 0xFFE00000U) == 0xD4200000U) { /* BRK */
                snprintf(err_buf, err_sz, "AArch64 BRK trap at PC=0x%llx", (unsigned long long)cur_pc);
                return false;
            }
            goto unsupported;
        }

        /* System (MRS / MSR / NOP / barriers / DC ZVA): 0xD5xxxxxx */
        if (op0 == 6 && ((insn >> 24) & 3) == 1 && ((insn >> 22) & 3) == 0) {
            if (insn == 0xD503201FU || (insn & 0xFFFFF01FU) == 0xD503201FU || /* HINT/NOP/YIELD/WFE */
                (insn & 0xFFFFF01FU) == 0xD503301FU) { /* DSB/DMB/ISB/CLREX */
                return true;
            }
            if ((insn & 0xFFFFFFE0U) == 0xD50B7420U) { /* DC ZVA, Xt */
                unsigned rt = insn & 31;
                uint64_t va = read_gpr_or_zr(cpu, rt, true) & ~63ULL;
                uint8_t zeros[64] = {0};
                return r3_mem_write(img, va, zeros, sizeof(zeros));
            }
            /* MRS / MSR */
            bool is_mrs = (insn >> 21) & 1;
            uint32_t sysreg = (insn >> 5) & 0x7FFFU;
            unsigned rt = insn & 31;
            if (sysreg == 0x5E82U) { /* TPIDR_EL0: op0=3,op1=3,CRn=13,CRm=0,op2=2 -> (3<<14)|(3<<11)|(13<<7)|(0<<3)|2 = 0x5E82 */
                if (is_mrs) write_gpr_or_zr(cpu, rt, cpu->tpidr_el0, true);
                else cpu->tpidr_el0 = read_gpr_or_zr(cpu, rt, true);
                return true;
            }
            if (sysreg == 0x5A10U) { /* NZCV */
                if (is_mrs) write_gpr_or_zr(cpu, rt, cpu->nzcv, true);
                else cpu->nzcv = (uint32_t)(read_gpr_or_zr(cpu, rt, true) & 0xF0000000U);
                return true;
            }
            if (sysreg == 0x5807U) { /* DCZID_EL0 */
                if (is_mrs) write_gpr_or_zr(cpu, rt, 4ULL, true); /* 64-byte DC ZVA block */
                return true;
            }
            if (sysreg == 0x5E01U) { /* CNTVCT_EL0 */
                if (is_mrs) write_gpr_or_zr(cpu, rt, cpu->instructions_executed, true);
                return true;
            }
            if (is_mrs) write_gpr_or_zr(cpu, rt, 0, true);
            return true;
        }

        /* Unconditional branch (register): BR / BLR / RET */
        if (op0 == 6 && ((insn >> 25) & 1) == 1) {
            unsigned opc = (insn >> 21) & 0xF;
            unsigned rn = (insn >> 5) & 31;
            uint64_t target = read_gpr_or_zr(cpu, rn, true);
            if (opc == 1) cpu->x[30] = cpu->pc; /* BLR */
            cpu->pc = target;
            return true;
        }
    }

    /* ---- 3. Loads and Stores ---- */
    if ((insn & 0x0A000000U) == 0x08000000U) {
        unsigned op0 = (insn >> 28) & 0xF;
        unsigned op1 = (insn >> 26) & 1;
        unsigned op2 = (insn >> 23) & 3;

        /* Load/Store exclusive (single-stepped in sandbox) */
        if ((op0 & 3) == 0 && op1 == 0 && op2 == 0) {
            unsigned size = (insn >> 30) & 3;
            unsigned L = (insn >> 22) & 1;
            unsigned o0 = (insn >> 15) & 1;
            unsigned rs = (insn >> 16) & 31;
            unsigned rn = (insn >> 5) & 31;
            unsigned rt = insn & 31;
            uint64_t addr = read_gpr_or_sp(cpu, rn, true);
            unsigned bytes = 1U << size;
            if (L) {
                uint64_t val = 0;
                if (!r3_mem_read(img, addr, &val, bytes)) return false;
                write_gpr_or_zr(cpu, rt, val, size == 3);
                cpu->exclusive_addr = addr;
                cpu->exclusive_valid = true;
            } else {
                bool is_stxr = (((insn >> 21) & 1) == 0);
                if (is_stxr && (!cpu->exclusive_valid || cpu->exclusive_addr != addr)) {
                    write_gpr_or_zr(cpu, rs, 1, false); /* 1 = exclusive store failed */
                } else {
                    uint64_t val = read_gpr_or_zr(cpu, rt, size == 3);
                    bool ok = r3_mem_write(img, addr, &val, bytes);
                    if (!ok) return false;
                    if (is_stxr) {
                        write_gpr_or_zr(cpu, rs, 0, false); /* 0 = success */
                    }
                }
                cpu->exclusive_valid = false;
                (void)o0;
            }
            return true;
        }

        /* LDR (literal) */
        if (op1 == 0 && (op2 & 2) == 0 && (op0 & 3) == 1) {
            unsigned opc = (insn >> 30) & 3;
            bool is_simd = (insn >> 26) & 1;
            int64_t imm19 = (int64_t)sign_extend((insn >> 5) & 0x7FFFFU, 19) << 2;
            unsigned rt = insn & 31;
            uint64_t addr = cur_pc + (uint64_t)imm19;
            if (is_simd) {
                unsigned sz = (opc == 0) ? 4 : (opc == 1) ? 8 : 16;
                uint8_t tmp[16] = {0};
                if (!r3_mem_read(img, addr, tmp, sz)) return false;
                memcpy(cpu->v[rt], tmp, 16);
                return true;
            } else {
                uint64_t v = 0;
                unsigned sz = (opc == 0) ? 4 : 8;
                if (!r3_mem_read(img, addr, &v, sz)) return false;
                if (opc == 2) v = sign_extend(v, 32);
                write_gpr_or_zr(cpu, rt, v, opc != 0);
                return true;
            }
        }

        /* LDP / STP (GPR and SIMD) */
        if ((op0 & 3) == 2 && ((insn >> 25) & 1) == 0) {
            unsigned opc = (insn >> 30) & 3;
            bool is_simd = (insn >> 26) & 1;
            unsigned idx_mode = (insn >> 23) & 3; /* 1=post, 2=offset, 3=pre */
            if (idx_mode == 0) goto ldst_pair_done;
            bool L = (insn >> 22) & 1;
            int64_t imm7 = (int64_t)sign_extend((insn >> 15) & 0x7F, 7);
            unsigned rt2 = (insn >> 10) & 31;
            unsigned rn = (insn >> 5) & 31;
            unsigned rt1 = insn & 31;
            unsigned bytes = is_simd ? (4U << opc) : ((opc & 2) ? 8U : 4U);
            int64_t offset = imm7 * (int64_t)bytes;
            uint64_t base = read_gpr_or_sp(cpu, rn, true);
            uint64_t addr = (idx_mode == 1) ? base : (base + (uint64_t)offset);

            if (is_simd) {
                if (L) {
                    uint8_t t1[16] = {0}, t2[16] = {0};
                    if (!r3_mem_read(img, addr, t1, bytes) ||
                        !r3_mem_read(img, addr + bytes, t2, bytes)) return false;
                    memcpy(cpu->v[rt1], t1, 16);
                    memcpy(cpu->v[rt2], t2, 16);
                } else {
                    if (!r3_mem_write(img, addr, cpu->v[rt1], bytes) ||
                        !r3_mem_write(img, addr + bytes, cpu->v[rt2], bytes)) return false;
                }
            } else {
                bool is64 = (opc & 2) != 0;
                bool is_signed = (opc == 1);
                if (L) {
                    uint64_t v1 = 0, v2 = 0;
                    if (!r3_mem_read(img, addr, &v1, bytes) ||
                        !r3_mem_read(img, addr + bytes, &v2, bytes)) return false;
                    if (is_signed) { v1 = sign_extend(v1, 32); v2 = sign_extend(v2, 32); }
                    write_gpr_or_zr(cpu, rt1, v1, is64 || is_signed);
                    write_gpr_or_zr(cpu, rt2, v2, is64 || is_signed);
                } else {
                    uint64_t v1 = read_gpr_or_zr(cpu, rt1, is64);
                    uint64_t v2 = read_gpr_or_zr(cpu, rt2, is64);
                    if (!r3_mem_write(img, addr, &v1, bytes) ||
                        !r3_mem_write(img, addr + bytes, &v2, bytes)) return false;
                }
            }
            if (idx_mode == 1 || idx_mode == 3) {
                write_gpr_or_sp(cpu, rn, base + (uint64_t)offset, true);
            }
            return true;
        }
ldst_pair_done:

        /* Single-register LDR / STR (unsigned imm, pre/post/unscaled, reg-offset) */
        if ((op0 & 3) == 3) {
            unsigned size = (insn >> 30) & 3;
            bool is_simd = (insn >> 26) & 1;
            unsigned opc = (insn >> 22) & 3;
            unsigned rn = (insn >> 5) & 31;
            unsigned rt = insn & 31;
            uint64_t base = read_gpr_or_sp(cpu, rn, true);
            uint64_t addr = 0;
            bool writeback = false;
            uint64_t wb_val = 0;

            unsigned bytes = is_simd ? (1U << size) : (1U << size);
            if (is_simd && size == 0 && (opc & 2)) bytes = 16; /* Q register */

            if ((insn >> 24) & 1) { /* Unsigned immediate */
                uint64_t imm12 = (insn >> 10) & 0xFFFU;
                addr = base + imm12 * bytes;
            } else if (((insn >> 21) & 1) && ((insn >> 10) & 3) == 2) { /* Register offset */
                unsigned rm = (insn >> 16) & 31;
                unsigned option = (insn >> 13) & 7;
                unsigned S = (insn >> 12) & 1;
                unsigned shift = S ? (bytes == 16 ? 4 : size) : 0;
                uint64_t off = extend_reg(read_gpr_or_zr(cpu, rm, true), option, shift, true);
                addr = base + off;
            } else { /* Unscaled / pre / post */
                unsigned idx = (insn >> 10) & 3;
                int64_t imm9 = (int64_t)sign_extend((insn >> 12) & 0x1FFU, 9);
                if (idx == 0) { /* LDUR / STUR */
                    addr = base + (uint64_t)imm9;
                } else if (idx == 1) { /* post-index */
                    addr = base;
                    writeback = true;
                    wb_val = base + (uint64_t)imm9;
                } else if (idx == 3) { /* pre-index */
                    addr = base + (uint64_t)imm9;
                    writeback = true;
                    wb_val = addr;
                } else {
                    goto unsupported;
                }
            }

            if (is_simd) {
                bool is_load = (opc & 1) != 0;
                if (is_load) {
                    uint8_t tmp[16] = {0};
                    if (!r3_mem_read(img, addr, tmp, bytes)) return false;
                    memcpy(cpu->v[rt], tmp, 16);
                } else {
                    if (!r3_mem_write(img, addr, cpu->v[rt], bytes)) return false;
                }
            } else {
                if (size == 3 && opc == 2) return true; /* PRFM prefetch */
                bool is_load = (opc != 0);
                if (is_load) {
                    uint64_t val = 0;
                    if (!r3_mem_read(img, addr, &val, bytes)) return false;
                    bool is64 = (size == 3) || (opc == 2);
                    if (opc >= 2) val = sign_extend(val, bytes * 8);
                    write_gpr_or_zr(cpu, rt, val, is64);
                } else {
                    uint64_t val = read_gpr_or_zr(cpu, rt, size == 3);
                    if (!r3_mem_write(img, addr, &val, bytes)) return false;
                }
            }
            if (writeback) write_gpr_or_sp(cpu, rn, wb_val, true);
            return true;
        }
    }

    /* ---- 4. Data Processing - Register ---- */
    if ((insn & 0x0E000000U) == 0x0A000000U) {
        bool is64 = (insn >> 31) & 1;
        unsigned op0 = (insn >> 30) & 1;
        unsigned op1 = (insn >> 28) & 1;
        unsigned op2 = (insn >> 21) & 0xF;
        unsigned rm = (insn >> 16) & 31;
        unsigned rn = (insn >> 5) & 31;
        unsigned rd = insn & 31;

        /* Logical (shifted register) */
        if (op1 == 0 && (op2 & 8) == 0) {
            unsigned opc = (insn >> 29) & 3;
            unsigned stype = (insn >> 22) & 3;
            bool N = (insn >> 21) & 1;
            unsigned imm6 = (insn >> 10) & 0x3F;
            uint64_t lhs = read_gpr_or_zr(cpu, rn, is64);
            uint64_t rhs = shift_reg(read_gpr_or_zr(cpu, rm, is64), stype, imm6, is64);
            if (N) rhs = is64 ? ~rhs : (uint32_t)~rhs;
            uint64_t res = 0;
            if (opc == 0 || opc == 3) res = lhs & rhs;
            else if (opc == 1) res = lhs | rhs;
            else res = lhs ^ rhs;
            if (opc == 3) {
                unsigned bits = is64 ? 64 : 32;
                cpu->nzcv = (((res >> (bits - 1)) & 1) ? NZCV_N : 0) | (res == 0 ? NZCV_Z : 0);
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Add/subtract (shifted register) */
        if (op1 == 0 && (op2 & 9) == 8) {
            bool sub  = (insn >> 30) & 1;
            bool setf = (insn >> 29) & 1;
            unsigned stype = (insn >> 22) & 3;
            unsigned imm6 = (insn >> 10) & 0x3F;
            uint64_t lhs = read_gpr_or_zr(cpu, rn, is64);
            uint64_t rhs = shift_reg(read_gpr_or_zr(cpu, rm, is64), stype, imm6, is64);
            uint32_t nzcv = 0;
            uint64_t res = add_with_carry(lhs, sub ? ~rhs : rhs, sub, is64, &nzcv);
            if (setf) cpu->nzcv = nzcv;
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Add/subtract (extended register) */
        if (op1 == 0 && (op2 & 9) == 9) {
            bool sub  = (insn >> 30) & 1;
            bool setf = (insn >> 29) & 1;
            unsigned option = (insn >> 13) & 7;
            unsigned imm3 = (insn >> 10) & 7;
            uint64_t lhs = read_gpr_or_sp(cpu, rn, is64);
            uint64_t rhs = extend_reg(read_gpr_or_zr(cpu, rm, true), option, imm3, is64);
            uint32_t nzcv = 0;
            uint64_t res = add_with_carry(lhs, sub ? ~rhs : rhs, sub, is64, &nzcv);
            if (setf) {
                cpu->nzcv = nzcv;
                write_gpr_or_zr(cpu, rd, res, is64);
            } else {
                write_gpr_or_sp(cpu, rd, res, is64);
            }
            return true;
        }

        /* Add/subtract with carry (ADC/SBC) */
        if (op1 == 1 && op2 == 0 && ((insn >> 10) & 0x3F) == 0) {
            bool sub  = (insn >> 30) & 1;
            bool setf = (insn >> 29) & 1;
            uint64_t lhs = read_gpr_or_zr(cpu, rn, is64);
            uint64_t rhs = read_gpr_or_zr(cpu, rm, is64);
            bool cin = (cpu->nzcv & NZCV_C) != 0;
            uint32_t nzcv = 0;
            uint64_t res = add_with_carry(lhs, sub ? ~rhs : rhs, cin, is64, &nzcv);
            if (setf) cpu->nzcv = nzcv;
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Conditional select (CSEL / CSINC / CSINV / CSNEG) */
        if (op1 == 1 && op2 == 4) {
            bool inv = (insn >> 30) & 1;
            bool inc_or_neg = (insn >> 10) & 1;
            unsigned cond = (insn >> 12) & 0xF;
            uint64_t res = 0;
            if (eval_cond_a64(cpu->nzcv, cond)) {
                res = read_gpr_or_zr(cpu, rn, is64);
            } else {
                res = read_gpr_or_zr(cpu, rm, is64);
                if (inv) res = ~res;
                if (inc_or_neg) res += 1;
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Conditional compare (CCMP / CCMN) */
        if (op1 == 1 && op2 == 2 && ((insn >> 10) & 1) == 0) {
            bool is_imm = (insn >> 11) & 1;
            bool sub = (insn >> 30) & 1;
            unsigned cond = (insn >> 12) & 0xF;
            uint32_t nzcv_imm = (insn & 0xF) << 28;
            if (eval_cond_a64(cpu->nzcv, cond)) {
                uint64_t lhs = read_gpr_or_zr(cpu, rn, is64);
                uint64_t rhs = is_imm ? rm : read_gpr_or_zr(cpu, rm, is64);
                add_with_carry(lhs, sub ? ~rhs : rhs, sub, is64, &cpu->nzcv);
            } else {
                cpu->nzcv = nzcv_imm;
            }
            return true;
        }

        /* Data-processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/RORV */
        if (op1 == 1 && op2 == 6 && op0 == 0) {
            unsigned opcode = (insn >> 10) & 0x3F;
            uint64_t a = read_gpr_or_zr(cpu, rn, is64);
            uint64_t b = read_gpr_or_zr(cpu, rm, is64);
            uint64_t res = 0;
            if (opcode == 2) { /* UDIV */
                res = (b == 0) ? 0 : (is64 ? (a / b) : ((uint32_t)a / (uint32_t)b));
            } else if (opcode == 3) { /* SDIV */
                if (b == 0) res = 0;
                else if (is64) res = ((int64_t)a == INT64_MIN && (int64_t)b == -1) ? (uint64_t)INT64_MIN : (uint64_t)((int64_t)a / (int64_t)b);
                else res = ((int32_t)a == INT32_MIN && (int32_t)b == -1) ? (uint32_t)INT32_MIN : (uint32_t)((int32_t)a / (int32_t)b);
            } else if (opcode >= 8 && opcode <= 11) { /* LSLV/LSRV/ASRV/RORV */
                res = shift_reg(a, opcode - 8, (unsigned)b, is64);
            } else {
                goto unsupported;
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Data-processing (1 source): RBIT / REV16 / REV32 / REV / CLZ / CLS */
        if (op1 == 1 && op2 == 6 && op0 == 1) {
            unsigned opcode = (insn >> 10) & 0x3F;
            uint64_t v = read_gpr_or_zr(cpu, rn, is64);
            uint64_t res = 0;
            if (opcode == 0) { /* RBIT */
                unsigned bits = is64 ? 64 : 32;
                for (unsigned i = 0; i < bits; i++) {
                    if ((v >> i) & 1) res |= 1ULL << (bits - 1 - i);
                }
            } else if (opcode == 2) { /* REV32 (64-bit) or REV (32-bit) */
                res = is64 ? (((uint64_t)__builtin_bswap32((uint32_t)(v >> 32)) << 32) | __builtin_bswap32((uint32_t)v))
                           : __builtin_bswap32((uint32_t)v);
            } else if (opcode == 3 && is64) { /* REV (64-bit) */
                res = __builtin_bswap64(v);
            } else if (opcode == 4) { /* CLZ */
                if (v == 0) res = is64 ? 64 : 32;
                else res = is64 ? (uint64_t)__builtin_clzll(v) : (uint64_t)__builtin_clz((uint32_t)v);
            } else {
                goto unsupported;
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }

        /* Data-processing (3 source): MADD / MSUB / SMADDL / UMADDL / SMULH / UMULH */
        if (op1 == 1 && (op2 & 8) == 8) {
            unsigned op31 = (insn >> 21) & 7;
            bool o0 = (insn >> 15) & 1;
            unsigned ra = (insn >> 10) & 31;
            uint64_t a = read_gpr_or_zr(cpu, rn, is64 && (op31 == 0 || op31 == 2 || op31 == 6));
            uint64_t b = read_gpr_or_zr(cpu, rm, is64 && (op31 == 0 || op31 == 2 || op31 == 6));
            uint64_t acc = read_gpr_or_zr(cpu, ra, is64);
            uint64_t res = 0;
            if (op31 == 0) {
                res = o0 ? (acc - a * b) : (acc + a * b);
            } else if (op31 == 1 && is64) { /* SMADDL / SMSUBL */
                int64_t prod = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
                res = o0 ? (acc - (uint64_t)prod) : (acc + (uint64_t)prod);
            } else if (op31 == 5 && is64) { /* UMADDL / UMSUBL */
                uint64_t prod = (uint64_t)(uint32_t)a * (uint64_t)(uint32_t)b;
                res = o0 ? (acc - prod) : (acc + prod);
            } else if (op31 == 2 && is64) { /* SMULH */
                bool neg = (((int64_t)a < 0) != ((int64_t)b < 0));
                uint64_t ua = ((int64_t)a < 0) ? (uint64_t)(-((int64_t)a + 1)) + 1ULL : a;
                uint64_t ub = ((int64_t)b < 0) ? (uint64_t)(-((int64_t)b + 1)) + 1ULL : b;
                uint64_t a0 = (uint32_t)ua, a1 = ua >> 32, b0 = (uint32_t)ub, b1 = ub >> 32;
                uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
                uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
                uint64_t lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
                uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
                if (neg) { lo = ~lo + 1ULL; hi = ~hi + (lo == 0 ? 1ULL : 0ULL); }
                res = hi;
            } else if (op31 == 6 && is64) { /* UMULH */
                uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
                uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
                uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
                res = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
            } else {
                goto unsupported;
            }
            write_gpr_or_zr(cpu, rd, res, is64);
            return true;
        }
    }

    /* ---- 5. Minimal SIMD / FP moves (FMOV / MOVI / ORR / EOR / AND) ---- */
    if ((insn & 0x0E000000U) == 0x0E000000U) {
        /* FMOV Xd, Dn / FMOV Dd, Xn / UMOV */
        if ((insn & 0x7FFFFC00U) == 0x1E660000U) { /* FMOV Xd/Wd, Dn/Sn */
            bool is64 = (insn >> 31) & 1;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            uint64_t v = 0;
            memcpy(&v, cpu->v[rn], is64 ? 8 : 4);
            write_gpr_or_zr(cpu, rd, v, is64);
            return true;
        }
        if ((insn & 0x7FFFFC00U) == 0x1E670000U) { /* FMOV Dd/Sd, Xn/Wn */
            bool is64 = (insn >> 31) & 1;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            uint64_t v = read_gpr_or_zr(cpu, rn, is64);
            memset(cpu->v[rd], 0, 16);
            memcpy(cpu->v[rd], &v, is64 ? 8 : 4);
            return true;
        }
        /* MOVI (modified immediate, e.g. MOVI Vd.16B, #imm8 / MOVI Vd.2D, #imm) */
        if ((insn & 0x9F800400U) == 0x0F000400U) {
            bool q = (insn >> 30) & 1;
            unsigned op = (insn >> 29) & 1;
            unsigned cmode = (insn >> 12) & 0xF;
            uint8_t imm8 = (uint8_t)((((insn >> 16) & 7) << 5) | ((insn >> 5) & 0x1F));
            unsigned rd = insn & 31;
            unsigned total = q ? 16 : 8;
            memset(cpu->v[rd], 0, 16);
            if (cmode == 0xE && op == 0) {
                memset(cpu->v[rd], imm8, total);
            } else if (cmode == 0xE && op == 1) {
                uint64_t val = 0;
                for (int b = 0; b < 8; b++) {
                    if ((imm8 >> b) & 1) val |= (0xFFULL << (b * 8));
                }
                for (unsigned off = 0; off < total; off += 8) memcpy(cpu->v[rd] + off, &val, 8);
            } else {
                uint32_t val = imm8;
                if (cmode == 2) val <<= 8;
                else if (cmode == 4) val <<= 16;
                else if (cmode == 6) val <<= 24;
                for (unsigned off = 0; off < total; off += 4) memcpy(cpu->v[rd] + off, &val, 4);
            }
            return true;
        }
        /* DUP Vd.T, Rn (0x0E000C00 / 0x4E000C00) */
        if ((insn & 0xBFE0FC00U) == 0x0E000C00U) {
            bool q = (insn >> 30) & 1;
            unsigned imm5 = (insn >> 16) & 0x1F;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            uint64_t v = read_gpr_or_zr(cpu, rn, true);
            unsigned elem_bytes = (imm5 & 1) ? 1 : (imm5 & 2) ? 2 : (imm5 & 4) ? 4 : 8;
            unsigned total = q ? 16 : 8;
            memset(cpu->v[rd], 0, 16);
            for (unsigned off = 0; off < total; off += elem_bytes) {
                memcpy(cpu->v[rd] + off, &v, elem_bytes);
            }
            return true;
        }
        /* UMOV Wd/Xd, Vn.T[idx] (0x0E003C00 / 0x4E003C00) */
        if ((insn & 0xBFE0FC00U) == 0x0E003C00U) {
            bool q = (insn >> 30) & 1;
            unsigned imm5 = (insn >> 16) & 0x1F;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            unsigned elem_bytes = (imm5 & 1) ? 1 : (imm5 & 2) ? 2 : (imm5 & 4) ? 4 : 8;
            unsigned idx = imm5 >> (elem_bytes == 1 ? 1 : elem_bytes == 2 ? 2 : elem_bytes == 4 ? 3 : 4);
            uint64_t val = 0;
            if (idx * elem_bytes < 16) memcpy(&val, cpu->v[rn] + idx * elem_bytes, elem_bytes);
            write_gpr_or_zr(cpu, rd, val, q && elem_bytes == 8);
            return true;
        }
        /* Vector ORR / AND / EOR / BIC (register) */
        if ((insn & 0x9F20FC00U) == 0x0E201C00U) {
            bool q = (insn >> 30) & 1;
            unsigned u = (insn >> 29) & 1;
            unsigned size = (insn >> 22) & 3;
            unsigned rm = (insn >> 16) & 31;
            unsigned rn = (insn >> 5) & 31;
            unsigned rd = insn & 31;
            unsigned bytes = q ? 16 : 8;
            uint8_t out[16] = {0};
            for (unsigned i = 0; i < bytes; i++) {
                uint8_t a = cpu->v[rn][i], b = cpu->v[rm][i];
                if (u == 0 && size == 0) out[i] = a & b;
                else if (u == 0 && size == 1) out[i] = a & (uint8_t)~b;
                else if (u == 0 && size == 2) out[i] = a | b;
                else if (u == 0 && size == 3) out[i] = a | (uint8_t)~b;
                else if (u == 1 && size == 0) out[i] = a ^ b;
                else out[i] = a;
            }
            memcpy(cpu->v[rd], out, 16);
            return true;
        }
    }

unsupported:
    snprintf(err_buf, err_sz, "Unsupported AArch64 opcode 0x%08x at PC=0x%llx",
             insn, (unsigned long long)cur_pc);
    return false;
}

int r3_aarch64_run(R3_GuestImage *image,
                   bool trace,
                   int *out_exit_code,
                   char *err_buf,
                   size_t err_buf_size) {
    if (!image) return -EINVAL;

    R3_AArch64_CPU cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.pc = (image->has_interp && image->interp_entry != 0) ? image->interp_entry : image->entry_point;
    cpu.sp = image->initial_sp;
    cpu.trace = trace;

    const char *max_env = getenv("R3_MAX_INSNS");
    uint64_t max_insns = (max_env && max_env[0]) ? strtoull(max_env, NULL, 10) : 0;

    while (!cpu.halted && !atomic_load(&image->process_exited)) {
        if (max_insns > 0 && cpu.instructions_executed >= max_insns) {
            snprintf(err_buf, err_buf_size, "Execution aborted: instruction limit reached");
            return -1;
        }
        if (!exec_a64_step(image, &cpu, err_buf, err_buf_size)) {
            if (err_buf[0] == '\0') {
                snprintf(err_buf, err_buf_size,
                         "AArch64 memory fault at PC=0x%llx (insn #%llu, SP=0x%llx, X8=0x%llx, X2=0x%llx)",
                         (unsigned long long)cpu.pc - 4,
                         (unsigned long long)cpu.instructions_executed,
                         (unsigned long long)cpu.sp,
                         (unsigned long long)cpu.x[8],
                         (unsigned long long)cpu.x[2]);
            }
            return -1;
        }
    }

    if (out_exit_code) *out_exit_code = cpu.exit_code;
    if (trace) {
        fprintf(stderr, "[rosetta3:exec:aarch64] Exited with code %d after %llu instructions\n",
                cpu.exit_code, (unsigned long long)cpu.instructions_executed);
    }
    return 0;
}
