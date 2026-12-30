#include "jit_arm64.h"

#if !defined(__x86_64__) && !defined(_M_X64)

#ifndef _WIN32
#include <libkern/OSCacheControl.h>
#include <sys/mman.h>
#endif
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && defined(__APPLE__)
#define R3_HAS_ARM64_JIT 1
#else
#define R3_HAS_ARM64_JIT 0
#endif

#define R3_JIT_TABLE_SIZE 4096 /* power of 2 */

static inline uint32_t jit_hash(uint64_t rip) {
    rip ^= rip >> 33;
    rip *= 0xff51afd7ed558ccdULL;
    rip ^= rip >> 33;
    return (uint32_t)(rip & (R3_JIT_TABLE_SIZE - 1));
}

#if R3_HAS_ARM64_JIT
static inline size_t emit_u32(R3_JitContext *jit, uint32_t insn) {
    size_t off = jit->code_used;
    if (jit->code_used + 4 <= jit->code_cap) {
        memcpy(jit->code_buf + jit->code_used, &insn, 4);
        jit->code_used += 4;
        jit->native_insns_emitted++;
    }
    return off;
}

static inline void patch_u32(R3_JitContext *jit, size_t off, uint32_t insn) {
    if (off + 4 <= jit->code_cap) {
        memcpy(jit->code_buf + off, &insn, 4);
    }
}

/* ---- Minimal AArch64 (ARM64) instruction encoders ---- */
static inline uint32_t a64_stp_pre(unsigned t1, unsigned t2, int imm) {
    return 0xA9800000U | (((uint32_t)(imm / 8) & 0x7FU) << 15) | (t2 << 10) | (31U << 5) | t1;
}
static inline uint32_t a64_ldp_post(unsigned t1, unsigned t2, int imm) {
    return 0xA8C00000U | (((uint32_t)(imm / 8) & 0x7FU) << 15) | (t2 << 10) | (31U << 5) | t1;
}
static inline uint32_t a64_str_sp(unsigned t, unsigned uimm) {
    return 0xF9000000U | (((uimm / 8) & 0xFFFU) << 10) | (31U << 5) | t;
}
static inline uint32_t a64_ldr_sp(unsigned t, unsigned uimm) {
    return 0xF9400000U | (((uimm / 8) & 0xFFFU) << 10) | (31U << 5) | t;
}
static inline uint32_t a64_ldr64(unsigned t, unsigned n, unsigned uimm) {
    return 0xF9400000U | (((uimm / 8) & 0xFFFU) << 10) | (n << 5) | t;
}
static inline uint32_t a64_str64(unsigned t, unsigned n, unsigned uimm) {
    return 0xF9000000U | (((uimm / 8) & 0xFFFU) << 10) | (n << 5) | t;
}
static inline uint32_t a64_ldr32(unsigned t, unsigned n, unsigned uimm) {
    return 0xB9400000U | (((uimm / 4) & 0xFFFU) << 10) | (n << 5) | t;
}
static inline uint32_t a64_mov_reg(unsigned d, unsigned m) {
    return 0xAA0003E0U | (m << 16) | d;
}
static inline uint32_t a64_mov_reg32(unsigned d, unsigned m) {
    return 0x2A0003E0U | (m << 16) | d;
}
static inline uint32_t a64_movz64(unsigned d, uint16_t imm, unsigned shift) {
    return 0xD2800000U | ((shift / 16) << 21) | ((uint32_t)imm << 5) | d;
}
static inline uint32_t a64_movk64(unsigned d, uint16_t imm, unsigned shift) {
    return 0xF2800000U | ((shift / 16) << 21) | ((uint32_t)imm << 5) | d;
}
static inline uint32_t a64_add64(unsigned d, unsigned n, unsigned m) {
    return 0x8B000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_adds64(unsigned d, unsigned n, unsigned m) {
    return 0xAB000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_adds32(unsigned d, unsigned n, unsigned m) {
    return 0x2B000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_subs64(unsigned d, unsigned n, unsigned m) {
    return 0xEB000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_subs32(unsigned d, unsigned n, unsigned m) {
    return 0x6B000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_ands64(unsigned d, unsigned n, unsigned m) {
    return 0xEA000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_ands32(unsigned d, unsigned n, unsigned m) {
    return 0x6A000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_orr64(unsigned d, unsigned n, unsigned m) {
    return 0xAA000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_orr32(unsigned d, unsigned n, unsigned m) {
    return 0x2A000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_eor64(unsigned d, unsigned n, unsigned m) {
    return 0xCA000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_eor32(unsigned d, unsigned n, unsigned m) {
    return 0x4A000000U | (m << 16) | (n << 5) | d;
}
static inline uint32_t a64_eor32_lsr(unsigned d, unsigned n, unsigned m, unsigned shift) {
    return 0x4A400000U | (m << 16) | ((shift & 31U) << 10) | (n << 5) | d;
}
static inline uint32_t a64_lsl64_imm(unsigned d, unsigned n, unsigned shift) {
    /* UBFM Xd, Xn, #(-shift mod 64), #(63 - shift) */
    if (shift == 0) return a64_mov_reg(d, n);
    unsigned immr = (64U - shift) & 63U;
    unsigned imms = 63U - shift;
    return 0xD3400000U | (1U << 22) | (immr << 16) | (imms << 10) | (n << 5) | d;
}
static inline uint32_t a64_ubfx64(unsigned d, unsigned n, unsigned lsb, unsigned width) {
    return 0xD3400000U | (1U << 22) | ((lsb & 63U) << 16) | (((lsb + width - 1U) & 63U) << 10) | (n << 5) | d;
}
static inline uint32_t a64_uxtb(unsigned d, unsigned n) {
    return 0x53001C00U | (n << 5) | d;
}
static inline uint32_t a64_uxth(unsigned d, unsigned n) {
    return 0x53003C00U | (n << 5) | d;
}
static inline uint32_t a64_sxtw(unsigned d, unsigned n) {
    return 0x93407C00U | (n << 5) | d;
}
static inline uint32_t a64_mrs_nzcv(unsigned d) {
    return 0xD53B4200U | d;
}
static inline uint32_t a64_tbz(unsigned t, unsigned bit, int32_t insn_off) {
    return 0x36000000U | ((bit >> 5) << 31) | ((bit & 0x1FU) << 19) |
           (((uint32_t)insn_off & 0x3FFFU) << 5) | t;
}
static inline uint32_t a64_tbnz(unsigned t, unsigned bit, int32_t insn_off) {
    return 0x37000000U | ((bit >> 5) << 31) | ((bit & 0x1FU) << 19) |
           (((uint32_t)insn_off & 0x3FFFU) << 5) | t;
}
static inline uint32_t a64_cbz64(unsigned t, int32_t insn_off) {
    return 0xB4000000U | (((uint32_t)insn_off & 0x7FFFFU) << 5) | t;
}
static inline uint32_t a64_cbnz64(unsigned t, int32_t insn_off) {
    return 0xB5000000U | (((uint32_t)insn_off & 0x7FFFFU) << 5) | t;
}
static inline uint32_t a64_ret(void) {
    return 0xD65F03C0U;
}

static void emit_mov_imm64(R3_JitContext *jit, unsigned d, uint64_t val) {
    emit_u32(jit, a64_movz64(d, (uint16_t)(val & 0xFFFFU), 0));
    if ((val >> 16) & 0xFFFFU) emit_u32(jit, a64_movk64(d, (uint16_t)((val >> 16) & 0xFFFFU), 16));
    if ((val >> 32) & 0xFFFFU) emit_u32(jit, a64_movk64(d, (uint16_t)((val >> 32) & 0xFFFFU), 32));
    if ((val >> 48) & 0xFFFFU) emit_u32(jit, a64_movk64(d, (uint16_t)((val >> 48) & 0xFFFFU), 48));
}

static inline unsigned gpr_off(unsigned idx) {
    return (unsigned)(offsetof(R3_X86_64_CPU, gpr) + idx * sizeof(uint64_t));
}
static inline unsigned rflags_off(void) {
    return (unsigned)offsetof(R3_X86_64_CPU, rflags);
}

/* Emit ARM64 code to compute x86 RFLAGS from:
 *   X9  = result (or W9 if !is64)
 *   X13 = lhs
 *   X14 = rhs
 *   NZCV already set by ADDS/SUBS/ANDS (if is_logic, CF=0, OF=0).
 *   Clobbers X10, X11, X12, X15. */
static void emit_update_rflags(R3_JitContext *jit, bool is_sub, bool is_logic) {
    /* X10 = NZCV (bits 31:28 = N,Z,C,V) */
    emit_u32(jit, a64_mrs_nzcv(10));
    /* Preserve DF (bit 10) from cpu->rflags, clear CF/PF/AF/ZF/SF/OF */
    emit_u32(jit, a64_ldr64(11, 19, rflags_off()));
    emit_mov_imm64(jit, 12, R3_DF | (1ULL << 1));
    emit_u32(jit, a64_ands64(11, 11, 12));

    /* SF (bit 7) <- N (bit 31 of NZCV) */
    emit_u32(jit, a64_ubfx64(12, 10, 31, 1));
    emit_u32(jit, a64_lsl64_imm(12, 12, 7));
    emit_u32(jit, a64_orr64(11, 11, 12));

    /* ZF (bit 6) <- Z (bit 30 of NZCV) */
    emit_u32(jit, a64_ubfx64(12, 10, 30, 1));
    emit_u32(jit, a64_lsl64_imm(12, 12, 6));
    emit_u32(jit, a64_orr64(11, 11, 12));

    if (!is_logic) {
        /* CF (bit 0) <- C (bit 29 of NZCV); inverted for SUB/CMP */
        emit_u32(jit, a64_ubfx64(12, 10, 29, 1));
        if (is_sub) {
            emit_mov_imm64(jit, 15, 1);
            emit_u32(jit, a64_eor64(12, 12, 15));
        }
        emit_u32(jit, a64_orr64(11, 11, 12));

        /* OF (bit 11) <- V (bit 28 of NZCV) */
        emit_u32(jit, a64_ubfx64(12, 10, 28, 1));
        emit_u32(jit, a64_lsl64_imm(12, 12, 11));
        emit_u32(jit, a64_orr64(11, 11, 12));

        /* AF (bit 4) <- (lhs ^ rhs ^ res) & 0x10 */
        emit_u32(jit, a64_eor64(12, 13, 14));
        emit_u32(jit, a64_eor64(12, 12, 9));
        emit_mov_imm64(jit, 15, R3_AF);
        emit_u32(jit, a64_ands64(12, 12, 15));
        emit_u32(jit, a64_orr64(11, 11, 12));
    }

    /* PF (bit 2): even parity of low byte of X9 */
    emit_u32(jit, a64_uxtb(12, 9));
    emit_u32(jit, a64_eor32_lsr(12, 12, 12, 4));
    emit_u32(jit, a64_eor32_lsr(12, 12, 12, 2));
    emit_u32(jit, a64_eor32_lsr(12, 12, 12, 1));
    emit_mov_imm64(jit, 15, 1);
    emit_u32(jit, a64_eor64(12, 12, 15));
    emit_u32(jit, a64_ands64(12, 12, 15));
    emit_u32(jit, a64_lsl64_imm(12, 12, 2));
    emit_u32(jit, a64_orr64(11, 11, 12));

    emit_u32(jit, a64_str64(11, 19, rflags_off()));
}

/* Emit ARM64 code for Jcc condition evaluation -> writes chosen RIP into X9 */
static void emit_jcc_next_rip(R3_JitContext *jit, uint8_t cc,
                              uint64_t taken_ip, uint64_t fallthrough_ip) {
    /* Load cpu->rflags into X10; default X9 = fallthrough_ip */
    emit_u32(jit, a64_ldr64(10, 19, rflags_off()));
    emit_mov_imm64(jit, 9, fallthrough_ip);

    size_t skip_br1 = 0, skip_br2 = 0, taken_br = 0;
    bool has_skip1 = false, has_skip2 = false, has_taken = false;

    switch (cc) {
        case 0: /* JO: OF==1 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 1: /* JNO: OF==0 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 2: /* JB: CF==1 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 3: /* JAE: CF==0 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 4: /* JE: ZF==1 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 5: /* JNE: ZF==0 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 6: /* JBE: CF==1 || ZF==1 */
            taken_br = emit_u32(jit, 0); has_taken = true;
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 7: /* JA: CF==0 && ZF==0 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            skip_br2 = emit_u32(jit, 0); has_skip2 = true;
            break;
        case 8: /* JS: SF==1 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 9: /* JNS: SF==0 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 10: /* JP: PF==1 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 11: /* JNP: PF==0 */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 12: /* JL: SF != OF */
            emit_u32(jit, a64_ubfx64(11, 10, 7, 1));
            emit_u32(jit, a64_ubfx64(12, 10, 11, 1));
            emit_u32(jit, a64_eor64(11, 11, 12));
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 13: /* JGE: SF == OF */
            emit_u32(jit, a64_ubfx64(11, 10, 7, 1));
            emit_u32(jit, a64_ubfx64(12, 10, 11, 1));
            emit_u32(jit, a64_eor64(11, 11, 12));
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 14: /* JLE: ZF==1 || SF!=OF */
            taken_br = emit_u32(jit, 0); has_taken = true;
            emit_u32(jit, a64_ubfx64(11, 10, 7, 1));
            emit_u32(jit, a64_ubfx64(12, 10, 11, 1));
            emit_u32(jit, a64_eor64(11, 11, 12));
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            break;
        case 15: /* JG: ZF==0 && SF==OF */
            skip_br1 = emit_u32(jit, 0); has_skip1 = true;
            emit_u32(jit, a64_ubfx64(11, 10, 7, 1));
            emit_u32(jit, a64_ubfx64(12, 10, 11, 1));
            emit_u32(jit, a64_eor64(11, 11, 12));
            skip_br2 = emit_u32(jit, 0); has_skip2 = true;
            break;
    }

    size_t taken_target = jit->code_used;
    emit_mov_imm64(jit, 9, taken_ip);
    size_t skip_target = jit->code_used;

    if (has_taken) {
        int32_t d = (int32_t)((taken_target - taken_br) / 4);
        patch_u32(jit, taken_br, a64_tbnz(10, (cc == 6) ? 0 : 6, d));
    }
    if (has_skip1) {
        int32_t d = (int32_t)((skip_target - skip_br1) / 4);
        uint32_t insn = 0;
        switch (cc) {
            case 0:  insn = a64_tbz(10, 11, d); break;
            case 1:  insn = a64_tbnz(10, 11, d); break;
            case 2:  insn = a64_tbz(10, 0, d); break;
            case 3:  insn = a64_tbnz(10, 0, d); break;
            case 4:  insn = a64_tbz(10, 6, d); break;
            case 5:  insn = a64_tbnz(10, 6, d); break;
            case 6:  insn = a64_tbz(10, 6, d); break;
            case 7:  insn = a64_tbnz(10, 0, d); break;
            case 8:  insn = a64_tbz(10, 7, d); break;
            case 9:  insn = a64_tbnz(10, 7, d); break;
            case 10: insn = a64_tbz(10, 2, d); break;
            case 11: insn = a64_tbnz(10, 2, d); break;
            case 12: insn = a64_cbz64(11, d); break;
            case 13: insn = a64_cbnz64(11, d); break;
            case 14: insn = a64_cbz64(11, d); break;
            case 15: insn = a64_tbnz(10, 6, d); break;
        }
        patch_u32(jit, skip_br1, insn);
    }
    if (has_skip2) {
        int32_t d = (int32_t)((skip_target - skip_br2) / 4);
        uint32_t insn = (cc == 7) ? a64_tbnz(10, 6, d) : a64_cbnz64(11, d);
        patch_u32(jit, skip_br2, insn);
    }
}

/* Emit LEA calculation into X9 for memory ModR/M. Returns false if unsupported. */
static bool emit_lea_addr(R3_JitContext *jit, R3_GuestImage *image,
                          uint64_t *ip_io, bool mode_32,
                          bool rex_x, bool rex_b,
                          uint8_t modrm, bool is64_dst) {
    uint8_t mod = (modrm >> 6) & 3;
    uint8_t rm = modrm & 7;
    if (mod == 3) return false;

    uint64_t ip = *ip_io;
    bool has_base = true;
    unsigned base_reg = rm | (rex_b ? 8 : 0);
    bool has_index = false;
    unsigned index_reg = 0;
    unsigned scale_shift = 0;
    int64_t disp = 0;
    bool is_rip_rel = false;

    if (rm == 4) {
        uint8_t sib = 0;
        if (!r3_mem_read_u8(image, ip++, &sib)) return false;
        scale_shift = (sib >> 6) & 3;
        unsigned idx_raw = ((sib >> 3) & 7) | (rex_x ? 8 : 0);
        unsigned base_raw = (sib & 7) | (rex_b ? 8 : 0);
        if ((sib & 7) == 5 && mod == 0) {
            has_base = false;
            int32_t d32 = 0;
            if (!r3_mem_read_u32(image, ip, (uint32_t *)&d32)) return false;
            ip += 4;
            disp = d32;
        } else {
            base_reg = base_raw;
        }
        if (idx_raw != 4) {
            has_index = true;
            index_reg = idx_raw;
        }
    } else if (mod == 0 && rm == 5) {
        int32_t d32 = 0;
        if (!r3_mem_read_u32(image, ip, (uint32_t *)&d32)) return false;
        ip += 4;
        has_base = false;
        if (mode_32) {
            disp = (uint32_t)d32;
        } else {
            is_rip_rel = true;
            disp = (int64_t)ip + d32;
        }
    }

    if (mod == 1) {
        int8_t d8 = 0;
        if (!r3_mem_read_u8(image, ip++, (uint8_t *)&d8)) return false;
        disp = d8;
    } else if (mod == 2) {
        int32_t d32 = 0;
        if (!r3_mem_read_u32(image, ip, (uint32_t *)&d32)) return false;
        ip += 4;
        disp = d32;
    }

    *ip_io = ip;

    /* Compute EA into X9 */
    if (is_rip_rel) {
        emit_mov_imm64(jit, 9, (uint64_t)disp);
        return true;
    }

    if (has_base) {
        emit_u32(jit, a64_ldr64(9, 19, gpr_off(base_reg)));
    } else {
        emit_mov_imm64(jit, 9, 0);
    }

    if (has_index) {
        emit_u32(jit, a64_ldr64(10, 19, gpr_off(index_reg)));
        if (scale_shift > 0) {
            emit_u32(jit, a64_lsl64_imm(10, 10, scale_shift));
        }
        emit_u32(jit, a64_add64(9, 9, 10));
    }

    if (disp != 0) {
        emit_mov_imm64(jit, 10, (uint64_t)disp);
        emit_u32(jit, a64_add64(9, 9, 10));
    }

    if (!is64_dst || mode_32) {
        /* Zero-extend 32-bit address result */
        emit_u32(jit, a64_mov_reg32(9, 9));
    }
    return true;
}

/* Emit ALU reg, val (X13 = lhs, X14 = rhs). Result goes to X9 and updates RFLAGS. */
static bool emit_alu_op(R3_JitContext *jit, unsigned alu_op, bool is64, bool write_dst, unsigned dst_reg) {
    switch (alu_op) {
        case 0: /* ADD */
            emit_u32(jit, is64 ? a64_adds64(9, 13, 14) : a64_adds32(9, 13, 14));
            emit_update_rflags(jit, false, false);
            break;
        case 1: /* OR */
            emit_u32(jit, is64 ? a64_orr64(9, 13, 14) : a64_orr32(9, 13, 14));
            emit_u32(jit, is64 ? a64_ands64(31, 9, 9) : a64_ands32(31, 9, 9));
            emit_update_rflags(jit, false, true);
            break;
        case 4: /* AND */
            emit_u32(jit, is64 ? a64_ands64(9, 13, 14) : a64_ands32(9, 13, 14));
            emit_update_rflags(jit, false, true);
            break;
        case 5: /* SUB */
            emit_u32(jit, is64 ? a64_subs64(9, 13, 14) : a64_subs32(9, 13, 14));
            emit_update_rflags(jit, true, false);
            break;
        case 6: /* XOR */
            emit_u32(jit, is64 ? a64_eor64(9, 13, 14) : a64_eor32(9, 13, 14));
            emit_u32(jit, is64 ? a64_ands64(31, 9, 9) : a64_ands32(31, 9, 9));
            emit_update_rflags(jit, false, true);
            break;
        case 7: /* CMP */
            emit_u32(jit, is64 ? a64_subs64(9, 13, 14) : a64_subs32(9, 13, 14));
            emit_update_rflags(jit, true, false);
            return true;
        default:
            return false;
    }
    if (write_dst) {
        if (!is64) emit_u32(jit, a64_mov_reg32(9, 9));
        emit_u32(jit, a64_str64(9, 19, gpr_off(dst_reg)));
    }
    return true;
}
#endif /* R3_HAS_ARM64_JIT */

int r3_jit_init(R3_JitContext *jit, size_t cache_bytes) {
    if (!jit) return -1;
    memset(jit, 0, sizeof(*jit));

#if R3_HAS_ARM64_JIT
    if (cache_bytes == 0) cache_bytes = 8ULL * 1024ULL * 1024ULL;
    void *mem = mmap(NULL, cache_bytes, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    if (mem == MAP_FAILED) {
        return -1;
    }
    jit->table = calloc(R3_JIT_TABLE_SIZE, sizeof(R3_JitEntry));
    if (!jit->table) {
        munmap(mem, cache_bytes);
        return -1;
    }
    jit->table_cap = R3_JIT_TABLE_SIZE;
    jit->code_buf = (uint8_t *)mem;
    jit->code_cap = cache_bytes;
    jit->enabled = true;
    return 0;
#else
    (void)cache_bytes;
    return -1;
#endif
}

void r3_jit_free(R3_JitContext *jit) {
    if (!jit) return;
#if R3_HAS_ARM64_JIT
    if (jit->code_buf) {
        munmap(jit->code_buf, jit->code_cap);
    }
    free(jit->table);
#endif
    memset(jit, 0, sizeof(*jit));
}

/* Compile a basic block of register/immediate/LEA/ALU/branch x86/x86_64 ops
 * into native ARM64 machine code.
 * Register convention inside compiled block:
 *   X19 = R3_X86_64_CPU* pointer
 *   X9..X15 = scratch registers */
static R3_JitEntry *jit_compile_block(R3_JitContext *jit,
                                      R3_GuestImage *image,
                                      uint64_t start_rip,
                                      bool mode_32) {
#if !R3_HAS_ARM64_JIT
    (void)jit; (void)image; (void)start_rip; (void)mode_32;
    return NULL;
#else
    if (!jit->enabled || !jit->table || jit->code_used + 8192 > jit->code_cap) {
        return NULL;
    }

    uint64_t ip = start_rip;
    uint32_t insn_count = 0;
    const uint32_t max_block_insns = 64;
    bool rip_written_by_branch = false;

    size_t saved_used = jit->code_used;
    uint64_t saved_emitted = jit->native_insns_emitted;
    void *entry_ptr = jit->code_buf + jit->code_used;

    pthread_jit_write_protect_np(0); /* writable */

    /* Prologue: save X29, X30, X19; X19 = cpu (X0) */
    emit_u32(jit, a64_stp_pre(29, 30, -32));
    emit_u32(jit, a64_str_sp(19, 16));
    emit_u32(jit, a64_mov_reg(19, 0));

    while (insn_count < max_block_insns) {
        uint64_t cur_ip = ip;
        bool rex_w = false, rex_r = false, rex_x = false, rex_b = false;
        bool pfx_rep = false, pfx_66 = false, pfx_seg = false;
        uint8_t op = 0;

        for (;;) {
            if (!r3_mem_read_u8(image, ip++, &op)) goto stop_block;
            if (op == 0xF3) { pfx_rep = true; continue; }
            if (op == 0x66) { pfx_66 = true; continue; }
            if (op == 0x64 || op == 0x65 || op == 0x26 || op == 0x2E || op == 0x36 || op == 0x3E) {
                pfx_seg = true; continue;
            }
            if (op == 0xF2 || op == 0xF0 || op == 0x67) {
                ip = cur_ip;
                goto stop_block;
            }
            if (!mode_32 && op >= 0x40 && op <= 0x4F) {
                rex_w = (op & 8) != 0;
                rex_r = (op & 4) != 0;
                rex_x = (op & 2) != 0;
                rex_b = (op & 1) != 0;
            } else {
                break;
            }
        }
        bool is64 = (!mode_32 && rex_w);
        if (pfx_seg) { ip = cur_ip; break; }

        /* NOP (0x90 without rex_b) */
        if (op == 0x90 && !rex_b) {
            insn_count++;
            continue;
        }

        /* XCHG rAX, r (0x91..0x97, or 0x90 with rex_b) */
        if (op >= 0x90 && op <= 0x97 && !pfx_66) {
            unsigned r = (op - 0x90) | (rex_b ? 8 : 0);
            if (r != 0) {
                if (is64) {
                    emit_u32(jit, a64_ldr64(9, 19, gpr_off(0)));
                    emit_u32(jit, a64_ldr64(10, 19, gpr_off(r)));
                    emit_u32(jit, a64_str64(10, 19, gpr_off(0)));
                    emit_u32(jit, a64_str64(9, 19, gpr_off(r)));
                } else {
                    emit_u32(jit, a64_ldr32(9, 19, gpr_off(0)));
                    emit_u32(jit, a64_ldr32(10, 19, gpr_off(r)));
                    emit_u32(jit, a64_str64(10, 19, gpr_off(0)));
                    emit_u32(jit, a64_str64(9, 19, gpr_off(r)));
                }
            }
            insn_count++;
            continue;
        }

        /* MOV r32/r64, imm32/imm64 (0xB8..0xBF) */
        if (op >= 0xB8 && op <= 0xBF && !pfx_66) {
            unsigned reg = (op - 0xB8) | (rex_b ? 8 : 0);
            uint64_t imm = 0;
            if (is64) {
                if (!r3_mem_read_u64(image, ip, &imm)) { ip = cur_ip; break; }
                ip += 8;
            } else {
                uint32_t v = 0;
                if (!r3_mem_read_u32(image, ip, &v)) { ip = cur_ip; break; }
                ip += 4;
                imm = v;
            }
            emit_mov_imm64(jit, 9, imm);
            emit_u32(jit, a64_str64(9, 19, gpr_off(reg)));
            insn_count++;
            continue;
        }

        /* MOV r/m, imm32 (0xC7 /0, mod == 3) */
        if (op == 0xC7 && !pfx_66) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3 || ((modrm >> 3) & 7) != 0) {
                ip = cur_ip; break;
            }
            ip++;
            int32_t imm32 = 0;
            if (!r3_mem_read_u32(image, ip, (uint32_t *)&imm32)) { ip = cur_ip; break; }
            ip += 4;
            unsigned dst = (modrm & 7) | (rex_b ? 8 : 0);
            uint64_t val = is64 ? (uint64_t)(int64_t)imm32 : (uint64_t)(uint32_t)imm32;
            emit_mov_imm64(jit, 9, val);
            emit_u32(jit, a64_str64(9, 19, gpr_off(dst)));
            insn_count++;
            continue;
        }

        /* MOV r/m, r (0x89) and MOV r, r/m (0x8B), mod == 3 */
        if ((op == 0x89 || op == 0x8B) && !pfx_66) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3) { ip = cur_ip; break; }
            ip++;
            unsigned reg = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
            unsigned rm  = (modrm & 7) | (rex_b ? 8 : 0);
            unsigned src = (op == 0x89) ? reg : rm;
            unsigned dst = (op == 0x89) ? rm : reg;
            if (is64) {
                emit_u32(jit, a64_ldr64(9, 19, gpr_off(src)));
            } else {
                emit_u32(jit, a64_ldr32(9, 19, gpr_off(src)));
            }
            emit_u32(jit, a64_str64(9, 19, gpr_off(dst)));
            insn_count++;
            continue;
        }

        /* MOVSXD r64, r32 (0x63, mod == 3, is64) */
        if (op == 0x63 && is64) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3) { ip = cur_ip; break; }
            ip++;
            unsigned dst = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
            unsigned src = (modrm & 7) | (rex_b ? 8 : 0);
            emit_u32(jit, a64_ldr32(9, 19, gpr_off(src)));
            emit_u32(jit, a64_sxtw(9, 9));
            emit_u32(jit, a64_str64(9, 19, gpr_off(dst)));
            insn_count++;
            continue;
        }

        /* LEA r, [mem] (0x8D) */
        if (op == 0x8D && !pfx_66) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) == 3) { ip = cur_ip; break; }
            ip++;
            unsigned dst = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
            if (!emit_lea_addr(jit, image, &ip, mode_32, rex_x, rex_b, modrm, is64)) {
                ip = cur_ip; break;
            }
            emit_u32(jit, a64_str64(9, 19, gpr_off(dst)));
            insn_count++;
            continue;
        }

        /* ALU r/m, r and r, r/m (ADD/OR/AND/SUB/XOR/CMP, mod == 3) */
        if ((op == 0x01 || op == 0x03 || op == 0x09 || op == 0x0B ||
             op == 0x21 || op == 0x23 || op == 0x29 || op == 0x2B ||
             op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B) && !pfx_66) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3) { ip = cur_ip; break; }
            ip++;
            unsigned alu_op = (op >> 3) & 7;
            bool dir_reg = (op & 2) != 0;
            unsigned reg = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
            unsigned rm  = (modrm & 7) | (rex_b ? 8 : 0);
            unsigned dst = dir_reg ? reg : rm;
            unsigned src = dir_reg ? rm : reg;
            if (is64) {
                emit_u32(jit, a64_ldr64(13, 19, gpr_off(dst)));
                emit_u32(jit, a64_ldr64(14, 19, gpr_off(src)));
            } else {
                emit_u32(jit, a64_ldr32(13, 19, gpr_off(dst)));
                emit_u32(jit, a64_ldr32(14, 19, gpr_off(src)));
            }
            if (!emit_alu_op(jit, alu_op, is64, true, dst)) { ip = cur_ip; break; }
            insn_count++;
            continue;
        }

        /* TEST r/m, r (0x85, mod == 3) */
        if (op == 0x85 && !pfx_66) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3) { ip = cur_ip; break; }
            ip++;
            unsigned reg = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
            unsigned rm  = (modrm & 7) | (rex_b ? 8 : 0);
            if (is64) {
                emit_u32(jit, a64_ldr64(13, 19, gpr_off(rm)));
                emit_u32(jit, a64_ldr64(14, 19, gpr_off(reg)));
                emit_u32(jit, a64_ands64(9, 13, 14));
            } else {
                emit_u32(jit, a64_ldr32(13, 19, gpr_off(rm)));
                emit_u32(jit, a64_ldr32(14, 19, gpr_off(reg)));
                emit_u32(jit, a64_ands32(9, 13, 14));
            }
            emit_update_rflags(jit, false, true);
            insn_count++;
            continue;
        }

        /* Group 1 ALU r/m, imm8/imm32 (0x81 / 0x83, mod == 3) */
        if ((op == 0x81 || op == 0x83) && !pfx_66) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3) { ip = cur_ip; break; }
            unsigned alu_op = (modrm >> 3) & 7;
            if (alu_op == 2 || alu_op == 3) { ip = cur_ip; break; } /* ADC/SBB */
            ip++;
            int64_t simm = 0;
            if (op == 0x83) {
                int8_t v = 0;
                if (!r3_mem_read_u8(image, ip, (uint8_t *)&v)) { ip = cur_ip; break; }
                ip++;
                simm = v;
            } else {
                int32_t v = 0;
                if (!r3_mem_read_u32(image, ip, (uint32_t *)&v)) { ip = cur_ip; break; }
                ip += 4;
                simm = v;
            }
            unsigned dst = (modrm & 7) | (rex_b ? 8 : 0);
            if (is64) {
                emit_u32(jit, a64_ldr64(13, 19, gpr_off(dst)));
                emit_mov_imm64(jit, 14, (uint64_t)simm);
            } else {
                emit_u32(jit, a64_ldr32(13, 19, gpr_off(dst)));
                emit_mov_imm64(jit, 14, (uint64_t)(uint32_t)(int32_t)simm);
            }
            if (!emit_alu_op(jit, alu_op, is64, true, dst)) { ip = cur_ip; break; }
            insn_count++;
            continue;
        }

        /* Two-byte 0x0F opcodes */
        if (op == 0x0F && !pfx_66) {
            uint8_t op2 = 0;
            if (!r3_mem_read_u8(image, ip++, &op2)) { ip = cur_ip; break; }

            /* ENDBR64 / ENDBR32 (F3 0F 1E FA/FB) */
            if (pfx_rep && op2 == 0x1E) {
                uint8_t modrm = 0;
                if (!r3_mem_read_u8(image, ip++, &modrm)) { ip = cur_ip; break; }
                insn_count++;
                continue;
            }

            /* MOVZX r, r8 / r16 (0x0F 0xB6 / 0xB7, mod == 3) */
            if ((op2 == 0xB6 || op2 == 0xB7) && !pfx_rep) {
                uint8_t modrm = 0;
                if (!r3_mem_read_u8(image, ip, &modrm) || (modrm >> 6) != 3) { ip = cur_ip; break; }
                ip++;
                unsigned dst = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
                unsigned src = (modrm & 7) | (rex_b ? 8 : 0);
                if (op2 == 0xB6 && (src >= 4 && src <= 7) && !rex_b && !rex_r && !rex_w) {
                    /* AH/CH/DH/BH without REX: fall back to interpreter */
                    ip = cur_ip; break;
                }
                emit_u32(jit, a64_ldr32(9, 19, gpr_off(src)));
                emit_u32(jit, (op2 == 0xB6) ? a64_uxtb(9, 9) : a64_uxth(9, 9));
                emit_u32(jit, a64_str64(9, 19, gpr_off(dst)));
                insn_count++;
                continue;
            }

            /* Jcc rel32 (0x0F 0x80..0x8F) as block terminator */
            if (op2 >= 0x80 && op2 <= 0x8F && insn_count >= 1) {
                int32_t rel = 0;
                if (!r3_mem_read_u32(image, ip, (uint32_t *)&rel)) { ip = cur_ip; break; }
                ip += 4;
                uint64_t taken_ip = ip + (int64_t)rel;
                if (mode_32) taken_ip = (uint32_t)taken_ip;
                emit_jcc_next_rip(jit, op2 & 0x0F, taken_ip, mode_32 ? (uint32_t)ip : ip);
                emit_u32(jit, a64_str64(9, 19, (unsigned)offsetof(R3_X86_64_CPU, rip)));
                rip_written_by_branch = true;
                insn_count++;
                break;
            }

            ip = cur_ip;
            break;
        }

        /* Jcc rel8 (0x70..0x7F) as block terminator */
        if (op >= 0x70 && op <= 0x7F && insn_count >= 1) {
            int8_t rel = 0;
            if (!r3_mem_read_u8(image, ip, (uint8_t *)&rel)) { ip = cur_ip; break; }
            ip++;
            uint64_t taken_ip = ip + (int64_t)rel;
            if (mode_32) taken_ip = (uint32_t)taken_ip;
            emit_jcc_next_rip(jit, op & 0x0F, taken_ip, mode_32 ? (uint32_t)ip : ip);
            emit_u32(jit, a64_str64(9, 19, (unsigned)offsetof(R3_X86_64_CPU, rip)));
            rip_written_by_branch = true;
            insn_count++;
            break;
        }

        /* JMP rel8 (0xEB) / JMP rel32 (0xE9) as block terminator */
        if ((op == 0xEB || op == 0xE9) && insn_count >= 1) {
            int64_t rel = 0;
            if (op == 0xEB) {
                int8_t r8 = 0;
                if (!r3_mem_read_u8(image, ip, (uint8_t *)&r8)) { ip = cur_ip; break; }
                ip++;
                rel = r8;
            } else {
                int32_t r32 = 0;
                if (!r3_mem_read_u32(image, ip, (uint32_t *)&r32)) { ip = cur_ip; break; }
                ip += 4;
                rel = r32;
            }
            uint64_t target = ip + rel;
            if (mode_32) target = (uint32_t)target;
            emit_mov_imm64(jit, 9, target);
            emit_u32(jit, a64_str64(9, 19, (unsigned)offsetof(R3_X86_64_CPU, rip)));
            rip_written_by_branch = true;
            insn_count++;
            break;
        }

        /* Stop block at other memory ops, syscalls, or unsupported opcodes */
        ip = cur_ip;
        break;
    }

stop_block:
    if (insn_count < 2) {
        jit->code_used = saved_used;
        jit->native_insns_emitted = saved_emitted;
        pthread_jit_write_protect_np(1); /* executable */
        return NULL;
    }

    if (!rip_written_by_branch) {
        uint64_t next_ip = mode_32 ? (uint32_t)ip : ip;
        emit_mov_imm64(jit, 9, next_ip);
        emit_u32(jit, a64_str64(9, 19, (unsigned)offsetof(R3_X86_64_CPU, rip)));
    }

    /* Epilogue: restore X19, X29, X30; RET */
    emit_u32(jit, a64_ldr_sp(19, 16));
    emit_u32(jit, a64_ldp_post(29, 30, 32));
    emit_u32(jit, a64_ret());

    size_t block_sz = jit->code_used - saved_used;
    pthread_jit_write_protect_np(1); /* executable */
    sys_icache_invalidate(entry_ptr, block_sz);

    R3_JitEntry *slot = &jit->table[jit_hash(start_rip)];
    slot->guest_rip = start_rip;
    slot->fn = (r3_jit_fn_t)entry_ptr;
    slot->guest_insns = insn_count;
    slot->valid = true;
    jit->blocks_compiled++;
    return slot;
#endif
}

bool r3_jit_try_exec(R3_JitContext *jit, R3_GuestImage *image, R3_X86_64_CPU *cpu) {
    if (!jit || !jit->enabled || !jit->table) {
        return false;
    }

    uint64_t rip = cpu->rip;
    R3_JitEntry *slot = &jit->table[jit_hash(rip)];
    if (slot->valid && slot->guest_rip == rip) {
        jit->block_hits++;
        slot->fn(cpu);
        cpu->instructions_executed += slot->guest_insns;
        jit->native_insns_executed += slot->guest_insns;
        return true;
    }

    R3_JitEntry *compiled = jit_compile_block(jit, image, rip, cpu->mode_32);
    if (compiled && compiled->fn) {
        compiled->fn(cpu);
        cpu->instructions_executed += compiled->guest_insns;
        jit->native_insns_executed += compiled->guest_insns;
        return true;
    }
    return false;
}

void r3_jit_print_stats(const R3_JitContext *jit) {
    if (!jit) return;
    fprintf(stderr,
            "[rosetta3:jit] enabled=%s blocks_compiled=%llu block_hits=%llu "
            "arm64_insns_emitted=%llu guest_insns_jitted=%llu code_cache=%zu/%zu bytes\n",
            jit->enabled ? "yes" : "no",
            (unsigned long long)jit->blocks_compiled,
            (unsigned long long)jit->block_hits,
            (unsigned long long)jit->native_insns_emitted,
            (unsigned long long)jit->native_insns_executed,
            jit->code_used,
            jit->code_cap);
}

#endif /* !__x86_64__ && !_M_X64 */
