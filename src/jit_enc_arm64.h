#ifndef ROSETTA3_JIT_ENC_ARM64_H
#define ROSETTA3_JIT_ENC_ARM64_H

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
#endif /* !__x86_64__ && !_M_X64 */
#endif
