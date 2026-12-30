#ifndef ROSETTA3_JIT_ENC_X86_64_H
#define ROSETTA3_JIT_ENC_X86_64_H

#include "jit_arm64.h"

#if defined(__x86_64__) || defined(_M_X64)

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define R3_JIT_TABLE_SIZE 4096 /* power of 2 */

static inline uint32_t jit_hash(uint64_t rip) {
    rip ^= rip >> 33;
    rip *= 0xff51afd7ed558ccdULL;
    rip ^= rip >> 33;
    return (uint32_t)(rip & (R3_JIT_TABLE_SIZE - 1));
}

static inline void emit_u8(R3_JitContext *jit, uint8_t b) {
    if (jit->code_used < jit->code_cap) {
        jit->code_buf[jit->code_used++] = b;
    }
}

static inline void emit_u32_le(R3_JitContext *jit, uint32_t v) {
    if (jit->code_used + 4 <= jit->code_cap) {
        memcpy(jit->code_buf + jit->code_used, &v, 4);
        jit->code_used += 4;
    }
}

static inline void emit_u64_le(R3_JitContext *jit, uint64_t v) {
    if (jit->code_used + 8 <= jit->code_cap) {
        memcpy(jit->code_buf + jit->code_used, &v, 8);
        jit->code_used += 8;
    }
}

/* Host registers used as scratch: RAX(0), RCX(1), RDX(2), R8(8), R9(9).
 * RBX(3) is pinned to R3_X86_64_CPU *cpu (callee-saved on both SysV and Win64). */
static inline void emit_rex(R3_JitContext *jit, bool w, bool r, bool x, bool b) {
    uint8_t v = 0x40 | (w ? 8 : 0) | (r ? 4 : 0) | (x ? 2 : 0) | (b ? 1 : 0);
    if (v != 0x40 || w) emit_u8(jit, v);
}

/* mov reg64, [rbx + disp32] */
static void emit_load_cpu64(R3_JitContext *jit, uint8_t host_reg, uint32_t disp) {
    emit_rex(jit, true, (host_reg >> 3) & 1, false, false);
    emit_u8(jit, 0x8B);
    emit_u8(jit, (uint8_t)(0x80 | ((host_reg & 7) << 3) | 3));
    emit_u32_le(jit, disp);
    jit->native_insns_emitted++;
}

/* mov [rbx + disp32], reg64 */
static void emit_store_cpu64(R3_JitContext *jit, uint32_t disp, uint8_t host_reg) {
    emit_rex(jit, true, (host_reg >> 3) & 1, false, false);
    emit_u8(jit, 0x89);
    emit_u8(jit, (uint8_t)(0x80 | ((host_reg & 7) << 3) | 3));
    emit_u32_le(jit, disp);
    jit->native_insns_emitted++;
}

/* mov reg32, [rbx + disp32] (zero-extends into 64-bit host_reg) */
static void emit_load_cpu32(R3_JitContext *jit, uint8_t host_reg, uint32_t disp) {
    emit_rex(jit, false, (host_reg >> 3) & 1, false, false);
    emit_u8(jit, 0x8B);
    emit_u8(jit, (uint8_t)(0x80 | ((host_reg & 7) << 3) | 3));
    emit_u32_le(jit, disp);
    jit->native_insns_emitted++;
}

/* mov [rbx + disp32], reg64 (after 32-bit zero-extended op) */
static void emit_store_guest_gpr(R3_JitContext *jit, int guest_reg, uint8_t host_reg, bool is64) {
    uint32_t off = (uint32_t)(offsetof(R3_X86_64_CPU, gpr) + (size_t)guest_reg * 8U);
    if (!is64) {
        /* Zero-extend host_reg32 -> host_reg64: mov e_reg, e_reg */
        emit_rex(jit, false, (host_reg >> 3) & 1, false, (host_reg >> 3) & 1);
        emit_u8(jit, 0x89);
        emit_u8(jit, (uint8_t)(0xC0 | ((host_reg & 7) << 3) | (host_reg & 7)));
        jit->native_insns_emitted++;
    }
    emit_store_cpu64(jit, off, host_reg);
}

static void emit_load_guest_gpr(R3_JitContext *jit, uint8_t host_reg, int guest_reg, bool is64) {
    uint32_t off = (uint32_t)(offsetof(R3_X86_64_CPU, gpr) + (size_t)guest_reg * 8U);
    if (is64) emit_load_cpu64(jit, host_reg, off);
    else      emit_load_cpu32(jit, host_reg, off);
}

/* mov host_reg64, imm64 */
static void emit_mov_imm64(R3_JitContext *jit, uint8_t host_reg, uint64_t imm) {
    emit_rex(jit, true, false, false, (host_reg >> 3) & 1);
    emit_u8(jit, (uint8_t)(0xB8 + (host_reg & 7)));
    emit_u64_le(jit, imm);
    jit->native_insns_emitted++;
}

/* mov host_reg32, imm32 */
static void emit_mov_imm32(R3_JitContext *jit, uint8_t host_reg, uint32_t imm) {
    emit_rex(jit, false, false, false, (host_reg >> 3) & 1);
    emit_u8(jit, (uint8_t)(0xB8 + (host_reg & 7)));
    emit_u32_le(jit, imm);
    jit->native_insns_emitted++;
}

/* Capture host RFLAGS (CF/PF/AF/ZF/SF/OF = 0x8D5) into cpu->rflags, preserving DF(0x400)|0x2 */
static void emit_save_rflags_from_host(R3_JitContext *jit) {
    /* pushfq */
    emit_u8(jit, 0x9C);
    /* pop rax */
    emit_u8(jit, 0x58);
    /* and eax, 0x8D5 */
    emit_u8(jit, 0x25);
    emit_u32_le(jit, 0x8D5U);
    /* mov rcx, [rbx + rflags] */
    emit_load_cpu64(jit, 1, (uint32_t)offsetof(R3_X86_64_CPU, rflags));
    /* and ecx, ~0x8D5 (keep DF and other bits) */
    emit_u8(jit, 0x81);
    emit_u8(jit, 0xE1);
    emit_u32_le(jit, ~0x8D5U);
    /* or eax, ecx */
    emit_u8(jit, 0x09);
    emit_u8(jit, 0xC8);
    /* or eax, 2 */
    emit_u8(jit, 0x83);
    emit_u8(jit, 0xC8);
    emit_u8(jit, 0x02);
    /* mov [rbx + rflags], rax */
    emit_store_cpu64(jit, (uint32_t)offsetof(R3_X86_64_CPU, rflags), 0);
    jit->native_insns_emitted += 6;
}

/* Emit host ALU op: op host_dst, host_src (0=ADD, 1=OR, 4=AND, 5=SUB, 6=XOR, 7=CMP, 8=TEST) */
static void emit_host_alu_rr(R3_JitContext *jit, int alu_op, bool is64, uint8_t dst, uint8_t src) {
    uint8_t opcode = 0x01;
    switch (alu_op) {
        case 0: opcode = 0x01; break; /* ADD */
        case 1: opcode = 0x09; break; /* OR */
        case 4: opcode = 0x21; break; /* AND */
        case 5: opcode = 0x29; break; /* SUB */
        case 6: opcode = 0x31; break; /* XOR */
        case 7: opcode = 0x39; break; /* CMP */
        case 8: opcode = 0x85; break; /* TEST */
        default: opcode = 0x01; break;
    }
    emit_rex(jit, is64, (src >> 3) & 1, false, (dst >> 3) & 1);
    emit_u8(jit, opcode);
    emit_u8(jit, (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7)));
    jit->native_insns_emitted++;
}

static void emit_jcc_next_rip(R3_JitContext *jit, uint8_t cc, uint64_t taken_rip, uint64_t fallthrough_rip) {
    /* Load cpu->rflags into RAX, push rax, popfq, then Jcc rel8 to taken */
    emit_load_cpu64(jit, 0, (uint32_t)offsetof(R3_X86_64_CPU, rflags));
    emit_u8(jit, 0x50); /* push rax */
    emit_u8(jit, 0x9D); /* popfq */
    jit->native_insns_emitted += 2;

    /* jcc +12 (over mov rcx, fallthrough [10B] + jmp +10 [2B]) */
    emit_u8(jit, (uint8_t)(0x70 | (cc & 0x0F)));
    emit_u8(jit, 12);
    emit_mov_imm64(jit, 1, fallthrough_rip); /* 10 bytes: 48 B9 imm64 */
    emit_u8(jit, 0xEB); /* jmp +10 */
    emit_u8(jit, 10);
    emit_mov_imm64(jit, 1, taken_rip);       /* 10 bytes: 48 B9 imm64 */
    jit->native_insns_emitted += 2;
}

typedef struct {
    bool     rex_w;
    bool     rex_r;
    bool     rex_x;
    bool     rex_b;
    bool     op_size_16;
    bool     repz;
    bool     repnz;
} JitX86Pfx;

#endif /* __x86_64__ || _M_X64 */

#endif
