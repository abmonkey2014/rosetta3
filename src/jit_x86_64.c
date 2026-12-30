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

static R3_JitEntry *jit_compile_block(R3_JitContext *jit, R3_GuestImage *image, uint64_t start_rip, bool mode_32) {
    if (!jit || !jit->enabled || !jit->code_buf || !jit->table) return NULL;
    if (jit->code_used + 8192 > jit->code_cap) return NULL;

#ifndef _WIN32
    mprotect(jit->code_buf, jit->code_cap, PROT_READ | PROT_WRITE);
#else
    DWORD old_prot = 0;
    VirtualProtect(jit->code_buf, jit->code_cap, PAGE_READWRITE, &old_prot);
#endif

    size_t saved_used = jit->code_used;
    uint64_t saved_emitted = jit->native_insns_emitted;
    uint8_t *entry_ptr = jit->code_buf + jit->code_used;

    /* Prologue: push rbx; mov rbx, rcx (Win64) or mov rbx, rdi (SysV) */
    emit_u8(jit, 0x53); /* push rbx */
    emit_u8(jit, 0x48);
    emit_u8(jit, 0x89);
#ifdef _WIN32
    emit_u8(jit, 0xCB); /* mov rbx, rcx */
#else
    emit_u8(jit, 0xFB); /* mov rbx, rdi */
#endif
    jit->native_insns_emitted += 2;

    uint64_t ip = start_rip;
    uint32_t insn_count = 0;
    bool rip_written_by_branch = false;

    for (uint32_t step = 0; step < 64; step++) {
        if (jit->code_used + 512 > jit->code_cap) break;

        uint64_t cur_ip = ip;
        JitX86Pfx pfx;
        memset(&pfx, 0, sizeof(pfx));
        uint8_t b = 0;

        for (int p = 0; p < 4; p++) {
            if (!r3_mem_read_u8(image, ip, &b)) goto stop_block;
            if (b == 0x66) { pfx.op_size_16 = true; ip++; continue; }
            if (b == 0xF3) { pfx.repz = true; ip++; continue; }
            if (b == 0xF2) { pfx.repnz = true; ip++; continue; }
            if (b == 0x67 || b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65 || b == 0xF0) {
                ip++;
                continue;
            }
            if (!mode_32 && b >= 0x40 && b <= 0x4F) {
                pfx.rex_w = (b & 0x08) != 0;
                pfx.rex_r = (b & 0x04) != 0;
                pfx.rex_x = (b & 0x02) != 0;
                pfx.rex_b = (b & 0x01) != 0;
                ip++;
                continue;
            }
            break;
        }

        uint8_t op = 0;
        if (!r3_mem_read_u8(image, ip, &op)) break;
        ip++;

        if (pfx.op_size_16) {
            ip = cur_ip;
            break;
        }

        bool is64 = !mode_32 && pfx.rex_w;

        /* NOP */
        if (op == 0x90) {
            insn_count++;
            continue;
        }

        /* 0x0F 0x1E (ENDBR64) / 0x0F 0x1F (multi-byte NOP) only when mod==3 */
        if (op == 0x0F) {
            uint8_t op2 = 0, modrm = 0;
            if (!r3_mem_read_u8(image, ip, &op2)) { ip = cur_ip; break; }
            if ((op2 == 0x1E || op2 == 0x1F) &&
                r3_mem_read_u8(image, ip + 1, &modrm) && ((modrm >> 6) == 3)) {
                ip += 2;
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* MOV r32/64, imm32/64 (0xB8..0xBF) */
        if (op >= 0xB8 && op <= 0xBF) {
            int dst = (op - 0xB8) | (pfx.rex_b ? 8 : 0);
            if (is64) {
                uint64_t imm64 = 0;
                if (!r3_mem_read_u64(image, ip, &imm64)) { ip = cur_ip; break; }
                ip += 8;
                emit_mov_imm64(jit, 0, imm64);
                emit_store_guest_gpr(jit, dst, 0, true);
            } else {
                uint32_t imm32 = 0;
                if (!r3_mem_read_u32(image, ip, &imm32)) { ip = cur_ip; break; }
                ip += 4;
                emit_mov_imm32(jit, 0, imm32);
                emit_store_guest_gpr(jit, dst, 0, false);
            }
            insn_count++;
            continue;
        }

        /* MOV r/m, imm32 (0xC7 /0, mod==3) */
        if (op == 0xC7) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            if ((modrm >> 6) == 3 && ((modrm >> 3) & 7) == 0) {
                ip++;
                int32_t imm32 = 0;
                if (!r3_mem_read_u32(image, ip, (uint32_t *)&imm32)) { ip = cur_ip; break; }
                ip += 4;
                int dst = (modrm & 7) | (pfx.rex_b ? 8 : 0);
                if (is64) emit_mov_imm64(jit, 0, (uint64_t)(int64_t)imm32);
                else      emit_mov_imm32(jit, 0, (uint32_t)imm32);
                emit_store_guest_gpr(jit, dst, 0, is64);
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* MOV r/m, r (0x89) and MOV r, r/m (0x8B) with mod==3 */
        if (op == 0x89 || op == 0x8B) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            if ((modrm >> 6) == 3) {
                ip++;
                int reg_op = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
                int rm_op  = (modrm & 7) | (pfx.rex_b ? 8 : 0);
                int dst = (op == 0x89) ? rm_op : reg_op;
                int src = (op == 0x89) ? reg_op : rm_op;
                emit_load_guest_gpr(jit, 0, src, is64);
                emit_store_guest_gpr(jit, dst, 0, is64);
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* ALU r/m, r and r, r/m + CMP + TEST (mod==3) */
        int alu_op = -1;
        bool reg_is_dst = false;
        if (op == 0x01 || op == 0x03) { alu_op = 0; reg_is_dst = (op == 0x03); }
        else if (op == 0x09 || op == 0x0B) { alu_op = 1; reg_is_dst = (op == 0x0B); }
        else if (op == 0x21 || op == 0x23) { alu_op = 4; reg_is_dst = (op == 0x23); }
        else if (op == 0x29 || op == 0x2B) { alu_op = 5; reg_is_dst = (op == 0x2B); }
        else if (op == 0x31 || op == 0x33) { alu_op = 6; reg_is_dst = (op == 0x33); }
        else if (op == 0x39 || op == 0x3B) { alu_op = 7; reg_is_dst = (op == 0x3B); }
        else if (op == 0x85) { alu_op = 8; reg_is_dst = false; }

        if (alu_op >= 0) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            if ((modrm >> 6) == 3) {
                ip++;
                int reg_op = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
                int rm_op  = (modrm & 7) | (pfx.rex_b ? 8 : 0);
                int dst = reg_is_dst ? reg_op : rm_op;
                int src = reg_is_dst ? rm_op : reg_op;
                emit_load_guest_gpr(jit, 0, dst, is64);
                emit_load_guest_gpr(jit, 1, src, is64);
                emit_host_alu_rr(jit, alu_op, is64, 0, 1);
                if (alu_op != 7 && alu_op != 8) {
                    emit_store_guest_gpr(jit, dst, 0, is64);
                }
                emit_save_rflags_from_host(jit);
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* ALU r/m, imm8/imm32 (0x81 / 0x83, mod==3) */
        if (op == 0x81 || op == 0x83) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            int subop = (modrm >> 3) & 7;
            if ((modrm >> 6) == 3 && (subop == 0 || subop == 1 || subop == 4 || subop == 5 || subop == 6 || subop == 7)) {
                ip++;
                int64_t imm = 0;
                if (op == 0x83) {
                    int8_t i8 = 0;
                    if (!r3_mem_read_u8(image, ip, (uint8_t *)&i8)) { ip = cur_ip; break; }
                    ip++;
                    imm = i8;
                } else {
                    int32_t i32 = 0;
                    if (!r3_mem_read_u32(image, ip, (uint32_t *)&i32)) { ip = cur_ip; break; }
                    ip += 4;
                    imm = i32;
                }
                int dst = (modrm & 7) | (pfx.rex_b ? 8 : 0);
                emit_load_guest_gpr(jit, 0, dst, is64);
                if (is64) emit_mov_imm64(jit, 1, (uint64_t)imm);
                else      emit_mov_imm32(jit, 1, (uint32_t)(int32_t)imm);
                emit_host_alu_rr(jit, subop, is64, 0, 1);
                if (subop != 7) {
                    emit_store_guest_gpr(jit, dst, 0, is64);
                }
                emit_save_rflags_from_host(jit);
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* 32-bit i386 INC/DEC r32 (0x40..0x4F) */
        if (mode_32 && op >= 0x40 && op <= 0x4F) {
            int reg = op & 7;
            bool is_dec = (op >= 0x48);
            emit_load_guest_gpr(jit, 0, reg, false);
            emit_mov_imm32(jit, 1, 1);
            emit_host_alu_rr(jit, is_dec ? 5 : 0, false, 0, 1);
            emit_store_guest_gpr(jit, reg, 0, false);
            emit_save_rflags_from_host(jit);
            insn_count++;
            continue;
        }

        /* Jcc rel8 (0x70..0x7F) as block terminator */
        if (op >= 0x70 && op <= 0x7F && insn_count >= 1) {
            int8_t rel = 0;
            if (!r3_mem_read_u8(image, ip, (uint8_t *)&rel)) { ip = cur_ip; break; }
            ip++;
            uint64_t taken_ip = ip + (int64_t)rel;
            if (mode_32) taken_ip = (uint32_t)taken_ip;
            emit_jcc_next_rip(jit, op & 0x0F, taken_ip, mode_32 ? (uint32_t)ip : ip);
            emit_store_cpu64(jit, (uint32_t)offsetof(R3_X86_64_CPU, rip), 1);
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
            emit_mov_imm64(jit, 1, target);
            emit_store_cpu64(jit, (uint32_t)offsetof(R3_X86_64_CPU, rip), 1);
            rip_written_by_branch = true;
            insn_count++;
            break;
        }

        ip = cur_ip;
        break;
    }

stop_block:
    if (insn_count < 2) {
        jit->code_used = saved_used;
        jit->native_insns_emitted = saved_emitted;
#ifndef _WIN32
        mprotect(jit->code_buf, jit->code_cap, PROT_READ | PROT_EXEC);
#else
        VirtualProtect(jit->code_buf, jit->code_cap, PAGE_EXECUTE_READ, &old_prot);
#endif
        return NULL;
    }

    if (!rip_written_by_branch) {
        uint64_t next_ip = mode_32 ? (uint32_t)ip : ip;
        emit_mov_imm64(jit, 1, next_ip);
        emit_store_cpu64(jit, (uint32_t)offsetof(R3_X86_64_CPU, rip), 1);
    }

    /* Epilogue: pop rbx; ret */
    emit_u8(jit, 0x5B);
    emit_u8(jit, 0xC3);
    jit->native_insns_emitted += 2;

#ifndef _WIN32
    mprotect(jit->code_buf, jit->code_cap, PROT_READ | PROT_EXEC);
#else
    VirtualProtect(jit->code_buf, jit->code_cap, PAGE_EXECUTE_READ, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), entry_ptr, jit->code_used - saved_used);
#endif

    R3_JitEntry *slot = &jit->table[jit_hash(start_rip)];
    slot->guest_rip = start_rip;
    slot->fn = (r3_jit_fn_t)entry_ptr;
    slot->guest_insns = insn_count;
    slot->valid = true;
    jit->blocks_compiled++;
    return slot;
}

int r3_jit_init(R3_JitContext *jit, size_t cache_bytes) {
    if (!jit) return -1;
    memset(jit, 0, sizeof(*jit));
    if (cache_bytes < 65536) cache_bytes = 4 * 1024 * 1024;

#ifdef _WIN32
    void *mem = VirtualAlloc(NULL, cache_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);
    if (!mem) return -1;
#else
    void *mem = mmap(NULL, cache_bytes, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) return -1;
#endif

    R3_JitEntry *table = calloc(R3_JIT_TABLE_SIZE, sizeof(R3_JitEntry));
    if (!table) {
#ifdef _WIN32
        VirtualFree(mem, 0, MEM_RELEASE);
#else
        munmap(mem, cache_bytes);
#endif
        return -1;
    }

    jit->code_buf = (uint8_t *)mem;
    jit->code_cap = cache_bytes;
    jit->table = table;
    jit->table_cap = R3_JIT_TABLE_SIZE;
    jit->enabled = true;
    return 0;
}

void r3_jit_free(R3_JitContext *jit) {
    if (!jit) return;
    if (jit->code_buf && jit->code_cap > 0) {
#ifdef _WIN32
        VirtualFree(jit->code_buf, 0, MEM_RELEASE);
#else
        munmap(jit->code_buf, jit->code_cap);
#endif
    }
    free(jit->table);
    memset(jit, 0, sizeof(*jit));
}

bool r3_jit_try_exec(R3_JitContext *jit, R3_GuestImage *image, R3_X86_64_CPU *cpu) {
    if (!jit || !jit->enabled || !jit->table) return false;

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
            "[rosetta3:jit] enabled=%s backend=x86_64 blocks_compiled=%llu block_hits=%llu "
            "x86_64_insns_emitted=%llu guest_insns_jitted=%llu code_cache=%zu/%zu bytes\n",
            jit->enabled ? "yes" : "no",
            (unsigned long long)jit->blocks_compiled,
            (unsigned long long)jit->block_hits,
            (unsigned long long)jit->native_insns_emitted,
            (unsigned long long)jit->native_insns_executed,
            jit->code_used,
            jit->code_cap);
}

#endif /* __x86_64__ || _M_X64 */
