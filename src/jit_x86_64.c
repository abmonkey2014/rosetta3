#include "jit_enc_x86_64.h"

#if defined(__x86_64__) || defined(_M_X64)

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

        /* SHL/SHR/SAR r, imm8 (0xC1 /4, /5, /7, mod==3) */
        if (op == 0xC1) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            int subop = (modrm >> 3) & 7;
            if ((modrm >> 6) == 3 && (subop == 4 || subop == 5 || subop == 7)) {
                uint8_t imm8 = 0;
                if (!r3_mem_read_u8(image, ip + 1, &imm8)) { ip = cur_ip; break; }
                ip += 2;
                int dst = (modrm & 7) | (pfx.rex_b ? 8 : 0);
                emit_load_guest_gpr(jit, 0, dst, is64);
                emit_rex(jit, is64, false, false, false);
                emit_u8(jit, 0xC1);
                emit_u8(jit, (uint8_t)(0xC0 | (subop << 3) | 0));
                emit_u8(jit, imm8);
                jit->native_insns_emitted++;
                emit_store_guest_gpr(jit, dst, 0, is64);
                emit_save_rflags_from_host(jit);
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* LEA r, [base + disp8/disp32] (0x8D, mod==1 or mod==2, no SIB) */
        if (op == 0x8D) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            uint8_t mod = modrm >> 6;
            uint8_t rm_low = modrm & 7;
            if ((mod == 1 || mod == 2) && rm_low != 4) {
                ip++;
                int64_t disp = 0;
                if (mod == 1) {
                    int8_t d8 = 0;
                    if (!r3_mem_read_u8(image, ip, (uint8_t *)&d8)) { ip = cur_ip; break; }
                    ip++;
                    disp = d8;
                } else {
                    int32_t d32 = 0;
                    if (!r3_mem_read_u32(image, ip, (uint32_t *)&d32)) { ip = cur_ip; break; }
                    ip += 4;
                    disp = d32;
                }
                int dst = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
                int base = rm_low | (pfx.rex_b ? 8 : 0);
                emit_load_guest_gpr(jit, 0, base, is64);
                if (is64) emit_mov_imm64(jit, 1, (uint64_t)disp);
                else      emit_mov_imm32(jit, 1, (uint32_t)(int32_t)disp);
                emit_host_alu_rr(jit, 0, is64, 0, 1); /* ADD RAX, RCX (LEA doesn't modify flags) */
                emit_store_guest_gpr(jit, dst, 0, is64);
                insn_count++;
                continue;
            }
            ip = cur_ip;
            break;
        }

        /* MOVSXD r64, r32 (0x63, mod==3, REX.W) */
        if (op == 0x63 && is64) {
            uint8_t modrm = 0;
            if (!r3_mem_read_u8(image, ip, &modrm)) { ip = cur_ip; break; }
            if ((modrm >> 6) == 3) {
                ip++;
                int dst = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
                int src = (modrm & 7) | (pfx.rex_b ? 8 : 0);
                emit_load_guest_gpr(jit, 0, src, false);
                emit_u8(jit, 0x48); emit_u8(jit, 0x63); emit_u8(jit, 0xC0); /* movsxd rax, eax */
                jit->native_insns_emitted++;
                emit_store_guest_gpr(jit, dst, 0, true);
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

    uint64_t epoch = atomic_load(&image->jit_epoch);
    if (epoch != jit->seen_epoch) {
        memset(jit->table, 0, jit->table_cap * sizeof(R3_JitEntry));
        jit->code_used = 0;
        jit->seen_epoch = epoch;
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
