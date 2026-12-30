#include "jit_enc_arm64.h"

#if !defined(__x86_64__) && !defined(_M_X64)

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
    if (!jit->enabled || !jit->table) {
        return NULL;
    }
    if (jit->code_used + 8192 > jit->code_cap) {
        memset(jit->table, 0, jit->table_cap * sizeof(R3_JitEntry));
        jit->code_used = 0;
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
