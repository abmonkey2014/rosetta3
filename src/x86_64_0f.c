#include "x86_64_internal.h"

int r3_exec_0f(R3_GuestImage *img, R3_X86_64_CPU *cpu, R3_Prefixes pfx,
               unsigned op_size, uint64_t start_rip, char *err_buf, size_t err_sz) {
    uint8_t op2 = 0;
    if (!fetch_u8(img, cpu, &op2)) return -1;

    if (op2 == 0x05) { /* SYSCALL (64-bit) */
        R3_SyscallContext sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.number = cpu->gpr[R3_REG_RAX];
        sctx.args[0] = cpu->gpr[R3_REG_RDI];
        sctx.args[1] = cpu->gpr[R3_REG_RSI];
        sctx.args[2] = cpu->gpr[R3_REG_RDX];
        sctx.args[3] = cpu->gpr[R3_REG_R10];
        sctx.args[4] = cpu->gpr[R3_REG_R8];
        sctx.args[5] = cpu->gpr[R3_REG_R9];
        sctx.fs_base = cpu->fs_base;
        sctx.gs_base = cpu->gs_base;
        sctx.cpu = cpu;
        sctx.trace = cpu->trace;

        int64_t ret = r3_syscall_x86_64(img, &sctx);
        cpu->gpr[R3_REG_RAX] = (uint64_t)ret;
        cpu->fs_base = sctx.fs_base;
        cpu->gs_base = sctx.gs_base;
        if (sctx.exited) {
            cpu->halted = true;
            cpu->exit_code = sctx.exit_code;
        }
        return 0;
    }

    if (op2 == 0x34) { /* SYSENTER (32-bit fallback) */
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

    if (op2 == 0x31) { /* RDTSC */
#ifdef _WIN32
        LARGE_INTEGER li;
        QueryPerformanceCounter(&li);
        uint64_t tsc = (uint64_t)li.QuadPart;
#else
        uint64_t tsc = mach_absolute_time();
#endif
        write_reg(cpu, R3_REG_RAX, 4, tsc & 0xFFFFFFFFULL, false);
        write_reg(cpu, R3_REG_RDX, 4, (tsc >> 32) & 0xFFFFFFFFULL, false);
        return 0;
    }

    if (op2 == 0xA2) { /* CPUID (essential for glibc & musl IFUNC feature detection) */
        uint32_t leaf = (uint32_t)(cpu->gpr[R3_REG_RAX] & 0xFFFFFFFFU);
        uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (leaf == 0) {
            eax = 7;
            ebx = 0x756e6547U; /* "Genu" */
            edx = 0x49656e69U; /* "ineI" */
            ecx = 0x6c65746eU; /* "ntel" */
        } else if (leaf == 1) {
            eax = 0x000006F1U;
            ebx = 0x00010800U; /* CLFLUSH 64B, 1 logical processor */
            ecx = 0x00000000U; /* Pure SSE2 baseline -> glibc selects SSE2 IFUNCs cleanly */
            edx = 0x078BFBFFU; /* FPU, TSC, CX8, CMOV, MMX, FXSR, SSE, SSE2 */
        } else if (leaf == 7) {
            eax = 0; ebx = 0; ecx = 0; edx = 0;
        } else if (leaf == 0x80000000U) {
            eax = 0x80000001U;
        } else if (leaf == 0x80000001U) {
            edx = cpu->mode_32 ? 0U : (1U << 29); /* LM (64-bit long mode) */
        }
        write_reg(cpu, R3_REG_RAX, 4, eax, false);
        write_reg(cpu, R3_REG_RBX, 4, ebx, false);
        write_reg(cpu, R3_REG_RCX, 4, ecx, false);
        write_reg(cpu, R3_REG_RDX, 4, edx, false);
        return 0;
    }

    if (op2 == 0x1E || op2 == 0x1F || (op2 >= 0x18 && op2 <= 0x1D)) {
        /* Multi-byte NOP, PREFETCH, and Intel CET ENDBR64 / ENDBR32 (F3 0F 1E FA/FB) */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        return decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr) ? 0 : -1;
    }

    if (op2 == 0xAE) { /* FXSAVE/FXRSTOR/LDMXCSR/STMXCSR/LFENCE/MFENCE/SFENCE/CLFLUSH */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned mod = (modrm >> 6) & 3;
        unsigned reg = (modrm >> 3) & 7;
        unsigned rm  = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        if (mod == 3) {
            if (reg >= 5) {
                __sync_synchronize(); /* LFENCE / MFENCE / SFENCE */
                return 0;
            }
            if (reg == 0) { write_reg(cpu, rm, pfx.rex_w ? 8 : 4, cpu->fs_base, pfx.has_rex); return 0; }
            if (reg == 1) { write_reg(cpu, rm, pfx.rex_w ? 8 : 4, cpu->gs_base, pfx.has_rex); return 0; }
            if (reg == 2) { cpu->fs_base = cpu->gpr[rm]; return 0; }
            if (reg == 3) { cpu->gs_base = cpu->gpr[rm]; return 0; }
            return 0;
        }
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (reg == 0 || reg == 4 || reg == 6) { /* FXSAVE / XSAVE / XSAVEOPT */
            uint8_t area[512] = {0};
            uint32_t mxcsr = 0x1F80U;
            memcpy(area + 0, &cpu->fpu_cw, 2);
            memcpy(area + 2, &cpu->fpu_sw, 2);
            memcpy(area + 24, &mxcsr, 4);
            for (int i = 0; i < 16; i++) memcpy(area + 160 + i * 16, cpu->xmm[i], 16);
            return r3_mem_write(img, addr, area, sizeof(area)) ? 0 : -1;
        } else if (reg == 1 || reg == 5) { /* FXRSTOR / XRSTOR */
            uint8_t area[512] = {0};
            if (!r3_mem_read(img, addr, area, sizeof(area))) return -1;
            memcpy(&cpu->fpu_cw, area + 0, 2);
            memcpy(&cpu->fpu_sw, area + 2, 2);
            for (int i = 0; i < 16; i++) memcpy(cpu->xmm[i], area + 160 + i * 16, 16);
            return 0;
        } else if (reg == 2) { /* LDMXCSR m32 */
            uint32_t mxcsr = 0;
            return r3_mem_read_u32(img, addr, &mxcsr) ? 0 : -1;
        } else if (reg == 3) { /* STMXCSR m32 */
            return r3_mem_write_u32(img, addr, 0x1F80U) ? 0 : -1;
        }
        return 0; /* CLFLUSH */
    }

    if (op2 == 0x10 || op2 == 0x28 || op2 == 0x6F) { /* MOVUPS / MOVAPS / MOVDQU / MOVDQA xmm, xmm/m128 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (is_reg) {
            if (op2 == 0x10 && pfx.rep) memcpy(cpu->xmm[reg], cpu->xmm[rm_reg], 4);
            else if (op2 == 0x10 && pfx.repne) memcpy(cpu->xmm[reg], cpu->xmm[rm_reg], 8);
            else memcpy(cpu->xmm[reg], cpu->xmm[rm_reg], 16);
        } else {
            unsigned sz = (op2 == 0x10 && pfx.rep) ? 4 : (op2 == 0x10 && pfx.repne) ? 8 : 16;
            uint8_t tmp[16] = {0};
            if (!r3_mem_read(img, addr, tmp, sz)) return -1;
            memcpy(cpu->xmm[reg], tmp, 16);
        }
        return 0;
    }

    if (op2 == 0x11 || op2 == 0x29 || op2 == 0x7F) { /* MOVUPS / MOVAPS / MOVDQU / MOVDQA xmm/m128, xmm */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (is_reg) {
            if (op2 == 0x11 && pfx.rep) memcpy(cpu->xmm[rm_reg], cpu->xmm[reg], 4);
            else if (op2 == 0x11 && pfx.repne) memcpy(cpu->xmm[rm_reg], cpu->xmm[reg], 8);
            else memcpy(cpu->xmm[rm_reg], cpu->xmm[reg], 16);
        } else {
            unsigned sz = (op2 == 0x11 && pfx.rep) ? 4 : (op2 == 0x11 && pfx.repne) ? 8 : 16;
            if (!r3_mem_write(img, addr, cpu->xmm[reg], sz)) return -1;
        }
        return 0;
    }

    if (op2 == 0x6E) { /* MOVD / MOVQ xmm, r/m32/r/m64 */
        unsigned sz = pfx.rex_w ? 8 : 4;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, &val)) return -1;
        memset(cpu->xmm[reg], 0, 16);
        memcpy(cpu->xmm[reg], &val, sz);
        return 0;
    }

    if (op2 == 0x7E) {
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (pfx.rep) { /* F3 0F 7E: MOVQ xmm, xmm/m64 (LOAD) */
            uint64_t val = 0;
            if (is_reg) memcpy(&val, cpu->xmm[rm_reg], 8);
            else if (!r3_mem_read_u64(img, addr, &val)) return -1;
            memset(cpu->xmm[reg], 0, 16);
            memcpy(cpu->xmm[reg], &val, 8);
            return 0;
        }
        unsigned sz = pfx.rex_w ? 8 : 4;
        uint64_t val = 0;
        memcpy(&val, cpu->xmm[reg], sz);
        return write_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, val) ? 0 : -1;
    }

    if (op2 == 0x60 || op2 == 0x61 || op2 == 0x62 || op2 == 0x68 || op2 == 0x69 || op2 == 0x6A || op2 == 0x6D) {
        /* PUNPCKLBW/WD/DQ and PUNPCKHBW/WD/DQ/QDQ */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t s[16] = {0}, d[16], r[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (op2 == 0x60) { for (int i = 0; i < 8; i++) { r[i*2] = d[i]; r[i*2+1] = s[i]; } }
        else if (op2 == 0x61) { for (int i = 0; i < 4; i++) { memcpy(r+i*4, d+i*2, 2); memcpy(r+i*4+2, s+i*2, 2); } }
        else if (op2 == 0x62) { for (int i = 0; i < 2; i++) { memcpy(r+i*8, d+i*4, 4); memcpy(r+i*8+4, s+i*4, 4); } }
        else if (op2 == 0x68) { for (int i = 0; i < 8; i++) { r[i*2] = d[8+i]; r[i*2+1] = s[8+i]; } }
        else if (op2 == 0x69) { for (int i = 0; i < 4; i++) { memcpy(r+i*4, d+8+i*2, 2); memcpy(r+i*4+2, s+8+i*2, 2); } }
        else if (op2 == 0x6A) { for (int i = 0; i < 2; i++) { memcpy(r+i*8, d+8+i*4, 4); memcpy(r+i*8+4, s+8+i*4, 4); } }
        else { memcpy(r, d + 8, 8); memcpy(r + 8, s + 8, 8); }
        memcpy(cpu->xmm[reg], r, 16);
        return 0;
    }

    if (op2 == 0xC5) { /* PEXTRW r, xmm, imm8 */
        uint8_t modrm = 0, imm = 0;
        if (!fetch_u8(img, cpu, &modrm) || !fetch_u8(img, cpu, &imm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        unsigned rm = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        uint16_t w = 0;
        memcpy(&w, cpu->xmm[rm] + ((imm & 7) * 2), 2);
        write_reg(cpu, reg, pfx.rex_w ? 8 : 4, w, pfx.has_rex);
        return 0;
    }

    if (op2 == 0xC4) { /* PINSRW xmm, r/m16, imm8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (!fetch_u8(img, cpu, &imm)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, is_reg ? 4 : 2, pfx.has_rex, &val)) return -1;
        uint16_t w = (uint16_t)val;
        memcpy(cpu->xmm[reg] + ((imm & 7) * 2), &w, 2);
        return 0;
    }

    if (op2 == 0xC2) { /* CMPPS / CMPPD / CMPSS / CMPSD xmm, xmm/m, imm8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (!fetch_u8(img, cpu, &imm)) return -1;
        uint8_t cc = imm & 7;
        if (pfx.rep || pfx.repne) {
            bool is_dbl = pfx.repne;
            double a = 0, b = 0;
            if (is_dbl) {
                memcpy(&a, cpu->xmm[reg], 8);
                if (is_reg) memcpy(&b, cpu->xmm[rm_reg], 8);
                else if (!r3_mem_read(img, addr, &b, 8)) return -1;
            } else {
                float fa = 0, fb = 0;
                memcpy(&fa, cpu->xmm[reg], 4);
                if (is_reg) memcpy(&fb, cpu->xmm[rm_reg], 4);
                else if (!r3_mem_read(img, addr, &fb, 4)) return -1;
                a = fa; b = fb;
            }
            bool u = isnan(a) || isnan(b);
            bool cond = (cc == 0) ? (!u && a == b)
                      : (cc == 1) ? (!u && a < b)
                      : (cc == 2) ? (!u && a <= b)
                      : (cc == 3) ? u
                      : (cc == 4) ? (u || a != b)
                      : (cc == 5) ? (u || a >= b)
                      : (cc == 6) ? (u || a > b) : !u;
            if (is_dbl) { uint64_t v = cond ? ~0ULL : 0ULL; memcpy(cpu->xmm[reg], &v, 8); }
            else        { uint32_t v = cond ? ~0U : 0U;   memcpy(cpu->xmm[reg], &v, 4); }
        } else if (pfx.op_size_16) {
            double a[2], b[2] = {0, 0};
            memcpy(a, cpu->xmm[reg], 16);
            if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
            else if (!r3_mem_read(img, addr, b, 16)) return -1;
            for (int i = 0; i < 2; i++) {
                bool u = isnan(a[i]) || isnan(b[i]);
                bool cond = (cc == 0) ? (!u && a[i] == b[i]) : (cc == 1) ? (!u && a[i] < b[i])
                          : (cc == 2) ? (!u && a[i] <= b[i]) : (cc == 3) ? u
                          : (cc == 4) ? (u || a[i] != b[i]) : (cc == 5) ? (u || a[i] >= b[i])
                          : (cc == 6) ? (u || a[i] > b[i]) : !u;
                uint64_t v = cond ? ~0ULL : 0ULL;
                memcpy(cpu->xmm[reg] + i * 8, &v, 8);
            }
        } else {
            float a[4], b[4] = {0, 0, 0, 0};
            memcpy(a, cpu->xmm[reg], 16);
            if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
            else if (!r3_mem_read(img, addr, b, 16)) return -1;
            for (int i = 0; i < 4; i++) {
                bool u = isnan(a[i]) || isnan(b[i]);
                bool cond = (cc == 0) ? (!u && a[i] == b[i]) : (cc == 1) ? (!u && a[i] < b[i])
                          : (cc == 2) ? (!u && a[i] <= b[i]) : (cc == 3) ? u
                          : (cc == 4) ? (u || a[i] != b[i]) : (cc == 5) ? (u || a[i] >= b[i])
                          : (cc == 6) ? (u || a[i] > b[i]) : !u;
                uint32_t v = cond ? ~0U : 0U;
                memcpy(cpu->xmm[reg] + i * 4, &v, 4);
            }
        }
        return 0;
    }

    if (op2 == 0x6C) { /* PUNPCKLQDQ xmm, xmm/m128 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t src[16] = {0};
        if (is_reg) memcpy(src, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, src, 16)) return -1;
        memcpy(cpu->xmm[reg] + 8, src, 8);
        return 0;
    }

    if (op2 == 0x2E || op2 == 0x2F) { /* UCOMISS/UCOMISD / COMISS/COMISD */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        double a = 0, b = 0;
        if (pfx.op_size_16) {
            memcpy(&a, cpu->xmm[reg], 8);
            if (is_reg) memcpy(&b, cpu->xmm[rm_reg], 8);
            else if (!r3_mem_read(img, addr, &b, 8)) return -1;
        } else {
            float fa = 0, fb = 0;
            memcpy(&fa, cpu->xmm[reg], 4);
            if (is_reg) memcpy(&fb, cpu->xmm[rm_reg], 4);
            else if (!r3_mem_read(img, addr, &fb, 4)) return -1;
            a = fa; b = fb;
        }
        cpu->rflags &= ~(R3_ZF | R3_PF | R3_CF | R3_OF | R3_SF | R3_AF);
        if (isnan(a) || isnan(b)) cpu->rflags |= R3_ZF | R3_PF | R3_CF;
        else if (a == b) cpu->rflags |= R3_ZF;
        else if (a < b) cpu->rflags |= R3_CF;
        return 0;
    }

    if (op2 == 0x2A) { /* CVTSI2SS / CVTSI2SD xmm, r/m */
        unsigned sz = pfx.rex_w ? 8 : 4;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t raw = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, &raw)) return -1;
        int64_t sv = (sz == 8) ? (int64_t)raw : (int64_t)(int32_t)raw;
        if (pfx.repne) { double d = (double)sv; memcpy(cpu->xmm[reg], &d, 8); }
        else { float f = (float)sv; memcpy(cpu->xmm[reg], &f, 4); }
        return 0;
    }

    if (op2 == 0x2C || op2 == 0x2D) { /* CVTTSS2SI / CVTTSD2SI / CVTSS2SI / CVTSD2SI */
        unsigned sz = pfx.rex_w ? 8 : 4;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        double v = 0;
        if (pfx.repne) {
            if (is_reg) memcpy(&v, cpu->xmm[rm_reg], 8);
            else if (!r3_mem_read(img, addr, &v, 8)) return -1;
        } else {
            float f = 0;
            if (is_reg) memcpy(&f, cpu->xmm[rm_reg], 4);
            else if (!r3_mem_read(img, addr, &f, 4)) return -1;
            v = f;
        }
        double rv = (op2 == 0x2C) ? trunc(v) : round(v);
        int64_t iv;
        if (sz == 8) {
            if (isnan(rv) || rv >= 9223372036854775808.0 || rv < -9223372036854775808.0) {
                iv = (int64_t)0x8000000000000000ULL;
            } else {
                iv = (int64_t)rv;
            }
        } else {
            if (isnan(rv) || rv > 2147483647.0 || rv < -2147483648.0) {
                iv = (int64_t)(int32_t)0x80000000U;
            } else {
                iv = (int64_t)(int32_t)rv;
            }
        }
        write_reg(cpu, reg, sz, (uint64_t)iv, pfx.has_rex);
        return 0;
    }

    if (op2 == 0x58 || op2 == 0x5C || op2 == 0x59 || op2 == 0x5E || op2 == 0x51 || op2 == 0x5A || op2 == 0x5D || op2 == 0x5F) {
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (pfx.repne) { /* 0xF2: SD (scalar double, low 64 bits) */
            double a = 0, b = 0;
            memcpy(&a, cpu->xmm[reg], 8);
            if (is_reg) memcpy(&b, cpu->xmm[rm_reg], 8);
            else if (!r3_mem_read(img, addr, &b, 8)) return -1;
            if (op2 == 0x5A) { float f = (float)b; memcpy(cpu->xmm[reg], &f, 4); }
            else {
                if (op2 == 0x58) a += b;
                else if (op2 == 0x5C) a -= b;
                else if (op2 == 0x59) a *= b;
                else if (op2 == 0x5E) a /= b;
                else if (op2 == 0x5D) a = (a < b) ? a : b;
                else if (op2 == 0x5F) a = (a > b) ? a : b;
                else a = sqrt(b);
                memcpy(cpu->xmm[reg], &a, 8);
            }
        } else if (pfx.rep) { /* 0xF3: SS (scalar single, low 32 bits) */
            float a = 0, b = 0;
            memcpy(&a, cpu->xmm[reg], 4);
            if (is_reg) memcpy(&b, cpu->xmm[rm_reg], 4);
            else if (!r3_mem_read(img, addr, &b, 4)) return -1;
            if (op2 == 0x5A) { double d = (double)b; memcpy(cpu->xmm[reg], &d, 8); }
            else {
                if (op2 == 0x58) a += b;
                else if (op2 == 0x5C) a -= b;
                else if (op2 == 0x59) a *= b;
                else if (op2 == 0x5E) a /= b;
                else if (op2 == 0x5D) a = (a < b) ? a : b;
                else if (op2 == 0x5F) a = (a > b) ? a : b;
                else a = sqrtf(b);
                memcpy(cpu->xmm[reg], &a, 4);
            }
        } else if (pfx.op_size_16) { /* 0x66: PD (packed double, 2 lanes) */
            double a[2] = {0}, b[2] = {0};
            memcpy(a, cpu->xmm[reg], 16);
            if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
            else if (!r3_mem_read(img, addr, b, 16)) return -1;
            if (op2 == 0x5A) { /* CVTPD2PS */
                float out[4] = { (float)b[0], (float)b[1], 0.0f, 0.0f };
                memcpy(cpu->xmm[reg], out, 16);
            } else {
                for (int i = 0; i < 2; i++) {
                    if (op2 == 0x58) a[i] += b[i];
                    else if (op2 == 0x5C) a[i] -= b[i];
                    else if (op2 == 0x59) a[i] *= b[i];
                    else if (op2 == 0x5E) a[i] /= b[i];
                    else if (op2 == 0x5D) a[i] = (a[i] < b[i]) ? a[i] : b[i];
                    else if (op2 == 0x5F) a[i] = (a[i] > b[i]) ? a[i] : b[i];
                    else a[i] = sqrt(b[i]);
                }
                memcpy(cpu->xmm[reg], a, 16);
            }
        } else { /* No prefix: PS (packed single, 4 lanes) */
            float a[4] = {0}, b[4] = {0};
            memcpy(a, cpu->xmm[reg], 16);
            if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
            else if (!r3_mem_read(img, addr, b, 16)) return -1;
            if (op2 == 0x5A) { /* CVTPS2PD */
                double out[2] = { (double)b[0], (double)b[1] };
                memcpy(cpu->xmm[reg], out, 16);
            } else {
                for (int i = 0; i < 4; i++) {
                    if (op2 == 0x58) a[i] += b[i];
                    else if (op2 == 0x5C) a[i] -= b[i];
                    else if (op2 == 0x59) a[i] *= b[i];
                    else if (op2 == 0x5E) a[i] /= b[i];
                    else if (op2 == 0x5D) a[i] = (a[i] < b[i]) ? a[i] : b[i];
                    else if (op2 == 0x5F) a[i] = (a[i] > b[i]) ? a[i] : b[i];
                    else a[i] = sqrtf(b[i]);
                }
                memcpy(cpu->xmm[reg], a, 16);
            }
        }
        return 0;
    }

    if (op2 == 0xD5 || op2 == 0xF4 || op2 == 0x67 || op2 == 0xDC || op2 == 0xD8 || op2 == 0x14) {
        /* PMULLW (0xD5), PMULUDQ (0xF4), PACKUSWB (0x67), PADDUSB (0xDC), PSUBUSB (0xD8), UNPCKLPS/PD (0x14) */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t d[16], s[16] = {0}, out[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;

        if (op2 == 0xD5) { /* PMULLW */
            for (int i = 0; i < 8; i++) {
                int16_t a, b; memcpy(&a, d + i * 2, 2); memcpy(&b, s + i * 2, 2);
                uint16_t r = (uint16_t)(a * b);
                memcpy(out + i * 2, &r, 2);
            }
        } else if (op2 == 0xF4) { /* PMULUDQ */
            for (int i = 0; i < 2; i++) {
                uint32_t a, b; memcpy(&a, d + i * 8, 4); memcpy(&b, s + i * 8, 4);
                uint64_t r = (uint64_t)a * (uint64_t)b;
                memcpy(out + i * 8, &r, 8);
            }
        } else if (op2 == 0x67) { /* PACKUSWB */
            for (int i = 0; i < 8; i++) {
                int16_t a, b; memcpy(&a, d + i * 2, 2); memcpy(&b, s + i * 2, 2);
                out[i]     = (a < 0) ? 0 : (a > 255) ? 255 : (uint8_t)a;
                out[i + 8] = (b < 0) ? 0 : (b > 255) ? 255 : (uint8_t)b;
            }
        } else if (op2 == 0xDC) { /* PADDUSB */
            for (int i = 0; i < 16; i++) {
                uint16_t sum = (uint16_t)d[i] + (uint16_t)s[i];
                out[i] = sum > 255 ? 255 : (uint8_t)sum;
            }
        } else if (op2 == 0xD8) { /* PSUBUSB */
            for (int i = 0; i < 16; i++) {
                out[i] = (d[i] > s[i]) ? (uint8_t)(d[i] - s[i]) : 0;
            }
        } else if (op2 == 0x14) { /* UNPCKLPS / UNPCKLPD */
            if (pfx.op_size_16) {
                memcpy(out + 0, d + 0, 8);
                memcpy(out + 8, s + 0, 8);
            } else {
                memcpy(out + 0,  d + 0, 4);
                memcpy(out + 4,  s + 0, 4);
                memcpy(out + 8,  d + 4, 4);
                memcpy(out + 12, s + 4, 4);
            }
        }
        memcpy(cpu->xmm[reg], out, 16);
        return 0;
    }

    if (op2 == 0x54 || op2 == 0x55 || op2 == 0x56) { /* ANDPS/ANDNPS/ORPS */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t s[16] = {0};
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        for (int i = 0; i < 16; i++) {
            if (op2 == 0x54) cpu->xmm[reg][i] &= s[i];
            else if (op2 == 0x55) cpu->xmm[reg][i] = (uint8_t)(~cpu->xmm[reg][i] & s[i]);
            else cpu->xmm[reg][i] |= s[i];
        }
        return 0;
    }

    if (op2 == 0x50) { /* MOVMSKPS (no pfx) / MOVMSKPD (66) */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        unsigned rm = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        uint64_t mask = 0;
        if (pfx.op_size_16) {
            if (cpu->xmm[rm][7] & 0x80) mask |= 1;
            if (cpu->xmm[rm][15] & 0x80) mask |= 2;
        } else {
            for (int i = 0; i < 4; i++) {
                if (cpu->xmm[rm][i * 4 + 3] & 0x80) mask |= (1ULL << i);
            }
        }
        cpu->gpr[reg] = mask;
        return 0;
    }

    if (op2 == 0xEF || op2 == 0x57 || op2 == 0xEB || op2 == 0xDB || op2 == 0xDF) { /* PXOR/XORPS/POR/PAND/PANDN */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t src[16] = {0};
        if (is_reg) memcpy(src, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, src, 16)) return -1;
        if (op2 == 0xEB) {
            for (int i = 0; i < 16; i++) cpu->xmm[reg][i] |= src[i];
        } else if (op2 == 0xDB) {
            for (int i = 0; i < 16; i++) cpu->xmm[reg][i] &= src[i];
        } else if (op2 == 0xDF) {
            for (int i = 0; i < 16; i++) cpu->xmm[reg][i] = (uint8_t)(~cpu->xmm[reg][i] & src[i]);
        } else {
            for (int i = 0; i < 16; i++) cpu->xmm[reg][i] ^= src[i];
        }
        return 0;
    }

    /* SSE2 packed byte/word/dword arithmetic & min/max/cmpgt for glibc string routines */
    if (op2 == 0xDA || op2 == 0xDE || op2 == 0xF8 || op2 == 0xF9 || op2 == 0xFA ||
        op2 == 0xFC || op2 == 0xFD || op2 == 0xFE || op2 == 0x64 || op2 == 0x65 || op2 == 0x66) {
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t d[16], s[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;

        if (op2 == 0xDA) { for (int i = 0; i < 16; i++) d[i] = d[i] < s[i] ? d[i] : s[i]; } /* PMINUB */
        else if (op2 == 0xDE) { for (int i = 0; i < 16; i++) d[i] = d[i] > s[i] ? d[i] : s[i]; } /* PMAXUB */
        else if (op2 == 0xF8) { for (int i = 0; i < 16; i++) d[i] = (uint8_t)(d[i] - s[i]); } /* PSUBB */
        else if (op2 == 0xFC) { for (int i = 0; i < 16; i++) d[i] = (uint8_t)(d[i] + s[i]); } /* PADDB */
        else if (op2 == 0x64) { for (int i = 0; i < 16; i++) d[i] = ((int8_t)d[i] > (int8_t)s[i]) ? 0xFF : 0x00; } /* PCMPGTB */
        else if (op2 == 0xF9 || op2 == 0xFD || op2 == 0x65) {
            for (int i = 0; i < 8; i++) {
                uint16_t a, b, r; memcpy(&a, d+i*2, 2); memcpy(&b, s+i*2, 2);
                if (op2 == 0xF9) r = (uint16_t)(a - b);
                else if (op2 == 0xFD) r = (uint16_t)(a + b);
                else r = ((int16_t)a > (int16_t)b) ? 0xFFFFU : 0U;
                memcpy(d+i*2, &r, 2);
            }
        } else {
            for (int i = 0; i < 4; i++) {
                uint32_t a, b, r; memcpy(&a, d+i*4, 4); memcpy(&b, s+i*4, 4);
                if (op2 == 0xFA) r = a - b;
                else if (op2 == 0xFE) r = a + b;
                else r = ((int32_t)a > (int32_t)b) ? 0xFFFFFFFFU : 0U;
                memcpy(d+i*4, &r, 4);
            }
        }
        memcpy(cpu->xmm[reg], d, 16);
        return 0;
    }

    if (op2 == 0x12) { /* MOVHLPS / MOVLPS / MOVLPD xmm, xmm/m64 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (is_reg) memcpy(cpu->xmm[reg], cpu->xmm[rm_reg] + 8, 8);
        else if (!r3_mem_read(img, addr, cpu->xmm[reg], 8)) return -1;
        return 0;
    }

    if (op2 == 0x13) { /* MOVLPS / MOVLPD m64, xmm */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (!is_reg && !r3_mem_write(img, addr, cpu->xmm[reg], 8)) return -1;
        return 0;
    }

    if (op2 == 0x16) { /* MOVLHPS / MOVHPS / MOVHPD xmm, xmm/m64 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (is_reg) memcpy(cpu->xmm[reg] + 8, cpu->xmm[rm_reg], 8);
        else if (!r3_mem_read(img, addr, cpu->xmm[reg] + 8, 8)) return -1;
        return 0;
    }

    if (op2 == 0x17) { /* MOVHPS / MOVHPD m64, xmm */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (!is_reg && !r3_mem_write(img, addr, cpu->xmm[reg] + 8, 8)) return -1;
        return 0;
    }

    if (op2 == 0xD6) { /* 66 0F D6: MOVQ xmm/m64, xmm */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (is_reg) {
            uint64_t v = 0;
            memcpy(&v, cpu->xmm[reg], 8);
            memset(cpu->xmm[rm_reg], 0, 16);
            memcpy(cpu->xmm[rm_reg], &v, 8);
        } else {
            if (!r3_mem_write(img, addr, cpu->xmm[reg], 8)) return -1;
        }
        return 0;
    }

    if (op2 == 0xD4 || op2 == 0xFB) { /* PADDQ / PSUBQ xmm, xmm/m128 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t d[2], s[2] = {0, 0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (op2 == 0xD4) { d[0] += s[0]; d[1] += s[1]; }
        else { d[0] -= s[0]; d[1] -= s[1]; }
        memcpy(cpu->xmm[reg], d, 16);
        return 0;
    }

    if (op2 == 0xC6) { /* SHUFPS / SHUFPD xmm, xmm/m128, imm8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (!fetch_u8(img, cpu, &imm)) return -1;
        uint8_t src[16] = {0}, dst[16] = {0};
        if (is_reg) memcpy(src, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, src, 16)) return -1;

        if (pfx.op_size_16) {
            uint64_t d[2], s[2], r[2];
            memcpy(d, cpu->xmm[reg], 16); memcpy(s, src, 16);
            r[0] = d[imm & 1]; r[1] = s[(imm >> 1) & 1];
            memcpy(dst, r, 16);
        } else {
            uint32_t d[4], s[4], r[4];
            memcpy(d, cpu->xmm[reg], 16); memcpy(s, src, 16);
            r[0] = d[(imm >> 0) & 3]; r[1] = d[(imm >> 2) & 3];
            r[2] = s[(imm >> 4) & 3]; r[3] = s[(imm >> 6) & 3];
            memcpy(dst, r, 16);
        }
        memcpy(cpu->xmm[reg], dst, 16);
        return 0;
    }

    if (op2 == 0x70) { /* PSHUFD / PSHUFHW / PSHUFLW xmm, xmm/m128, imm8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (!fetch_u8(img, cpu, &imm)) return -1;
        uint8_t src[16] = {0}, dst[16] = {0};
        if (is_reg) memcpy(src, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, src, 16)) return -1;

        if (pfx.rep) {
            uint16_t s[8], d[8];
            memcpy(s, src, 16); memcpy(d, s, 8);
            for (int i = 0; i < 4; i++) d[4 + i] = s[4 + ((imm >> (i * 2)) & 3)];
            memcpy(dst, d, 16);
        } else if (pfx.repne) {
            uint16_t s[8], d[8];
            memcpy(s, src, 16);
            for (int i = 0; i < 4; i++) d[i] = s[(imm >> (i * 2)) & 3];
            memcpy(d + 4, s + 4, 8);
            memcpy(dst, d, 16);
        } else {
            uint32_t s[4], d[4];
            memcpy(s, src, 16);
            for (int i = 0; i < 4; i++) d[i] = s[(imm >> (i * 2)) & 3];
            memcpy(dst, d, 16);
        }
        memcpy(cpu->xmm[reg], dst, 16);
        return 0;
    }

    if (op2 == 0x74 || op2 == 0x75 || op2 == 0x76) { /* PCMPEQB / PCMPEQW / PCMPEQD */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t d[16], s[16] = {0}, r[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (op2 == 0x74) {
            for (int i = 0; i < 16; i++) r[i] = (d[i] == s[i]) ? 0xFF : 0x00;
        } else if (op2 == 0x75) {
            for (int i = 0; i < 8; i++) {
                uint16_t a, b; memcpy(&a, d + i*2, 2); memcpy(&b, s + i*2, 2);
                uint16_t v = (a == b) ? 0xFFFF : 0; memcpy(r + i*2, &v, 2);
            }
        } else {
            for (int i = 0; i < 4; i++) {
                uint32_t a, b; memcpy(&a, d + i*4, 4); memcpy(&b, s + i*4, 4);
                uint32_t v = (a == b) ? 0xFFFFFFFFU : 0; memcpy(r + i*4, &v, 4);
            }
        }
        memcpy(cpu->xmm[reg], r, 16);
        return 0;
    }

    if (op2 == 0xC5) { /* PEXTRW r, xmm, imm8 */
        uint8_t modrm = 0, imm = 0;
        if (!fetch_u8(img, cpu, &modrm) || !fetch_u8(img, cpu, &imm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        unsigned rm = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        uint16_t w = 0;
        memcpy(&w, cpu->xmm[rm] + ((imm & 7) * 2), 2);
        write_reg(cpu, reg, pfx.rex_w ? 8 : 4, w, pfx.has_rex);
        return 0;
    }

    if (op2 == 0xC4) { /* PINSRW xmm, r/m16, imm8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (!fetch_u8(img, cpu, &imm)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, is_reg ? 4 : 2, pfx.has_rex, &val)) return -1;
        uint16_t w = (uint16_t)val;
        memcpy(cpu->xmm[reg] + ((imm & 7) * 2), &w, 2);
        return 0;
    }

    if (op2 == 0xC2) { /* CMPPS / CMPPD / CMPSS / CMPSD xmm, xmm/m, imm8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (!fetch_u8(img, cpu, &imm)) return -1;
        uint8_t cc = imm & 7;
        if (pfx.rep || pfx.repne) {
            bool is_dbl = pfx.repne;
            double a = 0, b = 0;
            if (is_dbl) {
                memcpy(&a, cpu->xmm[reg], 8);
                if (is_reg) memcpy(&b, cpu->xmm[rm_reg], 8);
                else if (!r3_mem_read(img, addr, &b, 8)) return -1;
            } else {
                float fa = 0, fb = 0;
                memcpy(&fa, cpu->xmm[reg], 4);
                if (is_reg) memcpy(&fb, cpu->xmm[rm_reg], 4);
                else if (!r3_mem_read(img, addr, &fb, 4)) return -1;
                a = fa; b = fb;
            }
            bool u = isnan(a) || isnan(b);
            bool cond = (cc == 0) ? (!u && a == b)
                      : (cc == 1) ? (!u && a < b)
                      : (cc == 2) ? (!u && a <= b)
                      : (cc == 3) ? u
                      : (cc == 4) ? (u || a != b)
                      : (cc == 5) ? (u || a >= b)
                      : (cc == 6) ? (u || a > b) : !u;
            if (is_dbl) { uint64_t v = cond ? ~0ULL : 0ULL; memcpy(cpu->xmm[reg], &v, 8); }
            else        { uint32_t v = cond ? ~0U : 0U;   memcpy(cpu->xmm[reg], &v, 4); }
        } else if (pfx.op_size_16) {
            double a[2], b[2] = {0, 0};
            memcpy(a, cpu->xmm[reg], 16);
            if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
            else if (!r3_mem_read(img, addr, b, 16)) return -1;
            for (int i = 0; i < 2; i++) {
                bool u = isnan(a[i]) || isnan(b[i]);
                bool cond = (cc == 0) ? (!u && a[i] == b[i]) : (cc == 1) ? (!u && a[i] < b[i])
                          : (cc == 2) ? (!u && a[i] <= b[i]) : (cc == 3) ? u
                          : (cc == 4) ? (u || a[i] != b[i]) : (cc == 5) ? (u || a[i] >= b[i])
                          : (cc == 6) ? (u || a[i] > b[i]) : !u;
                uint64_t v = cond ? ~0ULL : 0ULL;
                memcpy(cpu->xmm[reg] + i * 8, &v, 8);
            }
        } else {
            float a[4], b[4] = {0, 0, 0, 0};
            memcpy(a, cpu->xmm[reg], 16);
            if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
            else if (!r3_mem_read(img, addr, b, 16)) return -1;
            for (int i = 0; i < 4; i++) {
                bool u = isnan(a[i]) || isnan(b[i]);
                bool cond = (cc == 0) ? (!u && a[i] == b[i]) : (cc == 1) ? (!u && a[i] < b[i])
                          : (cc == 2) ? (!u && a[i] <= b[i]) : (cc == 3) ? u
                          : (cc == 4) ? (u || a[i] != b[i]) : (cc == 5) ? (u || a[i] >= b[i])
                          : (cc == 6) ? (u || a[i] > b[i]) : !u;
                uint32_t v = cond ? ~0U : 0U;
                memcpy(cpu->xmm[reg] + i * 4, &v, 4);
            }
        }
        return 0;
    }

    if (op2 == 0xD7) { /* PMOVMSKB r, xmm */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        unsigned rm = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        uint32_t mask = 0;
        for (int i = 0; i < 16; i++) {
            if (cpu->xmm[rm][i] & 0x80) mask |= (1U << i);
        }
        write_reg(cpu, reg, pfx.rex_w ? 8 : 4, mask, pfx.has_rex);
        return 0;
    }

    if (op2 == 0x71 || op2 == 0x72) { /* PSRL/PSRA/PSLL W/D xmm, imm8 */
        uint8_t modrm = 0, imm = 0;
        if (!fetch_u8(img, cpu, &modrm) || !fetch_u8(img, cpu, &imm)) return -1;
        unsigned sop = (modrm >> 3) & 7;
        unsigned rm = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        if (op2 == 0x72) {
            uint32_t d[4];
            memcpy(d, cpu->xmm[rm], 16);
            for (int i = 0; i < 4; i++) {
                if (sop == 2) d[i] = (imm >= 32) ? 0 : (d[i] >> imm);
                else if (sop == 4) d[i] = (imm >= 32) ? (uint32_t)((int32_t)d[i] >> 31) : (uint32_t)((int32_t)d[i] >> imm);
                else if (sop == 6) d[i] = (imm >= 32) ? 0 : (d[i] << imm);
            }
            memcpy(cpu->xmm[rm], d, 16);
        } else {
            uint16_t w[8];
            memcpy(w, cpu->xmm[rm], 16);
            for (int i = 0; i < 8; i++) {
                if (sop == 2) w[i] = (imm >= 16) ? 0 : (uint16_t)(w[i] >> imm);
                else if (sop == 4) w[i] = (imm >= 16) ? (uint16_t)((int16_t)w[i] >> 15) : (uint16_t)((int16_t)w[i] >> imm);
                else if (sop == 6) w[i] = (imm >= 16) ? 0 : (uint16_t)(w[i] << imm);
            }
            memcpy(cpu->xmm[rm], w, 16);
        }
        return 0;
    }

    if (op2 == 0x73) { /* PSRLQ/PSRLDQ/PSLLQ/PSLLDQ xmm, imm8 */
        uint8_t modrm = 0, imm = 0;
        if (!fetch_u8(img, cpu, &modrm) || !fetch_u8(img, cpu, &imm)) return -1;
        unsigned sop = (modrm >> 3) & 7;
        unsigned rm = (modrm & 7) | (pfx.rex_b ? 8 : 0);
        if (sop == 3) {
            uint8_t tmp[16] = {0};
            if (imm < 16) memcpy(tmp, cpu->xmm[rm] + imm, 16 - imm);
            memcpy(cpu->xmm[rm], tmp, 16);
        } else if (sop == 7) {
            uint8_t tmp[16] = {0};
            if (imm < 16) memcpy(tmp + imm, cpu->xmm[rm], 16 - imm);
            memcpy(cpu->xmm[rm], tmp, 16);
        } else if (sop == 2 || sop == 6) {
            uint64_t q[2];
            memcpy(q, cpu->xmm[rm], 16);
            if (imm >= 64) { q[0] = 0; q[1] = 0; }
            else if (sop == 2) { q[0] >>= imm; q[1] >>= imm; }
            else { q[0] <<= imm; q[1] <<= imm; }
            memcpy(cpu->xmm[rm], q, 16);
        }
        return 0;
    }

    if (op2 >= 0xC8 && op2 <= 0xCF) { /* BSWAP r32 / r64 */
        unsigned reg = (op2 - 0xC8) | (pfx.rex_b ? 8 : 0);
        if (pfx.rex_w) {
            cpu->gpr[reg] = __builtin_bswap64(cpu->gpr[reg]);
        } else {
            write_reg(cpu, reg, 4, __builtin_bswap32((uint32_t)cpu->gpr[reg]), pfx.has_rex);
        }
        return 0;
    }

    if (op2 >= 0x80 && op2 <= 0x8F) { /* Jcc rel32 */
        uint32_t rel = 0;
        if (!fetch_u32(img, cpu, &rel)) return -1;
        if (eval_cond(cpu, op2 & 0xF)) {
            cpu->rip += (uint64_t)(int64_t)(int32_t)rel;
            if (cpu->mode_32) cpu->rip &= 0xFFFFFFFFULL;
        }
        return 0;
    }

    if (op2 >= 0x90 && op2 <= 0x9F) { /* SETcc r/m8 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t v = eval_cond(cpu, op2 & 0xF) ? 1 : 0;
        return write_rm(img, cpu, is_reg, rm_reg, addr, 1, pfx.has_rex, v) ? 0 : -1;
    }

    if (op2 >= 0x40 && op2 <= 0x4F) { /* CMOVcc r, r/m */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &val)) return -1;
        if (eval_cond(cpu, op2 & 0xF)) {
            write_reg(cpu, reg, op_size, val, pfx.has_rex);
        } else if (op_size == 4) {
            /* 32-bit CMOV always zero-extends destination even when not taken */
            cpu->gpr[reg] &= 0xFFFFFFFFULL;
        }
        return 0;
    }

    if (op2 == 0xAF) { /* IMUL r, r/m */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t a = read_reg(cpu, reg, op_size, pfx.has_rex), b = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &b)) return -1;
        bool ov = false;
        uint64_t res = 0;
        if (op_size == 8) {
            res = r3_mul_i64((int64_t)a, (int64_t)b, NULL, &ov);
        } else if (op_size == 4) {
            int64_t prod = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
            res = (uint64_t)(uint32_t)prod;
            ov = ((int64_t)(int32_t)prod != prod);
        } else {
            int32_t prod = (int32_t)(int16_t)a * (int32_t)(int16_t)b;
            res = (uint64_t)(uint16_t)prod;
            ov = ((int32_t)(int16_t)prod != prod);
        }
        write_reg(cpu, reg, op_size, res, pfx.has_rex);
        if (ov) cpu->rflags |= (R3_CF | R3_OF);
        else cpu->rflags &= ~(R3_CF | R3_OF);
        return 0;
    }

    if (op2 == 0xA4 || op2 == 0xAC || op2 == 0xA5 || op2 == 0xAD) { /* SHLD / SHRD r/m, r, imm8/CL */
        bool by_cl = (op2 == 0xA5 || op2 == 0xAD);
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, by_cl ? 0 : 1, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t imm = 0;
        if (by_cl) imm = (uint8_t)(cpu->gpr[R3_REG_RCX] & 0x3F);
        else if (!fetch_u8(img, cpu, &imm)) return -1;
        unsigned bits = op_size * 8;
        unsigned cnt = imm & (bits == 64 ? 63 : 31);
        if (op_size == 2 && cnt > 16) cnt %= 16;
        if (cnt > 0 && cnt <= bits) {
            uint64_t dst = 0, src = read_reg(cpu, reg, op_size, pfx.has_rex);
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &dst)) return -1;
            uint64_t m = mask_for_size(op_size);
            dst &= m; src &= m;
            bool is_left = (op2 == 0xA4 || op2 == 0xA5);
            uint64_t cf_bit = is_left
                ? ((dst >> (bits - cnt)) & 1ULL)
                : ((dst >> (cnt - 1)) & 1ULL);
            uint64_t res = (cnt == bits)
                ? src
                : (is_left
                    ? (((dst << cnt) | (src >> (bits - cnt))) & m)
                    : (((dst >> cnt) | (src << (bits - cnt))) & m));
            update_flags_logic(cpu, res, op_size);
            if (cf_bit) cpu->rflags |= R3_CF;
            else cpu->rflags &= ~R3_CF;
            if (!write_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, res)) return -1;
        }
        return 0;
    }

    if (op2 == 0xBA || op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB) { /* BT/BTS/BTR/BTC */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned bop = (op2 == 0xBA) ? ((modrm >> 3) & 7)
                     : (op2 == 0xA3) ? 4
                     : (op2 == 0xAB) ? 5
                     : (op2 == 0xB3) ? 6 : 7;
        unsigned imm_sz = (op2 == 0xBA) ? 1 : 0;
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea_imm(img, cpu, &pfx, modrm, imm_sz, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t bit_idx = 0;
        if (op2 == 0xBA) {
            uint8_t imm = 0;
            if (!fetch_u8(img, cpu, &imm)) return -1;
            bit_idx = imm;
        } else {
            unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
            bit_idx = read_reg(cpu, reg, op_size, pfx.has_rex);
        }
        unsigned bit_mask = (op_size == 8 ? 63 : (op_size == 2 ? 15 : 31));
        if (!is_reg && op2 != 0xBA) {
            int64_t signed_bit = (op_size == 8) ? (int64_t)bit_idx : (op_size == 2 ? (int64_t)(int16_t)bit_idx : (int64_t)(int32_t)bit_idx);
            int shift = (op_size == 8) ? 6 : (op_size == 2 ? 4 : 5);
            addr += (uint64_t)((signed_bit >> shift) * (int64_t)op_size);
        }
        uint64_t bit = bit_idx & bit_mask;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &val)) return -1;
        if (val & (1ULL << bit)) cpu->rflags |= R3_CF;
        else cpu->rflags &= ~R3_CF;
        if (bop == 5) val |= (1ULL << bit);
        else if (bop == 6) val &= ~(1ULL << bit);
        else if (bop == 7) val ^= (1ULL << bit);
        if (bop >= 5 && !write_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, val)) return -1;
        return 0;
    }

    if (op2 == 0xB0 || op2 == 0xB1) { /* CMPXCHG r/m, r */
        unsigned sz = (op2 == 0xB0) ? 1 : op_size;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t acc = read_reg(cpu, R3_REG_RAX, sz, pfx.has_rex);
        uint64_t dst = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, &dst)) return -1;
        uint64_t m = mask_for_size(sz);
        update_flags_sub(cpu, acc, dst, acc - dst, sz);
        if ((acc & m) == (dst & m)) {
            uint64_t src = read_reg(cpu, reg, sz, pfx.has_rex);
            if (!write_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, src)) return -1;
        } else {
            write_reg(cpu, R3_REG_RAX, sz, dst, pfx.has_rex);
        }
        return 0;
    }

    if (op2 == 0xC0 || op2 == 0xC1) { /* XADD r/m, r */
        unsigned sz = (op2 == 0xC0) ? 1 : op_size;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t dst = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, &dst)) return -1;
        uint64_t src = read_reg(cpu, reg, sz, pfx.has_rex);
        uint64_t sum = dst + src;
        update_flags_add(cpu, dst, src, sum, sz);
        write_reg(cpu, reg, sz, dst, pfx.has_rex);
        return write_rm(img, cpu, is_reg, rm_reg, addr, sz, pfx.has_rex, sum) ? 0 : -1;
    }

    if (op2 == 0xC7) { /* Group 9: CMPXCHG8B/16B (/1), RDRAND (/6), RDSEED (/7) */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned gop = (modrm >> 3) & 7;
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        if (gop == 1 && !is_reg && !pfx.rex_w) { /* CMPXCHG8B m64 */
            uint64_t mem64 = 0;
            if (!r3_mem_read_u64(img, addr, &mem64)) return -1;
            uint64_t edx_eax = ((cpu->gpr[R3_REG_RDX] & 0xFFFFFFFFULL) << 32)
                             | (cpu->gpr[R3_REG_RAX] & 0xFFFFFFFFULL);
            if (edx_eax == mem64) {
                uint64_t ecx_ebx = ((cpu->gpr[R3_REG_RCX] & 0xFFFFFFFFULL) << 32)
                                 | (cpu->gpr[R3_REG_RBX] & 0xFFFFFFFFULL);
                if (!r3_mem_write_u64(img, addr, ecx_ebx)) return -1;
                cpu->rflags |= R3_ZF;
            } else {
                write_reg(cpu, R3_REG_RAX, 4, mem64 & 0xFFFFFFFFULL, false);
                write_reg(cpu, R3_REG_RDX, 4, mem64 >> 32, false);
                cpu->rflags &= ~R3_ZF;
            }
            return 0;
        }
        if ((gop == 6 || gop == 7) && is_reg) { /* RDRAND / RDSEED */
            uint64_t rnd = 0;
            arc4random_buf(&rnd, sizeof(rnd));
            write_reg(cpu, rm_reg, op_size, rnd, pfx.has_rex);
            cpu->rflags = (cpu->rflags & ~(R3_OF | R3_SF | R3_ZF | R3_AF | R3_PF)) | R3_CF;
            return 0;
        }
    }

    if (op2 == 0xB8 && pfx.rep) { /* POPCNT r, r/m */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &val)) return -1;
        val &= mask_for_size(op_size);
        unsigned cnt = (unsigned)__builtin_popcountll(val);
        write_reg(cpu, reg, op_size, cnt, pfx.has_rex);
        cpu->rflags &= ~(R3_CF | R3_OF | R3_SF | R3_AF | R3_PF | R3_ZF);
        if (cnt == 0) cpu->rflags |= R3_ZF;
        return 0;
    }

    if (op2 == 0xBC || op2 == 0xBD) { /* BSF/TZCNT (0xBC) & BSR/LZCNT (0xBD) */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, op_size, pfx.has_rex, &val)) return -1;
        val &= mask_for_size(op_size);
        unsigned bits = op_size * 8;
        if (pfx.rep) { /* TZCNT / LZCNT */
            if (val == 0) {
                write_reg(cpu, reg, op_size, bits, pfx.has_rex);
                cpu->rflags = (cpu->rflags & ~R3_ZF) | R3_CF;
            } else {
                unsigned cnt = (op2 == 0xBC)
                    ? (unsigned)__builtin_ctzll(val)
                    : ((unsigned)__builtin_clzll(val) - (64U - bits));
                write_reg(cpu, reg, op_size, cnt, pfx.has_rex);
                cpu->rflags &= ~(R3_CF | R3_ZF);
                if (cnt == 0) cpu->rflags |= R3_ZF;
            }
            return 0;
        }
        if (val == 0) {
            cpu->rflags |= R3_ZF;
        } else {
            cpu->rflags &= ~R3_ZF;
            unsigned idx = 0;
            if (op2 == 0xBC) {
                while ((val & (1ULL << idx)) == 0) idx++;
            } else {
                idx = bits - 1;
                while ((val & (1ULL << idx)) == 0) idx--;
            }
            write_reg(cpu, reg, op_size, idx, pfx.has_rex);
        }
        return 0;
    }

    if (op2 == 0xB6 || op2 == 0xB7) { /* MOVZX */
        unsigned src_sz = (op2 == 0xB6) ? 1 : 2;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, src_sz, pfx.has_rex, &val)) return -1;
        write_reg(cpu, reg, op_size, val, pfx.has_rex);
        return 0;
    }

    if (op2 == 0xBE || op2 == 0xBF) { /* MOVSX */
        unsigned src_sz = (op2 == 0xBE) ? 1 : 2;
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t val = 0;
        if (!read_rm(img, cpu, is_reg, rm_reg, addr, src_sz, pfx.has_rex, &val)) return -1;
        uint64_t s = (src_sz == 1) ? (uint64_t)(int64_t)(int8_t)val : (uint64_t)(int64_t)(int16_t)val;
        write_reg(cpu, reg, op_size, s, pfx.has_rex);
        return 0;
    }

    if (op2 == 0x77 || op2 == 0x0E) { /* EMMS / FEMMS */
        cpu->fpu_top = 0;
        cpu->fpu_sw = 0;
        return 0;
    }

    if (op2 == 0x15) { /* UNPCKHPS / UNPCKHPD */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t s[16] = {0}, d[16] = {0}, out[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (pfx.op_size_16) {
            memcpy(out + 0, d + 8, 8);
            memcpy(out + 8, s + 8, 8);
        } else {
            memcpy(out + 0,  d + 8,  4);
            memcpy(out + 4,  s + 8,  4);
            memcpy(out + 8,  d + 12, 4);
            memcpy(out + 12, s + 12, 4);
        }
        memcpy(cpu->xmm[reg], out, 16);
        return 0;
    }

    if (op2 == 0x5B) { /* CVTDQ2PS / CVTPS2DQ / CVTTPS2DQ */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t s[16] = {0};
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (!pfx.op_size_16 && !pfx.rep) { /* CVTDQ2PS */
            int32_t iv[4]; float fv[4];
            memcpy(iv, s, 16);
            for (int i = 0; i < 4; i++) fv[i] = (float)iv[i];
            memcpy(cpu->xmm[reg], fv, 16);
        } else { /* CVTPS2DQ (66) / CVTTPS2DQ (F3) */
            float fv[4]; int32_t iv[4];
            memcpy(fv, s, 16);
            for (int i = 0; i < 4; i++) {
                float r = pfx.rep ? truncf(fv[i]) : rintf(fv[i]);
                iv[i] = (isnan(r) || r >= 2147483648.0f || r < -2147483648.0f) ? (int32_t)0x80000000U : (int32_t)r;
            }
            memcpy(cpu->xmm[reg], iv, 16);
        }
        return 0;
    }

    if (op2 == 0xE6) { /* CVTTPD2DQ (66) / CVTPD2DQ (F2) / CVTDQ2PD (F3) */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t s[16] = {0};
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, pfx.rep ? 8 : 16)) return -1;
        if (pfx.rep) { /* CVTDQ2PD */
            int32_t iv[2]; double dv[2];
            memcpy(iv, s, 8);
            dv[0] = (double)iv[0]; dv[1] = (double)iv[1];
            memcpy(cpu->xmm[reg], dv, 16);
        } else {
            double dv[2]; int32_t iv[4] = {0, 0, 0, 0};
            memcpy(dv, s, 16);
            for (int i = 0; i < 2; i++) {
                double r = pfx.op_size_16 ? trunc(dv[i]) : rint(dv[i]);
                iv[i] = (isnan(r) || r > 2147483647.0 || r < -2147483648.0) ? (int32_t)0x80000000U : (int32_t)r;
            }
            memcpy(cpu->xmm[reg], iv, 16);
        }
        return 0;
    }

    if (op2 == 0xF5) { /* PMADDWD xmm, xmm/m128 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        int16_t a[8], b[8] = {0}; int32_t r[4];
        memcpy(a, cpu->xmm[reg], 16);
        if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, b, 16)) return -1;
        for (int i = 0; i < 4; i++) {
            r[i] = (int32_t)a[i*2] * (int32_t)b[i*2] + (int32_t)a[i*2+1] * (int32_t)b[i*2+1];
        }
        memcpy(cpu->xmm[reg], r, 16);
        return 0;
    }

    if (op2 == 0xF6) { /* PSADBW xmm, xmm/m128 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t a[16], b[16] = {0};
        memcpy(a, cpu->xmm[reg], 16);
        if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, b, 16)) return -1;
        uint64_t s0 = 0, s1 = 0;
        for (int i = 0; i < 8; i++) {
            int d0 = (int)a[i] - (int)b[i]; s0 += (uint64_t)(d0 < 0 ? -d0 : d0);
            int d1 = (int)a[i+8] - (int)b[i+8]; s1 += (uint64_t)(d1 < 0 ? -d1 : d1);
        }
        memcpy(cpu->xmm[reg], &s0, 8);
        memcpy(cpu->xmm[reg] + 8, &s1, 8);
        return 0;
    }

    if (op2 == 0xE0 || op2 == 0xE3) { /* PAVGB / PAVGW */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t a[16], b[16] = {0};
        memcpy(a, cpu->xmm[reg], 16);
        if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, b, 16)) return -1;
        if (op2 == 0xE0) {
            for (int i = 0; i < 16; i++) a[i] = (uint8_t)(((unsigned)a[i] + (unsigned)b[i] + 1U) >> 1);
        } else {
            uint16_t wa[8], wb[8];
            memcpy(wa, a, 16); memcpy(wb, b, 16);
            for (int i = 0; i < 8; i++) wa[i] = (uint16_t)(((uint32_t)wa[i] + (uint32_t)wb[i] + 1U) >> 1);
            memcpy(a, wa, 16);
        }
        memcpy(cpu->xmm[reg], a, 16);
        return 0;
    }

    if (op2 == 0xD1 || op2 == 0xD2 || op2 == 0xD3 ||
        op2 == 0xE1 || op2 == 0xE2 ||
        op2 == 0xF1 || op2 == 0xF2 || op2 == 0xF3) { /* PSRL/PSRA/PSLL W/D/Q xmm, xmm/m128 */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint64_t cnt = 0;
        if (is_reg) memcpy(&cnt, cpu->xmm[rm_reg], 8);
        else if (!r3_mem_read(img, addr, &cnt, 8)) return -1;
        uint8_t low = op2 & 0x0F;
        uint8_t hi  = op2 >> 4;
        if (low == 1) { /* W */
            uint16_t w[8]; memcpy(w, cpu->xmm[reg], 16);
            for (int i = 0; i < 8; i++) {
                if (hi == 0xD) w[i] = (cnt >= 16) ? 0 : (uint16_t)(w[i] >> cnt);
                else if (hi == 0xE) w[i] = (cnt >= 16) ? (uint16_t)((int16_t)w[i] >> 15) : (uint16_t)((int16_t)w[i] >> cnt);
                else w[i] = (cnt >= 16) ? 0 : (uint16_t)(w[i] << cnt);
            }
            memcpy(cpu->xmm[reg], w, 16);
        } else if (low == 2) { /* D */
            uint32_t d[4]; memcpy(d, cpu->xmm[reg], 16);
            for (int i = 0; i < 4; i++) {
                if (hi == 0xD) d[i] = (cnt >= 32) ? 0 : (d[i] >> cnt);
                else if (hi == 0xE) d[i] = (cnt >= 32) ? (uint32_t)((int32_t)d[i] >> 31) : (uint32_t)((int32_t)d[i] >> cnt);
                else d[i] = (cnt >= 32) ? 0 : (d[i] << cnt);
            }
            memcpy(cpu->xmm[reg], d, 16);
        } else { /* Q */
            uint64_t q[2]; memcpy(q, cpu->xmm[reg], 16);
            for (int i = 0; i < 2; i++) {
                if (hi == 0xD) q[i] = (cnt >= 64) ? 0 : (q[i] >> cnt);
                else q[i] = (cnt >= 64) ? 0 : (q[i] << cnt);
            }
            memcpy(cpu->xmm[reg], q, 16);
        }
        return 0;
    }

    if (op2 == 0x63 || op2 == 0x6B) { /* PACKSSWB / PACKSSDW */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t s[16] = {0};
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (op2 == 0x63) { /* PACKSSWB */
            int16_t a[8], b[8]; int8_t out[16];
            memcpy(a, cpu->xmm[reg], 16); memcpy(b, s, 16);
            for (int i = 0; i < 8; i++) {
                int16_t v = a[i]; out[i] = (int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
                v = b[i]; out[i+8] = (int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
            }
            memcpy(cpu->xmm[reg], out, 16);
        } else { /* PACKSSDW */
            int32_t a[4], b[4]; int16_t out[8];
            memcpy(a, cpu->xmm[reg], 16); memcpy(b, s, 16);
            for (int i = 0; i < 4; i++) {
                int32_t v = a[i]; out[i] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
                v = b[i]; out[i+4] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
            }
            memcpy(cpu->xmm[reg], out, 16);
        }
        return 0;
    }

    if (op2 == 0x68 || op2 == 0x69 || op2 == 0x6A || op2 == 0x6C || op2 == 0x6D) {
        /* PUNPCKHBW / PUNPCKHWD / PUNPCKHDQ / PUNPCKLQDQ / PUNPCKHQDQ */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t d[16], s[16] = {0}, out[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (op2 == 0x68) {
            for (int i = 0; i < 8; i++) { out[i*2] = d[8+i]; out[i*2+1] = s[8+i]; }
        } else if (op2 == 0x69) {
            for (int i = 0; i < 4; i++) { memcpy(out + i*4, d + 8 + i*2, 2); memcpy(out + i*4 + 2, s + 8 + i*2, 2); }
        } else if (op2 == 0x6A) {
            for (int i = 0; i < 2; i++) { memcpy(out + i*8, d + 8 + i*4, 4); memcpy(out + i*8 + 4, s + 8 + i*4, 4); }
        } else if (op2 == 0x6C) {
            memcpy(out, d, 8); memcpy(out + 8, s, 8);
        } else {
            memcpy(out, d + 8, 8); memcpy(out + 8, s + 8, 8);
        }
        memcpy(cpu->xmm[reg], out, 16);
        return 0;
    }

    if (op2 == 0xEC || op2 == 0xED || op2 == 0xE8 || op2 == 0xE9 ||
        op2 == 0xEA || op2 == 0xEE || op2 == 0xDA || op2 == 0xDE) {
        /* PADDSB/W, PSUBSB/W, PMINSW, PMAXSW, PMINUB, PMAXUB */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint8_t d[16], s[16] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        if (op2 == 0xEC || op2 == 0xE8) {
            for (int i = 0; i < 16; i++) {
                int v = (op2 == 0xEC) ? ((int)(int8_t)d[i] + (int)(int8_t)s[i]) : ((int)(int8_t)d[i] - (int)(int8_t)s[i]);
                d[i] = (uint8_t)(int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
            }
        } else if (op2 == 0xDA || op2 == 0xDE) {
            for (int i = 0; i < 16; i++) {
                d[i] = (op2 == 0xDA) ? (d[i] < s[i] ? d[i] : s[i]) : (d[i] > s[i] ? d[i] : s[i]);
            }
        } else {
            int16_t wd[8], ws[8];
            memcpy(wd, d, 16); memcpy(ws, s, 16);
            for (int i = 0; i < 8; i++) {
                if (op2 == 0xED || op2 == 0xE9) {
                    int v = (op2 == 0xED) ? ((int)wd[i] + (int)ws[i]) : ((int)wd[i] - (int)ws[i]);
                    wd[i] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
                } else if (op2 == 0xEA) {
                    wd[i] = wd[i] < ws[i] ? wd[i] : ws[i];
                } else {
                    wd[i] = wd[i] > ws[i] ? wd[i] : ws[i];
                }
            }
            memcpy(d, wd, 16);
        }
        memcpy(cpu->xmm[reg], d, 16);
        return 0;
    }

    if (op2 == 0xE4 || op2 == 0xE5) { /* PMULHUW / PMULHW */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint16_t a[8], b[8] = {0}, out[8];
        memcpy(a, cpu->xmm[reg], 16);
        if (is_reg) memcpy(b, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, b, 16)) return -1;
        for (int i = 0; i < 8; i++) {
            if (op2 == 0xE4) {
                uint32_t p = (uint32_t)a[i] * (uint32_t)b[i];
                out[i] = (uint16_t)(p >> 16);
            } else {
                int32_t p = (int32_t)(int16_t)a[i] * (int32_t)(int16_t)b[i];
                out[i] = (uint16_t)((uint32_t)p >> 16);
            }
        }
        memcpy(cpu->xmm[reg], out, 16);
        return 0;
    }

    if (op2 == 0xDD || op2 == 0xD9) { /* PADDUSW / PSUBUSW */
        uint8_t modrm = 0;
        if (!fetch_u8(img, cpu, &modrm)) return -1;
        unsigned reg = ((modrm >> 3) & 7) | (pfx.rex_r ? 8 : 0);
        bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
        if (!decode_modrm_ea(img, cpu, &pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;
        uint16_t d[8], s[8] = {0};
        memcpy(d, cpu->xmm[reg], 16);
        if (is_reg) memcpy(s, cpu->xmm[rm_reg], 16);
        else if (!r3_mem_read(img, addr, s, 16)) return -1;
        for (int i = 0; i < 8; i++) {
            if (op2 == 0xDD) {
                uint32_t v = (uint32_t)d[i] + (uint32_t)s[i];
                d[i] = (uint16_t)(v > 0xFFFFU ? 0xFFFFU : v);
            } else {
                d[i] = (d[i] > s[i]) ? (uint16_t)(d[i] - s[i]) : 0;
            }
        }
        memcpy(cpu->xmm[reg], d, 16);
        return 0;
    }

    snprintf(err_buf, err_sz, "Unsupported 0x0F opcode 0x%02x at RIP=0x%llx",
             op2, (unsigned long long)start_rip);
    return -1;
}
