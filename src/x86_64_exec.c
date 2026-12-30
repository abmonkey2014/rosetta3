#include "x86_64_exec.h"
#include "jit_arm64.h"
#include "syscall_translator.h"
#include "win32_thunk.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static void r3_win_rand_buf_x64(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    uint64_t seed = (uint64_t)li.QuadPart ^ (uint64_t)GetCurrentProcessId();
    for (size_t i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        p[i] = (uint8_t)(seed >> 32);
    }
}
#define arc4random_buf(b, l) r3_win_rand_buf_x64((b), (l))
#else
#include <mach/mach_time.h>
#endif
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    bool has_rex;
    bool rex_w;
    bool rex_r;
    bool rex_x;
    bool rex_b;
    bool op_size_16;
    bool addr_size_override;
    bool lock_pfx;
    bool rep;
    bool repne;
    bool seg_fs;
    bool seg_gs;
} R3_Prefixes;

/* Global lock serializing LOCK-prefixed guest RMW instructions across pthreads */
static pthread_mutex_t g_atomic_rmw_lock = PTHREAD_MUTEX_INITIALIZER;

static inline uint64_t mask_for_size(unsigned size) {
    switch (size) {
        case 1:  return 0xFFULL;
        case 2:  return 0xFFFFULL;
        case 4:  return 0xFFFFFFFFULL;
        default: return 0xFFFFFFFFFFFFFFFFULL;
    }
}

static inline uint64_t sign_bit(unsigned size) {
    switch (size) {
        case 1:  return 1ULL << 7;
        case 2:  return 1ULL << 15;
        case 4:  return 1ULL << 31;
        default: return 1ULL << 63;
    }
}

static inline bool parity8(uint8_t v) {
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return (v & 1) == 0;
}

static void update_flags_logic(R3_X86_64_CPU *cpu, uint64_t res, unsigned size) {
    uint64_t m = mask_for_size(size);
    res &= m;
    cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
    if (res == 0) cpu->rflags |= R3_ZF;
    if (res & sign_bit(size)) cpu->rflags |= R3_SF;
    if (parity8((uint8_t)res)) cpu->rflags |= R3_PF;
}

static void update_flags_add(R3_X86_64_CPU *cpu, uint64_t a, uint64_t b, uint64_t res, unsigned size) {
    uint64_t m = mask_for_size(size);
    uint64_t s = sign_bit(size);
    a &= m; b &= m; res &= m;
    cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
    if (res < a) cpu->rflags |= R3_CF;
    if (((~(a ^ b)) & (a ^ res)) & s) cpu->rflags |= R3_OF;
    if (((a ^ b ^ res) & 0x10ULL) != 0) cpu->rflags |= R3_AF;
    if (res == 0) cpu->rflags |= R3_ZF;
    if (res & s) cpu->rflags |= R3_SF;
    if (parity8((uint8_t)res)) cpu->rflags |= R3_PF;
}

static void update_flags_sub(R3_X86_64_CPU *cpu, uint64_t a, uint64_t b, uint64_t res, unsigned size) {
    uint64_t m = mask_for_size(size);
    uint64_t s = sign_bit(size);
    a &= m; b &= m; res &= m;
    cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
    if (a < b) cpu->rflags |= R3_CF;
    if (((a ^ b) & (a ^ res)) & s) cpu->rflags |= R3_OF;
    if (((a ^ b ^ res) & 0x10ULL) != 0) cpu->rflags |= R3_AF;
    if (res == 0) cpu->rflags |= R3_ZF;
    if (res & s) cpu->rflags |= R3_SF;
    if (parity8((uint8_t)res)) cpu->rflags |= R3_PF;
}

static bool eval_cond(const R3_X86_64_CPU *cpu, uint8_t cc) {
    bool cf = (cpu->rflags & R3_CF) != 0;
    bool zf = (cpu->rflags & R3_ZF) != 0;
    bool sf = (cpu->rflags & R3_SF) != 0;
    bool of = (cpu->rflags & R3_OF) != 0;
    bool pf = (cpu->rflags & R3_PF) != 0;
    switch (cc & 0xF) {
        case 0x0: return of;
        case 0x1: return !of;
        case 0x2: return cf;
        case 0x3: return !cf;
        case 0x4: return zf;
        case 0x5: return !zf;
        case 0x6: return cf || zf;
        case 0x7: return !cf && !zf;
        case 0x8: return sf;
        case 0x9: return !sf;
        case 0xA: return pf;
        case 0xB: return !pf;
        case 0xC: return sf != of;
        case 0xD: return sf == of;
        case 0xE: return zf || (sf != of);
        case 0xF: return !zf && (sf == of);
    }
    return false;
}

static bool fetch_u8(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint8_t *out) {
    if (!r3_mem_read_u8(img, cpu->rip, out)) return false;
    cpu->rip = cpu->mode_32 ? ((cpu->rip + 1) & 0xFFFFFFFFULL) : (cpu->rip + 1);
    return true;
}

static bool fetch_u16(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint16_t *out) {
    if (!r3_mem_read_u16(img, cpu->rip, out)) return false;
    cpu->rip = cpu->mode_32 ? ((cpu->rip + 2) & 0xFFFFFFFFULL) : (cpu->rip + 2);
    return true;
}

static bool fetch_u32(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint32_t *out) {
    if (!r3_mem_read_u32(img, cpu->rip, out)) return false;
    cpu->rip = cpu->mode_32 ? ((cpu->rip + 4) & 0xFFFFFFFFULL) : (cpu->rip + 4);
    return true;
}

static bool fetch_u64(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint64_t *out) {
    if (!r3_mem_read_u64(img, cpu->rip, out)) return false;
    cpu->rip += 8;
    return true;
}

static bool fetch_imm_sext(R3_GuestImage *img, R3_X86_64_CPU *cpu, unsigned size, uint64_t *out) {
    if (size == 1) {
        uint8_t v = 0;
        if (!fetch_u8(img, cpu, &v)) return false;
        *out = (uint64_t)(int64_t)(int8_t)v;
    } else if (size == 2) {
        uint16_t v = 0;
        if (!fetch_u16(img, cpu, &v)) return false;
        *out = (uint64_t)(int64_t)(int16_t)v;
    } else {
        uint32_t v = 0;
        if (!fetch_u32(img, cpu, &v)) return false;
        *out = (uint64_t)(int64_t)(int32_t)v;
    }
    return true;
}

static uint64_t read_reg(const R3_X86_64_CPU *cpu, unsigned idx, unsigned size, bool has_rex) {
    if (size == 1 && !has_rex && idx >= 4 && idx <= 7) {
        return (cpu->gpr[idx - 4] >> 8) & 0xFFULL;
    }
    return cpu->gpr[idx & 15] & mask_for_size(size);
}

static void write_reg(R3_X86_64_CPU *cpu, unsigned idx, unsigned size, uint64_t val, bool has_rex) {
    if (size == 1 && !has_rex && idx >= 4 && idx <= 7) {
        uint64_t r = cpu->gpr[idx - 4];
        cpu->gpr[idx - 4] = (r & ~0xFF00ULL) | ((val & 0xFFULL) << 8);
        return;
    }
    idx &= 15;
    if (size == 1) {
        cpu->gpr[idx] = (cpu->gpr[idx] & ~0xFFULL) | (val & 0xFFULL);
    } else if (size == 2) {
        cpu->gpr[idx] = (cpu->gpr[idx] & ~0xFFFFULL) | (val & 0xFFFFULL);
    } else if (size == 4) {
        cpu->gpr[idx] = val & 0xFFFFFFFFULL;
    } else {
        cpu->gpr[idx] = val;
    }
}

static bool decode_modrm_ea_imm(R3_GuestImage *img,
                                R3_X86_64_CPU *cpu,
                                const R3_Prefixes *pfx,
                                uint8_t modrm,
                                uint64_t imm_len,
                                bool *is_reg,
                                unsigned *out_rm_reg,
                                uint64_t *out_addr) {
    uint8_t mod = (modrm >> 6) & 3;
    uint8_t rm = (modrm & 7);

    if (mod == 3) {
        *is_reg = true;
        *out_rm_reg = rm | (pfx->rex_b ? 8 : 0);
        return true;
    }

    *is_reg = false;
    bool addr32 = cpu->mode_32 || pfx->addr_size_override;
    uint64_t addr = 0;

    if (rm == 4) {
        /* SIB byte */
        uint8_t sib = 0;
        if (!fetch_u8(img, cpu, &sib)) return false;
        uint8_t scale = (sib >> 6) & 3;
        uint8_t index = ((sib >> 3) & 7) | (pfx->rex_x ? 8 : 0);
        uint8_t base = (sib & 7) | (pfx->rex_b ? 8 : 0);

        if ((sib & 7) == 5 && mod == 0) {
            uint32_t disp32 = 0;
            if (!fetch_u32(img, cpu, &disp32)) return false;
            addr = addr32 ? (uint64_t)disp32 : (uint64_t)(int64_t)(int32_t)disp32;
        } else {
            addr = addr32 ? (cpu->gpr[base] & 0xFFFFFFFFULL) : cpu->gpr[base];
        }

        if (index != 4) {
            uint64_t iv = addr32 ? (cpu->gpr[index] & 0xFFFFFFFFULL) : cpu->gpr[index];
            addr += iv << scale;
        }
    } else if (rm == 5 && mod == 0) {
        uint32_t disp32 = 0;
        if (!fetch_u32(img, cpu, &disp32)) return false;
        if (cpu->mode_32) {
            /* In 32-bit x86, mod=00 rm=101 is absolute [disp32], NOT RIP-relative! */
            addr = (uint64_t)disp32;
        } else {
            addr = cpu->rip + imm_len + (uint64_t)(int64_t)(int32_t)disp32;
        }
    } else {
        uint64_t bv = cpu->gpr[rm | (pfx->rex_b ? 8 : 0)];
        addr = addr32 ? (bv & 0xFFFFFFFFULL) : bv;
    }

    if (mod == 1) {
        uint8_t disp8 = 0;
        if (!fetch_u8(img, cpu, &disp8)) return false;
        addr += (uint64_t)(int64_t)(int8_t)disp8;
    } else if (mod == 2) {
        uint32_t disp32 = 0;
        if (!fetch_u32(img, cpu, &disp32)) return false;
        addr += (uint64_t)(int64_t)(int32_t)disp32;
    }

    if (addr32) addr &= 0xFFFFFFFFULL;

    if (pfx->seg_fs) {
        addr += cpu->fs_base;
    } else if (pfx->seg_gs) {
        addr += cpu->gs_base;
    }

    if (addr32) addr &= 0xFFFFFFFFULL;

    *out_addr = addr;
    return true;
}

static bool decode_modrm_ea(R3_GuestImage *img,
                            R3_X86_64_CPU *cpu,
                            const R3_Prefixes *pfx,
                            uint8_t modrm,
                            bool *is_reg,
                            unsigned *out_rm_reg,
                            uint64_t *out_addr) {
    return decode_modrm_ea_imm(img, cpu, pfx, modrm, 0, is_reg, out_rm_reg, out_addr);
}

static bool read_rm(R3_GuestImage *img, R3_X86_64_CPU *cpu, bool is_reg,
                    unsigned rm_reg, uint64_t addr, unsigned size, bool has_rex, uint64_t *out) {
    if (is_reg) {
        *out = read_reg(cpu, rm_reg, size, has_rex);
        return true;
    }
    uint64_t tmp = 0;
    if (!r3_mem_read(img, addr, &tmp, size)) return false;
    *out = tmp & mask_for_size(size);
    return true;
}

static bool write_rm(R3_GuestImage *img, R3_X86_64_CPU *cpu, bool is_reg,
                     unsigned rm_reg, uint64_t addr, unsigned size, bool has_rex, uint64_t val) {
    if (is_reg) {
        write_reg(cpu, rm_reg, size, val, has_rex);
        return true;
    }
    return r3_mem_write(img, addr, &val, size);
}

static uint64_t alu_op(R3_X86_64_CPU *cpu, unsigned op, uint64_t a, uint64_t b, unsigned size, bool *write_back) {
    uint64_t res = 0;
    *write_back = true;
    switch (op & 7) {
        case 0: /* ADD */
            res = a + b;
            update_flags_add(cpu, a, b, res, size);
            break;
        case 1: /* OR */
            res = a | b;
            update_flags_logic(cpu, res, size);
            break;
        case 2: /* ADC */ {
            uint64_t c = (cpu->rflags & R3_CF) ? 1 : 0;
            uint64_t m = mask_for_size(size);
            uint64_t s = sign_bit(size);
            uint64_t am = a & m, bm = b & m;
            __uint128_t full = (__uint128_t)am + (__uint128_t)bm + c;
            res = (uint64_t)full & m;
            cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
            if ((full >> (size * 8)) != 0) cpu->rflags |= R3_CF;
            if (((~(am ^ bm)) & (am ^ res)) & s) cpu->rflags |= R3_OF;
            if (((am ^ bm ^ res) & 0x10ULL) != 0) cpu->rflags |= R3_AF;
            if (res == 0) cpu->rflags |= R3_ZF;
            if (res & s) cpu->rflags |= R3_SF;
            if (parity8((uint8_t)res)) cpu->rflags |= R3_PF;
            break;
        }
        case 3: /* SBB */ {
            uint64_t c = (cpu->rflags & R3_CF) ? 1 : 0;
            uint64_t m = mask_for_size(size);
            uint64_t s = sign_bit(size);
            uint64_t am = a & m, bm = b & m;
            __uint128_t sub = (__uint128_t)bm + c;
            res = (am - (uint64_t)sub) & m;
            cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
            if ((__uint128_t)am < sub) cpu->rflags |= R3_CF;
            if (((am ^ bm) & (am ^ res)) & s) cpu->rflags |= R3_OF;
            if (((am ^ bm ^ res) & 0x10ULL) != 0) cpu->rflags |= R3_AF;
            if (res == 0) cpu->rflags |= R3_ZF;
            if (res & s) cpu->rflags |= R3_SF;
            if (parity8((uint8_t)res)) cpu->rflags |= R3_PF;
            break;
        }
        case 4: /* AND */
            res = a & b;
            update_flags_logic(cpu, res, size);
            break;
        case 5: /* SUB */
            res = a - b;
            update_flags_sub(cpu, a, b, res, size);
            break;
        case 6: /* XOR */
            res = a ^ b;
            update_flags_logic(cpu, res, size);
            break;
        case 7: /* CMP */
            res = a - b;
            update_flags_sub(cpu, a, b, res, size);
            *write_back = false;
            break;
    }
    return res & mask_for_size(size);
}

static bool push_u64(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint64_t val) {
    if (cpu->mode_32) {
        cpu->gpr[R3_REG_RSP] = (cpu->gpr[R3_REG_RSP] - 4) & 0xFFFFFFFFULL;
        return r3_mem_write_u32(img, cpu->gpr[R3_REG_RSP], (uint32_t)val);
    }
    cpu->gpr[R3_REG_RSP] -= 8;
    return r3_mem_write_u64(img, cpu->gpr[R3_REG_RSP], val);
}

static bool pop_u64(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint64_t *out) {
    if (cpu->mode_32) {
        uint32_t v = 0;
        if (!r3_mem_read_u32(img, cpu->gpr[R3_REG_RSP], &v)) return false;
        cpu->gpr[R3_REG_RSP] = (cpu->gpr[R3_REG_RSP] + 4) & 0xFFFFFFFFULL;
        *out = v;
        return true;
    }
    if (!r3_mem_read_u64(img, cpu->gpr[R3_REG_RSP], out)) return false;
    cpu->gpr[R3_REG_RSP] += 8;
    return true;
}

/* x87 FPU stack helpers */
static inline double *fpu_reg(R3_X86_64_CPU *cpu, int idx) {
    return &cpu->fpu_st[(cpu->fpu_top + idx) & 7];
}
static inline void fpu_push(R3_X86_64_CPU *cpu, double val) {
    cpu->fpu_top = (cpu->fpu_top - 1) & 7;
    cpu->fpu_st[cpu->fpu_top] = val;
}
static inline double fpu_pop(R3_X86_64_CPU *cpu) {
    double v = cpu->fpu_st[cpu->fpu_top];
    cpu->fpu_top = (cpu->fpu_top + 1) & 7;
    return v;
}

static int exec_x87(R3_GuestImage *img,
                    R3_X86_64_CPU *cpu,
                    const R3_Prefixes *pfx,
                    uint8_t op,
                    uint64_t start_rip,
                    char *err_buf,
                    size_t err_sz) {
    uint8_t modrm = 0;
    if (!fetch_u8(img, cpu, &modrm)) return -1;
    uint8_t mod = (modrm >> 6) & 3;
    unsigned reg = (modrm >> 3) & 7;
    unsigned rm  = modrm & 7;

    if (mod == 3) {
        if (op == 0xD8 || op == 0xDC) {
            double a = *fpu_reg(cpu, 0), b = *fpu_reg(cpu, (int)rm), r = a;
            if (reg == 0) r = a + b;
            else if (reg == 1) r = a * b;
            else if (reg == 2 || reg == 3) {
                cpu->fpu_sw &= ~0x4500U;
                if (isnan(a) || isnan(b)) cpu->fpu_sw |= 0x4500U;
                else if (a == b) cpu->fpu_sw |= 0x4000U;
                else if (a < b)  cpu->fpu_sw |= 0x0100U;
                if (reg == 3) (void)fpu_pop(cpu);
                return 0;
            } else if (reg == 4) r = (op == 0xD8) ? (a - b) : (b - a);
            else if (reg == 5) r = (op == 0xD8) ? (b - a) : (a - b);
            else if (reg == 6) r = (op == 0xD8) ? (a / b) : (b / a);
            else if (reg == 7) r = (op == 0xD8) ? (b / a) : (a / b);
            if (op == 0xD8) *fpu_reg(cpu, 0) = r;
            else *fpu_reg(cpu, (int)rm) = r;
            return 0;
        }
        if (op == 0xD9) {
            if (modrm >= 0xC0 && modrm <= 0xC7) { fpu_push(cpu, *fpu_reg(cpu, (int)rm)); return 0; } /* FLD ST(i) */
            if (modrm >= 0xC8 && modrm <= 0xCF) { /* FXCH ST(i) */
                double t = *fpu_reg(cpu, 0);
                *fpu_reg(cpu, 0) = *fpu_reg(cpu, (int)rm);
                *fpu_reg(cpu, (int)rm) = t;
                return 0;
            }
            if (modrm == 0xD0) return 0; /* FNOP */
            if (modrm == 0xE0) { *fpu_reg(cpu, 0) = -(*fpu_reg(cpu, 0)); return 0; } /* FCHS */
            if (modrm == 0xE1) { *fpu_reg(cpu, 0) = fabs(*fpu_reg(cpu, 0)); return 0; } /* FABS */
            if (modrm == 0xE8) { fpu_push(cpu, 1.0); return 0; } /* FLD1 */
            if (modrm == 0xEE) { fpu_push(cpu, 0.0); return 0; } /* FLDZ */
            if (modrm == 0xEB) { fpu_push(cpu, 3.14159265358979323846); return 0; } /* FLDPI */
            if (modrm == 0xF5) { *fpu_reg(cpu, 0) = remainder(*fpu_reg(cpu, 0), *fpu_reg(cpu, 1)); cpu->fpu_sw &= ~0x0400U; return 0; } /* FPREM1 */
            if (modrm == 0xF8) { *fpu_reg(cpu, 0) = fmod(*fpu_reg(cpu, 0), *fpu_reg(cpu, 1)); cpu->fpu_sw &= ~0x0400U; return 0; } /* FPREM */
            if (modrm == 0xFA) { *fpu_reg(cpu, 0) = sqrt(*fpu_reg(cpu, 0)); return 0; } /* FSQRT */
            if (modrm == 0xFC) { *fpu_reg(cpu, 0) = rint(*fpu_reg(cpu, 0)); return 0; } /* FRNDINT */
            if (modrm == 0xFD) { *fpu_reg(cpu, 0) = ldexp(*fpu_reg(cpu, 0), (int)*fpu_reg(cpu, 1)); return 0; } /* FSCALE */
            if (modrm == 0xFE) { *fpu_reg(cpu, 0) = sin(*fpu_reg(cpu, 0)); return 0; }  /* FSIN */
            if (modrm == 0xFF) { *fpu_reg(cpu, 0) = cos(*fpu_reg(cpu, 0)); return 0; }  /* FCOS */
        }
        if (op == 0xDA || op == 0xDB) {
            /* FCMOVcc or FUCOMI / FCOMI */
            if (op == 0xDB && (reg == 5 || reg == 6)) { /* FUCOMI / FCOMI */
                double a = *fpu_reg(cpu, 0), b = *fpu_reg(cpu, (int)rm);
                cpu->rflags &= ~(R3_ZF | R3_PF | R3_CF);
                if (isnan(a) || isnan(b)) cpu->rflags |= R3_ZF | R3_PF | R3_CF;
                else if (a == b) cpu->rflags |= R3_ZF;
                else if (a < b)  cpu->rflags |= R3_CF;
                return 0;
            }
            if (op == 0xDB && modrm == 0xE2) { cpu->fpu_sw = 0; return 0; } /* FNCLEX */
            if (op == 0xDB && modrm == 0xE3) { cpu->fpu_cw = 0x037F; cpu->fpu_sw = 0; cpu->fpu_top = 0; return 0; } /* FNINIT */
        }
        if (op == 0xDD) {
            if (reg == 2) { *fpu_reg(cpu, (int)rm) = *fpu_reg(cpu, 0); return 0; } /* FST ST(i) */
            if (reg == 3) { *fpu_reg(cpu, (int)rm) = *fpu_reg(cpu, 0); (void)fpu_pop(cpu); return 0; } /* FSTP ST(i) */
            if (reg == 4 || reg == 5) { /* FUCOM / FUCOMP */
                double a = *fpu_reg(cpu, 0), b = *fpu_reg(cpu, (int)rm);
                cpu->fpu_sw &= ~0x4500U;
                if (isnan(a) || isnan(b)) cpu->fpu_sw |= 0x4500U;
                else if (a == b) cpu->fpu_sw |= 0x4000U;
                else if (a < b)  cpu->fpu_sw |= 0x0100U;
                if (reg == 5) (void)fpu_pop(cpu);
                return 0;
            }
        }
        if (op == 0xDE) {
            if (modrm == 0xD9) { /* FCOMPP */
                double a = *fpu_reg(cpu, 0), b = *fpu_reg(cpu, 1);
                cpu->fpu_sw &= ~0x4500U;
                if (isnan(a) || isnan(b)) cpu->fpu_sw |= 0x4500U;
                else if (a == b) cpu->fpu_sw |= 0x4000U;
                else if (a < b)  cpu->fpu_sw |= 0x0100U;
                (void)fpu_pop(cpu); (void)fpu_pop(cpu);
                return 0;
            }
            double a = *fpu_reg(cpu, 0), b = *fpu_reg(cpu, (int)rm), r = b;
            if (reg == 0) r = b + a;
            else if (reg == 1) r = b * a;
            else if (reg == 4) r = a - b; /* FSUBRP */
            else if (reg == 5) r = b - a; /* FSUBP */
            else if (reg == 6) r = a / b; /* FDIVRP */
            else if (reg == 7) r = b / a; /* FDIVP */
            *fpu_reg(cpu, (int)rm) = r;
            (void)fpu_pop(cpu);
            return 0;
        }
        if (op == 0xDF) {
            if (modrm == 0xE0) { /* FNSTSW AX */
                write_reg(cpu, R3_REG_RAX, 2, cpu->fpu_sw, false);
                return 0;
            }
            if (reg == 5 || reg == 6) { /* FUCOMIP / FCOMIP */
                double a = *fpu_reg(cpu, 0), b = *fpu_reg(cpu, (int)rm);
                cpu->rflags &= ~(R3_ZF | R3_PF | R3_CF);
                if (isnan(a) || isnan(b)) cpu->rflags |= R3_ZF | R3_PF | R3_CF;
                else if (a == b) cpu->rflags |= R3_ZF;
                else if (a < b)  cpu->rflags |= R3_CF;
                (void)fpu_pop(cpu);
                return 0;
            }
        }
        snprintf(err_buf, err_sz, "Unsupported x87 reg op 0x%02x modrm=0x%02x at RIP=0x%llx",
                 op, modrm, (unsigned long long)start_rip);
        return -1;
    }

    /* Memory x87 operand */
    bool is_reg = false; unsigned rm_reg = 0; uint64_t addr = 0;
    if (!decode_modrm_ea(img, cpu, pfx, modrm, &is_reg, &rm_reg, &addr)) return -1;

    if (op == 0xD8 || op == 0xDC) {
        double b = 0;
        if (op == 0xD8) { float f = 0; if (!r3_mem_read(img, addr, &f, 4)) return -1; b = f; }
        else { if (!r3_mem_read(img, addr, &b, 8)) return -1; }
        double a = *fpu_reg(cpu, 0);
        if (reg == 0) *fpu_reg(cpu, 0) = a + b;
        else if (reg == 1) *fpu_reg(cpu, 0) = a * b;
        else if (reg == 2 || reg == 3) {
            cpu->fpu_sw &= ~0x4500U;
            if (isnan(a) || isnan(b)) cpu->fpu_sw |= 0x4500U;
            else if (a == b) cpu->fpu_sw |= 0x4000U;
            else if (a < b)  cpu->fpu_sw |= 0x0100U;
            if (reg == 3) (void)fpu_pop(cpu);
        } else if (reg == 4) *fpu_reg(cpu, 0) = a - b;
        else if (reg == 5) *fpu_reg(cpu, 0) = b - a;
        else if (reg == 6) *fpu_reg(cpu, 0) = a / b;
        else if (reg == 7) *fpu_reg(cpu, 0) = b / a;
        return 0;
    }
    if (op == 0xD9) {
        if (reg == 0) { float f = 0; if (!r3_mem_read(img, addr, &f, 4)) return -1; fpu_push(cpu, f); return 0; }
        if (reg == 2) { float f = (float)*fpu_reg(cpu, 0); return r3_mem_write(img, addr, &f, 4) ? 0 : -1; }
        if (reg == 3) { float f = (float)fpu_pop(cpu); return r3_mem_write(img, addr, &f, 4) ? 0 : -1; }
        if (reg == 5) { uint16_t cw = 0; if (!r3_mem_read_u16(img, addr, &cw)) return -1; cpu->fpu_cw = cw; return 0; } /* FLDCW */
        if (reg == 7) { return r3_mem_write_u16(img, addr, cpu->fpu_cw) ? 0 : -1; } /* FNSTCW */
    }
    if (op == 0xDB) {
        if (reg == 0) { int32_t iv = 0; if (!r3_mem_read(img, addr, &iv, 4)) return -1; fpu_push(cpu, (double)iv); return 0; } /* FILD m32 */
        if (reg == 2) { int32_t iv = (int32_t)llround(*fpu_reg(cpu, 0)); return r3_mem_write(img, addr, &iv, 4) ? 0 : -1; }
        if (reg == 3 || reg == 1) { int32_t iv = (reg == 1) ? (int32_t)fpu_pop(cpu) : (int32_t)llround(fpu_pop(cpu)); return r3_mem_write(img, addr, &iv, 4) ? 0 : -1; }
        if (reg == 5) { /* FLD m80fp */
            uint8_t b10[10];
            if (!r3_mem_read(img, addr, b10, 10)) return -1;
            uint64_t mant = 0; uint16_t se = 0;
            memcpy(&mant, b10, 8); memcpy(&se, b10 + 8, 2);
            int sign = (se & 0x8000U) ? -1 : 1;
            int exp = (int)(se & 0x7FFFU);
            double d = 0.0;
            if (exp == 0x7FFF) d = (mant & 0x7FFFFFFFFFFFFFFFULL) ? NAN : (sign * INFINITY);
            else if (exp != 0 || mant != 0) d = sign * ldexp((double)mant / (double)(1ULL << 63), exp - 16383);
            else d = sign < 0 ? -0.0 : 0.0;
            fpu_push(cpu, d);
            return 0;
        }
        if (reg == 7) { /* FSTP m80fp */
            double d = fpu_pop(cpu);
            uint8_t b10[10];
            memset(b10, 0, sizeof(b10));
            uint64_t bits = 0;
            memcpy(&bits, &d, 8);
            uint16_t sign = (uint16_t)((bits >> 63) ? 0x8000U : 0);
            int exp11 = (int)((bits >> 52) & 0x7FFU);
            uint64_t frac52 = bits & 0xFFFFFFFFFFFFFULL;
            uint16_t se = sign;
            uint64_t mant = 0;
            if (exp11 == 0x7FF) {
                se |= 0x7FFFU;
                mant = (1ULL << 63) | (frac52 << 11);
            } else if (exp11 != 0) {
                se |= (uint16_t)(exp11 - 1023 + 16383);
                mant = (1ULL << 63) | (frac52 << 11);
            } else if (frac52 != 0) {
                int shift = __builtin_clzll(frac52) - 11;
                se |= (uint16_t)(1 - 1023 + 16383 - shift);
                mant = (frac52 << (11 + shift));
            }
            memcpy(b10, &mant, 8);
            memcpy(b10 + 8, &se, 2);
            return r3_mem_write(img, addr, b10, 10) ? 0 : -1;
        }
    }
    if (op == 0xDD) {
        if (reg == 0) { double d = 0; if (!r3_mem_read(img, addr, &d, 8)) return -1; fpu_push(cpu, d); return 0; } /* FLD m64 */
        if (reg == 2) { double d = *fpu_reg(cpu, 0); return r3_mem_write(img, addr, &d, 8) ? 0 : -1; } /* FST m64 */
        if (reg == 3) { double d = fpu_pop(cpu); return r3_mem_write(img, addr, &d, 8) ? 0 : -1; } /* FSTP m64 */
        if (reg == 7) { return r3_mem_write_u16(img, addr, cpu->fpu_sw) ? 0 : -1; } /* FNSTSW m16 */
    }
    if (op == 0xDF) {
        if (reg == 0) { int16_t iv = 0; if (!r3_mem_read(img, addr, &iv, 2)) return -1; fpu_push(cpu, (double)iv); return 0; }
        if (reg == 5) { int64_t iv = 0; if (!r3_mem_read(img, addr, &iv, 8)) return -1; fpu_push(cpu, (double)iv); return 0; } /* FILD m64 */
        if (reg == 7 || reg == 4) { int64_t iv = (reg == 4) ? (int64_t)fpu_pop(cpu) : (int64_t)llround(fpu_pop(cpu)); return r3_mem_write(img, addr, &iv, 8) ? 0 : -1; } /* FISTP m64 */
    }
    snprintf(err_buf, err_sz, "Unsupported x87 mem op 0x%02x reg=%u at RIP=0x%llx",
             op, reg, (unsigned long long)start_rip);
    return -1;
}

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
        return exec_x87(img, cpu, &pfx, op, start_rip, err_buf, err_sz);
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
                __int128 prod = (__int128)(int64_t)a * (__int128)(int64_t)imm;
                int64_t trunc = (int64_t)prod;
                res = (uint64_t)trunc;
                ov = ((__int128)trunc != prod);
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
            uint64_t rm_val = 0;
            if (!read_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, &rm_val)) return -1;
            uint64_t reg_val = read_reg(cpu, reg, size, pfx.has_rex);
            if (!write_rm(img, cpu, is_reg, rm_reg, addr, size, pfx.has_rex, reg_val)) return -1;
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
                        __uint128_t prod = (__uint128_t)cpu->gpr[R3_REG_RAX] * (__uint128_t)val;
                        cpu->gpr[R3_REG_RAX] = (uint64_t)prod;
                        cpu->gpr[R3_REG_RDX] = (uint64_t)(prod >> 64);
                        ov = (cpu->gpr[R3_REG_RDX] != 0);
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
                        __int128 prod = (__int128)(int64_t)cpu->gpr[R3_REG_RAX] * (__int128)(int64_t)val;
                        cpu->gpr[R3_REG_RAX] = (uint64_t)prod;
                        cpu->gpr[R3_REG_RDX] = (uint64_t)((__uint128_t)prod >> 64);
                        ov = ((__int128)(int64_t)cpu->gpr[R3_REG_RAX] != prod);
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
                    if (val == 0) { snprintf(err_buf, err_sz, "Divide by zero"); return -1; }
                    if (size == 8) {
                        __uint128_t num = ((__uint128_t)cpu->gpr[R3_REG_RDX] << 64) | cpu->gpr[R3_REG_RAX];
                        cpu->gpr[R3_REG_RAX] = (uint64_t)(num / val);
                        cpu->gpr[R3_REG_RDX] = (uint64_t)(num % val);
                    } else if (size == 4) {
                        uint64_t num = ((cpu->gpr[R3_REG_RDX] & 0xFFFFFFFFULL) << 32) | (cpu->gpr[R3_REG_RAX] & 0xFFFFFFFFULL);
                        write_reg(cpu, R3_REG_RAX, 4, num / val, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 4, num % val, pfx.has_rex);
                    } else if (size == 2) {
                        uint32_t num = (uint32_t)(((cpu->gpr[R3_REG_RDX] & 0xFFFFULL) << 16) | (cpu->gpr[R3_REG_RAX] & 0xFFFFULL));
                        write_reg(cpu, R3_REG_RAX, 2, num / (uint32_t)val, pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 2, num % (uint32_t)val, pfx.has_rex);
                    } else {
                        uint16_t num = (uint16_t)(cpu->gpr[R3_REG_RAX] & 0xFFFFULL);
                        write_reg(cpu, R3_REG_RAX, 1, num / (uint16_t)val, false);
                        cpu->gpr[R3_REG_RAX] = (cpu->gpr[R3_REG_RAX] & ~0xFF00ULL) | ((uint64_t)(num % (uint16_t)val) << 8);
                    }
                    return 0;
                }
                case 7: { /* IDIV signed */
                    if (val == 0) { snprintf(err_buf, err_sz, "Divide by zero"); return -1; }
                    if (size == 8) {
                        __int128 num = ((__int128)(int64_t)cpu->gpr[R3_REG_RDX] << 64) | (uint64_t)cpu->gpr[R3_REG_RAX];
                        __int128 den = (__int128)(int64_t)val;
                        cpu->gpr[R3_REG_RAX] = (uint64_t)(int64_t)(num / den);
                        cpu->gpr[R3_REG_RDX] = (uint64_t)(int64_t)(num % den);
                    } else if (size == 4) {
                        int64_t num = ((int64_t)(int32_t)cpu->gpr[R3_REG_RDX] << 32) | (uint32_t)cpu->gpr[R3_REG_RAX];
                        int64_t den = (int64_t)(int32_t)val;
                        write_reg(cpu, R3_REG_RAX, 4, (uint32_t)(int32_t)(num / den), pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 4, (uint32_t)(int32_t)(num % den), pfx.has_rex);
                    } else if (size == 2) {
                        int32_t num = ((int32_t)(int16_t)cpu->gpr[R3_REG_RDX] << 16) | (uint16_t)cpu->gpr[R3_REG_RAX];
                        int32_t den = (int32_t)(int16_t)val;
                        write_reg(cpu, R3_REG_RAX, 2, (uint16_t)(int16_t)(num / den), pfx.has_rex);
                        write_reg(cpu, R3_REG_RDX, 2, (uint16_t)(int16_t)(num % den), pfx.has_rex);
                    } else {
                        int16_t num = (int16_t)(cpu->gpr[R3_REG_RAX] & 0xFFFFULL);
                        int16_t den = (int16_t)(int8_t)val;
                        write_reg(cpu, R3_REG_RAX, 1, (uint8_t)(int8_t)(num / den), false);
                        cpu->gpr[R3_REG_RAX] = (cpu->gpr[R3_REG_RAX] & ~0xFF00ULL) | (((uint64_t)(uint8_t)(int8_t)(num % den)) << 8);
                    }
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
        case 0x0F: { /* Two-byte opcodes */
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
                    __int128 prod = (__int128)(int64_t)a * (__int128)(int64_t)b;
                    int64_t trunc = (int64_t)prod;
                    res = (uint64_t)trunc;
                    ov = ((__int128)trunc != prod);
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

            snprintf(err_buf, err_sz, "Unsupported 0x0F opcode 0x%02x at RIP=0x%llx",
                     op2, (unsigned long long)start_rip);
            return -1;
        }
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

    int rc = run_cpu_loop(image, &boot->cpu, err_buf, sizeof(err_buf));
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

    int rc = run_cpu_loop(image, &cpu, err_buf, err_buf_size);

    /* If main thread exited via SYS_exit (not SYS_exit_group), wait for remaining pthreads */
    if (rc == 0) {
        if (cpu.clear_child_tid != 0 && !atomic_load(&image->process_exited)) {
            r3_mem_write_u32(image, cpu.clear_child_tid, 0);
            r3_futex_wake(image, cpu.clear_child_tid, 1);
        }
        atomic_fetch_sub(&image->active_threads, 1);
        while (!atomic_load(&image->process_exited) && atomic_load(&image->active_threads) > 0) {
            usleep(1000);
        }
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
