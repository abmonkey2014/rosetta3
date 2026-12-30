#ifndef ROSETTA3_X86_64_INTERNAL_H
#define ROSETTA3_X86_64_INTERNAL_H

#include "x86_64_exec.h"
#include "jit_arm64.h"
#include "syscall_translator.h"
#include "win32_thunk.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static inline void r3_win_rand_buf_x64(void *buf, size_t len) {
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
extern pthread_mutex_t g_atomic_rmw_lock;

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

static inline void update_flags_logic(R3_X86_64_CPU *cpu, uint64_t res, unsigned size) {
    uint64_t m = mask_for_size(size);
    res &= m;
    cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
    if (res == 0) cpu->rflags |= R3_ZF;
    if (res & sign_bit(size)) cpu->rflags |= R3_SF;
    if (parity8((uint8_t)res)) cpu->rflags |= R3_PF;
}

static inline void update_flags_add(R3_X86_64_CPU *cpu, uint64_t a, uint64_t b, uint64_t res, unsigned size) {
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

static inline void update_flags_sub(R3_X86_64_CPU *cpu, uint64_t a, uint64_t b, uint64_t res, unsigned size) {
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

static inline bool eval_cond(const R3_X86_64_CPU *cpu, uint8_t cc) {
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

static inline bool fetch_u8(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint8_t *out) {
    if (!r3_mem_read_u8(img, cpu->rip, out)) return false;
    cpu->rip = cpu->mode_32 ? ((cpu->rip + 1) & 0xFFFFFFFFULL) : (cpu->rip + 1);
    return true;
}

static inline bool fetch_u16(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint16_t *out) {
    if (!r3_mem_read_u16(img, cpu->rip, out)) return false;
    cpu->rip = cpu->mode_32 ? ((cpu->rip + 2) & 0xFFFFFFFFULL) : (cpu->rip + 2);
    return true;
}

static inline bool fetch_u32(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint32_t *out) {
    if (!r3_mem_read_u32(img, cpu->rip, out)) return false;
    cpu->rip = cpu->mode_32 ? ((cpu->rip + 4) & 0xFFFFFFFFULL) : (cpu->rip + 4);
    return true;
}

static inline bool fetch_u64(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint64_t *out) {
    if (!r3_mem_read_u64(img, cpu->rip, out)) return false;
    cpu->rip += 8;
    return true;
}

static inline bool fetch_imm_sext(R3_GuestImage *img, R3_X86_64_CPU *cpu, unsigned size, uint64_t *out) {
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

static inline uint64_t read_reg(const R3_X86_64_CPU *cpu, unsigned idx, unsigned size, bool has_rex) {
    if (size == 1 && !has_rex && idx >= 4 && idx <= 7) {
        return (cpu->gpr[idx - 4] >> 8) & 0xFFULL;
    }
    return cpu->gpr[idx & 15] & mask_for_size(size);
}

static inline void write_reg(R3_X86_64_CPU *cpu, unsigned idx, unsigned size, uint64_t val, bool has_rex) {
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

static inline bool decode_modrm_ea_imm(R3_GuestImage *img,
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

static inline bool decode_modrm_ea(R3_GuestImage *img,
                            R3_X86_64_CPU *cpu,
                            const R3_Prefixes *pfx,
                            uint8_t modrm,
                            bool *is_reg,
                            unsigned *out_rm_reg,
                            uint64_t *out_addr) {
    return decode_modrm_ea_imm(img, cpu, pfx, modrm, 0, is_reg, out_rm_reg, out_addr);
}

static inline bool read_rm(R3_GuestImage *img, R3_X86_64_CPU *cpu, bool is_reg,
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

static inline bool write_rm(R3_GuestImage *img, R3_X86_64_CPU *cpu, bool is_reg,
                     unsigned rm_reg, uint64_t addr, unsigned size, bool has_rex, uint64_t val) {
    if (is_reg) {
        write_reg(cpu, rm_reg, size, val, has_rex);
        return true;
    }
    return r3_mem_write(img, addr, &val, size);
}

static inline uint64_t r3_mul_u64(uint64_t a, uint64_t b, uint64_t *hi_out) {
#ifdef __SIZEOF_INT128__
    __uint128_t p = (__uint128_t)a * (__uint128_t)b;
    if (hi_out) *hi_out = (uint64_t)(p >> 64);
    return (uint64_t)p;
#else
    uint64_t a0 = (uint32_t)a, a1 = a >> 32;
    uint64_t b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    if (hi_out) *hi_out = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (p00 & 0xFFFFFFFFULL) | (mid << 32);
#endif
}

static inline uint64_t r3_mul_i64(int64_t a, int64_t b, int64_t *hi_out, bool *ov_out) {
#ifdef __SIZEOF_INT128__
    __int128 p = (__int128)a * (__int128)b;
    int64_t lo = (int64_t)p;
    if (hi_out) *hi_out = (int64_t)((__uint128_t)p >> 64);
    if (ov_out) *ov_out = ((__int128)lo != p);
    return (uint64_t)lo;
#else
    bool neg = ((a < 0) != (b < 0));
    uint64_t ua = (a < 0) ? (uint64_t)(-(a + 1)) + 1ULL : (uint64_t)a;
    uint64_t ub = (b < 0) ? (uint64_t)(-(b + 1)) + 1ULL : (uint64_t)b;
    uint64_t hi = 0;
    uint64_t lo = r3_mul_u64(ua, ub, &hi);
    if (neg) {
        lo = ~lo + 1ULL;
        hi = ~hi + (lo == 0 ? 1ULL : 0ULL);
    }
    if (hi_out) *hi_out = (int64_t)hi;
    if (ov_out) *ov_out = ((int64_t)hi != ((int64_t)lo >> 63));
    return lo;
#endif
}

static inline uint64_t r3_udiv128(uint64_t hi, uint64_t lo, uint64_t den, uint64_t *rem_out) {
#ifdef __SIZEOF_INT128__
    __uint128_t num = ((__uint128_t)hi << 64) | lo;
    if (rem_out) *rem_out = (uint64_t)(num % den);
    return (uint64_t)(num / den);
#else
    uint64_t q = 0, r = hi % den;
    for (int i = 63; i >= 0; i--) {
        uint64_t bit = (lo >> i) & 1ULL;
        bool ov = (r >> 63) != 0;
        r = (r << 1) | bit;
        if (ov || r >= den) {
            r -= den;
            q |= (1ULL << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
#endif
}

static inline uint64_t r3_idiv128(int64_t hi, uint64_t lo, int64_t den, int64_t *rem_out) {
#ifdef __SIZEOF_INT128__
    __int128 num = ((__int128)hi << 64) | lo;
    __int128 d = (__int128)den;
    if (rem_out) *rem_out = (int64_t)(num % d);
    return (uint64_t)(int64_t)(num / d);
#else
    bool num_neg = (hi < 0);
    bool den_neg = (den < 0);
    uint64_t uhi = (uint64_t)hi, ulo = lo;
    if (num_neg) {
        ulo = ~ulo + 1ULL;
        uhi = ~uhi + (ulo == 0 ? 1ULL : 0ULL);
    }
    uint64_t uden = den_neg ? ((uint64_t)(-(den + 1)) + 1ULL) : (uint64_t)den;
    uint64_t urem = 0;
    uint64_t uq = r3_udiv128(uhi, ulo, uden, &urem);
    int64_t sq = (num_neg != den_neg) ? -(int64_t)uq : (int64_t)uq;
    if (rem_out) *rem_out = num_neg ? -(int64_t)urem : (int64_t)urem;
    return (uint64_t)sq;
#endif
}

static inline uint64_t alu_op(R3_X86_64_CPU *cpu, unsigned op, uint64_t a, uint64_t b, unsigned size, bool *write_back) {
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
            uint64_t sum1 = am + bm;
            uint64_t sum2 = sum1 + c;
            bool cf = (size == 8) ? ((sum1 < am) || (sum2 < sum1)) : ((sum2 >> (size * 8)) != 0);
            res = sum2 & m;
            cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
            if (cf) cpu->rflags |= R3_CF;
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
            uint64_t sub = bm + c;
            bool cf = (c && bm == m) || (am < sub);
            res = (am - sub) & m;
            cpu->rflags &= ~(R3_CF | R3_OF | R3_ZF | R3_SF | R3_PF | R3_AF);
            if (cf) cpu->rflags |= R3_CF;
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

static inline bool push_u64(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint64_t val) {
    if (cpu->mode_32) {
        cpu->gpr[R3_REG_RSP] = (cpu->gpr[R3_REG_RSP] - 4) & 0xFFFFFFFFULL;
        return r3_mem_write_u32(img, cpu->gpr[R3_REG_RSP], (uint32_t)val);
    }
    cpu->gpr[R3_REG_RSP] -= 8;
    return r3_mem_write_u64(img, cpu->gpr[R3_REG_RSP], val);
}

static inline bool pop_u64(R3_GuestImage *img, R3_X86_64_CPU *cpu, uint64_t *out) {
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


int r3_exec_x87(R3_GuestImage *img, R3_X86_64_CPU *cpu, const R3_Prefixes *pfx,
                uint8_t op, uint64_t start_rip, char *err_buf, size_t err_sz);
int r3_exec_0f(R3_GuestImage *img, R3_X86_64_CPU *cpu, R3_Prefixes pfx,
               unsigned op_size, uint64_t start_rip, char *err_buf, size_t err_sz);

#endif
