#include "x86_64_internal.h"

static inline double x87_round_cw(const R3_X86_64_CPU *cpu, double d) {
    switch ((cpu->fpu_cw >> 10) & 3) {
        case 1: return floor(d);
        case 2: return ceil(d);
        case 3: return trunc(d);
        default: return rint(d);
    }
}

int r3_exec_x87(R3_GuestImage *img,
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
        if (reg == 7 || reg == 4) { /* FISTP m64 */
            double d = fpu_pop(cpu);
            double r = (reg == 4) ? d : x87_round_cw(cpu, d);
            int64_t iv = (isnan(r) || r >= 9223372036854775808.0 || r < -9223372036854775808.0)
                ? (int64_t)0x8000000000000000ULL : (int64_t)r;
            return r3_mem_write(img, addr, &iv, 8) ? 0 : -1;
        }
    }
    snprintf(err_buf, err_sz, "Unsupported x87 mem op 0x%02x reg=%u at RIP=0x%llx",
             op, reg, (unsigned long long)start_rip);
    return -1;
}

