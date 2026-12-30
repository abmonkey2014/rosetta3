#ifndef ROSETTA3_AARCH64_EXEC_H
#define ROSETTA3_AARCH64_EXEC_H

#include "elf_loader.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct R3_AArch64_CPU {
    uint64_t x[31];          /* X0..X30 (X29=FP, X30=LR) */
    uint64_t sp;
    uint64_t pc;
    uint64_t tpidr_el0;
    uint32_t nzcv;           /* bits 31:28 = N, Z, C, V */
    uint8_t  v[32][16];      /* Q0..Q31 / D0..D31 / S0..S31 */

    uint64_t exclusive_addr;
    bool     exclusive_valid;

    uint64_t instructions_executed;
    bool     trace;
    bool     halted;
    int      exit_code;
} R3_AArch64_CPU;

/* Execute a loaded EM_AARCH64 ELF guest image. Returns 0 on clean exit. */
int r3_aarch64_run(R3_GuestImage *image,
                   bool trace,
                   int *out_exit_code,
                   char *err_buf,
                   size_t err_buf_size);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_AARCH64_EXEC_H */
