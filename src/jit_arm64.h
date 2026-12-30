#ifndef ROSETTA3_JIT_ARM64_H
#define ROSETTA3_JIT_ARM64_H

#include "elf_loader.h"
#include "x86_64_exec.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*r3_jit_fn_t)(R3_X86_64_CPU *cpu);

typedef struct {
    uint64_t    guest_rip;
    r3_jit_fn_t fn;
    uint32_t    guest_insns;
    bool        valid;
} R3_JitEntry;

typedef struct {
    uint8_t     *code_buf;
    size_t       code_cap;
    size_t       code_used;
    R3_JitEntry *table;      /* Per-thread block cache (thread-safe across clone()) */
    size_t       table_cap;
    bool         enabled;
    uint64_t     blocks_compiled;
    uint64_t     block_hits;
    uint64_t     native_insns_emitted;
    uint64_t     native_insns_executed;
    uint64_t     seen_epoch;
} R3_JitContext;

/* Initialize the Apple Silicon MAP_JIT executable code cache. */
int r3_jit_init(R3_JitContext *jit, size_t cache_bytes);

/* Free the JIT cache and block table. */
void r3_jit_free(R3_JitContext *jit);

/* Compile & execute a basic block starting at cpu->rip if eligible.
 * Returns true if the block executed natively (advancing cpu->rip and
 * cpu->instructions_executed), or false to fall back to the interpreter. */
bool r3_jit_try_exec(R3_JitContext *jit, R3_GuestImage *image, R3_X86_64_CPU *cpu);

/* Print JIT compilation statistics to stderr. */
void r3_jit_print_stats(const R3_JitContext *jit);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_JIT_ARM64_H */
