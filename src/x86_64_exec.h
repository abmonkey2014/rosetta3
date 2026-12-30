#ifndef ROSETTA3_X86_64_EXEC_H
#define ROSETTA3_X86_64_EXEC_H

#include "elf_loader.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* x86_64 general-purpose register indices (hardware encoding order) */
enum {
    R3_REG_RAX = 0,
    R3_REG_RCX = 1,
    R3_REG_RDX = 2,
    R3_REG_RBX = 3,
    R3_REG_RSP = 4,
    R3_REG_RBP = 5,
    R3_REG_RSI = 6,
    R3_REG_RDI = 7,
    R3_REG_R8  = 8,
    R3_REG_R9  = 9,
    R3_REG_R10 = 10,
    R3_REG_R11 = 11,
    R3_REG_R12 = 12,
    R3_REG_R13 = 13,
    R3_REG_R14 = 14,
    R3_REG_R15 = 15,
};

/* RFLAGS bits */
#define R3_CF (1ULL << 0)
#define R3_PF (1ULL << 2)
#define R3_AF (1ULL << 4)
#define R3_ZF (1ULL << 6)
#define R3_SF (1ULL << 7)
#define R3_DF (1ULL << 10)
#define R3_OF (1ULL << 11)

typedef enum {
    R3_VFORK_FD_CLOSE = 1,
    R3_VFORK_FD_DUP2  = 2,
} R3_VforkFdOpKind;

typedef struct {
    R3_VforkFdOpKind kind;
    int fd1; /* close: fd, dup2: oldfd */
    int fd2; /* dup2: newfd */
} R3_VforkFdOp;

#define R3_VFORK_MAX_FD_OPS 128

typedef struct R3_VforkState {
    R3_VforkFdOp fd_ops[R3_VFORK_MAX_FD_OPS];
    size_t       fd_op_count;
    int          spawned_pid;
} R3_VforkState;

typedef struct R3_X86_64_CPU {
    uint64_t gpr[16];
    uint8_t  xmm[16][16];
    uint64_t rip;
    uint64_t rflags;
    uint64_t fs_base;
    uint64_t gs_base;
    uint16_t fs_sel;
    uint16_t gs_sel;
    R3_TlsDesc tls_slots[R3_TLS_SLOTS];

    /* Minimal 8-register x87 FPU stack for i386 & glibc math */
    double   fpu_st[8];
    int      fpu_top;
    uint16_t fpu_cw;
    uint16_t fpu_sw;

    /* Thread identity & pthread_join futex clear-on-exit address */
    int      tid;
    bool     is_thread;
    bool     is_vfork;
    R3_VforkState *vfork_state;
    uint64_t clear_child_tid;
    atomic_uint_fast64_t pending_signals;

    uint64_t instructions_executed;
    bool mode_32;
    bool trace;
    bool halted;
    int exit_code;
} R3_X86_64_CPU;

/* Execute a loaded EM_X86_64 or EM_386 ELF guest image. Returns 0 on clean exit. */
#define R3_SIG_TRAMPOLINE_RIP 0xFFFFFFFFFF000015ULL

typedef struct R3_SigFrame64 {
    uint64_t rip;
    uint64_t rflags;
    uint64_t gpr[16];
    uint8_t  xmm[16][16];
    double   fpu_st[8];
    int32_t  fpu_top;
    uint16_t fpu_cw;
    uint16_t fpu_sw;
} R3_SigFrame64;

int r3_x86_64_run(R3_GuestImage *image,
                  bool trace,
                  int *out_exit_code,
                  char *err_buf,
                  size_t err_buf_size);

void r3_thread_register(int tid, R3_X86_64_CPU *cpu);
void r3_thread_unregister(int tid);

/* Spawn a new guest thread backed by a native macOS pthread (used by SYS_clone). */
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
                          int *out_spawned_pid);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_X86_64_EXEC_H */
