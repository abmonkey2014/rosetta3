#ifndef ROSETTA3_SYSCALL_TRANSLATOR_H
#define ROSETTA3_SYSCALL_TRANSLATOR_H

#include "elf_loader.h"
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct R3_X86_64_CPU;

typedef struct {
    uint64_t number;
    uint64_t args[6];
    uint64_t fs_base;
    uint64_t gs_base;
    struct R3_X86_64_CPU *cpu;
    bool trace;
    bool exited;      /* current thread exited */
    bool exit_group;  /* entire process exited */
    int exit_code;
} R3_SyscallContext;

/* Dispatch a Linux x86_64 syscall and translate it to macOS/Darwin POSIX. */
int64_t r3_syscall_x86_64(R3_GuestImage *image, R3_SyscallContext *ctx);

/* Dispatch a Linux i386 (32-bit int 0x80 / sysenter) syscall, translating to 64-bit Darwin POSIX. */
int64_t r3_syscall_i386(R3_GuestImage *image, R3_SyscallContext *ctx);

/* Dispatch a Linux AArch64 syscall and translate it to macOS/Darwin POSIX. */
int64_t r3_syscall_aarch64(R3_GuestImage *image, R3_SyscallContext *ctx);

/* Wake up to `max_wake` threads waiting on a guest futex address (used on thread exit). */
int r3_futex_wake(R3_GuestImage *image, uint64_t uaddr, int max_wake);
void r3_futex_wake_all(R3_GuestImage *image);

/* Human-readable name for common Linux syscalls. */
const char *r3_syscall_name_x86_64(uint64_t nr);
const char *r3_syscall_name_i386(uint64_t nr);
const char *r3_syscall_name_aarch64(uint64_t nr);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_SYSCALL_TRANSLATOR_H */
