#ifndef ROSETTA3_WIN32_THUNK_H
#define ROSETTA3_WIN32_THUNK_H

#include "elf_loader.h"
#include "pe_loader.h"
#include "x86_64_exec.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Dispatch a Win32/MSVCRT API thunk invoked via INT 0xFE at stub_va. */
bool r3_win32_dispatch(R3_GuestImage *image,
                       R3_X86_64_CPU *cpu,
                       R3_PEImports *imports,
                       uint64_t stub_va);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_WIN32_THUNK_H */
