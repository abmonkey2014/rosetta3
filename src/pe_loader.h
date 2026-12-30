#ifndef ROSETTA3_PE_LOADER_H
#define ROSETTA3_PE_LOADER_H

#include "elf_loader.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define R3_PE_THUNK_BASE  0x7FFE0000ULL
#define R3_PE_THUNK_STRIDE 16ULL
#define R3_PE_MAX_IMPORTS 512

typedef struct {
    char     dll[64];
    char     name[128];
    uint16_t stdcall_bytes; /* For 32-bit stdcall RET imm16 */
} R3_PEImportEntry;

typedef struct {
    R3_PEImportEntry entries[R3_PE_MAX_IMPORTS];
    size_t           count;
    uint32_t         last_error;
    char             cmd_line[1024];
    uint64_t         cmd_line_va;
} R3_PEImports;

/* Return true if file at path begins with DOS 'MZ' + 'PE\0\0' signature. */
bool r3_is_pe_file(const char *path);

/* Load a Windows PE32 (i386) or PE32+ (x86_64) .exe into R3_GuestImage. */
int r3_pe_load(const char *path,
               int argc,
               const char *argv[],
               R3_GuestImage *out_image,
               R3_PEImports **out_imports,
               char *err_buf,
               size_t err_buf_size);

/* Print PE header/section/import summary for --inspect. */
void r3_pe_dump_info(const char *path, const R3_GuestImage *image, const R3_PEImports *imports);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_PE_LOADER_H */
