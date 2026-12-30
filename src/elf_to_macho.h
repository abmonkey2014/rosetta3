#ifndef ROSETTA3_ELF_TO_MACHO_H
#define ROSETTA3_ELF_TO_MACHO_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Converts a Linux ELF32/ELF64 binary (and its dynamic sysroot libraries, if
 * PT_INTERP is present) into a standalone, ad-hoc signed macOS arm64 Mach-O
 * executable (or .app bundle if output_path ends with ".app").
 * Returns 0 on success. */
int r3_convert_elf_to_macho(const char *elf_path,
                            const char *output_path,
                            char *err_buf,
                            size_t err_buf_size);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_ELF_TO_MACHO_H */
