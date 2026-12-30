#ifdef _WIN32

#include "aarch64_exec.h"
#include "elf_loader.h"
#include "pe_loader.h"
#include "x86_64_exec.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void r3_cocoa_gui_set_headless(bool headless);
void r3_cocoa_gui_cleanup(void);

static void print_info(void) {
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    const char *arch = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) ? "x64" :
                       (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) ? "arm64" : "x86";
    printf("Rosetta2-style Binary Translator v1.00 (rosetta3)\n"
           "  Host OS:              Windows (%s)\n"
           "  Built-in Loaders:     ELF32/ELF64 (ET_EXEC, ET_DYN) + Windows PE32/PE32+\n"
           "  Execution Engines:    x86_64 + i386(32->64) + AArch64 (C11)\n"
           "  Syscall / API Bridge: Linux x86_64/i386/AArch64 -> Win32 + Win32 PE Thunks\n"
           "  GUI Translation:      Linux GUI syscall (500) -> Native Win32 GDI/User32\n",
           arch);
}

static bool is_32bit_only_windows(void) {
#if defined(_WIN64)
    return false;
#else
    BOOL wow64 = FALSE;
    if (IsWow64Process(GetCurrentProcess(), &wow64) && wow64) {
        return false;
    }
    return true;
#endif
}

static bool is_elf_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    uint8_t m[4] = {0};
    bool ok = (fread(m, 1, 4, fp) == 4 && m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F');
    fclose(fp);
    return ok;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: rosetta3 [--info|--inspect|--trace|--headless-gui|--detect-type] <binary> [args...]\n");
        return 1;
    }

    bool trace = false, inspect = false, headless = false, detect_type = false;
    int bin_idx = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--info") == 0) { print_info(); return 0; }
        else if (strcmp(argv[i], "--trace") == 0) trace = true;
        else if (strcmp(argv[i], "--inspect") == 0) inspect = true;
        else if (strcmp(argv[i], "--headless-gui") == 0) headless = true;
        else if (strcmp(argv[i], "--detect-type") == 0) detect_type = true;
        else { bin_idx = i; break; }
    }

    if (bin_idx < 0) {
        fprintf(stderr, "rosetta3: missing binary path\n");
        return 1;
    }

    const char *path = argv[bin_idx];
    if (detect_type) {
        printf("%s\n", r3_is_pe_file(path) ? "PE" : (is_elf_file(path) ? "ELF" : "OTHER"));
        return 0;
    }

    R3_GuestImage image;
    char err_buf[512] = {0};
    const char *const *gargv = (const char *const *)&argv[bin_idx];
    int gargc = argc - bin_idx;
    const char *envp[] = { NULL };

    if (r3_is_pe_file(path)) {
        R3_PEImports *imp = NULL;
        if (r3_pe_load(path, gargc, (const char **)&argv[bin_idx], &image, &imp, err_buf, sizeof(err_buf)) != 0) {
            fprintf(stderr, "rosetta3: %s\n", err_buf[0] ? err_buf : "Failed to load PE");
            return 1;
        }
        image.pe_imports = imp;
        if (inspect) {
            r3_pe_dump_info(path, &image, imp);
            r3_elf_free(&image);
            return 0;
        }
    } else {
        if (r3_elf_load(path, gargc, gargv, envp, &image, err_buf, sizeof(err_buf)) != 0) {
            fprintf(stderr, "rosetta3: %s\n", err_buf[0] ? err_buf : "Failed to load ELF");
            return 1;
        }
        if (inspect) {
            r3_elf_dump_info(&image);
            r3_elf_free(&image);
            return 0;
        }
    }

    if (!inspect && !image.is_32bit && is_32bit_only_windows()) {
        fprintf(stderr, "can't run 64 bit binarys because your system is 32 bit\n");
        r3_elf_free(&image);
        return 1;
    }

    r3_cocoa_gui_set_headless(headless);
    int exit_code = 0;
    int rc = 0;
    if (image.header.e_machine == EM_AARCH64) {
        rc = r3_aarch64_run(&image, trace, &exit_code, err_buf, sizeof(err_buf));
    } else {
        rc = r3_x86_64_run(&image, trace, &exit_code, err_buf, sizeof(err_buf));
    }
    r3_cocoa_gui_cleanup();
    r3_elf_free(&image);

    if (rc != 0) {
        fprintf(stderr, "rosetta3: %s\n", err_buf[0] ? err_buf : "Execution error");
        return 1;
    }
    return exit_code;
}

#endif /* _WIN32 */
