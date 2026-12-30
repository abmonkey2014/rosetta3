#include "pe_loader.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMAGE_FILE_MACHINE_I386  0x014CU
#define IMAGE_FILE_MACHINE_AMD64 0x8664U
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC 0x10BU
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20BU

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

bool r3_is_pe_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    uint8_t hdr[64];
    size_t n = fread(hdr, 1, sizeof(hdr), fp);
    if (n < 64 || rd16(hdr) != 0x5A4DU) { /* "MZ" */
        fclose(fp);
        return false;
    }
    uint32_t pe_off = rd32(hdr + 60);
    if (pe_off > 0x100000U || fseek(fp, (long)pe_off, SEEK_SET) != 0) {
        fclose(fp);
        return false;
    }
    uint8_t sig[4] = {0};
    bool ok = (fread(sig, 1, 4, fp) == 4 && memcmp(sig, "PE\0\0", 4) == 0);
    fclose(fp);
    return ok;
}

static uint16_t guess_stdcall_bytes(const char *name) {
    if (!name) return 0;
    if (strcmp(name, "GetStdHandle") == 0) return 4;
    if (strcmp(name, "ExitProcess") == 0) return 4;
    if (strcmp(name, "GetModuleHandleA") == 0) return 4;
    if (strcmp(name, "CloseHandle") == 0) return 4;
    if (strcmp(name, "SetLastError") == 0) return 4;
    if (strcmp(name, "Sleep") == 0) return 4;
    if (strcmp(name, "GetCommandLineA") == 0 || strcmp(name, "GetProcessHeap") == 0 ||
        strcmp(name, "GetLastError") == 0 || strcmp(name, "GetTickCount") == 0 ||
        strcmp(name, "GetCurrentProcessId") == 0 || strcmp(name, "GetCurrentThreadId") == 0 ||
        strcmp(name, "IsDebuggerPresent") == 0) return 0;
    if (strcmp(name, "QueryPerformanceCounter") == 0 || strcmp(name, "GetSystemTimeAsFileTime") == 0) return 4;
    if (strcmp(name, "HeapAlloc") == 0 || strcmp(name, "HeapFree") == 0) return 12;
    if (strcmp(name, "HeapReAlloc") == 0 || strcmp(name, "VirtualAlloc") == 0 || strcmp(name, "MessageBoxA") == 0) return 16;
    if (strcmp(name, "VirtualFree") == 0) return 12;
    if (strcmp(name, "WriteFile") == 0 || strcmp(name, "ReadFile") == 0 || strcmp(name, "WriteConsoleA") == 0) return 20;
    if (strcmp(name, "CreateFileA") == 0) return 28;
    return 0;
}

int r3_pe_load(const char *path,
               int argc,
               const char *argv[],
               R3_GuestImage *out_image,
               R3_PEImports **out_imports,
               char *err_buf,
               size_t err_buf_size) {
    if (!path || !out_image) return -EINVAL;
    memset(out_image, 0, sizeof(*out_image));
    pthread_rwlock_init(&out_image->mem_lock, NULL);
    out_image->lock_initialized = true;
    atomic_init(&out_image->active_threads, 1);
    out_image->next_tid = 1001;
    snprintf(out_image->exe_path, sizeof(out_image->exe_path), "%s", path);

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        snprintf(err_buf, err_buf_size, "Failed to open PE '%s': %s", path, strerror(errno));
        return -errno;
    }
    fseek(fp, 0, SEEK_END);
    long fsz_l = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsz_l < 128) {
        fclose(fp);
        snprintf(err_buf, err_buf_size, "PE file too small");
        return -ENOEXEC;
    }
    size_t fsz = (size_t)fsz_l;
    uint8_t *buf = malloc(fsz);
    if (!buf || fread(buf, 1, fsz, fp) != fsz) {
        free(buf); fclose(fp);
        snprintf(err_buf, err_buf_size, "Failed to read PE file");
        return -EIO;
    }
    fclose(fp);

    if (rd16(buf) != 0x5A4DU) {
        free(buf);
        snprintf(err_buf, err_buf_size, "Missing DOS MZ header");
        return -ENOEXEC;
    }
    uint32_t pe_off = rd32(buf + 60);
    if ((size_t)pe_off + 24 > fsz || memcmp(buf + pe_off, "PE\0\0", 4) != 0) {
        free(buf);
        snprintf(err_buf, err_buf_size, "Missing PE signature");
        return -ENOEXEC;
    }

    const uint8_t *coff = buf + pe_off + 4;
    uint16_t machine = rd16(coff + 0);
    uint16_t num_sec = rd16(coff + 2);
    uint16_t opt_sz  = rd16(coff + 16);
    if ((size_t)pe_off + 24 + opt_sz > fsz) {
        free(buf);
        snprintf(err_buf, err_buf_size, "Truncated PE optional header");
        return -ENOEXEC;
    }

    const uint8_t *opt = coff + 20;
    uint16_t magic = rd16(opt);
    bool is_pe32_plus = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    bool is_pe32      = (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC);
    if ((!is_pe32_plus && !is_pe32) ||
        (machine != IMAGE_FILE_MACHINE_AMD64 && machine != IMAGE_FILE_MACHINE_I386)) {
        free(buf);
        snprintf(err_buf, err_buf_size, "Unsupported PE machine/magic (0x%04x / 0x%04x)", machine, magic);
        return -ENOEXEC;
    }

    uint16_t min_opt_sz = is_pe32_plus ? 112 : 96;
    if (opt_sz < min_opt_sz) {
        free(buf);
        snprintf(err_buf, err_buf_size, "PE optional header too small (%u < %u)", opt_sz, min_opt_sz);
        return -ENOEXEC;
    }

    uint32_t entry_rva   = rd32(opt + 16);
    uint64_t image_base  = is_pe32_plus ? rd64(opt + 24) : rd32(opt + 28);
    uint32_t size_image  = rd32(opt + 56);
    uint32_t size_hdrs   = rd32(opt + 60);
    uint32_t num_rvas    = is_pe32_plus ? rd32(opt + 108) : rd32(opt + 92);
    const uint8_t *ddir  = is_pe32_plus ? (opt + 112) : (opt + 96);

    bool has_import_dir = (num_rvas >= 2 && opt_sz >= min_opt_sz + 16);
    uint32_t import_rva = has_import_dir ? rd32(ddir + 8) : 0;
    uint32_t import_sz  = has_import_dir ? rd32(ddir + 12) : 0;

    out_image->is_32bit = is_pe32;
    out_image->header.e_machine = is_pe32 ? EM_386 : EM_X86_64;
    out_image->header.e_type = ET_EXEC;
    out_image->header.e_phnum = num_sec;
    out_image->base_addr = image_base;
    out_image->entry_point = image_base + entry_rva;
    out_image->brk_start = (image_base + size_image + 0xFFFULL) & ~0xFFFULL;
    out_image->brk_current = out_image->brk_start;
    out_image->mmap_cursor = is_pe32 ? 0x50000000ULL : 0x500000000000ULL;

    /* Map entire PE image span (headers + sections) as RWX in guest memory */
    uint64_t img_span = (size_image + 0xFFFULL) & ~0xFFFULL;
    if (img_span < 0x10000ULL) img_span = 0x10000ULL;
    if (r3_mem_map_anon(out_image, image_base, (size_t)img_span, PF_R | PF_W | PF_X) != 0) {
        free(buf);
        snprintf(err_buf, err_buf_size, "Failed to allocate PE guest image");
        return -ENOMEM;
    }
    uint8_t *img_host = calloc(1, (size_t)img_span);
    if (!img_host) {
        free(buf);
        return -ENOMEM;
    }
    size_t hdr_copy = size_hdrs < fsz ? size_hdrs : fsz;
    if (hdr_copy > img_span) hdr_copy = (size_t)img_span;
    memcpy(img_host, buf, hdr_copy);

    const uint8_t *sec = opt + opt_sz;
    for (uint16_t i = 0; i < num_sec; i++) {
        if ((size_t)(sec + 40 - buf) > fsz) break;
        uint32_t vaddr = rd32(sec + 12);
        uint32_t rawsz = rd32(sec + 16);
        uint32_t rawoff = rd32(sec + 20);
        if (rawsz > 0 && (uint64_t)rawoff + rawsz <= fsz && (uint64_t)vaddr + rawsz <= img_span) {
            memcpy(img_host + vaddr, buf + rawoff, rawsz);
        }
        sec += 40;
    }

    /* Allocate stack */
    uint64_t stack_size = 2ULL * 1024ULL * 1024ULL;
    uint64_t stack_base = is_pe32 ? (0x7FFF0000ULL - stack_size) : (0x7FFFFFFF0000ULL - stack_size);
    if (r3_mem_map_anon(out_image, stack_base, (size_t)stack_size, PF_R | PF_W) != 0) {
        free(img_host); free(buf);
        snprintf(err_buf, err_buf_size, "Failed to allocate PE stack");
        return -ENOMEM;
    }
    out_image->initial_sp = stack_base + stack_size - 0x100;

    /* Allocate thunk page (0x7FFE0000) + TEB/PEB/cmdline page (0x7FFD0000) */
    R3_PEImports *imp = calloc(1, sizeof(R3_PEImports));
    if (!imp) { free(img_host); free(buf); return -ENOMEM; }

    size_t pos = 0;
    for (int i = 0; i < argc && pos + 2 < sizeof(imp->cmd_line); i++) {
        if (i > 0) imp->cmd_line[pos++] = ' ';
        size_t l = strlen(argv[i]);
        if (pos + l >= sizeof(imp->cmd_line) - 1) l = sizeof(imp->cmd_line) - 1 - pos;
        memcpy(imp->cmd_line + pos, argv[i], l);
        pos += l;
    }
    imp->cmd_line[pos] = '\0';

    r3_mem_map_anon(out_image, R3_PE_THUNK_BASE, 0x10000, PF_R | PF_W | PF_X);
    r3_mem_map_anon(out_image, 0x7FFD0000ULL, 0x10000, PF_R | PF_W);

    imp->cmd_line_va = 0x7FFD2000ULL;
    r3_mem_write(out_image, imp->cmd_line_va, imp->cmd_line, strlen(imp->cmd_line) + 1);
    uint64_t teb_va = 0x7FFD0000ULL;
    uint64_t peb_va = 0x7FFD1000ULL;
    if (is_pe32) {
        uint32_t t32 = (uint32_t)teb_va, p32 = (uint32_t)peb_va;
        r3_mem_write(out_image, 0x7FFD0018ULL, &t32, 4);
        r3_mem_write(out_image, 0x7FFD0030ULL, &p32, 4);
    } else {
        r3_mem_write(out_image, 0x7FFD0030ULL, &teb_va, 8);
        r3_mem_write(out_image, 0x7FFD0060ULL, &peb_va, 8);
    }

    /* Bind PE Import Address Table (IAT) to synthetic INT 0xFE thunk stubs */
    if (import_rva != 0 && import_sz >= 20 && (uint64_t)import_rva + 20 <= img_span) {
        const uint8_t *desc = img_host + import_rva;
        while ((size_t)(desc + 20 - img_host) <= img_span) {
            uint32_t ilt_rva = rd32(desc + 0);
            uint32_t name_rva = rd32(desc + 12);
            uint32_t iat_rva = rd32(desc + 16);
            if (ilt_rva == 0 && name_rva == 0 && iat_rva == 0) break;

            const char *dll = (name_rva < img_span) ? (const char *)img_host + name_rva : "unknown.dll";
            uint32_t lookup_rva = ilt_rva ? ilt_rva : iat_rva;
            size_t slot_sz = is_pe32_plus ? 8 : 4;
            uint32_t off = 0;

            while ((uint64_t)lookup_rva + off + slot_sz <= img_span &&
                   (uint64_t)iat_rva + off + slot_sz <= img_span &&
                   imp->count < R3_PE_MAX_IMPORTS) {
                uint64_t entry = is_pe32_plus
                    ? rd64(img_host + lookup_rva + off)
                    : rd32(img_host + lookup_rva + off);
                if (entry == 0) break;

                size_t id = imp->count++;
                R3_PEImportEntry *ie = &imp->entries[id];
                snprintf(ie->dll, sizeof(ie->dll), "%s", dll);

                uint64_t ord_flag = is_pe32_plus ? (1ULL << 63) : (1ULL << 31);
                if (entry & ord_flag) {
                    snprintf(ie->name, sizeof(ie->name), "#%llu", (unsigned long long)(entry & 0xFFFF));
                } else {
                    uint32_t hint_rva = (uint32_t)(entry & 0x7FFFFFFFU);
                    if ((uint64_t)hint_rva + 2 < img_span) {
                        snprintf(ie->name, sizeof(ie->name), "%s",
                                 (const char *)img_host + hint_rva + 2);
                    }
                }
                ie->stdcall_bytes = is_pe32 ? guess_stdcall_bytes(ie->name) : 0;

                /* Emit stub at R3_PE_THUNK_BASE + id * 16: INT 0xFE; RET (or RET imm16) */
                uint8_t stub[8] = {0};
                stub[0] = 0xCD; stub[1] = 0xFE; /* int 0xFE */
                if (is_pe32 && ie->stdcall_bytes > 0) {
                    stub[2] = 0xC2;
                    stub[3] = (uint8_t)(ie->stdcall_bytes & 0xFF);
                    stub[4] = (uint8_t)((ie->stdcall_bytes >> 8) & 0xFF);
                } else {
                    stub[2] = 0xC3; /* ret */
                }
                uint64_t stub_va = R3_PE_THUNK_BASE + id * R3_PE_THUNK_STRIDE;
                r3_mem_write(out_image, stub_va, stub, sizeof(stub));

                if (is_pe32_plus) {
                    memcpy(img_host + iat_rva + off, &stub_va, 8);
                } else {
                    uint32_t s32 = (uint32_t)stub_va;
                    memcpy(img_host + iat_rva + off, &s32, 4);
                }
                off += (uint32_t)slot_sz;
            }
            desc += 20;
        }
    }

    r3_mem_write(out_image, image_base, img_host, (size_t)img_span);
    free(img_host);
    free(buf);
    if (out_imports) *out_imports = imp;
    else free(imp);
    return 0;
}

void r3_pe_dump_info(const char *path, const R3_GuestImage *image, const R3_PEImports *imports) {
    printf("Windows PE%s Header (%s):\n",
           image->is_32bit ? "32" : "32+",
           image->is_32bit ? "32-bit i386" : "64-bit x86_64");
    printf("  File:         %s\n", path);
    printf("  Image Base:   0x%llx\n", (unsigned long long)image->base_addr);
    printf("  Entry Point:  0x%llx\n", (unsigned long long)image->entry_point);
    printf("  Initial SP:   0x%llx\n", (unsigned long long)image->initial_sp);
    printf("  Sections:     %u\n", (unsigned)image->header.e_phnum);
    if (imports && imports->count > 0) {
        printf("  Imports (%zu):\n", imports->count);
        for (size_t i = 0; i < imports->count; i++) {
            printf("    [%2zu] %s!%s -> 0x%llx\n",
                   i, imports->entries[i].dll, imports->entries[i].name,
                   (unsigned long long)(R3_PE_THUNK_BASE + i * R3_PE_THUNK_STRIDE));
        }
    }
}
