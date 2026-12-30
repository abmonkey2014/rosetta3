#include "win32_thunk.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t win_arg(R3_GuestImage *img, const R3_X86_64_CPU *cpu, int idx) {
    if (cpu->mode_32) {
        uint32_t v = 0;
        uint64_t sp = (cpu->gpr[R3_REG_RSP] & 0xFFFFFFFFULL) + 4ULL + (uint64_t)idx * 4ULL;
        r3_mem_read_u32(img, sp, &v);
        return v;
    }
    switch (idx) {
        case 0: return cpu->gpr[R3_REG_RCX];
        case 1: return cpu->gpr[R3_REG_RDX];
        case 2: return cpu->gpr[R3_REG_R8];
        case 3: return cpu->gpr[R3_REG_R9];
        default: {
            uint64_t v = 0;
            uint64_t sp = cpu->gpr[R3_REG_RSP] + 8ULL + (uint64_t)idx * 8ULL;
            r3_mem_read_u64(img, sp, &v);
            return v;
        }
    }
}

static bool read_guest_str(R3_GuestImage *img, uint64_t va, char *out, size_t max_len) {
    if (!va || !out || max_len == 0) return false;
    for (size_t i = 0; i < max_len - 1; i++) {
        uint8_t c = 0;
        if (!r3_mem_read_u8(img, va + i, &c)) { out[i] = '\0'; return false; }
        out[i] = (char)c;
        if (c == '\0') return true;
    }
    out[max_len - 1] = '\0';
    return true;
}

static uint64_t guest_alloc_bytes(R3_GuestImage *img, size_t size) {
    size_t aligned = (size + 0xFFFULL) & ~0xFFFULL;
    if (aligned == 0) aligned = 0x1000ULL;
    return r3_mem_alloc_anon(img, aligned, PF_R | PF_W | PF_X);
}

bool r3_win32_dispatch(R3_GuestImage *image,
                       R3_X86_64_CPU *cpu,
                       R3_PEImports *imports,
                       uint64_t stub_va) {
    if (!imports || stub_va < R3_PE_THUNK_BASE) return false;
    size_t id = (size_t)((stub_va - R3_PE_THUNK_BASE) / R3_PE_THUNK_STRIDE);
    if (id >= imports->count) return false;

    const char *fn = imports->entries[id].name;
    uint64_t a0 = win_arg(image, cpu, 0);
    uint64_t a1 = win_arg(image, cpu, 1);
    uint64_t a2 = win_arg(image, cpu, 2);
    uint64_t a3 = win_arg(image, cpu, 3);
    uint64_t ret = 0;

    if (cpu->trace) {
        fprintf(stderr, "[rosetta3:win32] %s!%s(0x%llx, 0x%llx, 0x%llx, 0x%llx)\n",
                imports->entries[id].dll, fn,
                (unsigned long long)a0, (unsigned long long)a1,
                (unsigned long long)a2, (unsigned long long)a3);
    }

    if (strcmp(fn, "GetStdHandle") == 0) {
        int32_t std_id = (int32_t)(uint32_t)a0;
        if (std_id == -10) ret = 0;
        else if (std_id == -11) ret = 1;
        else if (std_id == -12) ret = 2;
        else ret = (uint64_t)-1;
    } else if (strcmp(fn, "WriteFile") == 0 || strcmp(fn, "WriteConsoleA") == 0) {
        int fd = (int)(int64_t)a0;
        uint32_t len = (uint32_t)a2;
        uint64_t written_va = a3;
        uint8_t *buf = len ? malloc(len) : NULL;
        ssize_t n = 0;
        if (len > 0 && buf && r3_mem_read(image, a1, buf, len)) {
            n = write(fd, buf, len);
        }
        free(buf);
        if (n < 0) {
            imports->last_error = 6;
            ret = 0;
        } else {
            if (written_va) r3_mem_write_u32(image, written_va, (uint32_t)n);
            ret = 1;
        }
    } else if (strcmp(fn, "ReadFile") == 0) {
        int fd = (int)(int64_t)a0;
        uint32_t len = (uint32_t)a2;
        uint64_t read_va = a3;
        uint8_t *buf = len ? malloc(len) : NULL;
        ssize_t n = buf ? read(fd, buf, len) : 0;
        if (n > 0 && buf) r3_mem_write(image, a1, buf, (size_t)n);
        free(buf);
        if (n < 0) { ret = 0; }
        else { if (read_va) r3_mem_write_u32(image, read_va, (uint32_t)n); ret = 1; }
    } else if (strcmp(fn, "ExitProcess") == 0 || strcmp(fn, "TerminateProcess") == 0 ||
               strcmp(fn, "exit") == 0 || strcmp(fn, "_exit") == 0) {
        cpu->halted = true;
        cpu->exit_code = (int)(a0 & 0xFF);
        ret = 0;
    } else if (strcmp(fn, "GetCommandLineA") == 0) {
        ret = imports->cmd_line_va;
    } else if (strcmp(fn, "GetModuleHandleA") == 0) {
        ret = image->base_addr;
    } else if (strcmp(fn, "GetProcessHeap") == 0) {
        ret = 0x1000ULL;
    } else if (strcmp(fn, "HeapAlloc") == 0) {
        ret = guest_alloc_bytes(image, (size_t)a2);
    } else if (strcmp(fn, "VirtualAlloc") == 0) {
        ret = guest_alloc_bytes(image, (size_t)a1);
    } else if (strcmp(fn, "HeapFree") == 0 || strcmp(fn, "VirtualFree") == 0) {
        ret = 1;
    } else if (strcmp(fn, "malloc") == 0) {
        ret = guest_alloc_bytes(image, (size_t)a0);
    } else if (strcmp(fn, "calloc") == 0) {
        ret = guest_alloc_bytes(image, (size_t)(a0 * a1));
    } else if (strcmp(fn, "free") == 0) {
        ret = 0;
    } else if (strcmp(fn, "GetLastError") == 0) {
        ret = imports->last_error;
    } else if (strcmp(fn, "SetLastError") == 0) {
        imports->last_error = (uint32_t)a0;
        ret = 0;
    } else if (strcmp(fn, "GetCurrentProcessId") == 0 || strcmp(fn, "GetCurrentThreadId") == 0) {
        ret = (uint64_t)getpid();
    } else if (strcmp(fn, "IsDebuggerPresent") == 0) {
        ret = 0;
    } else if (strcmp(fn, "GetTickCount") == 0 || strcmp(fn, "GetTickCount64") == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ret = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
    } else if (strcmp(fn, "QueryPerformanceCounter") == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t qpc = (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100ULL;
        r3_mem_write_u64(image, a0, qpc);
        ret = 1;
    } else if (strcmp(fn, "Sleep") == 0) {
        usleep((useconds_t)((a0 & 0xFFFFFFFFU) * 1000U));
        ret = 0;
    } else if (strcmp(fn, "CloseHandle") == 0) {
        int fd = (int)(int64_t)a0;
        if (fd > 2) close(fd);
        ret = 1;
    } else if (strcmp(fn, "CreateFileA") == 0) {
        char path[512] = {0};
        read_guest_str(image, a0, path, sizeof(path));
        uint32_t access = (uint32_t)a1;
        uint32_t disp = 3; /* OPEN_EXISTING */
        (void)r3_mem_read_u32(image, cpu->gpr[R3_REG_RSP] + 0x28, &disp);
        int oflags = O_RDONLY;
        if (access & 0x50000000U) { /* GENERIC_WRITE | GENERIC_ALL */
            oflags = (access & 0x90000000U) ? O_RDWR : O_WRONLY;
        }
        if (disp == 1) oflags |= O_CREAT | O_EXCL;       /* CREATE_NEW */
        else if (disp == 2) oflags |= O_CREAT | O_TRUNC; /* CREATE_ALWAYS */
        else if (disp == 4) oflags |= O_CREAT;           /* OPEN_ALWAYS */
        else if (disp == 5) oflags |= O_TRUNC;           /* TRUNCATE_EXISTING */
        int fd = open(path, oflags, 0644);
        ret = (fd >= 0) ? (uint64_t)fd : (uint64_t)-1;
    } else if (strcmp(fn, "puts") == 0) {
        char s[1024] = {0};
        read_guest_str(image, a0, s, sizeof(s));
        puts(s);
        ret = 1;
    } else if (strcmp(fn, "strlen") == 0) {
        char s[4096] = {0};
        read_guest_str(image, a0, s, sizeof(s));
        ret = strlen(s);
    } else if (strcmp(fn, "MessageBoxA") == 0) {
        char text[512] = {0}, caption[256] = {0};
        read_guest_str(image, a1, text, sizeof(text));
        read_guest_str(image, a2, caption, sizeof(caption));
        fprintf(stderr, "[rosetta3:win32:MessageBoxA] \"%s\": %s\n", caption, text);
        ret = 1; /* IDOK */
    } else {
        ret = 0;
    }

    cpu->gpr[R3_REG_RAX] = cpu->mode_32 ? (uint32_t)ret : ret;
    return true;
}
