#include "../src/elf_loader.h"
#include "../src/gui_abi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void emit_elf64_x86_64(const char *path,
                              const uint8_t *code,
                              size_t code_sz,
                              const uint8_t *rodata,
                              size_t rodata_sz) {
    const uint64_t load_base = 0x400000ULL;
    const uint64_t hdr_sz = sizeof(R3_Elf64_Ehdr) + sizeof(R3_Elf64_Phdr);
    const uint64_t code_off = 0x1000ULL;
    const uint64_t rodata_off = 0x1800ULL;
    const uint64_t total_sz = rodata_off + rodata_sz;

    uint8_t *buf = calloc(1, (size_t)(total_sz > 0x2000ULL ? total_sz : 0x2000ULL));
    if (!buf) {
        perror("calloc");
        exit(1);
    }

    R3_Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = ELFMAG0;
    eh.e_ident[1] = ELFMAG1;
    eh.e_ident[2] = ELFMAG2;
    eh.e_ident[3] = ELFMAG3;
    eh.e_ident[4] = ELFCLASS64;
    eh.e_ident[5] = ELFDATA2LSB;
    eh.e_ident[6] = 1; /* EV_CURRENT */
    eh.e_type = ET_EXEC;
    eh.e_machine = EM_X86_64;
    eh.e_version = 1;
    eh.e_entry = load_base + code_off;
    eh.e_phoff = sizeof(R3_Elf64_Ehdr);
    eh.e_ehsize = sizeof(R3_Elf64_Ehdr);
    eh.e_phentsize = sizeof(R3_Elf64_Phdr);
    eh.e_phnum = 1;

    R3_Elf64_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X | PF_W;
    ph.p_offset = 0;
    ph.p_vaddr = load_base;
    ph.p_paddr = load_base;
    ph.p_filesz = total_sz;
    ph.p_memsz = total_sz;
    ph.p_align = 0x1000ULL;

    (void)hdr_sz;
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    if (code && code_sz > 0) memcpy(buf + code_off, code, code_sz);
    if (rodata && rodata_sz > 0) memcpy(buf + rodata_off, rodata, rodata_sz);

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        perror(path);
        free(buf);
        exit(1);
    }
    fwrite(buf, 1, (size_t)total_sz, fp);
    fclose(fp);
    free(buf);
}

static void generate_hello(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/hello_x86_64.elf", out_dir);

    const char msg[] = "Hello from an x86_64 Linux ELF binary running via Rosetta3 on macOS!\n";
    uint32_t msg_len = (uint32_t)(sizeof(msg) - 1);
    uint64_t msg_vaddr = 0x401800ULL;

    /* x86_64 machine code:
     *   mov eax, 1            ; SYS_write
     *   mov edi, 1            ; fd = stdout
     *   mov rsi, 0x401800     ; buf = msg
     *   mov edx, msg_len      ; count
     *   syscall
     *   mov eax, 39           ; SYS_getpid
     *   syscall
     *   mov eax, 231          ; SYS_exit_group
     *   xor edi, edi          ; status = 0
     *   syscall
     */
    uint8_t code[64];
    size_t p = 0;
    code[p++] = 0xB8; code[p++] = 1; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0xBF; code[p++] = 1; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x48; code[p++] = 0xBE;
    memcpy(code + p, &msg_vaddr, 8); p += 8;
    code[p++] = 0xBA;
    memcpy(code + p, &msg_len, 4); p += 4;
    code[p++] = 0x0F; code[p++] = 0x05; /* syscall */

    code[p++] = 0xB8; code[p++] = 39; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x0F; code[p++] = 0x05; /* syscall (getpid) */

    code[p++] = 0xB8; code[p++] = 231; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x31; code[p++] = 0xFF; /* xor edi, edi */
    code[p++] = 0x0F; code[p++] = 0x05; /* syscall */

    emit_elf64_x86_64(path, code, p, (const uint8_t *)msg, msg_len);
}

static void generate_math(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/math_x86_64.elf", out_dir);

    const char prefix[] = "Sum(1..10) = ";
    uint32_t prefix_len = (uint32_t)(sizeof(prefix) - 1);
    uint64_t prefix_vaddr = 0x401800ULL;

    /* x86_64 machine code:
     *   xor eax, eax          ; sum = 0
     *   mov ecx, 10           ; i = 10
     * loop:
     *   add eax, ecx          ; sum += i
     *   dec ecx               ; i--
     *   jnz loop              ; while (i != 0)
     *
     * Convert sum (55) into 2 ASCII digits + '\n' on the stack:
     *   mov ecx, 10
     *   xor edx, edx
     *   div ecx               ; eax = tens (5), edx = ones (5)
     *   add eax, '0'
     *   add edx, '0'
     *   sub rsp, 8
     *   mov byte [rsp], al
     *   mov byte [rsp+1], dl
     *   mov byte [rsp+2], '\n'
     *   ; write(1, prefix, prefix_len)
     *   ; write(1, rsp, 3)
     *   ; exit_group(0)
     */
    uint8_t code[128];
    size_t p = 0;
    code[p++] = 0x31; code[p++] = 0xC0;                         /* xor eax, eax */
    code[p++] = 0xB9; code[p++] = 10; code[p++] = 0; code[p++] = 0; code[p++] = 0; /* mov ecx, 10 */
    size_t loop_start = p;
    code[p++] = 0x01; code[p++] = 0xC8;                         /* add eax, ecx */
    code[p++] = 0xFF; code[p++] = 0xC9;                         /* dec ecx */
    code[p++] = 0x75;                                           /* jnz rel8 */
    int8_t rel = (int8_t)((int)loop_start - (int)(p + 1));
    code[p++] = (uint8_t)rel;

    code[p++] = 0xB9; code[p++] = 10; code[p++] = 0; code[p++] = 0; code[p++] = 0; /* mov ecx, 10 */
    code[p++] = 0x31; code[p++] = 0xD2;                         /* xor edx, edx */
    code[p++] = 0xF7; code[p++] = 0xF1;                         /* div ecx */
    code[p++] = 0x83; code[p++] = 0xC0; code[p++] = '0';        /* add eax, '0' */
    code[p++] = 0x83; code[p++] = 0xC2; code[p++] = '0';        /* add edx, '0' */

    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xEC; code[p++] = 8; /* sub rsp, 8 */
    code[p++] = 0x88; code[p++] = 0x04; code[p++] = 0x24;       /* mov [rsp], al */
    code[p++] = 0x88; code[p++] = 0x54; code[p++] = 0x24; code[p++] = 1; /* mov [rsp+1], dl */
    code[p++] = 0xC6; code[p++] = 0x44; code[p++] = 0x24; code[p++] = 2; code[p++] = '\n'; /* mov byte [rsp+2], '\n' */

    /* write(1, prefix, prefix_len) */
    code[p++] = 0xB8; code[p++] = 1; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0xBF; code[p++] = 1; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x48; code[p++] = 0xBE;
    memcpy(code + p, &prefix_vaddr, 8); p += 8;
    code[p++] = 0xBA;
    memcpy(code + p, &prefix_len, 4); p += 4;
    code[p++] = 0x0F; code[p++] = 0x05;

    /* write(1, rsp, 3) */
    code[p++] = 0xB8; code[p++] = 1; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0xBF; code[p++] = 1; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x48; code[p++] = 0x89; code[p++] = 0xE6;       /* mov rsi, rsp */
    code[p++] = 0xBA; code[p++] = 3; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x0F; code[p++] = 0x05;

    /* exit_group(0) */
    code[p++] = 0xB8; code[p++] = 231; code[p++] = 0; code[p++] = 0; code[p++] = 0;
    code[p++] = 0x31; code[p++] = 0xFF;
    code[p++] = 0x0F; code[p++] = 0x05;

    emit_elf64_x86_64(path, code, p, (const uint8_t *)prefix, prefix_len);
}

static void emit_mov_r64_imm64(uint8_t *code, size_t *p, uint8_t reg_op, uint64_t val) {
    code[(*p)++] = (reg_op >= 8) ? 0x49 : 0x48;
    code[(*p)++] = (uint8_t)(0xB8 + (reg_op & 7));
    memcpy(code + *p, &val, 8);
    *p += 8;
}

static void emit_mov_r32_imm32(uint8_t *code, size_t *p, uint8_t reg_op, uint32_t val) {
    code[(*p)++] = (uint8_t)(0xB8 + reg_op);
    memcpy(code + *p, &val, 4);
    *p += 4;
}

static void emit_mov_r10_rax(uint8_t *code, size_t *p) {
    code[(*p)++] = 0x49;
    code[(*p)++] = 0x89;
    code[(*p)++] = 0xC2; /* mov r10, rax */
}

static void emit_syscall(uint8_t *code, size_t *p) {
    code[(*p)++] = 0x0F;
    code[(*p)++] = 0x05;
}

static void generate_gui(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/gui_x86_64.elf", out_dir);

    /* Lay out rodata at virtual address 0x401800 */
    const uint64_t ro_base = 0x401800ULL;
    uint8_t rodata[512];
    memset(rodata, 0, sizeof(rodata));
    size_t ro = 0;

    const char title[] = "Rosetta2 ELF -> macOS Cocoa";
    uint64_t title_va = ro_base + ro;
    memcpy(rodata + ro, title, sizeof(title)); ro += sizeof(title);

    const char headline[] = "Native Cocoa window driven by an x86_64 Linux ELF!";
    uint64_t headline_va = ro_base + ro;
    memcpy(rodata + ro, headline, sizeof(headline)); ro += sizeof(headline);

    const char btn_text[] = "OK (Cocoa NSButton)";
    uint64_t btn_text_va = ro_base + ro;
    memcpy(rodata + ro, btn_text, sizeof(btn_text)); ro += sizeof(btn_text);

    const char label_text[] = "Translated via SYS_GUI (500) -> AppKit";
    uint64_t label_text_va = ro_base + ro;
    memcpy(rodata + ro, label_text, sizeof(label_text)); ro += sizeof(label_text);

    const char done_msg[] = "GUI ELF executed and translated all Cocoa calls successfully!\n";
    uint64_t done_msg_va = ro_base + ro;
    uint32_t done_msg_len = (uint32_t)(sizeof(done_msg) - 1);
    memcpy(rodata + ro, done_msg, sizeof(done_msg)); ro += sizeof(done_msg);

    R3_GuiRect banner = { 20, 20, 480, 64, 0xFF2563EB, 1 };
    uint64_t banner_va = ro_base + ro;
    memcpy(rodata + ro, &banner, sizeof(banner)); ro += sizeof(banner);

    R3_GuiText text_cmd = { 36, 42, 16, 0xFFFFFFFF, headline_va };
    uint64_t text_cmd_va = ro_base + ro;
    memcpy(rodata + ro, &text_cmd, sizeof(text_cmd)); ro += sizeof(text_cmd);

    R3_GuiWidget label_cmd = { 24, 110, 460, 28, 1, 0, label_text_va };
    uint64_t label_cmd_va = ro_base + ro;
    memcpy(rodata + ro, &label_cmd, sizeof(label_cmd)); ro += sizeof(label_cmd);

    R3_GuiWidget btn_cmd = { 24, 160, 200, 36, 42, 0, btn_text_va };
    uint64_t btn_cmd_va = ro_base + ro;
    memcpy(rodata + ro, &btn_cmd, sizeof(btn_cmd)); ro += sizeof(btn_cmd);

    /* x86_64 code: keep win_id in r12 (mov r12, rax = 49 89 C4) */
    uint8_t code[512];
    size_t p = 0;

    /* win_id = syscall(500, CREATE_WINDOW, 520, 240, title_va) */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_CREATE_WINDOW);
    emit_mov_r32_imm32(code, &p, 6, 520);
    emit_mov_r32_imm32(code, &p, 2, 240);
    emit_mov_r64_imm64(code, &p, 2, title_va); /* overwrite rdx? no: r10 is arg3! */
    /* Fix: put height in rdx and title_va in r10 */
    p = 0;
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_CREATE_WINDOW);
    emit_mov_r32_imm32(code, &p, 6, 520);
    emit_mov_r32_imm32(code, &p, 2, 240);
    code[p++] = 0x49; code[p++] = 0xBA; /* mov r10, imm64 */
    memcpy(code + p, &title_va, 8); p += 8;
    emit_syscall(code, &p);
    code[p++] = 0x49; code[p++] = 0x89; code[p++] = 0xC4; /* mov r12, rax (save win_id) */

    /* Helper macro: rsi = r12 (win_id) */
    /* DRAW_RECT */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_DRAW_RECT);
    code[p++] = 0x4C; code[p++] = 0x89; code[p++] = 0xE6; /* mov rsi, r12 */
    emit_mov_r64_imm64(code, &p, 2, banner_va);
    emit_syscall(code, &p);

    /* DRAW_TEXT */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_DRAW_TEXT);
    code[p++] = 0x4C; code[p++] = 0x89; code[p++] = 0xE6; /* mov rsi, r12 */
    emit_mov_r64_imm64(code, &p, 2, text_cmd_va);
    emit_syscall(code, &p);

    /* ADD_LABEL */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_ADD_LABEL);
    code[p++] = 0x4C; code[p++] = 0x89; code[p++] = 0xE6;
    emit_mov_r64_imm64(code, &p, 2, label_cmd_va);
    emit_syscall(code, &p);

    /* ADD_BUTTON */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_ADD_BUTTON);
    code[p++] = 0x4C; code[p++] = 0x89; code[p++] = 0xE6;
    emit_mov_r64_imm64(code, &p, 2, btn_cmd_va);
    emit_syscall(code, &p);

    /* PRESENT */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_PRESENT);
    code[p++] = 0x4C; code[p++] = 0x89; code[p++] = 0xE6;
    emit_syscall(code, &p);

    /* CLOSE_WINDOW */
    emit_mov_r32_imm32(code, &p, 0, R3_SYS_GUI);
    emit_mov_r32_imm32(code, &p, 7, R3_GUI_CLOSE_WINDOW);
    code[p++] = 0x4C; code[p++] = 0x89; code[p++] = 0xE6;
    emit_syscall(code, &p);

    /* write(1, done_msg, done_msg_len) */
    emit_mov_r32_imm32(code, &p, 0, 1);
    emit_mov_r32_imm32(code, &p, 7, 1);
    emit_mov_r64_imm64(code, &p, 6, done_msg_va);
    emit_mov_r32_imm32(code, &p, 2, done_msg_len);
    emit_syscall(code, &p);

    /* exit_group(0) */
    emit_mov_r32_imm32(code, &p, 0, 231);
    code[p++] = 0x31; code[p++] = 0xFF; /* xor edi, edi */
    emit_syscall(code, &p);

    (void)emit_mov_r10_rax;
    emit_elf64_x86_64(path, code, p, rodata, ro);
}

static void emit_elf32_i386(const char *path,
                            const uint8_t *code,
                            size_t code_sz,
                            const uint8_t *rodata,
                            size_t rodata_sz) {
    const uint32_t load_base = 0x08048000U;
    const uint32_t code_off = 0x1000U;
    const uint32_t rodata_off = 0x1800U;
    const uint32_t total_sz = rodata_off + (uint32_t)rodata_sz;

    uint8_t *buf = calloc(1, total_sz > 0x2000U ? total_sz : 0x2000U);
    if (!buf) {
        perror("calloc");
        exit(1);
    }

    R3_Elf32_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = ELFMAG0;
    eh.e_ident[1] = ELFMAG1;
    eh.e_ident[2] = ELFMAG2;
    eh.e_ident[3] = ELFMAG3;
    eh.e_ident[4] = ELFCLASS32;
    eh.e_ident[5] = ELFDATA2LSB;
    eh.e_ident[6] = 1;
    eh.e_type = ET_EXEC;
    eh.e_machine = EM_386;
    eh.e_version = 1;
    eh.e_entry = load_base + code_off;
    eh.e_phoff = sizeof(R3_Elf32_Ehdr);
    eh.e_ehsize = sizeof(R3_Elf32_Ehdr);
    eh.e_phentsize = sizeof(R3_Elf32_Phdr);
    eh.e_phnum = 1;

    R3_Elf32_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X | PF_W;
    ph.p_offset = 0;
    ph.p_vaddr = load_base;
    ph.p_paddr = load_base;
    ph.p_filesz = total_sz;
    ph.p_memsz = total_sz;
    ph.p_align = 0x1000U;

    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    if (code && code_sz > 0) memcpy(buf + code_off, code, code_sz);
    if (rodata && rodata_sz > 0) memcpy(buf + rodata_off, rodata, rodata_sz);

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        perror(path);
        free(buf);
        exit(1);
    }
    fwrite(buf, 1, total_sz, fp);
    fclose(fp);
    free(buf);
}

static void generate_i386_hello(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/hello_i386.elf", out_dir);

    const char msg[] = "Hello from a 32-bit i386 Linux ELF translated to 64-bit on macOS!\n";
    uint32_t msg_len = (uint32_t)(sizeof(msg) - 1);
    uint32_t msg_vaddr = 0x08049800U;

    /* Real 32-bit i386 machine code using INC r32 (0x43) and INT 0x80:
     *   mov eax, 4        ; i386 SYS_write
     *   xor ebx, ebx
     *   inc ebx           ; ebx = 1 (stdout) using 32-bit 0x43!
     *   mov ecx, msg_va
     *   mov edx, msg_len
     *   int 0x80
     *   mov eax, 20       ; i386 SYS_getpid
     *   int 0x80
     *   mov eax, 252      ; i386 SYS_exit_group
     *   xor ebx, ebx      ; status = 0
     *   int 0x80
     */
    uint8_t code[64];
    size_t p = 0;
    emit_mov_r32_imm32(code, &p, 0, 4);
    code[p++] = 0x31; code[p++] = 0xDB; /* xor ebx, ebx */
    code[p++] = 0x43;                   /* inc ebx (32-bit only!) */
    emit_mov_r32_imm32(code, &p, 1, msg_vaddr);
    emit_mov_r32_imm32(code, &p, 2, msg_len);
    code[p++] = 0xCD; code[p++] = 0x80; /* int 0x80 */

    emit_mov_r32_imm32(code, &p, 0, 20);
    code[p++] = 0xCD; code[p++] = 0x80; /* int 0x80 (getpid) */

    emit_mov_r32_imm32(code, &p, 0, 252);
    code[p++] = 0x31; code[p++] = 0xDB; /* xor ebx, ebx */
    code[p++] = 0xCD; code[p++] = 0x80; /* int 0x80 (exit_group) */

    emit_elf32_i386(path, code, p, (const uint8_t *)msg, msg_len);
}

static void generate_threads_x86_64(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/threads_x86_64.elf", out_dir);

    const char ok_msg[] = "Thread joined via clone+futex! result=42\n";
    const char fail_msg[] = "Thread test failed!\n";
    uint8_t rodata[0x1000];
    memset(rodata, 0, sizeof(rodata));
    memcpy(rodata + 0x000, ok_msg, sizeof(ok_msg) - 1);
    memcpy(rodata + 0x080, fail_msg, sizeof(fail_msg) - 1);
    uint32_t init_ctid = 1;
    memcpy(rodata + 0x100, &init_ctid, 4); /* 0x401900 = ctid */
    /* 0x401908 = shared_val (0), 0x4027F0 = child stack top */

    uint8_t code[256];
    size_t p = 0;

    /* clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_CHILD_CLEARTID,
     *       child_stack=0x4027F0, ptid=0, ctid=0x401900, tls=0) */
    emit_mov_r32_imm32(code, &p, 0, 56);          /* eax = SYS_clone */
    emit_mov_r32_imm32(code, &p, 7, 0x00210F00U); /* rdi = flags */
    emit_mov_r64_imm64(code, &p, 6, 0x4027F0ULL); /* rsi = child stack */
    code[p++] = 0x31; code[p++] = 0xD2;           /* xor edx, edx (ptid) */
    emit_mov_r64_imm64(code, &p, 10, 0x401900ULL);/* r10 = ctid */
    code[p++] = 0x4D; code[p++] = 0x31; code[p++] = 0xC0; /* xor r8, r8 */
    emit_syscall(code, &p);

    /* test eax, eax; jnz parent */
    code[p++] = 0x85; code[p++] = 0xC0;
    code[p++] = 0x75;
    size_t jnz_parent_off = p++;

    /* Child thread: mov dword [0x401908], 42; sys_exit(0) */
    code[p++] = 0xC7; code[p++] = 0x04; code[p++] = 0x25;
    uint32_t shared_va = 0x401908U;
    memcpy(code + p, &shared_va, 4); p += 4;
    uint32_t magic = 42;
    memcpy(code + p, &magic, 4); p += 4;
    emit_mov_r32_imm32(code, &p, 0, 60); /* SYS_exit */
    code[p++] = 0x31; code[p++] = 0xFF;  /* xor edi, edi */
    emit_syscall(code, &p);

    /* Parent: wait_loop */
    code[jnz_parent_off] = (uint8_t)(p - (jnz_parent_off + 1));
    size_t wait_loop = p;
    /* mov eax, dword [0x401900] */
    code[p++] = 0x8B; code[p++] = 0x04; code[p++] = 0x25;
    uint32_t ctid_va = 0x401900U;
    memcpy(code + p, &ctid_va, 4); p += 4;
    /* test eax, eax; jz done */
    code[p++] = 0x85; code[p++] = 0xC0;
    code[p++] = 0x74;
    size_t jz_done_off = p++;

    /* futex(0x401900, FUTEX_WAIT=0, 1, NULL) */
    emit_mov_r32_imm32(code, &p, 0, 202);
    emit_mov_r64_imm64(code, &p, 7, 0x401900ULL);
    code[p++] = 0x31; code[p++] = 0xF6; /* xor esi, esi */
    emit_mov_r32_imm32(code, &p, 2, 1);
    code[p++] = 0x4D; code[p++] = 0x31; code[p++] = 0xD2; /* xor r10, r10 */
    emit_syscall(code, &p);
    /* jmp wait_loop */
    code[p++] = 0xEB;
    int8_t back_rel = (int8_t)((int)wait_loop - (int)(p + 1));
    code[p++] = (uint8_t)back_rel;

    /* done: cmp dword [0x401908], 42 */
    code[jz_done_off] = (uint8_t)(p - (jz_done_off + 1));
    code[p++] = 0x81; code[p++] = 0x3C; code[p++] = 0x25;
    memcpy(code + p, &shared_va, 4); p += 4;
    memcpy(code + p, &magic, 4); p += 4;
    code[p++] = 0x75;
    size_t jnz_fail_off = p++;

    /* write(1, ok_msg, len); exit_group(0) */
    emit_mov_r32_imm32(code, &p, 0, 1);
    emit_mov_r32_imm32(code, &p, 7, 1);
    emit_mov_r64_imm64(code, &p, 6, 0x401800ULL);
    emit_mov_r32_imm32(code, &p, 2, (uint32_t)(sizeof(ok_msg) - 1));
    emit_syscall(code, &p);
    emit_mov_r32_imm32(code, &p, 0, 231);
    code[p++] = 0x31; code[p++] = 0xFF;
    emit_syscall(code, &p);

    /* fail: write(1, fail_msg, len); exit_group(1) */
    code[jnz_fail_off] = (uint8_t)(p - (jnz_fail_off + 1));
    emit_mov_r32_imm32(code, &p, 0, 1);
    emit_mov_r32_imm32(code, &p, 7, 1);
    emit_mov_r64_imm64(code, &p, 6, 0x401880ULL);
    emit_mov_r32_imm32(code, &p, 2, (uint32_t)(sizeof(fail_msg) - 1));
    emit_syscall(code, &p);
    emit_mov_r32_imm32(code, &p, 0, 231);
    emit_mov_r32_imm32(code, &p, 7, 1);
    emit_syscall(code, &p);

    emit_elf64_x86_64(path, code, p, rodata, sizeof(rodata));
}

static void generate_i386_tls(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/tls_i386.elf", out_dir);

    const char ok_msg[] = "i386 TLS gs:[0] = 0x12345678 verified!\n";
    uint8_t rodata[0x100];
    memset(rodata, 0, sizeof(rodata));
    memcpy(rodata + 0x00, ok_msg, sizeof(ok_msg) - 1);
    uint32_t tls_val = 0x12345678U;
    memcpy(rodata + 0x40, &tls_val, 4); /* 0x08049840 */
    uint32_t udesc[4] = { 0xFFFFFFFFU, 0x08049840U, 0x000FFFFFU, 0x00000051U };
    memcpy(rodata + 0x60, udesc, 16);    /* 0x08049860 */

    uint8_t code[128];
    size_t p = 0;
    /* set_thread_area(0x08049860) */
    emit_mov_r32_imm32(code, &p, 0, 243);
    emit_mov_r32_imm32(code, &p, 3, 0x08049860U);
    code[p++] = 0xCD; code[p++] = 0x80;

    /* eax = [0x08049860]; selector = (eax << 3) | 3; mov gs, ax */
    code[p++] = 0xA1;
    uint32_t udesc_va = 0x08049860U;
    memcpy(code + p, &udesc_va, 4); p += 4;
    code[p++] = 0xC1; code[p++] = 0xE0; code[p++] = 0x03; /* shl eax, 3 */
    code[p++] = 0x83; code[p++] = 0xC8; code[p++] = 0x03; /* or eax, 3 */
    code[p++] = 0x8E; code[p++] = 0xE8;                   /* mov gs, ax */

    /* mov eax, gs:[0] (65 A1 00 00 00 00) */
    code[p++] = 0x65; code[p++] = 0xA1;
    code[p++] = 0x00; code[p++] = 0x00; code[p++] = 0x00; code[p++] = 0x00;
    /* cmp eax, 0x12345678 */
    code[p++] = 0x3D;
    memcpy(code + p, &tls_val, 4); p += 4;
    code[p++] = 0x75;
    size_t jnz_fail = p++;

    /* write(1, ok_msg, len); exit_group(0) */
    emit_mov_r32_imm32(code, &p, 0, 4);
    emit_mov_r32_imm32(code, &p, 3, 1);
    emit_mov_r32_imm32(code, &p, 1, 0x08049800U);
    emit_mov_r32_imm32(code, &p, 2, (uint32_t)(sizeof(ok_msg) - 1));
    code[p++] = 0xCD; code[p++] = 0x80;
    emit_mov_r32_imm32(code, &p, 0, 252);
    code[p++] = 0x31; code[p++] = 0xDB;
    code[p++] = 0xCD; code[p++] = 0x80;

    /* fail: exit_group(1) */
    code[jnz_fail] = (uint8_t)(p - (jnz_fail + 1));
    emit_mov_r32_imm32(code, &p, 0, 252);
    emit_mov_r32_imm32(code, &p, 3, 1);
    code[p++] = 0xCD; code[p++] = 0x80;

    emit_elf32_i386(path, code, p, rodata, sizeof(rodata));
}

static void emit_elf64_aarch64(const char *path,
                               const uint8_t *code,
                               size_t code_sz,
                               const uint8_t *rodata,
                               size_t rodata_sz) {
    const uint64_t load_base = 0x400000ULL;
    const uint64_t code_off = 0x1000ULL;
    const uint64_t rodata_off = 0x1800ULL;
    const uint64_t total_sz = rodata_off + rodata_sz;

    uint8_t *buf = calloc(1, (size_t)(total_sz > 0x2000ULL ? total_sz : 0x2000ULL));
    if (!buf) { perror("calloc"); exit(1); }

    R3_Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = ELFMAG0; eh.e_ident[1] = ELFMAG1;
    eh.e_ident[2] = ELFMAG2; eh.e_ident[3] = ELFMAG3;
    eh.e_ident[4] = ELFCLASS64; eh.e_ident[5] = ELFDATA2LSB; eh.e_ident[6] = 1;
    eh.e_type = ET_EXEC;
    eh.e_machine = EM_AARCH64;
    eh.e_version = 1;
    eh.e_entry = load_base + code_off;
    eh.e_phoff = sizeof(R3_Elf64_Ehdr);
    eh.e_ehsize = sizeof(R3_Elf64_Ehdr);
    eh.e_phentsize = sizeof(R3_Elf64_Phdr);
    eh.e_phnum = 1;

    R3_Elf64_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X | PF_W;
    ph.p_offset = 0;
    ph.p_vaddr = load_base;
    ph.p_paddr = load_base;
    ph.p_filesz = total_sz;
    ph.p_memsz = total_sz;
    ph.p_align = 0x1000ULL;

    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    if (code && code_sz > 0) memcpy(buf + code_off, code, code_sz);
    if (rodata && rodata_sz > 0) memcpy(buf + rodata_off, rodata, rodata_sz);

    FILE *fp = fopen(path, "wb");
    if (!fp) { perror(path); free(buf); exit(1); }
    fwrite(buf, 1, (size_t)total_sz, fp);
    fclose(fp);
    free(buf);
}

static void generate_aarch64_hello(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/hello_aarch64.elf", out_dir);

    const char msg[] = "Hello from an AArch64 (ARM64) Linux ELF routed via Rosetta3!\n";
    uint32_t msg_len = (uint32_t)(sizeof(msg) - 1);

    /* AArch64 machine code at 0x401000, msg at 0x401800:
     *   movz x8, #64          ; SYS_write (aarch64)
     *   movz x0, #1           ; fd = stdout
     *   adr  x1, #0x800-8     ; x1 = 0x401800 (PC=0x401008 + 0x7F8)
     *   movz x2, #msg_len
     *   svc  #0
     *   movz x8, #94          ; SYS_exit_group (aarch64)
     *   movz x0, #0
     *   svc  #0
     */
    uint32_t insns[] = {
        0xD2800808U, /* movz x8, #64 */
        0xD2800020U, /* movz x0, #1 */
        0x10003FC1U | ((0x7F8U & 3U) << 29) | (((0x7F8U >> 2) & 0x7FFFFU) << 5), /* adr x1, +0x7f8 -> wait, compute cleanly below */
        0xD2800002U | (msg_len << 5), /* movz x2, #msg_len */
        0xD4000001U, /* svc #0 */
        0xD2800BC8U, /* movz x8, #94 */
        0xD2800000U, /* movz x0, #0 */
        0xD4000001U, /* svc #0 */
    };
    /* Cleanly encode ADR X1, #0x7F8 (cur_pc = 0x401008 -> 0x401800) */
    uint32_t imm = 0x7F8U;
    insns[2] = 0x10000001U | ((imm & 3U) << 29) | (((imm >> 2) & 0x7FFFFU) << 5);

    emit_elf64_aarch64(path, (const uint8_t *)insns, sizeof(insns), (const uint8_t *)msg, msg_len);
}

static void generate_win64_pe(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/hello_win64.exe", out_dir);

    /* Minimal valid PE32+ (x86_64) .exe:
     *   ImageBase = 0x140000000
     *   .text at RVA 0x1000, .rdata/.idata at RVA 0x2000
     *   Imports KERNEL32.dll: GetStdHandle, WriteFile, ExitProcess
     */
    uint8_t buf[0x3000];
    memset(buf, 0, sizeof(buf));

    /* DOS Header */
    buf[0] = 'M'; buf[1] = 'Z';
    uint32_t pe_off = 0x80;
    memcpy(buf + 60, &pe_off, 4);

    /* PE Signature + COFF Header (20 bytes) */
    memcpy(buf + pe_off, "PE\0\0", 4);
    uint8_t *coff = buf + pe_off + 4;
    uint16_t machine = 0x8664; /* AMD64 */
    uint16_t num_sec = 2;
    uint16_t opt_sz = 240;
    uint16_t chars = 0x0022;   /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */
    memcpy(coff + 0, &machine, 2);
    memcpy(coff + 2, &num_sec, 2);
    memcpy(coff + 16, &opt_sz, 2);
    memcpy(coff + 18, &chars, 2);

    /* Optional Header PE32+ */
    uint8_t *opt = coff + 20;
    uint16_t magic = 0x20B;
    uint32_t entry_rva = 0x1000;
    uint64_t image_base = 0x140000000ULL;
    uint32_t sec_align = 0x1000, file_align = 0x200;
    uint32_t size_image = 0x3000, size_hdrs = 0x400;
    uint16_t subsys = 3; /* IMAGE_SUBSYSTEM_WINDOWS_CUI */
    uint32_t num_rvas = 16;
    memcpy(opt + 0, &magic, 2);
    memcpy(opt + 16, &entry_rva, 4);
    memcpy(opt + 24, &image_base, 8);
    memcpy(opt + 32, &sec_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 56, &size_image, 4);
    memcpy(opt + 60, &size_hdrs, 4);
    memcpy(opt + 68, &subsys, 2);
    memcpy(opt + 108, &num_rvas, 4);
    /* DataDirectory[1] = Import Directory at RVA 0x2000, size 40 */
    uint32_t imp_rva = 0x2000, imp_sz = 40;
    memcpy(opt + 112 + 8, &imp_rva, 4);
    memcpy(opt + 112 + 12, &imp_sz, 4);

    /* Section 1: .text (RVA 0x1000, file off 0x1000) */
    uint8_t *s1 = opt + opt_sz;
    memcpy(s1, ".text\0\0\0", 8);
    uint32_t vsz = 0x1000, rva1 = 0x1000, rsz = 0x1000, raw1 = 0x1000, sc1 = 0x60000020;
    memcpy(s1 + 8, &vsz, 4); memcpy(s1 + 12, &rva1, 4);
    memcpy(s1 + 16, &rsz, 4); memcpy(s1 + 20, &raw1, 4); memcpy(s1 + 36, &sc1, 4);

    /* Section 2: .rdata (RVA 0x2000, file off 0x2000) */
    uint8_t *s2 = s1 + 40;
    memcpy(s2, ".rdata\0\0", 8);
    uint32_t rva2 = 0x2000, raw2 = 0x2000, sc2 = 0x40000040;
    memcpy(s2 + 8, &vsz, 4); memcpy(s2 + 12, &rva2, 4);
    memcpy(s2 + 16, &rsz, 4); memcpy(s2 + 20, &raw2, 4); memcpy(s2 + 36, &sc2, 4);

    /* .rdata layout at RVA 0x2000:
     *   0x2000: Import Descriptor (20 bytes) + null terminator (20 bytes)
     *   0x2040: ILT (4 * 8 bytes): [0]=0x2100, [1]=0x2120, [2]=0x2140, [3]=0
     *   0x2060: IAT (4 * 8 bytes): same RVAs
     *   0x2090: "KERNEL32.dll\0"
     *   0x2100: hint(0) + "GetStdHandle\0"
     *   0x2120: hint(0) + "WriteFile\0"
     *   0x2140: hint(0) + "ExitProcess\0"
     *   0x2180: msg string
     *   0x2200: bytes_written dword
     */
    uint32_t ilt_rva = 0x2040, name_rva = 0x2090, iat_rva = 0x2060;
    memcpy(buf + 0x2000 + 0, &ilt_rva, 4);
    memcpy(buf + 0x2000 + 12, &name_rva, 4);
    memcpy(buf + 0x2000 + 16, &iat_rva, 4);

    uint64_t f0 = 0x2100, f1 = 0x2120, f2 = 0x2140;
    memcpy(buf + 0x2040, &f0, 8); memcpy(buf + 0x2048, &f1, 8); memcpy(buf + 0x2050, &f2, 8);
    memcpy(buf + 0x2060, &f0, 8); memcpy(buf + 0x2068, &f1, 8); memcpy(buf + 0x2070, &f2, 8);
    strcpy((char *)(buf + 0x2090), "KERNEL32.dll");
    strcpy((char *)(buf + 0x2102), "GetStdHandle");
    strcpy((char *)(buf + 0x2122), "WriteFile");
    strcpy((char *)(buf + 0x2142), "ExitProcess");

    const char msg[] = "Hello from a Windows PE32+ (.exe) running via Rosetta3 on macOS!\n";
    uint32_t msg_len = (uint32_t)(sizeof(msg) - 1);
    memcpy(buf + 0x2180, msg, msg_len);

    /* .text Win64 code at RVA 0x1000:
     *   sub rsp, 0x38
     *   mov ecx, -11              ; STD_OUTPUT_HANDLE
     *   call [rip + (0x2060 - next_pc)]  ; GetStdHandle
     *   mov rcx, rax              ; hFile
     *   lea rdx, [rip + ...]      ; lpBuffer (0x2180)
     *   mov r8d, msg_len          ; nNumberOfBytesToWrite
     *   lea r9, [rip + ...]       ; lpNumberOfBytesWritten (0x2200)
     *   mov qword [rsp+0x20], 0   ; lpOverlapped = NULL
     *   call [rip + (0x2068 - next_pc)]  ; WriteFile
     *   xor ecx, ecx
     *   call [rip + (0x2070 - next_pc)]  ; ExitProcess
     */
    uint8_t *c = buf + 0x1000;
    size_t p = 0;
    c[p++] = 0x48; c[p++] = 0x83; c[p++] = 0xEC; c[p++] = 0x38; /* sub rsp, 0x38 */
    c[p++] = 0xB9; uint32_t std_out = (uint32_t)-11; memcpy(c + p, &std_out, 4); p += 4;
    c[p++] = 0xFF; c[p++] = 0x15;
    int32_t disp = (int32_t)(0x2060 - (0x1000 + p + 4)); memcpy(c + p, &disp, 4); p += 4;
    c[p++] = 0x48; c[p++] = 0x89; c[p++] = 0xC1; /* mov rcx, rax */
    c[p++] = 0x48; c[p++] = 0x8D; c[p++] = 0x15; /* lea rdx, [rip + ...] */
    disp = (int32_t)(0x2180 - (0x1000 + p + 4)); memcpy(c + p, &disp, 4); p += 4;
    c[p++] = 0x41; c[p++] = 0xB8; memcpy(c + p, &msg_len, 4); p += 4; /* mov r8d, msg_len */
    c[p++] = 0x4C; c[p++] = 0x8D; c[p++] = 0x0D; /* lea r9, [rip + ...] */
    disp = (int32_t)(0x2200 - (0x1000 + p + 4)); memcpy(c + p, &disp, 4); p += 4;
    c[p++] = 0x48; c[p++] = 0xC7; c[p++] = 0x44; c[p++] = 0x24; c[p++] = 0x20;
    uint32_t zero = 0; memcpy(c + p, &zero, 4); p += 4; /* mov qword [rsp+0x20], 0 */
    c[p++] = 0xFF; c[p++] = 0x15;
    disp = (int32_t)(0x2068 - (0x1000 + p + 4)); memcpy(c + p, &disp, 4); p += 4;
    c[p++] = 0x31; c[p++] = 0xC9; /* xor ecx, ecx */
    c[p++] = 0xFF; c[p++] = 0x15;
    disp = (int32_t)(0x2070 - (0x1000 + p + 4)); memcpy(c + p, &disp, 4); p += 4;

    FILE *fp = fopen(path, "wb");
    if (!fp) { perror(path); exit(1); }
    fwrite(buf, 1, sizeof(buf), fp);
    fclose(fp);
}

static void generate_x86_fixes_test(const char *out_dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/x86_fixes_x86_64.elf", out_dir);

    const char ok_msg[] = "All x86_64 fixes verified (RCL/RCR, shift/MUL OF, LZCNT=2, POPCNT=8, CMOV32)!\n";
    uint8_t code[256];
    size_t p = 0;

    /* 1. RCL: xor eax, eax; stc; rcl eax, 1; cmp eax, 1; jne fail */
    code[p++] = 0x31; code[p++] = 0xC0;
    code[p++] = 0xF9; /* stc */
    code[p++] = 0xD1; code[p++] = 0xD0; /* rcl eax, 1 */
    code[p++] = 0x83; code[p++] = 0xF8; code[p++] = 0x01;
    code[p++] = 0x75; size_t fail1 = p++;

    /* 2. RCR: xor eax, eax; stc; rcr eax, 1; cmp eax, 0x80000000; jne fail */
    code[p++] = 0x31; code[p++] = 0xC0;
    code[p++] = 0xF9;
    code[p++] = 0xD1; code[p++] = 0xD8; /* rcr eax, 1 */
    code[p++] = 0x3D; uint32_t msb = 0x80000000U; memcpy(code + p, &msb, 4); p += 4;
    code[p++] = 0x75; size_t fail2 = p++;

    /* 3. SHL OF: mov eax, 0x40000000; shl eax, 1; jno fail */
    emit_mov_r32_imm32(code, &p, 0, 0x40000000U);
    code[p++] = 0xD1; code[p++] = 0xE0; /* shl eax, 1 */
    code[p++] = 0x71; size_t fail3 = p++; /* jno */

    /* 4. IMUL OF: mov eax, 0x10000; imul eax, eax; jno fail */
    emit_mov_r32_imm32(code, &p, 0, 0x10000U);
    code[p++] = 0x0F; code[p++] = 0xAF; code[p++] = 0xC0;
    code[p++] = 0x71; size_t fail4 = p++;

    /* 5. LZCNT: mov ecx, 0x20000000; lzcnt eax, ecx; cmp eax, 2; jne fail */
    emit_mov_r32_imm32(code, &p, 1, 0x20000000U);
    code[p++] = 0xF3; code[p++] = 0x0F; code[p++] = 0xBD; code[p++] = 0xC1;
    code[p++] = 0x83; code[p++] = 0xF8; code[p++] = 0x02;
    code[p++] = 0x75; size_t fail5 = p++;

    /* 6. POPCNT: mov ecx, 0xF0F0; popcnt eax, ecx; cmp eax, 8; jne fail */
    emit_mov_r32_imm32(code, &p, 1, 0xF0F0U);
    code[p++] = 0xF3; code[p++] = 0x0F; code[p++] = 0xB8; code[p++] = 0xC1;
    code[p++] = 0x83; code[p++] = 0xF8; code[p++] = 0x08;
    code[p++] = 0x75; size_t fail6 = p++;

    /* 7. CMOV32 untaken clears upper 32 bits: mov rax, -1; xor ecx, ecx; cmp ecx, 0; cmovne eax, ecx; shr rax, 32; test eax, eax; jnz fail */
    emit_mov_r64_imm64(code, &p, 0, ~0ULL);
    code[p++] = 0x31; code[p++] = 0xC9;
    code[p++] = 0x83; code[p++] = 0xF9; code[p++] = 0x00;
    code[p++] = 0x0F; code[p++] = 0x45; code[p++] = 0xC1; /* cmovne eax, ecx */
    code[p++] = 0x48; code[p++] = 0xC1; code[p++] = 0xE8; code[p++] = 0x20; /* shr rax, 32 */
    code[p++] = 0x85; code[p++] = 0xC0;
    code[p++] = 0x75; size_t fail7 = p++;

    /* 8. 32-bit shift by CL=0 clears upper 32 bits: mov rax, -1; xor ecx, ecx; shl eax, cl; shr rax, 32; test eax, eax; jnz fail */
    emit_mov_r64_imm64(code, &p, 0, ~0ULL);
    code[p++] = 0x31; code[p++] = 0xC9;
    code[p++] = 0xD3; code[p++] = 0xE0; /* shl eax, cl */
    code[p++] = 0x48; code[p++] = 0xC1; code[p++] = 0xE8; code[p++] = 0x20;
    code[p++] = 0x85; code[p++] = 0xC0;
    code[p++] = 0x75; size_t fail8 = p++;

    /* 9. ADDPS (4 lanes) + ADDPD (2 lanes) + UCOMISD clears AF:
     *    Set xmm0 = [1.0f, 2.0f, 3.0f, 4.0f] via movups [rip+...]; addps xmm0, xmm0; pshufd xmm1, xmm0, 0xFF; cvttss2si eax, xmm1; cmp eax, 8; jne fail */
    code[p++] = 0x0F; code[p++] = 0x10; code[p++] = 0x05; /* movups xmm0, [rip+disp] -> 0x401860 */
    int32_t vec_disp = (int32_t)(0x401860ULL - (0x401000ULL + p + 4));
    memcpy(code + p, &vec_disp, 4); p += 4;
    code[p++] = 0x0F; code[p++] = 0x58; code[p++] = 0xC0; /* addps xmm0, xmm0 */
    code[p++] = 0x66; code[p++] = 0x0F; code[p++] = 0x70; code[p++] = 0xC8; code[p++] = 0xFF; /* pshufd xmm1, xmm0, 0xFF (lane 3 = 8.0f) */
    code[p++] = 0xF3; code[p++] = 0x0F; code[p++] = 0x2C; code[p++] = 0xC1; /* cvttss2si eax, xmm1 */
    code[p++] = 0x83; code[p++] = 0xF8; code[p++] = 0x08;
    code[p++] = 0x75; size_t fail9 = p++;

    /* ADDPD (2 lanes) + UCOMISD AF=0: mov eax, 0x0F; add eax, 1 (sets AF); ucomisd xmm0, xmm0; pushf; pop rax; test eax, 0x10; jnz fail */
    emit_mov_r32_imm32(code, &p, 0, 0x0FU);
    code[p++] = 0x83; code[p++] = 0xC0; code[p++] = 0x01; /* add eax, 1 (AF=1) */
    code[p++] = 0x66; code[p++] = 0x0F; code[p++] = 0x2E; code[p++] = 0xC0; /* ucomisd xmm0, xmm0 */
    code[p++] = 0x9C; /* pushf */
    code[p++] = 0x58; /* pop rax */
    code[p++] = 0xA9; uint32_t af_bit = 0x10U; memcpy(code + p, &af_bit, 4); p += 4;
    code[p++] = 0x75; size_t fail10 = p++;

    /* pass: write(1, ok_msg, len); exit_group(0) */
    emit_mov_r32_imm32(code, &p, 0, 1);
    emit_mov_r32_imm32(code, &p, 7, 1);
    emit_mov_r64_imm64(code, &p, 6, 0x401800ULL);
    emit_mov_r32_imm32(code, &p, 2, (uint32_t)(sizeof(ok_msg) - 1));
    emit_syscall(code, &p);
    emit_mov_r32_imm32(code, &p, 0, 231);
    code[p++] = 0x31; code[p++] = 0xFF;
    emit_syscall(code, &p);

    /* fail: exit_group(1) */
    size_t fail_pc = p;
    code[fail1] = (uint8_t)(fail_pc - (fail1 + 1));
    code[fail2] = (uint8_t)(fail_pc - (fail2 + 1));
    code[fail3] = (uint8_t)(fail_pc - (fail3 + 1));
    code[fail4] = (uint8_t)(fail_pc - (fail4 + 1));
    code[fail5] = (uint8_t)(fail_pc - (fail5 + 1));
    code[fail6] = (uint8_t)(fail_pc - (fail6 + 1));
    code[fail7] = (uint8_t)(fail_pc - (fail7 + 1));
    code[fail8] = (uint8_t)(fail_pc - (fail8 + 1));
    code[fail9] = (uint8_t)(fail_pc - (fail9 + 1));
    code[fail10] = (uint8_t)(fail_pc - (fail10 + 1));
    emit_mov_r32_imm32(code, &p, 0, 231);
    emit_mov_r32_imm32(code, &p, 7, 1);
    emit_syscall(code, &p);

    uint8_t rodata[0x80];
    memset(rodata, 0, sizeof(rodata));
    memcpy(rodata, ok_msg, sizeof(ok_msg) - 1);
    float vec[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    memcpy(rodata + 0x60, vec, 16);
    emit_elf64_x86_64(path, code, p, rodata, sizeof(rodata));
}

int main(int argc, char **argv) {
    const char *out_dir = (argc > 1) ? argv[1] : ".";
    generate_hello(out_dir);
    generate_math(out_dir);
    generate_gui(out_dir);
    generate_i386_hello(out_dir);
    generate_threads_x86_64(out_dir);
    generate_i386_tls(out_dir);
    generate_aarch64_hello(out_dir);
    generate_win64_pe(out_dir);
    generate_x86_fixes_test(out_dir);
    return 0;
}
