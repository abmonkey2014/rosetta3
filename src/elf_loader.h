#ifndef ROSETTA3_ELF_LOADER_H
#define ROSETTA3_ELF_LOADER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standalone ELF32 / ELF64 definitions (macOS does not ship <elf.h>) */
#define EI_NIDENT 16

#define ELFMAG0 0x7f
#define ELFMAG1 'E'
#define ELFMAG2 'L'
#define ELFMAG3 'F'

#define ELFCLASS32 1
#define ELFCLASS64 2
#define ELFDATA2LSB 1

#define ET_EXEC 2
#define ET_DYN  3

#define EM_386     3
#define EM_X86_64  62
#define EM_AARCH64 183

#define PT_NULL    0
#define PT_LOAD    1
#define PT_DYNAMIC 2
#define PT_INTERP  3
#define PT_NOTE    4
#define PT_PHDR    6
#define PT_TLS     7
#define PT_GNU_STACK 0x6474e551

#define PF_X 0x1
#define PF_W 0x2
#define PF_R 0x4

/* Auxiliary vector types */
#define AT_NULL     0
#define AT_PHDR     3
#define AT_PHENT    4
#define AT_PHNUM    5
#define AT_PAGESZ   6
#define AT_BASE     7
#define AT_FLAGS    8
#define AT_ENTRY    9
#define AT_UID      11
#define AT_EUID     12
#define AT_GID      13
#define AT_EGID     14
#define AT_PLATFORM 15
#define AT_HWCAP    16
#define AT_CLKTCK   17
#define AT_SECURE   23
#define AT_RANDOM   25
#define AT_HWCAP2   26
#define AT_EXECFN   31

typedef struct {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
} R3_SigAction;

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} R3_Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} R3_Elf64_Phdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} R3_Elf64_Shdr;

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint32_t e_entry;
    uint32_t e_phoff;
    uint32_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} R3_Elf32_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_offset;
    uint32_t p_vaddr;
    uint32_t p_paddr;
    uint32_t p_filesz;
    uint32_t p_memsz;
    uint32_t p_flags;
    uint32_t p_align;
} R3_Elf32_Phdr;

/* Isolated guest virtual memory segment */
typedef struct {
    uint8_t   *base;
    size_t     len;
    atomic_int refcnt;
} R3_HostMmap;

typedef struct {
    uint64_t     vaddr;
    uint64_t     size;
    uint32_t     flags;
    uint8_t     *host_mem;
    R3_HostMmap *host_mmap;
} R3_Segment;

/* GDT / TLS user_desc slot for 32-bit i386 set_thread_area / GS/FS segments */
#define R3_TLS_SLOTS 16
typedef struct {
    uint32_t entry_number;
    uint32_t base_addr;
    uint32_t limit;
    bool     present;
} R3_TlsDesc;

typedef struct {
    R3_Elf64_Ehdr header;
    R3_Elf64_Phdr *phdrs;
    uint64_t base_addr;
    uint64_t entry_point;
    uint64_t phdr_vaddr;
    uint64_t brk_start;
    uint64_t brk_current;
    uint64_t mmap_cursor;
    uint64_t stack_top;
    uint64_t stack_size;
    uint64_t initial_sp;
    bool is_32bit;
    bool is_pie;
    bool has_interp;
    uint64_t interp_base;
    uint64_t interp_entry;
    char interp_path[256];
    char sysroot[512];
    char exe_path[512];

    /* Thread-safe guest memory & process-wide lifecycle state */
    pthread_rwlock_t mem_lock;
    bool lock_initialized;
    pthread_mutex_t sig_lock;
    bool sig_lock_init;
    atomic_bool process_exited;
    atomic_int  process_exit_code;
    atomic_int  next_tid;
    atomic_int  active_threads;
    atomic_uint_fast64_t jit_epoch;
    atomic_uint_fast64_t pending_signals;
    R3_SigAction sigactions[65];

    R3_Segment *segments;
    size_t segment_count;
    size_t segment_capacity;
    atomic_size_t last_seg_hint;

    /* Optional Windows PE import table (non-NULL when loaded from a .exe) */
    void *pe_imports;
} R3_GuestImage;

/* Load & validate an ELF32 or ELF64 binary from disk into a unified 64-bit guest image. */
int r3_elf_load(const char *path,
                int argc,
                const char *const *argv,
                const char *const *envp,
                R3_GuestImage *out_image,
                char *err_buf,
                size_t err_buf_size);

/* Free all host allocations owned by the guest image. */
void r3_elf_free(R3_GuestImage *image);
void r3_clear_signal_image(R3_GuestImage *image);

/* Map Linux PROT_* (PROT_READ=1, PROT_WRITE=2, PROT_EXEC=4) to ELF PF_* flags. */
static inline uint32_t r3_prot_to_pf(uint64_t prot) {
    uint32_t f = 0;
    if (prot & 0x1ULL) f |= PF_R;
    if (prot & 0x2ULL) f |= PF_W;
    if (prot & 0x4ULL) f |= PF_X;
    return f;
}

/* Print human-readable ELF32/ELF64 metadata summary. */
void r3_elf_dump_info(const R3_GuestImage *image);

/* Guest virtual memory access helpers (thread-safe, newest-mapping-wins for MAP_FIXED) */
uint8_t *r3_mem_translate(R3_GuestImage *image, uint64_t vaddr, size_t len, bool write_access);
bool r3_mem_read(R3_GuestImage *image, uint64_t vaddr, void *dst, size_t len);
bool r3_mem_write(R3_GuestImage *image, uint64_t vaddr, const void *src, size_t len);
bool r3_mem_read_u8(R3_GuestImage *image, uint64_t vaddr, uint8_t *out);
bool r3_mem_read_u16(R3_GuestImage *image, uint64_t vaddr, uint16_t *out);
bool r3_mem_read_u32(R3_GuestImage *image, uint64_t vaddr, uint32_t *out);
bool r3_mem_read_u64(R3_GuestImage *image, uint64_t vaddr, uint64_t *out);
bool r3_mem_write_u8(R3_GuestImage *image, uint64_t vaddr, uint8_t val);
bool r3_mem_write_u16(R3_GuestImage *image, uint64_t vaddr, uint16_t val);
bool r3_mem_write_u32(R3_GuestImage *image, uint64_t vaddr, uint32_t val);
bool r3_mem_write_u64(R3_GuestImage *image, uint64_t vaddr, uint64_t val);

/* Add an anonymous memory region (used by brk/mmap/stack/clone). */
int r3_mem_map_anon(R3_GuestImage *image, uint64_t vaddr, size_t size, uint32_t flags);
int r3_mem_map_shared_fd(R3_GuestImage *image, uint64_t vaddr, size_t size, uint32_t flags, int fd, int64_t offset, uint64_t *out_addr);

/* Unmap a guest memory range (real munmap + JIT epoch invalidation). */
int r3_mem_munmap(R3_GuestImage *image, uint64_t vaddr, size_t size);

/* Update protection flags on a guest memory range (real mprotect + JIT epoch invalidation). */
int r3_mem_mprotect(R3_GuestImage *image, uint64_t vaddr, size_t size, uint32_t flags);

/* Allocate a fresh anonymous region from image->mmap_cursor (thread-safe). */
uint64_t r3_mem_alloc_anon(R3_GuestImage *image, size_t size, uint32_t flags);

const char *r3_elf_machine_name(uint16_t machine);
const char *r3_elf_type_name(uint16_t type);

#ifdef __cplusplus
}
#endif

#endif /* ROSETTA3_ELF_LOADER_H */
