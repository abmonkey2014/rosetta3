#include "elf_loader.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/mman.h>
#endif
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define getuid()  1000
#define geteuid() 1000
#define getgid()  1000
#define getegid() 1000
static void r3_win_rand_buf(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    uint64_t seed = (uint64_t)li.QuadPart ^ (uint64_t)GetCurrentProcessId();
    for (size_t i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        p[i] = (uint8_t)(seed >> 32);
    }
}
#define arc4random_buf(b, l) r3_win_rand_buf((b), (l))
#define realpath(p, r) _fullpath((r), (p), PATH_MAX)
#endif

#define R3_PAGE_SIZE     4096ULL
#define R3_PIE_BASE64    0x400000ULL
#define R3_PIE_BASE32    0x00400000ULL
#define R3_STACK_TOP64   0x7fffffffe000ULL
#define R3_STACK_TOP32   0x7fff0000ULL
#define R3_STACK_SZ      (4ULL * 1024ULL * 1024ULL) /* 4 MiB guest stack */
#define R3_MMAP_BASE64   0x500000000000ULL
#define R3_MMAP_BASE32   0x20000000ULL
#define R3_INTERP_BASE64 0x7f0000000000ULL
#define R3_INTERP_BASE32 0x70000000ULL

static uint64_t align_down(uint64_t val, uint64_t align) {
    return val & ~(align - 1ULL);
}

static uint64_t align_up(uint64_t val, uint64_t align) {
    return (val + align - 1ULL) & ~(align - 1ULL);
}

static void set_err(char *buf, size_t buf_sz, const char *msg) {
    if (buf && buf_sz > 0) {
        snprintf(buf, buf_sz, "%s", msg);
    }
}

static int add_segment_unlocked(R3_GuestImage *image,
                                uint64_t vaddr,
                                uint64_t size,
                                uint32_t flags,
                                uint8_t **out_host_mem) {
    if (size == 0) {
        if (out_host_mem) *out_host_mem = NULL;
        return 0;
    }

    if (image->segment_count == image->segment_capacity) {
        size_t new_cap = image->segment_capacity == 0 ? 32 : image->segment_capacity * 2;
        R3_Segment *grown = realloc(image->segments, new_cap * sizeof(R3_Segment));
        if (!grown) {
            return -ENOMEM;
        }
        image->segments = grown;
        image->segment_capacity = new_cap;
    }

    uint8_t *mem = calloc(1, (size_t)size);
    if (!mem) {
        return -ENOMEM;
    }

    R3_Segment *seg = &image->segments[image->segment_count++];
    seg->vaddr = vaddr;
    seg->size = size;
    seg->flags = flags;
    seg->host_mem = mem;
    seg->is_host_mmap = false;

    if (out_host_mem) {
        *out_host_mem = mem;
    }
    return 0;
}

static int add_segment(R3_GuestImage *image,
                       uint64_t vaddr,
                       uint64_t size,
                       uint32_t flags,
                       uint8_t **out_host_mem) {
    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    int rc = add_segment_unlocked(image, vaddr, size, flags, out_host_mem);
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return rc;
}

static int munmap_unlocked(R3_GuestImage *image, uint64_t start, uint64_t end) {
    size_t orig_count = image->segment_count;
    R3_Segment *splits = NULL;
    size_t split_count = 0;
    size_t split_cap = 0;

    /* Pre-allocate split tail segments before mutating image->segments */
    for (size_t i = 0; i < orig_count; i++) {
        R3_Segment seg = image->segments[i];
        uint64_t seg_end = seg.vaddr + seg.size;
        if (seg.vaddr < start && seg_end > end) {
            uint64_t tail_sz = seg_end - end;
            uint8_t *tail_mem = NULL;
            if (seg.is_host_mmap) {
                tail_mem = seg.host_mem + (end - seg.vaddr);
            } else {
                tail_mem = malloc((size_t)tail_sz);
                if (!tail_mem) {
                    for (size_t k = 0; k < split_count; k++) {
                        if (!splits[k].is_host_mmap) free(splits[k].host_mem);
                    }
                    free(splits);
                    return -ENOMEM;
                }
                memcpy(tail_mem, seg.host_mem + (end - seg.vaddr), (size_t)tail_sz);
            }
            if (split_count == split_cap) {
                size_t new_cap = split_cap == 0 ? 8 : split_cap * 2;
                R3_Segment *grown = realloc(splits, new_cap * sizeof(R3_Segment));
                if (!grown) {
                    if (!seg.is_host_mmap) free(tail_mem);
                    for (size_t k = 0; k < split_count; k++) {
                        if (!splits[k].is_host_mmap) free(splits[k].host_mem);
                    }
                    free(splits);
                    return -ENOMEM;
                }
                splits = grown;
                split_cap = new_cap;
            }
            splits[split_count++] = (R3_Segment){
                .vaddr = end, .size = tail_sz, .flags = seg.flags, .host_mem = tail_mem, .is_host_mmap = seg.is_host_mmap
            };
        }
    }

    if (orig_count + split_count > image->segment_capacity) {
        size_t new_cap = image->segment_capacity == 0 ? 32 : image->segment_capacity;
        while (new_cap < orig_count + split_count) new_cap *= 2;
        R3_Segment *grown = realloc(image->segments, new_cap * sizeof(R3_Segment));
        if (!grown) {
            for (size_t k = 0; k < split_count; k++) {
                if (!splits[k].is_host_mmap) free(splits[k].host_mem);
            }
            free(splits);
            return -ENOMEM;
        }
        image->segments = grown;
        image->segment_capacity = new_cap;
    }

    size_t out_i = 0;
    bool touched_exec = false;
    for (size_t i = 0; i < orig_count; i++) {
        R3_Segment seg = image->segments[i];
        uint64_t seg_end = seg.vaddr + seg.size;
        if (seg_end <= start || seg.vaddr >= end) {
            image->segments[out_i++] = seg;
            continue;
        }
        if (seg.flags & PF_X) touched_exec = true;
        if (seg.vaddr >= start && seg_end <= end) {
#ifndef _WIN32
            if (seg.is_host_mmap) munmap(seg.host_mem, (size_t)seg.size);
            else free(seg.host_mem);
#else
            free(seg.host_mem);
#endif
            continue;
        }
        if (seg.vaddr < start && seg_end > end) {
#ifndef _WIN32
            if (seg.is_host_mmap) munmap(seg.host_mem + (start - seg.vaddr), (size_t)(end - start));
#endif
            seg.size = start - seg.vaddr;
            image->segments[out_i++] = seg;
            continue;
        }
        if (seg.vaddr < start) {
#ifndef _WIN32
            if (seg.is_host_mmap) munmap(seg.host_mem + (start - seg.vaddr), (size_t)(seg_end - start));
#endif
            seg.size = start - seg.vaddr;
            image->segments[out_i++] = seg;
        } else {
            uint64_t trim = end - seg.vaddr;
            uint64_t rem = seg_end - end;
#ifndef _WIN32
            if (seg.is_host_mmap) {
                munmap(seg.host_mem, (size_t)trim);
                seg.host_mem += trim;
            } else {
                memmove(seg.host_mem, seg.host_mem + trim, (size_t)rem);
            }
#else
            memmove(seg.host_mem, seg.host_mem + trim, (size_t)rem);
#endif
            seg.vaddr = end;
            seg.size = rem;
            image->segments[out_i++] = seg;
        }
    }
    for (size_t k = 0; k < split_count; k++) {
        image->segments[out_i++] = splits[k];
    }
    free(splits);
    image->segment_count = out_i;
    if (touched_exec) atomic_fetch_add(&image->jit_epoch, 1);
    return 0;
}

int r3_mem_map_anon(R3_GuestImage *image, uint64_t vaddr, size_t size, uint32_t flags) {
    if (!image) return -EINVAL;
    if (image->is_32bit) vaddr &= 0xFFFFFFFFULL;
    uint64_t sz = (uint64_t)size;
    if (sz > UINT64_MAX - (R3_PAGE_SIZE - 1) || vaddr > UINT64_MAX - sz) return -EINVAL;
    uint64_t aligned_sz = align_up(sz, R3_PAGE_SIZE);
    if (vaddr > UINT64_MAX - aligned_sz) return -EINVAL;
    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    int rc = munmap_unlocked(image, vaddr, vaddr + aligned_sz);
    if (rc == 0) rc = add_segment_unlocked(image, vaddr, aligned_sz, flags, NULL);
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return rc;
}

int r3_mem_munmap(R3_GuestImage *image, uint64_t vaddr, size_t size) {
    if (!image || size == 0) return -EINVAL;
    if (image->is_32bit) vaddr &= 0xFFFFFFFFULL;
    uint64_t sz = (uint64_t)size;
    if (sz > UINT64_MAX - (R3_PAGE_SIZE - 1) || vaddr > UINT64_MAX - sz) return -EINVAL;
    uint64_t start = align_down(vaddr, R3_PAGE_SIZE);
    uint64_t sum = vaddr + sz;
    if (sum > UINT64_MAX - (R3_PAGE_SIZE - 1)) return -EINVAL;
    uint64_t end = align_up(sum, R3_PAGE_SIZE);
    if (end <= start) return -EINVAL;
    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    int rc = munmap_unlocked(image, start, end);
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return rc;
}

int r3_mem_mprotect(R3_GuestImage *image, uint64_t vaddr, size_t size, uint32_t flags) {
    if (!image || size == 0) return -EINVAL;
    if (image->is_32bit) vaddr &= 0xFFFFFFFFULL;
    uint64_t sz = (uint64_t)size;
    if (sz > UINT64_MAX - (R3_PAGE_SIZE - 1) || vaddr > UINT64_MAX - sz) return -EINVAL;
    uint64_t start = align_down(vaddr, R3_PAGE_SIZE);
    uint64_t sum = vaddr + sz;
    if (sum > UINT64_MAX - (R3_PAGE_SIZE - 1)) return -EINVAL;
    uint64_t end = align_up(sum, R3_PAGE_SIZE);
    if (end <= start) return -EINVAL;

    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    size_t orig_count = image->segment_count;
    int rc = 0;
    bool touched_exec = false;
    for (size_t i = 0; i < orig_count; i++) {
        uint64_t seg_vaddr = image->segments[i].vaddr;
        uint64_t seg_size  = image->segments[i].size;
        uint64_t seg_end   = seg_vaddr + seg_size;
        uint32_t old_flags = image->segments[i].flags;
        if (seg_end <= start || seg_vaddr >= end) continue;
        if ((old_flags & PF_X) || (flags & PF_X)) touched_exec = true;
        if (seg_vaddr >= start && seg_end <= end) {
            image->segments[i].flags = flags;
            continue;
        }
        /* Partial overlap: split into non-overlapping sub-segments */
        uint64_t cov_s = seg_vaddr > start ? seg_vaddr : start;
        uint64_t cov_e = seg_end < end ? seg_end : end;
        uint64_t cov_sz = cov_e - cov_s;
        if (image->segments[i].is_host_mmap) {
            /* Split descriptor pointers into the live host mmap without copying or memmove */
            uint8_t *base_ptr = image->segments[i].host_mem;
            size_t extra = (seg_vaddr < cov_s && seg_end > cov_e) ? 2 : 1;
            if (image->segment_count + extra > image->segment_capacity) {
                size_t new_cap = image->segment_capacity == 0 ? 32 : image->segment_capacity * 2;
                while (new_cap < image->segment_count + extra) new_cap *= 2;
                R3_Segment *grown = realloc(image->segments, new_cap * sizeof(R3_Segment));
                if (!grown) { rc = -ENOMEM; break; }
                image->segments = grown;
                image->segment_capacity = new_cap;
            }
            image->segments[image->segment_count++] = (R3_Segment){
                .vaddr = cov_s, .size = cov_sz, .flags = flags,
                .host_mem = base_ptr + (cov_s - seg_vaddr), .is_host_mmap = true
            };
            if (seg_vaddr < cov_s && seg_end > cov_e) {
                image->segments[image->segment_count++] = (R3_Segment){
                    .vaddr = cov_e, .size = seg_end - cov_e, .flags = old_flags,
                    .host_mem = base_ptr + (cov_e - seg_vaddr), .is_host_mmap = true
                };
                image->segments[i].size = cov_s - seg_vaddr;
            } else if (seg_vaddr < cov_s) {
                image->segments[i].size = cov_s - seg_vaddr;
            } else {
                image->segments[i].host_mem = base_ptr + cov_sz;
                image->segments[i].vaddr = cov_e;
                image->segments[i].size = seg_end - cov_e;
            }
            continue;
        }
        uint8_t *cov_mem = NULL;
        if (add_segment_unlocked(image, cov_s, cov_sz, flags, &cov_mem) != 0 || !cov_mem) {
            rc = -ENOMEM;
            break;
        }
        memcpy(cov_mem, image->segments[i].host_mem + (cov_s - seg_vaddr), (size_t)cov_sz);

        if (seg_vaddr < cov_s && seg_end > cov_e) {
            uint64_t tail_sz = seg_end - cov_e;
            uint8_t *tail_mem = NULL;
            if (add_segment_unlocked(image, cov_e, tail_sz, old_flags, &tail_mem) != 0 || !tail_mem) {
                rc = -ENOMEM;
                break;
            }
            memcpy(tail_mem, image->segments[i].host_mem + (cov_e - seg_vaddr), (size_t)tail_sz);
            image->segments[i].size = cov_s - seg_vaddr;
        } else if (seg_vaddr < cov_s) {
            image->segments[i].size = cov_s - seg_vaddr;
        } else {
            uint64_t rem = seg_end - cov_e;
            memmove(image->segments[i].host_mem, image->segments[i].host_mem + cov_sz, (size_t)rem);
            image->segments[i].vaddr = cov_e;
            image->segments[i].size = rem;
        }
    }
    if (touched_exec) atomic_fetch_add(&image->jit_epoch, 1);
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return rc;
}

uint64_t r3_mem_alloc_anon(R3_GuestImage *image, size_t size, uint32_t flags) {
    if (!image || size == 0) return 0;
    uint64_t aligned_sz = align_up((uint64_t)size, R3_PAGE_SIZE);
    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    uint64_t addr = image->mmap_cursor;
    int rc = add_segment_unlocked(image, addr, aligned_sz, flags, NULL);
    if (rc == 0) {
        image->mmap_cursor += aligned_sz;
    }
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return rc == 0 ? addr : 0;
}

int r3_mem_map_shared_fd(R3_GuestImage *image, uint64_t vaddr, size_t size, uint32_t flags, int fd, int64_t offset, uint64_t *out_addr) {
#ifdef _WIN32
    (void)image; (void)vaddr; (void)size; (void)flags; (void)fd; (void)offset; (void)out_addr;
    return -ENOTSUP;
#else
    if (!image || size == 0 || fd < 0) return -EINVAL;
    uint64_t aligned_sz = align_up((uint64_t)size, R3_PAGE_SIZE);
    int hprot = PROT_READ | ((flags & PF_W) ? PROT_WRITE : 0);
    void *hptr = mmap(NULL, (size_t)aligned_sz, hprot, MAP_SHARED, fd, offset);
    if (hptr == MAP_FAILED) return -errno;
    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    uint64_t addr = vaddr ? vaddr : image->mmap_cursor;
    if (vaddr) munmap_unlocked(image, addr, addr + aligned_sz);
    if (image->segment_count == image->segment_capacity) {
        size_t new_cap = image->segment_capacity == 0 ? 32 : image->segment_capacity * 2;
        R3_Segment *grown = realloc(image->segments, new_cap * sizeof(R3_Segment));
        if (!grown) {
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            munmap(hptr, (size_t)aligned_sz);
            return -ENOMEM;
        }
        image->segments = grown;
        image->segment_capacity = new_cap;
    }
    image->segments[image->segment_count++] = (R3_Segment){
        .vaddr = addr, .size = aligned_sz, .flags = flags, .host_mem = (uint8_t *)hptr, .is_host_mmap = true
    };
    if (!vaddr) image->mmap_cursor += aligned_sz;
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    if (out_addr) *out_addr = addr;
    return 0;
#endif
}

/* Translate a contiguous range when fully covered by a single segment (newest segment wins). */
uint8_t *r3_mem_translate(R3_GuestImage *image, uint64_t vaddr, size_t len, bool write_access) {
    if (!image || len == 0) return NULL;
    if (image->is_32bit) vaddr &= 0xFFFFFFFFULL;
    if (vaddr + len < vaddr) return NULL;

    uint8_t *result = NULL;
    if (image->lock_initialized) pthread_rwlock_rdlock(&image->mem_lock);
    size_t hint = atomic_load_explicit(&image->last_seg_hint, memory_order_relaxed);
    if (hint < image->segment_count) {
        R3_Segment *hseg = &image->segments[hint];
        if (vaddr >= hseg->vaddr && vaddr + len <= hseg->vaddr + hseg->size) {
            bool allowed = write_access ? ((hseg->flags & PF_W) != 0) : ((hseg->flags & (PF_R | PF_X)) != 0);
            if (allowed) result = hseg->host_mem + (vaddr - hseg->vaddr);
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return result;
        }
    }
    for (size_t idx = image->segment_count; idx > 0; idx--) {
        R3_Segment *seg = &image->segments[idx - 1];
        uint64_t seg_end = seg->vaddr + seg->size;
        if (vaddr >= seg->vaddr && vaddr + len <= seg_end) {
            atomic_store_explicit(&image->last_seg_hint, idx - 1, memory_order_relaxed);
            bool allowed = write_access
                ? ((seg->flags & PF_W) != 0)
                : ((seg->flags & (PF_R | PF_X)) != 0);
            if (allowed) {
                result = seg->host_mem + (vaddr - seg->vaddr);
            }
            break;
        }
    }
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return result;
}

/* Chunk-aware guest memory read: holds mem_lock across memcpy to prevent UAF races. */
bool r3_mem_read(R3_GuestImage *image, uint64_t vaddr, void *dst, size_t len) {
    if (!image) return false;
    if (len == 0) return true;
    if (image->is_32bit) vaddr &= 0xFFFFFFFFULL;
    if (vaddr + len < vaddr) return false;

    if (image->lock_initialized) pthread_rwlock_rdlock(&image->mem_lock);
    size_t hint = atomic_load_explicit(&image->last_seg_hint, memory_order_relaxed);
    if (hint < image->segment_count) {
        R3_Segment *hseg = &image->segments[hint];
        if (vaddr >= hseg->vaddr && vaddr + len <= hseg->vaddr + hseg->size) {
            if (!(hseg->flags & (PF_R | PF_X))) {
                if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
                return false;
            }
            memcpy(dst, hseg->host_mem + (vaddr - hseg->vaddr), len);
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return true;
        }
    }
    for (size_t idx = image->segment_count; idx > 0; idx--) {
        R3_Segment *seg = &image->segments[idx - 1];
        if (vaddr >= seg->vaddr && vaddr + len <= seg->vaddr + seg->size) {
            atomic_store_explicit(&image->last_seg_hint, idx - 1, memory_order_relaxed);
            if (!(seg->flags & (PF_R | PF_X))) {
                if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
                return false;
            }
            memcpy(dst, seg->host_mem + (vaddr - seg->vaddr), len);
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return true;
        }
    }

    /* Slow path: walk chunk-by-chunk across adjacent segments while holding rdlock */
    uint8_t *out = (uint8_t *)dst;
    size_t rem = len;
    uint64_t cur = vaddr;
    while (rem > 0) {
        R3_Segment *hit = NULL;
        for (size_t idx = image->segment_count; idx > 0; idx--) {
            R3_Segment *seg = &image->segments[idx - 1];
            if (cur >= seg->vaddr && cur < seg->vaddr + seg->size) {
                hit = seg;
                break;
            }
        }
        if (!hit || !(hit->flags & (PF_R | PF_X))) {
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return false;
        }
        uint64_t avail = (hit->vaddr + hit->size) - cur;
        /* Ensure a newer overlapping segment doesn't start inside [cur, cur + chunk) */
        size_t chunk = rem < avail ? rem : (size_t)avail;
        for (size_t idx = image->segment_count; idx > 0; idx--) {
            R3_Segment *seg = &image->segments[idx - 1];
            if (seg == hit) break;
            if (seg->vaddr > cur && seg->vaddr < cur + chunk) {
                chunk = (size_t)(seg->vaddr - cur);
            }
        }
        memcpy(out, hit->host_mem + (cur - hit->vaddr), chunk);
        out += chunk;
        cur += chunk;
        rem -= chunk;
    }
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return true;
}

/* Chunk-aware guest memory write: handles writes spanning adjacent MAP_FIXED sub-segments. */
bool r3_mem_write(R3_GuestImage *image, uint64_t vaddr, const void *src, size_t len) {
    if (!image) return false;
    if (len == 0) return true;
    if (image->is_32bit) vaddr &= 0xFFFFFFFFULL;

    if (image->lock_initialized) pthread_rwlock_rdlock(&image->mem_lock);
    bool wrote_exec = false;
    size_t hint = atomic_load_explicit(&image->last_seg_hint, memory_order_relaxed);
    if (hint < image->segment_count) {
        R3_Segment *hseg = &image->segments[hint];
        if (vaddr >= hseg->vaddr && vaddr + len <= hseg->vaddr + hseg->size) {
            if (hseg->flags & PF_W) {
                memcpy(hseg->host_mem + (vaddr - hseg->vaddr), src, len);
                if (hseg->flags & PF_X) wrote_exec = true;
                if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
                if (wrote_exec) atomic_fetch_add(&image->jit_epoch, 1);
                return true;
            }
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return false;
        }
    }
    for (size_t idx = image->segment_count; idx > 0; idx--) {
        R3_Segment *seg = &image->segments[idx - 1];
        uint64_t seg_end = seg->vaddr + seg->size;
        if (vaddr >= seg->vaddr && vaddr + len <= seg_end) {
            atomic_store_explicit(&image->last_seg_hint, idx - 1, memory_order_relaxed);
            if (seg->flags & PF_W) {
                memcpy(seg->host_mem + (vaddr - seg->vaddr), src, len);
                if (seg->flags & PF_X) wrote_exec = true;
                if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
                if (wrote_exec) atomic_fetch_add(&image->jit_epoch, 1);
                return true;
            }
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return false;
        }
    }
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);

    const uint8_t *in = (const uint8_t *)src;
    size_t rem = len;
    uint64_t cur = vaddr;
    if (image->lock_initialized) pthread_rwlock_rdlock(&image->mem_lock);
    while (rem > 0) {
        R3_Segment *hit = NULL;
        for (size_t idx = image->segment_count; idx > 0; idx--) {
            R3_Segment *seg = &image->segments[idx - 1];
            if (cur >= seg->vaddr && cur < seg->vaddr + seg->size) {
                hit = seg;
                break;
            }
        }
        if (!hit || !(hit->flags & PF_W)) {
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
            return false;
        }
        uint64_t avail = (hit->vaddr + hit->size) - cur;
        size_t chunk = rem < avail ? rem : (size_t)avail;
        for (size_t idx = image->segment_count; idx > 0; idx--) {
            R3_Segment *seg = &image->segments[idx - 1];
            if (seg == hit) break;
            if (seg->vaddr > cur && seg->vaddr < cur + chunk) {
                chunk = (size_t)(seg->vaddr - cur);
            }
        }
        if (hit->flags & PF_X) atomic_fetch_add(&image->jit_epoch, 1);
        memcpy(hit->host_mem + (cur - hit->vaddr), in, chunk);
        in += chunk;
        cur += chunk;
        rem -= chunk;
    }
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return true;
}

bool r3_mem_read_u8(R3_GuestImage *image, uint64_t vaddr, uint8_t *out) {
    return r3_mem_read(image, vaddr, out, sizeof(*out));
}

bool r3_mem_read_u16(R3_GuestImage *image, uint64_t vaddr, uint16_t *out) {
    return r3_mem_read(image, vaddr, out, sizeof(*out));
}

bool r3_mem_read_u32(R3_GuestImage *image, uint64_t vaddr, uint32_t *out) {
    return r3_mem_read(image, vaddr, out, sizeof(*out));
}

bool r3_mem_read_u64(R3_GuestImage *image, uint64_t vaddr, uint64_t *out) {
    return r3_mem_read(image, vaddr, out, sizeof(*out));
}

bool r3_mem_write_u8(R3_GuestImage *image, uint64_t vaddr, uint8_t val) {
    return r3_mem_write(image, vaddr, &val, sizeof(val));
}

bool r3_mem_write_u16(R3_GuestImage *image, uint64_t vaddr, uint16_t val) {
    return r3_mem_write(image, vaddr, &val, sizeof(val));
}

bool r3_mem_write_u32(R3_GuestImage *image, uint64_t vaddr, uint32_t val) {
    return r3_mem_write(image, vaddr, &val, sizeof(val));
}

bool r3_mem_write_u64(R3_GuestImage *image, uint64_t vaddr, uint64_t val) {
    return r3_mem_write(image, vaddr, &val, sizeof(val));
}

static uint64_t stack_push_bytes(R3_GuestImage *image, uint64_t sp, const void *data, size_t len) {
    sp -= len;
    r3_mem_write(image, sp, data, len);
    return sp;
}

static uint64_t stack_push_u64(R3_GuestImage *image, uint64_t sp, uint64_t val) {
    sp -= 8;
    r3_mem_write_u64(image, sp, val);
    return sp;
}

static uint64_t stack_push_u32(R3_GuestImage *image, uint64_t sp, uint32_t val) {
    sp -= 4;
    r3_mem_write_u32(image, sp, val);
    return sp;
}

static int setup_initial_stack(R3_GuestImage *image,
                               int argc,
                               const char *const *argv,
                               const char *const *envp) {
    uint64_t top = image->is_32bit ? R3_STACK_TOP32 : R3_STACK_TOP64;
    uint64_t stack_base = top - R3_STACK_SZ;
    if (r3_mem_map_anon(image, stack_base, (size_t)R3_STACK_SZ, PF_R | PF_W) != 0) {
        return -ENOMEM;
    }

    image->stack_top = top;
    image->stack_size = R3_STACK_SZ;

    uint64_t sp = top - 32;

    /* Push AT_PLATFORM string ("i686", "aarch64", or "x86_64") */
    const char *plat = image->is_32bit ? "i686" :
                       (image->header.e_machine == EM_AARCH64) ? "aarch64" : "x86_64";
    sp = stack_push_bytes(image, sp, plat, strlen(plat) + 1);
    uint64_t platform_addr = sp;

    /* Push 16 bytes of pseudo-random data for AT_RANDOM */
    uint8_t rand_bytes[16];
    arc4random_buf(rand_bytes, sizeof(rand_bytes));
    sp = stack_push_bytes(image, sp, rand_bytes, sizeof(rand_bytes));
    uint64_t random_addr = sp;

    /* Push env strings */
    int envc = 0;
    if (envp) {
        while (envp[envc]) envc++;
    }
    uint64_t *env_addrs = envc > 0 ? calloc((size_t)envc, sizeof(uint64_t)) : NULL;
    for (int i = envc - 1; i >= 0; i--) {
        size_t len = strlen(envp[i]) + 1;
        sp = stack_push_bytes(image, sp, envp[i], len);
        env_addrs[i] = sp;
    }

    /* Push arg strings */
    uint64_t *arg_addrs = argc > 0 ? calloc((size_t)argc, sizeof(uint64_t)) : NULL;
    for (int i = argc - 1; i >= 0; i--) {
        size_t len = strlen(argv[i]) + 1;
        sp = stack_push_bytes(image, sp, argv[i], len);
        arg_addrs[i] = sp;
    }
    uint64_t execfn_addr = (argc > 0) ? arg_addrs[0] : platform_addr;

    /* Align SP to 16 bytes */
    sp = align_down(sp, 16);

    /* Common x86 HWCAP bitmask: FPU|TSC|CX8|CMOV|MMX|FXSR|SSE|SSE2 */
    const uint32_t x86_hwcap = 0x078bfbffU;

    if (image->is_32bit) {
        /* Complete 32-bit Linux auxv + envp + argv + argc layout for musl & glibc */
        int aux_pairs = 16;
        int total_words = 1 + argc + 1 + envc + 1 + aux_pairs * 2;
        if ((total_words & 3) != 0) {
            sp -= (uint64_t)(4 - (total_words & 3)) * 4;
        }

        sp = stack_push_u32(image, sp, 0);
        sp = stack_push_u32(image, sp, AT_NULL);

        sp = stack_push_u32(image, sp, (uint32_t)execfn_addr);
        sp = stack_push_u32(image, sp, AT_EXECFN);

        sp = stack_push_u32(image, sp, (uint32_t)platform_addr);
        sp = stack_push_u32(image, sp, AT_PLATFORM);

        sp = stack_push_u32(image, sp, (uint32_t)random_addr);
        sp = stack_push_u32(image, sp, AT_RANDOM);

        sp = stack_push_u32(image, sp, 0);
        sp = stack_push_u32(image, sp, AT_SECURE);

        sp = stack_push_u32(image, sp, 100);
        sp = stack_push_u32(image, sp, AT_CLKTCK);

        sp = stack_push_u32(image, sp, x86_hwcap);
        sp = stack_push_u32(image, sp, AT_HWCAP);

        sp = stack_push_u32(image, sp, (uint32_t)getegid());
        sp = stack_push_u32(image, sp, AT_EGID);

        sp = stack_push_u32(image, sp, (uint32_t)getgid());
        sp = stack_push_u32(image, sp, AT_GID);

        sp = stack_push_u32(image, sp, (uint32_t)geteuid());
        sp = stack_push_u32(image, sp, AT_EUID);

        sp = stack_push_u32(image, sp, (uint32_t)getuid());
        sp = stack_push_u32(image, sp, AT_UID);

        sp = stack_push_u32(image, sp, (uint32_t)image->entry_point);
        sp = stack_push_u32(image, sp, AT_ENTRY);

        sp = stack_push_u32(image, sp, (uint32_t)image->interp_base);
        sp = stack_push_u32(image, sp, AT_BASE);

        sp = stack_push_u32(image, sp, (uint32_t)R3_PAGE_SIZE);
        sp = stack_push_u32(image, sp, AT_PAGESZ);

        sp = stack_push_u32(image, sp, image->header.e_phnum);
        sp = stack_push_u32(image, sp, AT_PHNUM);

        sp = stack_push_u32(image, sp, image->header.e_phentsize);
        sp = stack_push_u32(image, sp, AT_PHENT);

        sp = stack_push_u32(image, sp, (uint32_t)image->phdr_vaddr);
        sp = stack_push_u32(image, sp, AT_PHDR);

        sp = stack_push_u32(image, sp, 0);
        for (int i = envc - 1; i >= 0; i--) {
            sp = stack_push_u32(image, sp, (uint32_t)env_addrs[i]);
        }
        sp = stack_push_u32(image, sp, 0);
        for (int i = argc - 1; i >= 0; i--) {
            sp = stack_push_u32(image, sp, (uint32_t)arg_addrs[i]);
        }
        sp = stack_push_u32(image, sp, (uint32_t)argc);
        image->initial_sp = sp;
        free(env_addrs);
        free(arg_addrs);
        return 0;
    }

    /* Ensure final 64-bit initial_sp is 16-byte aligned per System V AMD64 ABI */
    int aux_pairs64 = 16;
    int total_qwords = 1 + argc + 1 + envc + 1 + aux_pairs64 * 2;
    if (total_qwords & 1) {
        sp -= 8;
    }

    sp = stack_push_u64(image, sp, 0);
    sp = stack_push_u64(image, sp, AT_NULL);

    sp = stack_push_u64(image, sp, execfn_addr);
    sp = stack_push_u64(image, sp, AT_EXECFN);

    sp = stack_push_u64(image, sp, platform_addr);
    sp = stack_push_u64(image, sp, AT_PLATFORM);

    sp = stack_push_u64(image, sp, random_addr);
    sp = stack_push_u64(image, sp, AT_RANDOM);

    sp = stack_push_u64(image, sp, 0);
    sp = stack_push_u64(image, sp, AT_SECURE);

    sp = stack_push_u64(image, sp, 100);
    sp = stack_push_u64(image, sp, AT_CLKTCK);

    sp = stack_push_u64(image, sp, x86_hwcap);
    sp = stack_push_u64(image, sp, AT_HWCAP);

    sp = stack_push_u64(image, sp, (uint64_t)getegid());
    sp = stack_push_u64(image, sp, AT_EGID);

    sp = stack_push_u64(image, sp, (uint64_t)getgid());
    sp = stack_push_u64(image, sp, AT_GID);

    sp = stack_push_u64(image, sp, (uint64_t)geteuid());
    sp = stack_push_u64(image, sp, AT_EUID);

    sp = stack_push_u64(image, sp, (uint64_t)getuid());
    sp = stack_push_u64(image, sp, AT_UID);

    sp = stack_push_u64(image, sp, image->entry_point);
    sp = stack_push_u64(image, sp, AT_ENTRY);

    sp = stack_push_u64(image, sp, image->interp_base);
    sp = stack_push_u64(image, sp, AT_BASE);

    sp = stack_push_u64(image, sp, R3_PAGE_SIZE);
    sp = stack_push_u64(image, sp, AT_PAGESZ);

    sp = stack_push_u64(image, sp, image->header.e_phnum);
    sp = stack_push_u64(image, sp, AT_PHNUM);

    sp = stack_push_u64(image, sp, image->header.e_phentsize);
    sp = stack_push_u64(image, sp, AT_PHENT);

    sp = stack_push_u64(image, sp, image->phdr_vaddr);
    sp = stack_push_u64(image, sp, AT_PHDR);

    sp = stack_push_u64(image, sp, 0);
    for (int i = envc - 1; i >= 0; i--) {
        sp = stack_push_u64(image, sp, env_addrs[i]);
    }

    sp = stack_push_u64(image, sp, 0);
    for (int i = argc - 1; i >= 0; i--) {
        sp = stack_push_u64(image, sp, arg_addrs[i]);
    }

    sp = stack_push_u64(image, sp, (uint64_t)argc);
    image->initial_sp = sp;

    free(env_addrs);
    free(arg_addrs);
    return 0;
}

static bool validate_elf_phdrs(uint64_t phoff, uint16_t phnum, uint16_t phentsize,
                               size_t expected_phentsize, size_t file_sz) {
    if (phnum == 0) return true;
    if ((size_t)phentsize != expected_phentsize) return false;
    if (phoff > file_sz) return false;
    uint64_t total = (uint64_t)phnum * (uint64_t)phentsize;
    return total <= (uint64_t)(file_sz - phoff);
}

static bool validate_pt_load(uint64_t offset, uint64_t filesz, uint64_t memsz, size_t file_sz) {
    if (filesz > memsz) return false;
    if (offset > file_sz) return false;
    return filesz <= (uint64_t)(file_sz - offset);
}

static bool validate_vaddr_range(uint64_t base, uint64_t vaddr, uint64_t memsz,
                                 uint64_t *out_seg_va, uint64_t *out_ps, uint64_t *out_pe) {
    if (vaddr > UINT64_MAX - base) return false;
    uint64_t seg_va = base + vaddr;
    if (memsz > UINT64_MAX - seg_va) return false;
    uint64_t end_va = seg_va + memsz;
    if (end_va > UINT64_MAX - (R3_PAGE_SIZE - 1)) return false;
    uint64_t ps = align_down(seg_va, R3_PAGE_SIZE);
    uint64_t pe = align_up(end_va, R3_PAGE_SIZE);
    if (pe < ps || (pe - ps) > SIZE_MAX) return false;
    *out_seg_va = seg_va;
    *out_ps = ps;
    *out_pe = pe;
    return true;
}

static void select_sysroot_for_interp(R3_GuestImage *image) {
    const char *candidates[4];
    int n = 0;

    if (image->is_32bit) {
        const char *sr32 = getenv("ROSETTA3_SYSROOT32");
        if (sr32 && sr32[0]) candidates[n++] = sr32;
    } else if (image->header.e_machine == EM_AARCH64) {
        const char *sr64 = getenv("ROSETTA3_SYSROOT_ARM64");
        if (sr64 && sr64[0]) candidates[n++] = sr64;
    }
    const char *sr = getenv("ROSETTA3_SYSROOT");
    if (sr && sr[0]) candidates[n++] = sr;

    for (int i = 0; i < n; i++) {
        char probe[1024];
        snprintf(probe, sizeof(probe), "%s%s", candidates[i], image->interp_path);
        if (access(probe, R_OK) == 0) {
            snprintf(image->sysroot, sizeof(image->sysroot), "%s", candidates[i]);
            return;
        }
    }
    if (n > 0) {
        snprintf(image->sysroot, sizeof(image->sysroot), "%s", candidates[0]);
    }
}

static void load_dynamic_interpreter(R3_GuestImage *out_image) {
    select_sysroot_for_interp(out_image);

    char ld_host_path[1024];
    snprintf(ld_host_path, sizeof(ld_host_path), "%s%s",
             out_image->sysroot, out_image->interp_path);

    FILE *lfp = fopen(ld_host_path, "rb");
    if (!lfp) return;

    fseek(lfp, 0, SEEK_END);
    long lsz_l = ftell(lfp);
    fseek(lfp, 0, SEEK_SET);
    if (lsz_l < (long)sizeof(R3_Elf32_Ehdr)) {
        fclose(lfp);
        return;
    }

    size_t lsz = (size_t)lsz_l;
    uint8_t *lbuf = malloc(lsz);
    if (!lbuf || fread(lbuf, 1, lsz, lfp) != lsz) {
        free(lbuf);
        fclose(lfp);
        return;
    }
    fclose(lfp);

    if (lbuf[0] != ELFMAG0 || lbuf[1] != ELFMAG1 || lbuf[2] != ELFMAG2 || lbuf[3] != ELFMAG3) {
        free(lbuf);
        return;
    }

    uint8_t lclass = lbuf[4];
    if (lclass == ELFCLASS32 && out_image->is_32bit) {
        R3_Elf32_Ehdr leh32;
        memcpy(&leh32, lbuf, sizeof(leh32));
        if (!validate_elf_phdrs(leh32.e_phoff, leh32.e_phnum, leh32.e_phentsize, sizeof(R3_Elf32_Phdr), lsz)) {
            free(lbuf);
            return;
        }
        uint64_t ibase = R3_INTERP_BASE32;
        out_image->interp_base = ibase;
        out_image->interp_entry = ibase + leh32.e_entry;
        for (uint16_t i = 0; i < leh32.e_phnum; i++) {
            R3_Elf32_Phdr lph;
            memcpy(&lph, lbuf + leh32.e_phoff + (size_t)i * leh32.e_phentsize, sizeof(lph));
            if (lph.p_type != PT_LOAD) continue;
            if (!validate_pt_load(lph.p_offset, lph.p_filesz, lph.p_memsz, lsz)) continue;
            uint64_t va = 0, ps = 0, pe = 0;
            if (!validate_vaddr_range(ibase, lph.p_vaddr, lph.p_memsz, &va, &ps, &pe)) continue;
            uint8_t *hmem = NULL;
            if (add_segment(out_image, ps, pe - ps, lph.p_flags | PF_W, &hmem) == 0 && lph.p_filesz > 0) {
                memcpy(hmem + (va - ps), lbuf + lph.p_offset, (size_t)lph.p_filesz);
            }
        }
    } else if (lclass == ELFCLASS64 && !out_image->is_32bit && lsz >= sizeof(R3_Elf64_Ehdr)) {
        R3_Elf64_Ehdr leh;
        memcpy(&leh, lbuf, sizeof(leh));
        if (!validate_elf_phdrs(leh.e_phoff, leh.e_phnum, leh.e_phentsize, sizeof(R3_Elf64_Phdr), lsz)) {
            free(lbuf);
            return;
        }
        uint64_t ibase = R3_INTERP_BASE64;
        out_image->interp_base = ibase;
        out_image->interp_entry = ibase + leh.e_entry;
        for (uint16_t i = 0; i < leh.e_phnum; i++) {
            R3_Elf64_Phdr lph;
            memcpy(&lph, lbuf + leh.e_phoff + (size_t)i * leh.e_phentsize, sizeof(lph));
            if (lph.p_type != PT_LOAD) continue;
            if (!validate_pt_load(lph.p_offset, lph.p_filesz, lph.p_memsz, lsz)) continue;
            uint64_t va = 0, ps = 0, pe = 0;
            if (!validate_vaddr_range(ibase, lph.p_vaddr, lph.p_memsz, &va, &ps, &pe)) continue;
            uint8_t *hmem = NULL;
            if (add_segment(out_image, ps, pe - ps, lph.p_flags | PF_W, &hmem) == 0 && lph.p_filesz > 0) {
                memcpy(hmem + (va - ps), lbuf + lph.p_offset, (size_t)lph.p_filesz);
            }
        }
    }

    free(lbuf);
}

int r3_elf_load(const char *path,
                int argc,
                const char *const *argv,
                const char *const *envp,
                R3_GuestImage *out_image,
                char *err_buf,
                size_t err_buf_size) {
    if (!path || !out_image) {
        set_err(err_buf, err_buf_size, "Invalid arguments to r3_elf_load");
        return -EINVAL;
    }

    memset(out_image, 0, sizeof(*out_image));
    if (pthread_rwlock_init(&out_image->mem_lock, NULL) == 0) {
        out_image->lock_initialized = true;
    }
    if (pthread_mutex_init(&out_image->sig_lock, NULL) == 0) {
        out_image->sig_lock_init = true;
    }
    atomic_init(&out_image->process_exited, false);
    atomic_init(&out_image->process_exit_code, 0);
    atomic_init(&out_image->next_tid, (int)getpid() + 1);
    atomic_init(&out_image->active_threads, 1);

    char resolved[PATH_MAX];
    if (realpath(path, resolved)) {
        snprintf(out_image->exe_path, sizeof(out_image->exe_path), "%s", resolved);
    } else {
        snprintf(out_image->exe_path, sizeof(out_image->exe_path), "%s", path);
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (err_buf && err_buf_size > 0) {
            snprintf(err_buf, err_buf_size, "Failed to open '%s': %s", path, strerror(errno));
        }
        r3_elf_free(out_image);
        return -errno;
    }

    fseek(fp, 0, SEEK_END);
    long file_sz_long = ftell(fp);
    if (file_sz_long < (long)sizeof(R3_Elf32_Ehdr)) {
        fclose(fp);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "File is too small to be a valid ELF binary");
        return -EINVAL;
    }
    size_t file_sz = (size_t)file_sz_long;
    fseek(fp, 0, SEEK_SET);

    uint8_t *file_buf = malloc(file_sz);
    if (!file_buf) {
        fclose(fp);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Out of memory reading ELF file");
        return -ENOMEM;
    }

    if (fread(file_buf, 1, file_sz, fp) != file_sz) {
        free(file_buf);
        fclose(fp);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Failed to read ELF file contents");
        return -EIO;
    }
    fclose(fp);

    R3_Elf64_Ehdr *eh = &out_image->header;
    uint8_t elf_class = file_buf[4];

    if (file_buf[0] != ELFMAG0 || file_buf[1] != ELFMAG1 ||
        file_buf[2] != ELFMAG2 || file_buf[3] != ELFMAG3) {
        free(file_buf);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Invalid ELF magic number");
        return -ENOEXEC;
    }

    if (file_buf[5] != ELFDATA2LSB) {
        free(file_buf);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Only little-endian ELF binaries are supported");
        return -ENOEXEC;
    }

    if (elf_class == ELFCLASS32) {
        if (file_sz < sizeof(R3_Elf32_Ehdr)) {
            free(file_buf);
            r3_elf_free(out_image);
            set_err(err_buf, err_buf_size, "File is too small to be a valid ELF32 binary");
            return -EINVAL;
        }
        R3_Elf32_Ehdr eh32;
        memcpy(&eh32, file_buf, sizeof(eh32));
        memcpy(eh->e_ident, eh32.e_ident, EI_NIDENT);
        eh->e_type      = eh32.e_type;
        eh->e_machine   = eh32.e_machine;
        eh->e_version   = eh32.e_version;
        eh->e_entry     = eh32.e_entry;
        eh->e_phoff     = eh32.e_phoff;
        eh->e_shoff     = eh32.e_shoff;
        eh->e_flags     = eh32.e_flags;
        eh->e_ehsize    = eh32.e_ehsize;
        eh->e_phentsize = eh32.e_phentsize;
        eh->e_phnum     = eh32.e_phnum;
        eh->e_shentsize = eh32.e_shentsize;
        eh->e_shnum     = eh32.e_shnum;
        eh->e_shstrndx  = eh32.e_shstrndx;
        out_image->is_32bit = true;
    } else if (elf_class == ELFCLASS64) {
        if (file_sz < sizeof(R3_Elf64_Ehdr)) {
            free(file_buf);
            r3_elf_free(out_image);
            set_err(err_buf, err_buf_size, "File is too small to be a valid ELF64 binary");
            return -EINVAL;
        }
        memcpy(eh, file_buf, sizeof(R3_Elf64_Ehdr));
        out_image->is_32bit = false;
    } else {
        free(file_buf);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Unsupported ELF class (expected ELF32 or ELF64)");
        return -ENOEXEC;
    }

    if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) {
        free(file_buf);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "ELF is not an executable (expected ET_EXEC or ET_DYN)");
        return -ENOEXEC;
    }

    if (eh->e_machine != EM_386 && eh->e_machine != EM_X86_64 && eh->e_machine != EM_AARCH64) {
        free(file_buf);
        if (err_buf && err_buf_size > 0) {
            snprintf(err_buf, err_buf_size, "Unsupported ELF architecture: %s (%u)",
                     r3_elf_machine_name(eh->e_machine), eh->e_machine);
        }
        r3_elf_free(out_image);
        return -ENOEXEC;
    }

    size_t phdr_stride = out_image->is_32bit ? sizeof(R3_Elf32_Phdr) : sizeof(R3_Elf64_Phdr);
    if (!validate_elf_phdrs(eh->e_phoff, eh->e_phnum, eh->e_phentsize, phdr_stride, file_sz)) {
        free(file_buf);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Invalid or truncated ELF program header table");
        return -ENOEXEC;
    }

    out_image->phdrs = calloc(eh->e_phnum, sizeof(R3_Elf64_Phdr));
    if (!out_image->phdrs && eh->e_phnum > 0) {
        free(file_buf);
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Out of memory allocating program headers");
        return -ENOMEM;
    }

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (out_image->is_32bit) {
            R3_Elf32_Phdr ph32;
            memcpy(&ph32, file_buf + eh->e_phoff + (size_t)i * eh->e_phentsize, sizeof(ph32));
            R3_Elf64_Phdr *ph = &out_image->phdrs[i];
            ph->p_type   = ph32.p_type;
            ph->p_flags  = ph32.p_flags;
            ph->p_offset = ph32.p_offset;
            ph->p_vaddr  = ph32.p_vaddr;
            ph->p_paddr  = ph32.p_paddr;
            ph->p_filesz = ph32.p_filesz;
            ph->p_memsz  = ph32.p_memsz;
            ph->p_align  = ph32.p_align;
        } else {
            memcpy(&out_image->phdrs[i],
                   file_buf + eh->e_phoff + (size_t)i * eh->e_phentsize,
                   sizeof(R3_Elf64_Phdr));
        }
    }

    out_image->is_pie = (eh->e_type == ET_DYN);
    out_image->base_addr = out_image->is_pie
        ? (out_image->is_32bit ? R3_PIE_BASE32 : R3_PIE_BASE64)
        : 0;
    out_image->entry_point = out_image->base_addr + eh->e_entry;
    out_image->mmap_cursor = out_image->is_32bit ? R3_MMAP_BASE32 : R3_MMAP_BASE64;

    uint64_t max_vaddr = 0;
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const R3_Elf64_Phdr *ph = &out_image->phdrs[i];

        if (ph->p_type == PT_INTERP && ph->p_offset <= file_sz && ph->p_filesz <= file_sz - ph->p_offset) {
            out_image->has_interp = true;
            size_t copy_len = ph->p_filesz < sizeof(out_image->interp_path) - 1
                                  ? (size_t)ph->p_filesz
                                  : sizeof(out_image->interp_path) - 1;
            memcpy(out_image->interp_path, file_buf + ph->p_offset, copy_len);
            out_image->interp_path[copy_len] = '\0';
        }

        if (ph->p_type == PT_PHDR) {
            out_image->phdr_vaddr = out_image->base_addr + ph->p_vaddr;
        }

        if (ph->p_type != PT_LOAD) {
            continue;
        }

        if (!validate_pt_load(ph->p_offset, ph->p_filesz, ph->p_memsz, file_sz)) {
            free(file_buf);
            r3_elf_free(out_image);
            set_err(err_buf, err_buf_size, "Invalid PT_LOAD segment bounds (p_filesz > p_memsz or past EOF)");
            return -ENOEXEC;
        }

        uint64_t seg_vaddr = 0, page_start = 0, page_end = 0;
        if (!validate_vaddr_range(out_image->base_addr, ph->p_vaddr, ph->p_memsz,
                                  &seg_vaddr, &page_start, &page_end)) {
            free(file_buf);
            r3_elf_free(out_image);
            set_err(err_buf, err_buf_size, "Invalid PT_LOAD virtual address range (overflow)");
            return -ENOEXEC;
        }
        uint64_t map_size = page_end - page_start;

        uint8_t *host_mem = NULL;
        /* Grant write on dynamic segments so dynamic linker text/RELRO relocations succeed */
        uint32_t eff_flags = out_image->has_interp ? (ph->p_flags | PF_W) : ph->p_flags;
        if (add_segment(out_image, page_start, map_size, eff_flags, &host_mem) != 0) {
            free(file_buf);
            r3_elf_free(out_image);
            set_err(err_buf, err_buf_size, "Out of memory mapping PT_LOAD segment");
            return -ENOMEM;
        }

        if (ph->p_filesz > 0) {
            uint64_t off_in_page = seg_vaddr - page_start;
            memcpy(host_mem + off_in_page, file_buf + ph->p_offset, (size_t)ph->p_filesz);
        }

        if (out_image->phdr_vaddr == 0 && ph->p_offset <= eh->e_phoff &&
            eh->e_phoff < ph->p_offset + ph->p_filesz) {
            out_image->phdr_vaddr = seg_vaddr + (eh->e_phoff - ph->p_offset);
        }

        if (page_end > max_vaddr) {
            max_vaddr = page_end;
        }
    }

    free(file_buf);

    out_image->brk_start = max_vaddr > 0 ? max_vaddr : 0x1000000ULL;
    out_image->brk_current = out_image->brk_start;

    /* Load dynamic linker (both ELF32 and ELF64 supported!) */
    if (out_image->has_interp) {
        load_dynamic_interpreter(out_image);
    }

    /* Setup explicit Sysroot from env only */
    if (out_image->sysroot[0] == '\0') {
        const char *env_sr = out_image->is_32bit ? getenv("ROSETTA3_SYSROOT32")
                           : (out_image->header.e_machine == EM_AARCH64 ? getenv("ROSETTA3_SYSROOT_ARM64") : NULL);
        if (!env_sr || !env_sr[0]) env_sr = getenv("ROSETTA3_SYSROOT");
        if (env_sr && env_sr[0]) {
            snprintf(out_image->sysroot, sizeof(out_image->sysroot), "%s", env_sr);
        }
    }

    const char *argv0_override = getenv("ROSETTA3_ARGV0");
    const char **mod_argv = NULL;
    const char *const *use_argv = argv;
    if (argv0_override && argv0_override[0] != '\0' && argc > 0 && argv) {
        mod_argv = calloc((size_t)argc + 1, sizeof(char *));
        if (mod_argv) {
            mod_argv[0] = argv0_override;
            for (int i = 1; i < argc; i++) mod_argv[i] = argv[i];
            use_argv = mod_argv;
        }
    }
    int stack_rc = setup_initial_stack(out_image, argc, use_argv, envp);
    free(mod_argv);
    if (stack_rc != 0) {
        r3_elf_free(out_image);
        set_err(err_buf, err_buf_size, "Failed to initialize guest stack");
        return -ENOMEM;
    }

    return 0;
}

void r3_elf_free(R3_GuestImage *image) {
    if (!image) return;
    r3_clear_signal_image(image);
    if (image->lock_initialized) {
        pthread_rwlock_destroy(&image->mem_lock);
        image->lock_initialized = false;
    }
    if (image->sig_lock_init) {
        pthread_mutex_destroy(&image->sig_lock);
        image->sig_lock_init = false;
    }
    for (size_t i = 0; i < image->segment_count; i++) {
#ifndef _WIN32
        if (image->segments[i].is_host_mmap) munmap(image->segments[i].host_mem, (size_t)image->segments[i].size);
        else free(image->segments[i].host_mem);
#else
        free(image->segments[i].host_mem);
#endif
    }
    free(image->segments);
    free(image->phdrs);
    free(image->pe_imports);
    memset(image, 0, sizeof(*image));
}

const char *r3_elf_machine_name(uint16_t machine) {
    switch (machine) {
        case EM_X86_64:  return "x86_64 (AMD64)";
        case EM_AARCH64: return "AArch64 (ARM64)";
        case EM_386:     return "i386 (x86)";
        case 40:         return "ARM (32-bit)";
        case 243:        return "RISC-V";
        default:         return "Unknown";
    }
}

const char *r3_elf_type_name(uint16_t type) {
    switch (type) {
        case ET_EXEC: return "ET_EXEC (Static/Executable)";
        case ET_DYN:  return "ET_DYN (PIE/Shared Object)";
        default:      return "Other";
    }
}

void r3_elf_dump_info(const R3_GuestImage *image) {
    if (!image) return;
    const R3_Elf64_Ehdr *eh = &image->header;
    printf("%s Header%s:\n",
           image->is_32bit ? "ELF32" : "ELF64",
           image->is_32bit ? " (translated to 64-bit runtime)" : "");
    printf("  Type:         %s (%u)\n", r3_elf_type_name(eh->e_type), eh->e_type);
    printf("  Architecture: %s (%u)\n", r3_elf_machine_name(eh->e_machine), eh->e_machine);
    printf("  Endianness:   Little-Endian\n");
    printf("  Entry Point:  0x%llx (loaded at 0x%llx)\n",
           (unsigned long long)eh->e_entry,
           (unsigned long long)image->entry_point);
    printf("  Load Base:    0x%llx%s\n",
           (unsigned long long)image->base_addr,
           image->is_pie ? " (PIE relocated)" : "");
    printf("  Program Hdrs: %u entries (offset 0x%llx)\n",
           eh->e_phnum, (unsigned long long)eh->e_phoff);
    printf("  Heap Start:   0x%llx\n", (unsigned long long)image->brk_start);
    printf("  Initial SP:   0x%llx\n", (unsigned long long)image->initial_sp);
    if (image->has_interp) {
        if (image->interp_entry != 0) {
            printf("  Interpreter:  %s (loaded at 0x%llx, entry 0x%llx)\n",
                   image->interp_path,
                   (unsigned long long)image->interp_base,
                   (unsigned long long)image->interp_entry);
        } else {
            printf("  Interpreter:  %s (not found in sysroot '%s')\n",
                   image->interp_path, image->sysroot);
        }
    } else {
        printf("  Linkage:      Static\n");
    }
    printf("Program Headers:\n");
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const R3_Elf64_Phdr *ph = &image->phdrs[i];
        const char *type_str = "OTHER";
        if (ph->p_type == PT_LOAD) type_str = "LOAD";
        else if (ph->p_type == PT_DYNAMIC) type_str = "DYNAMIC";
        else if (ph->p_type == PT_INTERP) type_str = "INTERP";
        else if (ph->p_type == PT_NOTE) type_str = "NOTE";
        else if (ph->p_type == PT_PHDR) type_str = "PHDR";
        else if (ph->p_type == PT_TLS) type_str = "TLS";
        else if (ph->p_type == PT_GNU_STACK) type_str = "GNU_STACK";

        printf("  [%2u] %-9s off=0x%06llx vaddr=0x%08llx filesz=0x%06llx memsz=0x%06llx %c%c%c\n",
               i, type_str,
               (unsigned long long)ph->p_offset,
               (unsigned long long)ph->p_vaddr,
               (unsigned long long)ph->p_filesz,
               (unsigned long long)ph->p_memsz,
               (ph->p_flags & PF_R) ? 'R' : '-',
               (ph->p_flags & PF_W) ? 'W' : '-',
               (ph->p_flags & PF_X) ? 'X' : '-');
    }
}
