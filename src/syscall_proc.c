#include "syscall_internal.h"

/* ======================== FUTEX SUBSYSTEM ======================== */
typedef struct R3_FutexWaiter {
    R3_GuestImage         *image;
    uint64_t               uaddr;
    uint32_t               bitset;
    bool                   woken;
    pthread_cond_t         cond;
    struct R3_FutexWaiter *next;
} R3_FutexWaiter;

static pthread_mutex_t g_futex_mutex = PTHREAD_MUTEX_INITIALIZER;
static R3_FutexWaiter *g_futex_head = NULL;

int r3_futex_wake(R3_GuestImage *image, uint64_t uaddr, int max_wake) {
    if (image && image->is_32bit) uaddr &= 0xFFFFFFFFULL;
    pthread_mutex_lock(&g_futex_mutex);
    int woken = 0;
    for (R3_FutexWaiter *w = g_futex_head; w && woken < max_wake; w = w->next) {
        if (w->image == image && w->uaddr == uaddr && !w->woken) {
            w->woken = true;
            pthread_cond_signal(&w->cond);
            woken++;
        }
    }
    pthread_mutex_unlock(&g_futex_mutex);
    return woken;
}

void r3_futex_wake_all(R3_GuestImage *image) {
    pthread_mutex_lock(&g_futex_mutex);
    for (R3_FutexWaiter *w = g_futex_head; w; w = w->next) {
        if (w->image == image && !w->woken) {
            w->woken = true;
            pthread_cond_signal(&w->cond);
        }
    }
    pthread_mutex_unlock(&g_futex_mutex);
}

int64_t r3_sys_futex(R3_GuestImage *image,
                         uint64_t uaddr,
                         int futex_op,
                         uint32_t val,
                         uint64_t timeout_or_val2,
                         uint64_t uaddr2,
                         uint32_t val3,
                         bool time32) {
    if (image->is_32bit) {
        uaddr &= 0xFFFFFFFFULL;
        uaddr2 &= 0xFFFFFFFFULL;
    }
    int cmd = futex_op & 0x7F; /* strip FUTEX_PRIVATE_FLAG (128) & FUTEX_CLOCK_REALTIME (256) */

    if (cmd == LINUX_FUTEX_WAIT || cmd == LINUX_FUTEX_WAIT_BITSET) {
        uint32_t mask = (cmd == LINUX_FUTEX_WAIT_BITSET) ? val3 : 0xFFFFFFFFU;
        if (mask == 0) return -LINUX_EINVAL;

        struct timespec abs_ts;
        bool has_timeout = false;
        if (timeout_or_val2 != 0) {
            int64_t sec = 0, nsec = 0;
            if (time32) {
                int32_t s32 = 0, ns32 = 0;
                if (!r3_mem_read(image, timeout_or_val2, &s32, 4) ||
                    !r3_mem_read(image, timeout_or_val2 + 4, &ns32, 4)) {
                    return -EFAULT;
                }
                sec = s32; nsec = ns32;
            } else {
                if (!r3_mem_read(image, timeout_or_val2, &sec, 8) ||
                    !r3_mem_read(image, timeout_or_val2 + 8, &nsec, 8)) {
                    return -EFAULT;
                }
            }
            if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) return -LINUX_EINVAL;
            has_timeout = true;
            if (cmd == LINUX_FUTEX_WAIT) {
                /* Relative timeout -> convert to CLOCK_REALTIME absolute */
                struct timespec now;
                clock_gettime(CLOCK_REALTIME, &now);
                abs_ts.tv_sec = now.tv_sec + (time_t)sec + (time_t)((now.tv_nsec + nsec) / 1000000000LL);
                abs_ts.tv_nsec = (long)((now.tv_nsec + nsec) % 1000000000LL);
            } else {
                abs_ts.tv_sec = (time_t)sec;
                abs_ts.tv_nsec = (long)nsec;
            }
        }

        /* Lock order invariant: g_futex_mutex -> image->mem_lock (never acquire g_futex_mutex under mem_lock). */
        pthread_mutex_lock(&g_futex_mutex);
        uint32_t cur = 0;
        if (!r3_mem_read_u32(image, uaddr, &cur)) {
            pthread_mutex_unlock(&g_futex_mutex);
            return -EFAULT;
        }
        if (cur != val) {
            pthread_mutex_unlock(&g_futex_mutex);
            return -LINUX_EAGAIN;
        }

        R3_FutexWaiter waiter;
        waiter.image = image;
        waiter.uaddr = uaddr;
        waiter.bitset = mask;
        waiter.woken = false;
        pthread_cond_init(&waiter.cond, NULL);
        waiter.next = g_futex_head;
        g_futex_head = &waiter;

        int wait_rc = 0;
        while (!waiter.woken && !atomic_load(&image->process_exited)) {
            if (has_timeout) {
                wait_rc = pthread_cond_timedwait(&waiter.cond, &g_futex_mutex, &abs_ts);
                if (wait_rc == ETIMEDOUT) break;
            } else {
                pthread_cond_wait(&waiter.cond, &g_futex_mutex);
            }
        }

        /* Unlink waiter */
        R3_FutexWaiter **pp = &g_futex_head;
        while (*pp) {
            if (*pp == &waiter) {
                *pp = waiter.next;
                break;
            }
            pp = &(*pp)->next;
        }
        bool was_woken = waiter.woken;
        pthread_mutex_unlock(&g_futex_mutex);
        pthread_cond_destroy(&waiter.cond);

        if (!was_woken && wait_rc == ETIMEDOUT) return -LINUX_ETIMEDOUT;
        return 0;
    }

    if (cmd == LINUX_FUTEX_WAKE || cmd == LINUX_FUTEX_WAKE_BITSET) {
        uint32_t mask = (cmd == LINUX_FUTEX_WAKE_BITSET) ? val3 : 0xFFFFFFFFU;
        if (mask == 0) return -LINUX_EINVAL;
        /* Lock order invariant: g_futex_mutex -> image->mem_lock (never acquire g_futex_mutex under mem_lock). */
        pthread_mutex_lock(&g_futex_mutex);
        uint32_t woken = 0;
        for (R3_FutexWaiter *w = g_futex_head; w && woken < val; w = w->next) {
            if (w->image == image && w->uaddr == uaddr && !w->woken && (w->bitset & mask) != 0) {
                w->woken = true;
                pthread_cond_signal(&w->cond);
                woken++;
            }
        }
        pthread_mutex_unlock(&g_futex_mutex);
        return (int64_t)woken;
    }

    if (cmd == 5 /* LINUX_FUTEX_WAKE_OP */) {
        uint32_t max_wake2 = (uint32_t)timeout_or_val2;
        uint32_t op_raw  = (val3 >> 28) & 0xF;
        uint32_t cmp     = (val3 >> 24) & 0xF;
        int32_t  oparg   = ((int32_t)(val3 << 8)) >> 20;
        int32_t  cmparg  = ((int32_t)(val3 << 20)) >> 20;
        if (op_raw & 0x8) oparg = (int32_t)(1U << (oparg & 31));
        pthread_mutex_lock(&g_futex_mutex);
        uint32_t oldval = 0;
        if (!r3_mem_read_u32(image, uaddr2, &oldval)) {
            pthread_mutex_unlock(&g_futex_mutex);
            return -EFAULT;
        }
        uint32_t newval = oldval;
        switch (op_raw & 0x7) {
            case 0: newval = (uint32_t)oparg; break;            /* FUTEX_OP_SET */
            case 1: newval = oldval + (uint32_t)oparg; break;   /* FUTEX_OP_ADD */
            case 2: newval = oldval | (uint32_t)oparg; break;   /* FUTEX_OP_OR */
            case 3: newval = oldval & ~(uint32_t)oparg; break;  /* FUTEX_OP_ANDN */
            case 4: newval = oldval ^ (uint32_t)oparg; break;   /* FUTEX_OP_XOR */
            default: break;
        }
        if (!r3_mem_write_u32(image, uaddr2, newval)) {
            pthread_mutex_unlock(&g_futex_mutex);
            return -EFAULT;
        }
        uint32_t woken = 0;
        for (R3_FutexWaiter *w = g_futex_head; w && woken < val; w = w->next) {
            if (w->image == image && w->uaddr == uaddr && !w->woken) {
                w->woken = true;
                pthread_cond_signal(&w->cond);
                woken++;
            }
        }
        bool cond_ok = false;
        switch (cmp) {
            case 0: cond_ok = ((int32_t)oldval == cmparg); break; /* EQ */
            case 1: cond_ok = ((int32_t)oldval != cmparg); break; /* NE */
            case 2: cond_ok = ((int32_t)oldval <  cmparg); break; /* LT */
            case 3: cond_ok = ((int32_t)oldval <= cmparg); break; /* LE */
            case 4: cond_ok = ((int32_t)oldval >  cmparg); break; /* GT */
            case 5: cond_ok = ((int32_t)oldval >= cmparg); break; /* GE */
            default: break;
        }
        if (cond_ok) {
            uint32_t woken2 = 0;
            for (R3_FutexWaiter *w = g_futex_head; w && woken2 < max_wake2; w = w->next) {
                if (w->image == image && w->uaddr == uaddr2 && !w->woken) {
                    w->woken = true;
                    pthread_cond_signal(&w->cond);
                    woken2++;
                    woken++;
                }
            }
        }
        pthread_mutex_unlock(&g_futex_mutex);
        return (int64_t)woken;
    }

    if (cmd == LINUX_FUTEX_REQUEUE || cmd == LINUX_FUTEX_CMP_REQUEUE) {
        uint32_t max_requeue = (uint32_t)timeout_or_val2;
        /* Lock order invariant: g_futex_mutex -> image->mem_lock (never acquire g_futex_mutex under mem_lock). */
        pthread_mutex_lock(&g_futex_mutex);
        if (cmd == LINUX_FUTEX_CMP_REQUEUE) {
            uint32_t cur = 0;
            if (!r3_mem_read_u32(image, uaddr, &cur)) {
                pthread_mutex_unlock(&g_futex_mutex);
                return -EFAULT;
            }
            if (cur != val3) {
                pthread_mutex_unlock(&g_futex_mutex);
                return -LINUX_EAGAIN;
            }
        }
        uint32_t woken = 0, requeued = 0;
        for (R3_FutexWaiter *w = g_futex_head; w; w = w->next) {
            if (w->image == image && w->uaddr == uaddr && !w->woken) {
                if (woken < val) {
                    w->woken = true;
                    pthread_cond_signal(&w->cond);
                    woken++;
                } else if (requeued < max_requeue) {
                    w->uaddr = uaddr2;
                    requeued++;
                }
            }
        }
        pthread_mutex_unlock(&g_futex_mutex);
        return (int64_t)(woken + requeued);
    }

    return -LINUX_ENOSYS;
}

/* ======================== EPOLL & EVENTFD SUBSYSTEM ======================== */
#define R3_MAX_EPOLL_ENTRIES 128
typedef struct {
    bool     used;
    int      epfd;
    int      fd;
    uint32_t events;
    uint64_t data;
} R3_EpollSlot;

#define R3_MAX_EVENTFDS 256
typedef struct {
    bool     used;
    int      read_fd;
    int      write_fd;
    uint64_t counter;
    bool     nonblock;
} R3_EventFd;

static pthread_mutex_t g_epoll_lock = PTHREAD_MUTEX_INITIALIZER;
static R3_EpollSlot g_epoll_slots[R3_MAX_EPOLL_ENTRIES];
static R3_EventFd   g_eventfds[R3_MAX_EVENTFDS];

struct __attribute__((packed)) linux_epoll_event {
    uint32_t events;
    uint64_t data;
};

int64_t r3_sys_epoll_create(void) {
#ifdef _WIN32
    return 0x7000; /* virtual epoll fd */
#else
    int kq = kqueue();
    return kq < 0 ? r3_map_darwin_errno(errno) : (int64_t)kq;
#endif
}

int64_t r3_sys_epoll_ctl(R3_GuestImage *image, int epfd, int op, int fd, uint64_t ev_addr) {
    struct linux_epoll_event lev = {0, 0};
    if (op != LINUX_EPOLL_CTL_DEL) {
        if (!r3_mem_read(image, ev_addr, &lev, sizeof(lev))) return -EFAULT;
    }

    pthread_mutex_lock(&g_epoll_lock);
    int real_wfd = fd;
    for (int i = 0; i < R3_MAX_EVENTFDS; i++) {
        if (g_eventfds[i].used && g_eventfds[i].read_fd == fd) {
            real_wfd = g_eventfds[i].write_fd;
            break;
        }
    }

#ifdef _WIN32
    (void)real_wfd;
    if (op == LINUX_EPOLL_CTL_DEL) {
        for (int i = 0; i < R3_MAX_EPOLL_ENTRIES; i++) {
            if (g_epoll_slots[i].used && g_epoll_slots[i].epfd == epfd && g_epoll_slots[i].fd == fd) {
                g_epoll_slots[i].used = false;
            }
        }
        pthread_mutex_unlock(&g_epoll_lock);
        return 0;
    }
    int slot = -1;
    for (int i = 0; i < R3_MAX_EPOLL_ENTRIES; i++) {
        if (g_epoll_slots[i].used && g_epoll_slots[i].epfd == epfd && g_epoll_slots[i].fd == fd) { slot = i; break; }
    }
    if (slot < 0) {
        for (int i = 0; i < R3_MAX_EPOLL_ENTRIES; i++) { if (!g_epoll_slots[i].used) { slot = i; break; } }
    }
    if (slot < 0) { pthread_mutex_unlock(&g_epoll_lock); return -ENOMEM; }
    g_epoll_slots[slot].used = true;
    g_epoll_slots[slot].epfd = epfd;
    g_epoll_slots[slot].fd = fd;
    g_epoll_slots[slot].events = lev.events;
    g_epoll_slots[slot].data = lev.data;
    pthread_mutex_unlock(&g_epoll_lock);
    return 0;
#else
    struct kevent kev[2];
    int nkev = 0;
    if (op == LINUX_EPOLL_CTL_DEL) {
        EV_SET(&kev[0], fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        EV_SET(&kev[1], real_wfd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        (void)kevent(epfd, &kev[0], 1, NULL, 0, NULL);
        (void)kevent(epfd, &kev[1], 1, NULL, 0, NULL);
        for (int i = 0; i < R3_MAX_EPOLL_ENTRIES; i++) {
            if (g_epoll_slots[i].used && g_epoll_slots[i].epfd == epfd && g_epoll_slots[i].fd == fd) {
                g_epoll_slots[i].used = false;
            }
        }
        pthread_mutex_unlock(&g_epoll_lock);
        return 0;
    }

    int slot = -1;
    for (int i = 0; i < R3_MAX_EPOLL_ENTRIES; i++) {
        if (g_epoll_slots[i].used && g_epoll_slots[i].epfd == epfd && g_epoll_slots[i].fd == fd) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        for (int i = 0; i < R3_MAX_EPOLL_ENTRIES; i++) {
            if (!g_epoll_slots[i].used) { slot = i; break; }
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_epoll_lock);
        return -ENOMEM;
    }
    g_epoll_slots[slot].used = true;
    g_epoll_slots[slot].epfd = epfd;
    g_epoll_slots[slot].fd = fd;
    g_epoll_slots[slot].events = lev.events;
    g_epoll_slots[slot].data = lev.data;

    if (lev.events & LINUX_EPOLLIN) {
        EV_SET(&kev[nkev++], fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void *)(intptr_t)slot);
    }
    if (lev.events & LINUX_EPOLLOUT) {
        EV_SET(&kev[nkev++], real_wfd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, (void *)(intptr_t)slot);
    }
    int rc = (nkev > 0) ? kevent(epfd, kev, nkev, NULL, 0, NULL) : 0;
    pthread_mutex_unlock(&g_epoll_lock);
    return rc < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
}

int64_t r3_sys_epoll_wait(R3_GuestImage *image, int epfd, uint64_t ev_addr, int maxevents, int timeout_ms) {
    if (maxevents <= 0 || maxevents > 1024) return -LINUX_EINVAL;
#ifdef _WIN32
    (void)image; (void)epfd; (void)ev_addr;
    if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
    return 0;
#else
    struct kevent *kevs = calloc((size_t)maxevents, sizeof(struct kevent));
    if (!kevs) return -ENOMEM;

    struct timespec ts, *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }

    int n = kevent(epfd, NULL, 0, kevs, maxevents, tsp);
    if (n < 0) {
        int e = errno;
        free(kevs);
        return r3_map_darwin_errno(e);
    }

    pthread_mutex_lock(&g_epoll_lock);
    int out_n = 0;
    for (int i = 0; i < n; i++) {
        int slot = (int)(intptr_t)kevs[i].udata;
        uint64_t udata = 0;
        if (slot >= 0 && slot < R3_MAX_EPOLL_ENTRIES && g_epoll_slots[slot].used) {
            udata = g_epoll_slots[slot].data;
        }
        uint32_t ev = 0;
        if (kevs[i].filter == EVFILT_READ)  ev |= LINUX_EPOLLIN;
        if (kevs[i].filter == EVFILT_WRITE) ev |= LINUX_EPOLLOUT;
        if (kevs[i].flags & EV_EOF)         ev |= LINUX_EPOLLHUP;
        if (kevs[i].flags & EV_ERROR)       ev |= LINUX_EPOLLERR;

        struct linux_epoll_event lev = { ev, udata };
        if (!r3_mem_write(image, ev_addr + (uint64_t)out_n * sizeof(lev), &lev, sizeof(lev))) {
            pthread_mutex_unlock(&g_epoll_lock);
            free(kevs);
            return -EFAULT;
        }
        out_n++;
    }
    pthread_mutex_unlock(&g_epoll_lock);
    free(kevs);
    return out_n;
#endif
}

int64_t r3_sys_eventfd(unsigned int initval, int flags) {
    int pfd[2];
    if (pipe(pfd) != 0) return r3_map_darwin_errno(errno);
    fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    fcntl(pfd[1], F_SETFL, O_NONBLOCK);
    if (flags & LINUX_O_CLOEXEC) {
        fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
        fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    }

    pthread_mutex_lock(&g_epoll_lock);
    int slot = -1;
    for (int i = 0; i < R3_MAX_EVENTFDS; i++) {
        if (!g_eventfds[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_epoll_lock);
        close(pfd[0]);
        close(pfd[1]);
        return -EMFILE;
    }
    g_eventfds[slot].used = true;
    g_eventfds[slot].read_fd = pfd[0];
    g_eventfds[slot].write_fd = pfd[1];
    g_eventfds[slot].counter = initval;
    g_eventfds[slot].nonblock = (flags & LINUX_O_NONBLOCK) != 0;
    if (initval > 0) {
        uint8_t tok = 1;
        (void)write(pfd[1], &tok, 1);
    }
    pthread_mutex_unlock(&g_epoll_lock);
    return pfd[0];
}

bool r3_try_eventfd_io(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count, bool is_write, int64_t *out_ret) {
    pthread_mutex_lock(&g_epoll_lock);
    int slot = -1;
    for (int i = 0; i < R3_MAX_EVENTFDS; i++) {
        if (g_eventfds[i].used && g_eventfds[i].read_fd == fd) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_epoll_lock);
        return false;
    }
    if (count < 8) {
        pthread_mutex_unlock(&g_epoll_lock);
        *out_ret = -LINUX_EINVAL;
        return true;
    }
    if (is_write) {
        uint64_t add = 0;
        if (!r3_mem_read_u64(image, buf_addr, &add)) {
            pthread_mutex_unlock(&g_epoll_lock);
            *out_ret = -EFAULT;
            return true;
        }
        bool was_zero = (g_eventfds[slot].counter == 0);
        g_eventfds[slot].counter += add;
        if (was_zero && g_eventfds[slot].counter > 0) {
            uint8_t tok = 1;
            (void)write(g_eventfds[slot].write_fd, &tok, 1);
        }
        pthread_mutex_unlock(&g_epoll_lock);
        *out_ret = 8;
        return true;
    } else {
        if (g_eventfds[slot].counter == 0) {
            bool nb = g_eventfds[slot].nonblock;
            pthread_mutex_unlock(&g_epoll_lock);
            if (nb) {
                *out_ret = -LINUX_EAGAIN;
                return true;
            }
            /* Block on underlying read pipe */
            struct pollfd pfd = { fd, POLLIN, 0 };
            (void)poll(&pfd, 1, -1);
            pthread_mutex_lock(&g_epoll_lock);
        }
        uint64_t val = g_eventfds[slot].counter;
        g_eventfds[slot].counter = 0;
        uint8_t drain[32];
        while (read(fd, drain, sizeof(drain)) > 0) {}
        pthread_mutex_unlock(&g_epoll_lock);
        *out_ret = r3_mem_write_u64(image, buf_addr, val) ? 8 : -EFAULT;
        return true;
    }
}

void r3_eventfd_on_close(int fd) {
    pthread_mutex_lock(&g_epoll_lock);
    for (int i = 0; i < R3_MAX_EVENTFDS; i++) {
        if (g_eventfds[i].used && g_eventfds[i].read_fd == fd) {
            close(g_eventfds[i].write_fd);
            g_eventfds[i].used = false;
        }
    }
    pthread_mutex_unlock(&g_epoll_lock);
}

/* ======================== VIRTUAL /proc & FILE IO ======================== */

int r3_apply_i386_user_desc(R3_GuestImage *image,
                                R3_X86_64_CPU *cpu,
                                uint64_t u_info_va,
                                R3_TlsDesc *out_desc) {
    if (!cpu) return -LINUX_EINVAL;
    struct {
        uint32_t entry_number;
        uint32_t base_addr;
        uint32_t limit;
        uint32_t flags;
    } ud;
    if (!r3_mem_read(image, u_info_va, &ud, sizeof(ud))) return -EFAULT;

    uint32_t entry = ud.entry_number;
    if (entry == (uint32_t)-1) {
        /* Linux i386 allocates GDT TLS entries starting at index 6 */
        entry = 6;
        for (uint32_t i = 0; i < R3_TLS_SLOTS; i++) {
            if (!cpu->tls_slots[i].present) {
                entry = 6 + i;
                break;
            }
        }
        if (!r3_mem_write_u32(image, u_info_va, entry)) return -EFAULT;
    }

    uint32_t slot_idx = (entry >= 6 && entry < 6 + R3_TLS_SLOTS) ? (entry - 6) : (entry % R3_TLS_SLOTS);
    R3_TlsDesc desc;
    desc.entry_number = entry;
    desc.base_addr = ud.base_addr;
    desc.limit = ud.limit;
    desc.present = true;

    cpu->tls_slots[slot_idx] = desc;
    cpu->gs_base = ud.base_addr;
    cpu->gs_sel = (uint16_t)((entry << 3) | 3U);
    if (out_desc) *out_desc = desc;
    return 0;
}

void r3_vfork_record_fd_op(R3_X86_64_CPU *cpu, R3_VforkFdOpKind kind, int fd1, int fd2) {
    if (!cpu || !cpu->vfork_state) return;
    R3_VforkState *vs = cpu->vfork_state;
    if (vs->fd_op_count < R3_VFORK_MAX_FD_OPS) {
        vs->fd_ops[vs->fd_op_count].kind = kind;
        vs->fd_ops[vs->fd_op_count].fd1  = fd1;
        vs->fd_ops[vs->fd_op_count].fd2  = fd2;
        vs->fd_op_count++;
    }
}

static bool is_elf_magic_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    uint8_t m[4] = {0};
    bool ok = (fread(m, 1, 4, fp) == 4 && m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F');
    fclose(fp);
    return ok;
}

static void find_rosetta3_bin(char *out, size_t out_sz) {
    const char *env = getenv("ROSETTA3_BIN");
    if (env && env[0] && access(env, X_OK) == 0) {
        snprintf(out, out_sz, "%s", env);
        return;
    }
#ifdef _WIN32
    DWORD len = GetModuleFileNameA(NULL, out, (DWORD)out_sz);
    if (len > 0 && len < out_sz) return;
#else
    uint32_t sz = (uint32_t)out_sz;
    if (_NSGetExecutablePath(out, &sz) == 0 && access(out, X_OK) == 0) {
        return;
    }
#endif
    snprintf(out, out_sz, "rosetta3");
}

static char **read_guest_str_array_dyn(R3_GuestImage *image, uint64_t arr_va, bool is32, int *out_count, int *out_err) {
    size_t cap = 64, count = 0;
    char **out = calloc(cap, sizeof(char *));
    if (!out) { if (out_count) *out_count = 0; if (out_err) *out_err = -ENOMEM; return NULL; }
    if (out_err) *out_err = 0;
    if (arr_va == 0) { if (out_count) *out_count = 0; return out; }
    while (count < 65535) {
        uint64_t ptr = 0;
        if (is32) {
            uint32_t p32 = 0;
            if (!r3_mem_read_u32(image, arr_va + count * 4ULL, &p32)) { if (out_err) *out_err = -EFAULT; break; }
            ptr = p32;
        } else {
            if (!r3_mem_read_u64(image, arr_va + count * 8ULL, &ptr)) { if (out_err) *out_err = -EFAULT; break; }
        }
        if (ptr == 0) break;
        size_t slen = 0;
        bool nul = false;
        const size_t max_arg = 131072;
        while (slen < max_arg) {
            uint8_t ch = 0;
            if (!r3_mem_read_u8(image, ptr + slen, &ch)) { if (out_err) *out_err = -EFAULT; break; }
            slen++;
            if (ch == 0) { nul = true; break; }
        }
        if (!nul) {
            if (out_err && *out_err == 0) *out_err = -7; /* -LINUX_E2BIG */
            for (size_t i = 0; i < count; i++) free(out[i]);
            free(out);
            if (out_count) *out_count = 0;
            return NULL;
        }
        char *s = malloc(slen);
        if (!s || !r3_mem_read(image, ptr, s, slen)) {
            free(s);
            if (out_err) *out_err = -EFAULT;
            for (size_t i = 0; i < count; i++) free(out[i]);
            free(out);
            if (out_count) *out_count = 0;
            return NULL;
        }
        if (count + 2 >= cap) {
            cap *= 2;
            char **grown = realloc(out, cap * sizeof(char *));
            if (!grown) {
                free(s);
                if (out_err) *out_err = -ENOMEM;
                for (size_t i = 0; i < count; i++) free(out[i]);
                free(out);
                if (out_count) *out_count = 0;
                return NULL;
            }
            out = grown;
        }
        out[count++] = s;
    }
    out[count] = NULL;
    if (out_count) *out_count = (int)count;
    return out;
}

int64_t r3_sys_execve(R3_GuestImage *image,
                          R3_SyscallContext *ctx,
                          uint64_t path_va,
                          uint64_t argv_va,
                          uint64_t envp_va,
                          bool is32) {
    char raw_path[1024], resolved[1024];
    if (!r3_copy_guest_cstr(image, path_va, raw_path, sizeof(raw_path))) return -EFAULT;
    r3_resolve_guest_path(image, raw_path, resolved, sizeof(resolved));
    if (access(resolved, X_OK) != 0 && access(raw_path, X_OK) == 0) {
        snprintf(resolved, sizeof(resolved), "%s", raw_path);
    }
    if (access(resolved, F_OK) != 0) {
        return r3_map_darwin_errno(errno);
    }

    int argc = 0, envc = 0, err_a = 0, err_e = 0;
    char **guest_argv = read_guest_str_array_dyn(image, argv_va, is32, &argc, &err_a);
    char **guest_envp = guest_argv ? read_guest_str_array_dyn(image, envp_va, is32, &envc, &err_e) : NULL;
    char **spawn_argv = (guest_argv && guest_envp) ? calloc((size_t)argc + 3, sizeof(char *)) : NULL;
    if (!guest_argv || !guest_envp || !spawn_argv) {
        if (guest_argv) { for (int i = 0; i < argc; i++) free(guest_argv[i]); free(guest_argv); }
        if (guest_envp) { for (int i = 0; i < envc; i++) free(guest_envp[i]); free(guest_envp); }
        free(spawn_argv);
        return err_a ? err_a : (err_e ? err_e : -ENOMEM);
    }

    char rosetta_bin[1024] = {0};
    const char *spawn_path = resolved;
    bool is_elf = is_elf_magic_file(resolved);

    if (is_elf) {
        find_rosetta3_bin(rosetta_bin, sizeof(rosetta_bin));
        spawn_path = rosetta_bin;
        spawn_argv[0] = rosetta_bin;
        spawn_argv[1] = resolved;
        for (int i = 1; i < argc; i++) {
            spawn_argv[i + 1] = guest_argv[i];
        }
    } else {
        spawn_argv[0] = argc > 0 ? guest_argv[0] : resolved;
        for (int i = 1; i < argc; i++) {
            spawn_argv[i] = guest_argv[i];
        }
    }

    R3_X86_64_CPU *cpu = ctx->cpu;
#ifdef _WIN32
    int saved_fds[3] = {-1, -1, -1};
    if (cpu && cpu->vfork_state) {
        for (int s = 0; s < 3; s++) saved_fds[s] = _dup(s);
        for (size_t i = 0; i < cpu->vfork_state->fd_op_count; i++) {
            R3_VforkFdOp *op = &cpu->vfork_state->fd_ops[i];
            if (op->kind == R3_VFORK_FD_CLOSE && op->fd1 >= 0) {
                _close(op->fd1);
            } else if (op->kind == R3_VFORK_FD_DUP2) {
                _dup2(op->fd1, op->fd2);
            }
        }
    }
    char *const *use_env = (envp_va != 0) ? (char *const *)guest_envp : (char *const *)_environ;
    intptr_t proc_h = (strchr(spawn_path, '/') != NULL || strchr(spawn_path, '\\') != NULL)
        ? _spawnve(_P_NOWAIT, spawn_path, (const char *const *)spawn_argv, (const char *const *)use_env)
        : _spawnvpe(_P_NOWAIT, spawn_path, (const char *const *)spawn_argv, (const char *const *)use_env);
    for (int s = 0; s < 3; s++) {
        if (saved_fds[s] >= 0) {
            _dup2(saved_fds[s], s);
            _close(saved_fds[s]);
        }
    }
    for (int i = 0; i < argc; i++) free(guest_argv[i]);
    for (int i = 0; i < envc; i++) free(guest_envp[i]);
    free(guest_argv);
    free(guest_envp);
    free(spawn_argv);
    if (proc_h == -1) return r3_map_darwin_errno(errno);

    DWORD win_pid = GetProcessId((HANDLE)proc_h);
    if (cpu && cpu->is_vfork && cpu->vfork_state) {
        cpu->vfork_state->spawned_pid = (int)win_pid;
        CloseHandle((HANDLE)proc_h);
        ctx->exited = true;
        ctx->exit_code = 0;
        return 0;
    }
    WaitForSingleObject((HANDLE)proc_h, INFINITE);
    DWORD exit_dw = 0;
    GetExitCodeProcess((HANDLE)proc_h, &exit_dw);
    CloseHandle((HANDLE)proc_h);
    ctx->exited = true;
    ctx->exit_group = true;
    ctx->exit_code = (int)exit_dw;
    atomic_store(&image->process_exit_code, ctx->exit_code);
    atomic_store(&image->process_exited, true);
    return 0;
#else
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (cpu && cpu->vfork_state) {
        /* Track fds opened/closed by earlier ops in this vfork child so stray/duplicate
         * close(fd) calls don't cause macOS posix_spawn() to fail with EBADF. */
        int8_t fd_state[1024];
        memset(fd_state, 0, sizeof(fd_state)); /* 0=unknown(check host), 1=open, -1=closed */
        for (size_t i = 0; i < cpu->vfork_state->fd_op_count; i++) {
            R3_VforkFdOp *op = &cpu->vfork_state->fd_ops[i];
            if (op->kind == R3_VFORK_FD_CLOSE) {
                int fd = op->fd1;
                if (fd < 0) continue;
                bool is_open = (fd < 1024 && fd_state[fd] == 1) ||
                               ((fd >= 1024 || fd_state[fd] == 0) && fcntl(fd, F_GETFD) != -1);
                if (is_open) {
                    posix_spawn_file_actions_addclose(&fa, fd);
                    if (fd < 1024) fd_state[fd] = -1;
                }
            } else if (op->kind == R3_VFORK_FD_DUP2) {
                posix_spawn_file_actions_adddup2(&fa, op->fd1, op->fd2);
                if (op->fd2 >= 0 && op->fd2 < 1024) fd_state[op->fd2] = 1;
            }
        }
    }

    pid_t child_pid = 0;
    if (is_elf && envp_va != 0) {
        const char *sr = getenv("ROSETTA3_SYSROOT");
        if ((!sr || !sr[0]) && image && !image->is_32bit && image->sysroot[0]) sr = image->sysroot;
        const char *sr32 = getenv("ROSETTA3_SYSROOT32");
        if ((!sr32 || !sr32[0]) && image && image->is_32bit && image->sysroot[0]) sr32 = image->sysroot;
        const char *sr64 = getenv("ROSETTA3_SYSROOT_ARM64");
        const char *nor2 = getenv("R3_NO_ROSETTA2");
        const char *argv0_val = (argc > 0 && guest_argv[0] && guest_argv[0][0]) ? guest_argv[0] : NULL;
        const char *keys[5] = { "ROSETTA3_SYSROOT=", "ROSETTA3_SYSROOT32=", "ROSETTA3_SYSROOT_ARM64=", "R3_NO_ROSETTA2=", "ROSETTA3_ARGV0=" };
        const char *vals[5] = { sr, sr32, sr64, nor2, argv0_val };
        char **grown_env = realloc(guest_envp, (size_t)(envc + 6) * sizeof(char *));
        if (grown_env) {
            guest_envp = grown_env;
            for (int k = 0; k < 5; k++) {
                if (!vals[k] || !vals[k][0]) continue;
                size_t klen = strlen(keys[k]);
                bool found = false;
                for (int e = 0; e < envc; e++) {
                    if (guest_envp[e] && strncmp(guest_envp[e], keys[k], klen) == 0) { found = true; break; }
                }
                if (!found) {
                    char kv[4096];
                    snprintf(kv, sizeof(kv), "%s%s", keys[k], vals[k]);
                    guest_envp[envc++] = strdup(kv);
                    guest_envp[envc] = NULL;
                }
            }
        }
    }
    char **use_env = (envp_va != 0) ? guest_envp : environ;
    if (is_elf && envp_va == 0 && argc > 0 && guest_argv[0] && guest_argv[0][0]) {
        setenv("ROSETTA3_ARGV0", guest_argv[0], 1);
    }
    if (!(cpu && cpu->is_vfork)) {
        if (strchr(spawn_path, '/') != NULL) execve(spawn_path, spawn_argv, use_env);
        else execvp(spawn_path, spawn_argv);
        int ee = errno;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < argc; i++) free(guest_argv[i]);
        for (int i = 0; i < envc; i++) free(guest_envp[i]);
        free(guest_argv); free(guest_envp); free(spawn_argv);
        return r3_map_darwin_errno(ee);
    }
    int sp_err = (strchr(spawn_path, '/') != NULL)
        ? posix_spawn(&child_pid, spawn_path, &fa, NULL, spawn_argv, use_env)
        : posix_spawnp(&child_pid, spawn_path, &fa, NULL, spawn_argv, use_env);

    posix_spawn_file_actions_destroy(&fa);
    for (int i = 0; i < argc; i++) free(guest_argv[i]);
    for (int i = 0; i < envc; i++) free(guest_envp[i]);
    free(guest_argv);
    free(guest_envp);
    free(spawn_argv);

    if (sp_err != 0) {
        return r3_map_darwin_errno(sp_err);
    }

    if (cpu && cpu->is_vfork && cpu->vfork_state) {
        cpu->vfork_state->spawned_pid = (int)child_pid;
        ctx->exited = true;
        ctx->exit_code = 0;
        return 0;
    }

    int st = 0;
    waitpid(child_pid, &st, 0);
    ctx->exited = true;
    ctx->exit_group = true;
    ctx->exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 127;
    atomic_store(&image->process_exit_code, ctx->exit_code);
    atomic_store(&image->process_exited, true);
    return 0;
#endif
}

int64_t r3_sys_clone_common(R3_GuestImage *image,
                                R3_SyscallContext *ctx,
                                uint64_t flags,
                                uint64_t child_stack,
                                uint64_t ptid_va,
                                uint64_t ctid_va,
                                uint64_t tls_arg,
                                bool is_i386) {
    R3_X86_64_CPU *cpu = ctx->cpu;
    if (!cpu) return -LINUX_ENOSYS;

    if (flags & LINUX_CLONE_VM) {
        if (child_stack == 0) return -LINUX_EINVAL;
        int child_tid = atomic_fetch_add(&image->next_tid, 1);

        if ((flags & LINUX_CLONE_PARENT_SETTID) && ptid_va != 0) {
            r3_mem_write_u32(image, ptid_va, (uint32_t)child_tid);
        }
        if ((flags & LINUX_CLONE_CHILD_SETTID) && ctid_va != 0) {
            r3_mem_write_u32(image, ctid_va, (uint32_t)child_tid);
        }

        uint64_t new_fs = cpu->fs_base;
        uint64_t new_gs = cpu->gs_base;
        bool set_fs = false, set_gs = false;
        R3_TlsDesc tls_desc;
        memset(&tls_desc, 0, sizeof(tls_desc));
        const R3_TlsDesc *tls_ptr = NULL;

        if (flags & LINUX_CLONE_SETTLS) {
            if (is_i386) {
                struct {
                    uint32_t entry_number;
                    uint32_t base_addr;
                    uint32_t limit;
                    uint32_t flags;
                } ud;
                if (!r3_mem_read(image, tls_arg, &ud, sizeof(ud))) return -EFAULT;
                uint32_t entry = (ud.entry_number == (uint32_t)-1) ? 6U : ud.entry_number;
                if (ud.entry_number == (uint32_t)-1) {
                    r3_mem_write_u32(image, tls_arg, entry);
                }
                tls_desc.entry_number = entry;
                tls_desc.base_addr = ud.base_addr;
                tls_desc.limit = ud.limit;
                tls_desc.present = true;
                tls_ptr = &tls_desc;
                new_gs = ud.base_addr;
                set_gs = true;
            } else {
                new_fs = tls_arg;
                set_fs = true;
            }
        }

        uint64_t clear_va = (flags & LINUX_CLONE_CHILD_CLEARTID) ? ctid_va : 0;
        bool is_vfork = (flags & 0x4000 /* CLONE_VFORK */) != 0;
        int spawned_pid = 0;
        int rc = r3_spawn_guest_thread(image,
                                       cpu,
                                       child_stack,
                                       cpu->rip,
                                       new_fs,
                                       new_gs,
                                       set_fs,
                                       set_gs,
                                       tls_ptr,
                                       clear_va,
                                       child_tid,
                                       is_vfork,
                                       &spawned_pid);
        if (rc != 0) return -EAGAIN;
        if (is_vfork && spawned_pid > 0) {
            if ((flags & LINUX_CLONE_PARENT_SETTID) && ptid_va != 0) {
                r3_mem_write_u32(image, ptid_va, (uint32_t)spawned_pid);
            }
            return spawned_pid;
        }
        return child_tid;
    }

    /* Process-level fork/clone (no CLONE_VM) */
    pid_t pid = fork();
    if (pid < 0) return r3_map_darwin_errno(errno);
    if (pid == 0) {
        int my_pid = (int)getpid();
        cpu->tid = my_pid;
        if ((flags & LINUX_CLONE_CHILD_SETTID) && ctid_va != 0) {
            r3_mem_write_u32(image, ctid_va, (uint32_t)my_pid);
        }
        if (flags & LINUX_CLONE_CHILD_CLEARTID) {
            cpu->clear_child_tid = ctid_va;
        }
        return 0;
    }
    if ((flags & LINUX_CLONE_PARENT_SETTID) && ptid_va != 0) {
        r3_mem_write_u32(image, ptid_va, (uint32_t)pid);
    }
    return (int64_t)pid;
}

int64_t r3_sys_pipe2(R3_GuestImage *image, uint64_t fds_va, int flags) {
    int pfd[2];
    if (pipe(pfd) != 0) return r3_map_darwin_errno(errno);
    if (flags & LINUX_O_NONBLOCK) {
        fcntl(pfd[0], F_SETFL, O_NONBLOCK);
        fcntl(pfd[1], F_SETFL, O_NONBLOCK);
    }
    if (flags & LINUX_O_CLOEXEC) {
        fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
        fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    }
    if (!r3_mem_write_u32(image, fds_va, (uint32_t)pfd[0]) ||
        !r3_mem_write_u32(image, fds_va + 4, (uint32_t)pfd[1])) {
        close(pfd[0]);
        close(pfd[1]);
        return -EFAULT;
    }
    return 0;
}

int64_t r3_sys_nanosleep_generic(R3_GuestImage *image, uint64_t req_va, uint64_t rem_va, bool time32) {
    int64_t sec = 0, nsec = 0;
    if (time32) {
        int32_t s32 = 0, ns32 = 0;
        if (!r3_mem_read(image, req_va, &s32, 4) ||
            !r3_mem_read(image, req_va + 4, &ns32, 4)) return -EFAULT;
        sec = s32; nsec = ns32;
    } else {
        if (!r3_mem_read(image, req_va, &sec, 8) ||
            !r3_mem_read(image, req_va + 8, &nsec, 8)) return -EFAULT;
    }
    if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) return -LINUX_EINVAL;
    struct timespec req = { (time_t)sec, (long)nsec };
    struct timespec rem = { 0, 0 };
    int rc = nanosleep(&req, &rem);
    if (rc < 0 && errno == EINTR && rem_va != 0) {
        if (time32) {
            int32_t s32 = (int32_t)rem.tv_sec, ns32 = (int32_t)rem.tv_nsec;
            r3_mem_write(image, rem_va, &s32, 4);
            r3_mem_write(image, rem_va + 4, &ns32, 4);
        } else {
            r3_mem_write_u64(image, rem_va, (uint64_t)rem.tv_sec);
            r3_mem_write_u64(image, rem_va + 8, (uint64_t)rem.tv_nsec);
        }
    }
    return rc < 0 ? r3_map_darwin_errno(errno) : 0;
}

int r3_translate_linux_signal(int lsig) {
    if (lsig <= 0) return lsig;
#ifdef _WIN32
    return (lsig == 2 || lsig == 4 || lsig == 6 || lsig == 8 || lsig == 11 || lsig == 15) ? lsig : -1;
#else
    switch (lsig) {
        case 1:  return SIGHUP;
        case 2:  return SIGINT;
        case 3:  return SIGQUIT;
        case 4:  return SIGILL;
        case 5:  return SIGTRAP;
        case 6:  return SIGABRT;
        case 7:  return SIGBUS;
        case 8:  return SIGFPE;
        case 9:  return SIGKILL;
        case 10: return SIGUSR1;
        case 11: return SIGSEGV;
        case 12: return SIGUSR2;
        case 13: return SIGPIPE;
        case 14: return SIGALRM;
        case 15: return SIGTERM;
        case 17: return SIGCHLD;
        case 18: return SIGCONT;
        case 19: return SIGSTOP;
        case 20: return SIGTSTP;
        case 21: return SIGTTIN;
        case 22: return SIGTTOU;
        case 23: return SIGURG;
        case 24: return SIGXCPU;
        case 25: return SIGXFSZ;
        case 26: return SIGVTALRM;
        case 27: return SIGPROF;
        case 28: return SIGWINCH;
        case 29: return SIGIO;
        case 31: return SIGSYS;
        default: return -1;
    }
#endif
}

#ifndef _WIN32
static R3_GuestImage * volatile g_sig_image = NULL;
static int g_host_to_linux_sig[65];

static void r3_host_signal_trampoline(int hsig) {
    R3_GuestImage *img = g_sig_image;
    if (!img || hsig <= 0 || hsig >= 65) return;
    int lsig = g_host_to_linux_sig[hsig];
    if (lsig > 0 && lsig < 64) {
        atomic_fetch_or(&img->pending_signals, (1ULL << lsig));
    }
}
#endif

void r3_clear_signal_image(R3_GuestImage *image) {
#ifndef _WIN32
    if (g_sig_image == image) g_sig_image = NULL;
#else
    (void)image;
#endif
}

#define R3_MAX_THREADS 512
typedef struct {
    bool           used;
    int            tid;
    pthread_t      pt;
    R3_X86_64_CPU *cpu;
} R3_ThreadSlot;

static pthread_mutex_t g_thread_lock = PTHREAD_MUTEX_INITIALIZER;
static R3_ThreadSlot   g_threads[R3_MAX_THREADS];

void r3_thread_register(int tid, R3_X86_64_CPU *cpu) {
    pthread_mutex_lock(&g_thread_lock);
    for (int i = 0; i < R3_MAX_THREADS; i++) {
        if (!g_threads[i].used) {
            g_threads[i].used = true;
            g_threads[i].tid = tid;
            g_threads[i].pt = pthread_self();
            g_threads[i].cpu = cpu;
            break;
        }
    }
    pthread_mutex_unlock(&g_thread_lock);
}

void r3_thread_unregister(int tid) {
    pthread_mutex_lock(&g_thread_lock);
    for (int i = 0; i < R3_MAX_THREADS; i++) {
        if (g_threads[i].used && g_threads[i].tid == tid) {
            g_threads[i].used = false;
            g_threads[i].cpu = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&g_thread_lock);
}

#ifndef _WIN32
static void r3_sigusr2_wakeup(int s) { (void)s; }
#endif

int64_t r3_sys_tkill(R3_GuestImage *image, int tid, int sig) {
    if (sig < 0 || sig >= 64) return -LINUX_EINVAL;
    pthread_mutex_lock(&g_thread_lock);
    R3_X86_64_CPU *target_cpu = NULL;
    pthread_t target_pt = 0;
    for (int i = 0; i < R3_MAX_THREADS; i++) {
        if (g_threads[i].used && g_threads[i].tid == tid) {
            target_cpu = g_threads[i].cpu;
            target_pt = g_threads[i].pt;
            break;
        }
    }
    pthread_mutex_unlock(&g_thread_lock);
    if (!target_cpu) {
        if (sig == 0) return -3; /* -ESRCH */
        atomic_fetch_or(&image->pending_signals, (1ULL << sig));
        return 0;
    }
    if (sig == 0) return 0;
    atomic_fetch_or(&target_cpu->pending_signals, (1ULL << sig));
#ifndef _WIN32
    static atomic_bool usr2_installed = false;
    if (!atomic_exchange(&usr2_installed, true)) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = r3_sigusr2_wakeup;
        sa.sa_flags = 0; /* no SA_RESTART so blocked read/poll returns EINTR */
        sigaction(SIGUSR2, &sa, NULL);
    }
    pthread_kill(target_pt, SIGUSR2);
#else
    (void)target_pt;
#endif
    return 0;
}

int64_t r3_sys_rt_sigaction(R3_GuestImage *image, int signum, uint64_t act_va, uint64_t oldact_va) {
    if (signum <= 0 || signum >= 65 || signum == 9 || signum == 19) return -LINUX_EINVAL;
    if (oldact_va != 0) {
        if (image->sig_lock_init) pthread_mutex_lock(&image->sig_lock);
        R3_SigAction old = image->sigactions[signum];
        if (image->sig_lock_init) pthread_mutex_unlock(&image->sig_lock);
        if (!r3_mem_write_u64(image, oldact_va + 0,  old.handler) ||
            !r3_mem_write_u64(image, oldact_va + 8,  old.flags) ||
            !r3_mem_write_u64(image, oldact_va + 16, old.restorer) ||
            !r3_mem_write_u64(image, oldact_va + 24, old.mask)) {
            return -EFAULT;
        }
    }
    if (act_va != 0) {
        R3_SigAction act = {0, 0, 0, 0};
        if (!r3_mem_read_u64(image, act_va + 0,  &act.handler) ||
            !r3_mem_read_u64(image, act_va + 8,  &act.flags) ||
            !r3_mem_read_u64(image, act_va + 16, &act.restorer) ||
            !r3_mem_read_u64(image, act_va + 24, &act.mask)) {
            return -EFAULT;
        }
        if (image->sig_lock_init) pthread_mutex_lock(&image->sig_lock);
        image->sigactions[signum] = act;
        if (image->sig_lock_init) pthread_mutex_unlock(&image->sig_lock);
#ifndef _WIN32
        int hsig = r3_translate_linux_signal(signum);
        if (hsig > 0 && hsig < 65 &&
            (signum == 1 || signum == 2 || signum == 3 || signum == 10 ||
             signum == 12 || signum == 13 || signum == 14 || signum == 15 ||
             signum == 17 || signum == 20 || signum == 28)) {
            g_sig_image = image;
            g_host_to_linux_sig[hsig] = signum;
            struct sigaction sa;
            memset(&sa, 0, sizeof(sa));
            if (act.handler == 0) sa.sa_handler = SIG_DFL;
            else if (act.handler == 1) sa.sa_handler = SIG_IGN;
            else sa.sa_handler = r3_host_signal_trampoline;
            sa.sa_flags = SA_RESTART;
            (void)sigaction(hsig, &sa, NULL);
        }
#endif
    }
    return 0;
}

