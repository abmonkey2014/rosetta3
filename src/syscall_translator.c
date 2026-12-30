#include "syscall_translator.h"
#include "gui_abi.h"
#include "x86_64_exec.h"

/* Forward declarations for Objective-C Cocoa GUI bridge (R3CocoaBridge.m) */
int64_t r3_cocoa_gui_dispatch(R3_GuestImage *image,
                              uint64_t cmd,
                              uint64_t arg1,
                              uint64_t arg2,
                              uint64_t arg3,
                              bool trace);

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <io.h>
#include <process.h>
#include <direct.h>

typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned long nfds_t;
#define getuid()  1000
#define geteuid() 1000
#define getgid()  1000
#define getegid() 1000
#define getppid() 0
#define getgroups(n, l) 0
#define lstat(p, s) stat((p), (s))
#define pipe(fds) _pipe((fds), 65536, _O_BINARY)
#define mkdir(p, m) _mkdir(p)
#define SIGCHLD 17
#define O_DIRECTORY 0
#define O_NONBLOCK 0
#define O_NOFOLLOW 0
#define O_CLOEXEC 0
#define F_GETFL 3
#define F_SETFL 4
#define F_GETFD 1
#define F_SETFD 2
#define F_DUPFD 0
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC 1
#define F_GETPATH 50
#define TIOCGWINSZ 0x40087468
struct winsize { unsigned short ws_row, ws_col, ws_xpixel, ws_ypixel; };
struct iovec { void *iov_base; size_t iov_len; };
struct msghdr { void *msg_name; socklen_t msg_namelen; struct iovec *msg_iov; size_t msg_iovlen; void *msg_control; size_t msg_controllen; int msg_flags; };
struct sockaddr_un { unsigned short sun_family; char sun_path[108]; };
#define AF_UNIX 1
#define MSG_DONTWAIT 0
static inline int fcntl(int fd, int cmd, ...) { (void)fd; (void)cmd; return -1; }
static inline int r3_win_poll(void *fds, unsigned long nfds, int timeout) {
    return WSAPoll((WSAPOLLFD *)fds, (ULONG)nfds, timeout);
}
#define poll(f, n, t) r3_win_poll((f), (n), (t))
static inline int readlink(const char *p, char *b, size_t n) { (void)p; (void)b; (void)n; errno = EINVAL; return -1; }
static inline pid_t fork(void) { errno = ENOSYS; return -1; }
static inline pid_t waitpid(pid_t pid, int *st, int opts) {
    (void)opts;
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, (DWORD)pid);
    if (!h) { errno = ECHILD; return -1; }
    WaitForSingleObject(h, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(h, &code);
    CloseHandle(h);
    if (st) *st = (int)(code << 8);
    return pid;
}
static inline ssize_t pread(int fd, void *buf, size_t cnt, off_t off) {
    off_t cur = lseek(fd, 0, SEEK_CUR);
    if (lseek(fd, off, SEEK_SET) < 0) return -1;
    ssize_t n = (ssize_t)read(fd, buf, (unsigned)cnt);
    if (cur >= 0) lseek(fd, cur, SEEK_SET);
    return n;
}
static inline ssize_t pwrite(int fd, const void *buf, size_t cnt, off_t off) {
    off_t cur = lseek(fd, 0, SEEK_CUR);
    if (lseek(fd, off, SEEK_SET) < 0) return -1;
    ssize_t n = (ssize_t)write(fd, buf, (unsigned)cnt);
    if (cur >= 0) lseek(fd, cur, SEEK_SET);
    return n;
}
static inline void r3_win_rand_st(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    LARGE_INTEGER li; QueryPerformanceCounter(&li);
    uint64_t seed = (uint64_t)li.QuadPart ^ (uint64_t)GetCurrentProcessId();
    for (size_t i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        p[i] = (uint8_t)(seed >> 32);
    }
}
#define arc4random_buf(b, l) r3_win_rand_st((b), (l))
static inline int r3_win_clock_gettime(int clk, struct timespec *ts) {
    if (clk == 0) {
        FILETIME ft; GetSystemTimeAsFileTime(&ft);
        uint64_t t = (((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ULL;
        ts->tv_sec = (time_t)(t / 10000000ULL);
        ts->tv_nsec = (long)((t % 10000000ULL) * 100ULL);
    } else {
        uint64_t ms = GetTickCount64();
        ts->tv_sec = (time_t)(ms / 1000ULL);
        ts->tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    }
    return 0;
}
#define clock_gettime(c, t) r3_win_clock_gettime((c), (t))
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#else
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/ps/IOPSKeys.h>
#include <IOKit/ps/IOPowerSources.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <poll.h>
#include <spawn.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
extern char **environ;
#endif

/* Linux errno constants where Darwin differs */
#define LINUX_ESRCH          3
#define LINUX_EAGAIN        11
#define LINUX_EINVAL        22
#define LINUX_ENOSYS        38
#define LINUX_ENOTEMPTY     39
#define LINUX_ENAMETOOLONG  36
#define LINUX_EAFNOSUPPORT  97
#define LINUX_EADDRINUSE    98
#define LINUX_ECONNRESET   104
#define LINUX_EISCONN      106
#define LINUX_ENOTCONN     107
#define LINUX_ETIMEDOUT    110
#define LINUX_ECONNREFUSED 111
#define LINUX_EALREADY     114
#define LINUX_EINPROGRESS  115

/* Linux open flags */
#define LINUX_O_RDONLY    0
#define LINUX_O_WRONLY    1
#define LINUX_O_RDWR      2
#define LINUX_O_CREAT     0x0040
#define LINUX_O_EXCL      0x0080
#define LINUX_O_TRUNC     0x0200
#define LINUX_O_APPEND    0x0400
#define LINUX_O_NONBLOCK  0x0800
#define LINUX_O_DIRECTORY 0x10000
#define LINUX_O_CLOEXEC   0x80000

/* Linux clone flags */
#define LINUX_CLONE_VM             0x00000100ULL
#define LINUX_CLONE_SETTLS         0x00080000ULL
#define LINUX_CLONE_PARENT_SETTID  0x00100000ULL
#define LINUX_CLONE_CHILD_CLEARTID 0x00200000ULL
#define LINUX_CLONE_CHILD_SETTID   0x01000000ULL

/* Linux futex ops */
#define LINUX_FUTEX_WAIT           0
#define LINUX_FUTEX_WAKE           1
#define LINUX_FUTEX_REQUEUE        3
#define LINUX_FUTEX_CMP_REQUEUE    4
#define LINUX_FUTEX_WAIT_BITSET    9
#define LINUX_FUTEX_WAKE_BITSET    10

/* Linux arch_prctl codes */
#define LINUX_ARCH_SET_GS 0x1001
#define LINUX_ARCH_SET_FS 0x1002
#define LINUX_ARCH_GET_FS 0x1003
#define LINUX_ARCH_GET_GS 0x1004

/* Linux epoll constants */
#define LINUX_EPOLLIN      0x001U
#define LINUX_EPOLLOUT     0x004U
#define LINUX_EPOLLERR     0x008U
#define LINUX_EPOLLHUP     0x010U
#define LINUX_EPOLL_CTL_ADD 1
#define LINUX_EPOLL_CTL_DEL 2
#define LINUX_EPOLL_CTL_MOD 3

/* Linux utsname layout (65 bytes per field) */
struct linux_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static int64_t map_darwin_errno(int e) {
    switch (e) {
        case 0:            return 0;
        case EAGAIN:       return -LINUX_EAGAIN;
        case EINPROGRESS:  return -LINUX_EINPROGRESS;
        case EALREADY:     return -LINUX_EALREADY;
        case ENOSYS:       return -LINUX_ENOSYS;
        case ENAMETOOLONG: return -LINUX_ENAMETOOLONG;
        case ENOTEMPTY:    return -LINUX_ENOTEMPTY;
        case EAFNOSUPPORT: return -LINUX_EAFNOSUPPORT;
        case EADDRINUSE:   return -LINUX_EADDRINUSE;
        case ECONNRESET:   return -LINUX_ECONNRESET;
        case EISCONN:      return -LINUX_EISCONN;
        case ENOTCONN:     return -LINUX_ENOTCONN;
        case ETIMEDOUT:    return -LINUX_ETIMEDOUT;
        case ECONNREFUSED: return -LINUX_ECONNREFUSED;
        default:           return -(int64_t)e;
    }
}

static int translate_open_flags(int linux_flags) {
    int darwin_flags = 0;
    int acc = linux_flags & 3;
    if (acc == LINUX_O_WRONLY) darwin_flags |= O_WRONLY;
    else if (acc == LINUX_O_RDWR) darwin_flags |= O_RDWR;
    else darwin_flags |= O_RDONLY;

    if (linux_flags & LINUX_O_CREAT)     darwin_flags |= O_CREAT;
    if (linux_flags & LINUX_O_EXCL)      darwin_flags |= O_EXCL;
    if (linux_flags & LINUX_O_TRUNC)     darwin_flags |= O_TRUNC;
    if (linux_flags & LINUX_O_APPEND)    darwin_flags |= O_APPEND;
    if (linux_flags & LINUX_O_NONBLOCK)  darwin_flags |= O_NONBLOCK;
    if (linux_flags & LINUX_O_DIRECTORY) darwin_flags |= O_DIRECTORY;
    if (linux_flags & LINUX_O_CLOEXEC)   darwin_flags |= O_CLOEXEC;
#ifdef _WIN32
    darwin_flags |= _O_BINARY;
#endif
    return darwin_flags;
}

static bool copy_guest_cstr(R3_GuestImage *image, uint64_t addr, char *dst, size_t max_len) {
    if (max_len == 0) return false;
    for (size_t i = 0; i < max_len - 1; i++) {
        uint8_t ch = 0;
        if (!r3_mem_read_u8(image, addr + i, &ch)) {
            return false;
        }
        dst[i] = (char)ch;
        if (ch == '\0') return true;
    }
    dst[max_len - 1] = '\0';
    return true;
}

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

static int64_t sys_futex(R3_GuestImage *image,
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

    if (cmd == LINUX_FUTEX_REQUEUE || cmd == LINUX_FUTEX_CMP_REQUEUE) {
        uint32_t max_requeue = (uint32_t)timeout_or_val2;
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

#define R3_MAX_EVENTFDS 32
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

static int64_t sys_epoll_create(void) {
#ifdef _WIN32
    return 0x7000; /* virtual epoll fd */
#else
    int kq = kqueue();
    return kq < 0 ? map_darwin_errno(errno) : (int64_t)kq;
#endif
}

static int64_t sys_epoll_ctl(R3_GuestImage *image, int epfd, int op, int fd, uint64_t ev_addr) {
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
    return rc < 0 ? map_darwin_errno(errno) : 0;
#endif
}

static int64_t sys_epoll_wait(R3_GuestImage *image, int epfd, uint64_t ev_addr, int maxevents, int timeout_ms) {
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
        return map_darwin_errno(e);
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

static int64_t sys_eventfd(unsigned int initval, int flags) {
    int pfd[2];
    if (pipe(pfd) != 0) return map_darwin_errno(errno);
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

static bool try_eventfd_io(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count, bool is_write, int64_t *out_ret) {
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

static void eventfd_on_close(int fd) {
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
static int open_virtual_proc(R3_GuestImage *image, const char *guest_path) {
    char content[8192];
    size_t len = 0;

    if (strcmp(guest_path, "/proc/meminfo") == 0) {
#ifdef _WIN32
        MEMORYSTATUSEX ms;
        ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);
        uint64_t total_kb = (uint64_t)(ms.ullTotalPhys / 1024ULL);
        uint64_t free_kb  = (uint64_t)(ms.ullAvailPhys / 1024ULL);
        uint64_t avail_kb = free_kb;
        uint64_t cache_kb = 0;
        uint64_t swap_total_kb = (uint64_t)((ms.ullTotalPageFile > ms.ullTotalPhys ? ms.ullTotalPageFile - ms.ullTotalPhys : 0) / 1024ULL);
        uint64_t swap_free_kb  = (uint64_t)((ms.ullAvailPageFile > ms.ullAvailPhys ? ms.ullAvailPageFile - ms.ullAvailPhys : 0) / 1024ULL);
#else
        uint64_t mem_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL;
        size_t sz = sizeof(mem_bytes);
        sysctlbyname("hw.memsize", &mem_bytes, &sz, NULL, 0);
        uint64_t total_kb = mem_bytes / 1024ULL;
        uint64_t free_kb  = total_kb / 2ULL;
        uint64_t avail_kb = total_kb / 2ULL;
        uint64_t cache_kb = 0;

        vm_size_t page_sz = 4096;
        host_page_size(mach_host_self(), &page_sz);
        vm_statistics64_data_t vmstat;
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vmstat, &count) == KERN_SUCCESS) {
            uint64_t pkb = (uint64_t)page_sz / 1024ULL;
            free_kb  = ((uint64_t)vmstat.free_count + (uint64_t)vmstat.speculative_count) * pkb;
            cache_kb = ((uint64_t)vmstat.external_page_count + (uint64_t)vmstat.purgeable_count) * pkb;
            avail_kb = ((uint64_t)vmstat.free_count + (uint64_t)vmstat.inactive_count +
                        (uint64_t)vmstat.speculative_count + (uint64_t)vmstat.purgeable_count) * pkb;
            if (avail_kb > total_kb) avail_kb = total_kb;
        }
        uint64_t swap_total_kb = 0, swap_free_kb = 0;
        struct xsw_usage xsw;
        size_t xsz = sizeof(xsw);
        if (sysctlbyname("vm.swapusage", &xsw, &xsz, NULL, 0) == 0) {
            swap_total_kb = (uint64_t)xsw.xsu_total / 1024ULL;
            swap_free_kb  = (uint64_t)xsw.xsu_avail / 1024ULL;
        }
#endif
        len = (size_t)snprintf(content, sizeof(content),
                               "MemTotal:       %8llu kB\n"
                               "MemFree:        %8llu kB\n"
                               "MemAvailable:   %8llu kB\n"
                               "Buffers:               0 kB\n"
                               "Cached:         %8llu kB\n"
                               "Shmem:                 0 kB\n"
                               "SReclaimable:          0 kB\n"
                               "SwapTotal:      %8llu kB\n"
                               "SwapFree:       %8llu kB\n",
                               (unsigned long long)total_kb,
                               (unsigned long long)free_kb,
                               (unsigned long long)avail_kb,
                               (unsigned long long)cache_kb,
                               (unsigned long long)swap_total_kb,
                               (unsigned long long)swap_free_kb);
    } else if (strcmp(guest_path, "/proc/cpuinfo") == 0) {
        int ncpu = 4;
        char brand[128] = "Rosetta3 Virtual x86";
#ifdef _WIN32
        SYSTEM_INFO si;
        GetNativeSystemInfo(&si);
        ncpu = (int)si.dwNumberOfProcessors;
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                          0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            DWORD bsz = sizeof(brand);
            RegQueryValueExA(hKey, "ProcessorNameString", NULL, NULL, (LPBYTE)brand, &bsz);
            RegCloseKey(hKey);
        }
#else
        size_t sz = sizeof(ncpu);
        sysctlbyname("hw.ncpu", &ncpu, &sz, NULL, 0);
        size_t bsz = sizeof(brand);
        if (sysctlbyname("machdep.cpu.brand_string", brand, &bsz, NULL, 0) != 0 || brand[0] == '\0') {
            snprintf(brand, sizeof(brand), "Apple Silicon");
        }
#endif
        if (ncpu < 1) ncpu = 1;
        for (int i = 0; i < ncpu && len + 256 < sizeof(content); i++) {
            len += (size_t)snprintf(content + len, sizeof(content) - len,
                                    "processor\t: %d\n"
                                    "vendor_id\t: GenuineIntel\n"
                                    "cpu family\t: 6\n"
                                    "model\t\t: 158\n"
                                    "model name\t: %s (Rosetta3)\n"
                                    "cpu MHz\t\t: 3200.000\n"
                                    "flags\t\t: fpu tsc cx8 cmov mmx fxsr sse sse2\n\n",
                                    i, brand);
        }
    } else if (strcmp(guest_path, "/proc/self/maps") == 0) {
        if (image->lock_initialized) pthread_rwlock_rdlock(&image->mem_lock);
        for (size_t i = 0; i < image->segment_count && len + 128 < sizeof(content); i++) {
            const R3_Segment *s = &image->segments[i];
            len += (size_t)snprintf(content + len, sizeof(content) - len,
                                    "%08llx-%08llx %c%c%cp 00000000 00:00 0\n",
                                    (unsigned long long)s->vaddr,
                                    (unsigned long long)(s->vaddr + s->size),
                                    (s->flags & PF_R) ? 'r' : '-',
                                    (s->flags & PF_W) ? 'w' : '-',
                                    (s->flags & PF_X) ? 'x' : '-');
        }
        if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    } else if (strcmp(guest_path, "/proc/self/status") == 0) {
        len = (size_t)snprintf(content, sizeof(content),
                               "Name:\trosetta3-guest\n"
                               "State:\tR (running)\n"
                               "Pid:\t%d\n"
                               "PPid:\t%d\n"
                               "Uid:\t%d\t%d\t%d\t%d\n"
                               "Gid:\t%d\t%d\t%d\t%d\n"
                               "Threads:\t%d\n",
                               (int)getpid(), (int)getppid(),
                               (int)getuid(), (int)geteuid(), (int)getuid(), (int)geteuid(),
                               (int)getgid(), (int)getegid(), (int)getgid(), (int)getegid(),
                               atomic_load(&image->active_threads));
    } else if (strcmp(guest_path, "/proc/version") == 0) {
        len = (size_t)snprintf(content, sizeof(content),
                               "Linux version 6.6.0-rosetta3 (rosetta3@macos) #1 SMP PREEMPT_DYNAMIC\n");
    } else if (strcmp(guest_path, "/proc/uptime") == 0) {
        double up = 0.0;
#ifdef _WIN32
        up = (double)GetTickCount64() / 1000.0;
#else
        struct timeval bt = {0, 0}, now = {0, 0};
        size_t bsz = sizeof(bt);
        if (sysctlbyname("kern.boottime", &bt, &bsz, NULL, 0) == 0 && gettimeofday(&now, NULL) == 0) {
            up = (double)(now.tv_sec - bt.tv_sec) + (double)(now.tv_usec - bt.tv_usec) / 1e6;
            if (up < 0.0) up = 0.0;
        }
#endif
        len = (size_t)snprintf(content, sizeof(content), "%.2f %.2f\n", up, up);
    } else if (strcmp(guest_path, "/proc/sys/kernel/osrelease") == 0) {
        len = (size_t)snprintf(content, sizeof(content), "6.6.0-rosetta3\n");
    } else if (strcmp(guest_path, "/proc/mounts") == 0 || strcmp(guest_path, "/etc/mtab") == 0) {
#ifdef _WIN32
        DWORD drives = GetLogicalDrives();
        for (int i = 0; i < 26 && len + 128 < sizeof(content); i++) {
            if (drives & (1U << i)) {
                char drv[4] = { (char)('A' + i), ':', '\\', '\0' };
                len += (size_t)snprintf(content + len, sizeof(content) - len,
                                        "%s /%c ntfs rw 0 0\n", drv, (char)('a' + i));
            }
        }
#else
        struct statfs *mnts = NULL;
        int n = getmntinfo(&mnts, MNT_NOWAIT);
        for (int i = 0; i < n && len + 256 < sizeof(content); i++) {
            /* Expose primary APFS / local volumes cleanly */
            if (strcmp(mnts[i].f_mntonname, "/") != 0 &&
                strncmp(mnts[i].f_mntonname, "/Volumes/", 9) != 0) {
                continue;
            }
            const char *opts = (mnts[i].f_flags & MNT_RDONLY) ? "ro" : "rw";
            len += (size_t)snprintf(content + len, sizeof(content) - len,
                                    "%s %s %s %s 0 0\n",
                                    mnts[i].f_mntfromname, mnts[i].f_mntonname,
                                    mnts[i].f_fstypename, opts);
        }
#endif
    } else if (strcmp(guest_path, "/etc/os-release") == 0 || strcmp(guest_path, "/usr/lib/os-release") == 0) {
#ifdef _WIN32
        len = (size_t)snprintf(content, sizeof(content),
                               "NAME=\"Windows (Rosetta3)\"\n"
                               "PRETTY_NAME=\"Windows (Rosetta3)\"\n"
                               "ID=windows\n");
#else
        char osver[64] = "26";
        size_t osz = sizeof(osver);
        sysctlbyname("kern.osproductversion", osver, &osz, NULL, 0);
        len = (size_t)snprintf(content, sizeof(content),
                               "NAME=\"macOS (Rosetta3)\"\n"
                               "PRETTY_NAME=\"macOS %s (Rosetta3)\"\n"
                               "ID=macos\n"
                               "VERSION_ID=\"%s\"\n",
                               osver, osver);
#endif
    } else if (strcmp(guest_path, "/sys/devices/virtual/dmi/id/product_name") == 0) {
#ifdef _WIN32
        len = (size_t)snprintf(content, sizeof(content), "Windows PC\n");
#else
        char model[128] = "Apple Silicon Mac";
        size_t msz = sizeof(model);
        sysctlbyname("hw.model", model, &msz, NULL, 0);
        len = (size_t)snprintf(content, sizeof(content), "%s\n", model);
#endif
    } else if (strcmp(guest_path, "/sys/devices/virtual/dmi/id/sys_vendor") == 0) {
        len = (size_t)snprintf(content, sizeof(content),
#ifdef _WIN32
                               "PC\n"
#else
                               "Apple Inc.\n"
#endif
                               );
    } else if (strcmp(guest_path, "/sys/devices/virtual/dmi/id/product_family") == 0) {
        len = (size_t)snprintf(content, sizeof(content), "PC\n");
    } else if (strncmp(guest_path, "/sys/class/power_supply", 23) == 0) {
        int cap = -1;
        char status_str[32] = "Unknown";
#ifdef _WIN32
        SYSTEM_POWER_STATUS sps;
        if (GetSystemPowerStatus(&sps) && sps.BatteryLifePercent != 255) {
            cap = (int)sps.BatteryLifePercent;
            if (sps.BatteryFlag & 8) snprintf(status_str, sizeof(status_str), "Charging");
            else if (sps.ACLineStatus == 1 && cap >= 99) snprintf(status_str, sizeof(status_str), "Full");
            else snprintf(status_str, sizeof(status_str), "Discharging");
        }
#else
        CFTypeRef blob = IOPSCopyPowerSourcesInfo();
        if (blob) {
            CFArrayRef list = IOPSCopyPowerSourcesList(blob);
            if (list && CFArrayGetCount(list) > 0) {
                CFDictionaryRef ps = IOPSGetPowerSourceDescription(blob, CFArrayGetValueAtIndex(list, 0));
                if (ps) {
                    CFNumberRef cur = CFDictionaryGetValue(ps, CFSTR(kIOPSCurrentCapacityKey));
                    CFNumberRef max = CFDictionaryGetValue(ps, CFSTR(kIOPSMaxCapacityKey));
                    int cval = 0, mval = 100;
                    if (cur && CFNumberGetValue(cur, kCFNumberIntType, &cval) &&
                        max && CFNumberGetValue(max, kCFNumberIntType, &mval) && mval > 0) {
                        cap = (cval * 100) / mval;
                    }
                    CFBooleanRef chg = CFDictionaryGetValue(ps, CFSTR(kIOPSIsChargingKey));
                    CFBooleanRef charged = CFDictionaryGetValue(ps, CFSTR(kIOPSIsChargedKey));
                    if (charged && CFBooleanGetValue(charged)) snprintf(status_str, sizeof(status_str), "Full");
                    else if (chg && CFBooleanGetValue(chg)) snprintf(status_str, sizeof(status_str), "Charging");
                    else snprintf(status_str, sizeof(status_str), "Discharging");
                }
            }
            if (list) CFRelease(list);
            CFRelease(blob);
        }
#endif
        if (cap < 0) return -1;
        if (strcmp(guest_path, "/sys/class/power_supply") == 0 ||
            strcmp(guest_path, "/sys/class/power_supply/") == 0) {
            mkdir("/tmp/r3_ps", 0755);
            mkdir("/tmp/r3_ps/BAT0", 0755);
            return open("/tmp/r3_ps", O_RDONLY | O_DIRECTORY);
        }
        if (strcmp(guest_path, "/sys/class/power_supply/BAT0") == 0 ||
            strcmp(guest_path, "/sys/class/power_supply/BAT0/") == 0) {
            mkdir("/tmp/r3_ps", 0755);
            mkdir("/tmp/r3_ps/BAT0", 0755);
            return open("/tmp/r3_ps/BAT0", O_RDONLY | O_DIRECTORY);
        }
        if (strcmp(guest_path, "/sys/class/power_supply/BAT0/scope") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "System\n");
        } else if (strcmp(guest_path, "/sys/class/power_supply/BAT0/type") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "Battery\n");
        } else if (strcmp(guest_path, "/sys/class/power_supply/BAT0/present") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "1\n");
        } else if (strcmp(guest_path, "/sys/class/power_supply/BAT0/capacity") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "%d\n", cap);
        } else if (strcmp(guest_path, "/sys/class/power_supply/BAT0/status") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "%s\n", status_str);
        } else if (strcmp(guest_path, "/sys/class/power_supply/BAT0/model_name") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "Apple Internal Battery\n");
        } else if (strcmp(guest_path, "/sys/class/power_supply/BAT0/manufacturer") == 0) {
            len = (size_t)snprintf(content, sizeof(content), "Apple\n");
        } else {
            return -1;
        }
    } else {
        return -1;
    }

#ifdef _WIN32
    char tmpl[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpl);
    char fname[MAX_PATH];
    GetTempFileNameA(tmpl, "r3p", 0, fname);
    int fd = _open(fname, _O_CREAT | _O_RDWR | _O_BINARY | _O_TEMPORARY, 0600);
    if (fd < 0) return -1;
#else
    char tmpl[] = "/tmp/r3proc.XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    unlink(tmpl);
#endif
    (void)write(fd, content, len);
    lseek(fd, 0, SEEK_SET);
    return fd;
}

static void resolve_guest_path(const R3_GuestImage *image, const char *guest_path, char *out, size_t out_sz) {
    if (strcmp(guest_path, "/proc/self/exe") == 0 && image && image->exe_path[0] != '\0') {
        snprintf(out, out_sz, "%s", image->exe_path);
        return;
    }
    if (image && image->sysroot[0] != '\0' &&
        (strncmp(guest_path, "/lib/", 5) == 0 ||
         strncmp(guest_path, "/lib32/", 7) == 0 ||
         strncmp(guest_path, "/lib64/", 7) == 0 ||
         strncmp(guest_path, "/usr/lib/", 9) == 0 ||
         strncmp(guest_path, "/usr/lib32/", 11) == 0 ||
         strncmp(guest_path, "/usr/lib64/", 11) == 0 ||
         strncmp(guest_path, "/usr/share/", 11) == 0 ||
         strncmp(guest_path, "/etc/", 5) == 0)) {
        char candidate[1024];
        snprintf(candidate, sizeof(candidate), "%s%s", image->sysroot, guest_path);
        if (access(candidate, F_OK) == 0) {
            snprintf(out, out_sz, "%s", candidate);
            return;
        }
    }
    snprintf(out, out_sz, "%s", guest_path);
}

static int64_t sys_read(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count) {
    int64_t efd_ret = 0;
    if (try_eventfd_io(image, fd, buf_addr, count, false, &efd_ret)) {
        return efd_ret;
    }
    if (count == 0) return 0;
    uint8_t *host_buf = r3_mem_translate(image, buf_addr, (size_t)count, true);
    if (host_buf) {
        ssize_t ret = read(fd, host_buf, (size_t)count);
        return ret < 0 ? map_darwin_errno(errno) : (int64_t)ret;
    }
    /* Fallback staging buffer when read spans adjacent MAP_FIXED segments */
    uint8_t *stage = malloc((size_t)count);
    if (!stage) return -ENOMEM;
    ssize_t ret = read(fd, stage, (size_t)count);
    if (ret < 0) {
        int e = errno;
        free(stage);
        return map_darwin_errno(e);
    }
    if (ret > 0 && !r3_mem_write(image, buf_addr, stage, (size_t)ret)) {
        free(stage);
        return -EFAULT;
    }
    free(stage);
    return (int64_t)ret;
}

static int64_t sys_write(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count) {
    int64_t efd_ret = 0;
    if (try_eventfd_io(image, fd, buf_addr, count, true, &efd_ret)) {
        return efd_ret;
    }
    if (count == 0) return 0;
    uint8_t *host_buf = r3_mem_translate(image, buf_addr, (size_t)count, false);
    if (host_buf) {
        ssize_t ret = write(fd, host_buf, (size_t)count);
        return ret < 0 ? map_darwin_errno(errno) : (int64_t)ret;
    }
    uint8_t *stage = malloc((size_t)count);
    if (!stage) return -ENOMEM;
    if (!r3_mem_read(image, buf_addr, stage, (size_t)count)) {
        free(stage);
        return -EFAULT;
    }
    ssize_t ret = write(fd, stage, (size_t)count);
    int e = errno;
    free(stage);
    return ret < 0 ? map_darwin_errno(e) : (int64_t)ret;
}

static int64_t sys_writev_generic(R3_GuestImage *image, int fd, uint64_t iov_addr, uint64_t iovcnt, bool iov32) {
    if (iovcnt > 1024) return -LINUX_EINVAL;
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        uint64_t base = 0, len = 0;
        if (iov32) {
            uint32_t b32 = 0, l32 = 0;
            if (!r3_mem_read_u32(image, iov_addr + i * 8, &b32) ||
                !r3_mem_read_u32(image, iov_addr + i * 8 + 4, &l32)) {
                return total > 0 ? total : -EFAULT;
            }
            base = b32; len = l32;
        } else {
            if (!r3_mem_read_u64(image, iov_addr + i * 16, &base) ||
                !r3_mem_read_u64(image, iov_addr + i * 16 + 8, &len)) {
                return total > 0 ? total : -EFAULT;
            }
        }
        if (len == 0) continue;
        int64_t w = sys_write(image, fd, base, len);
        if (w < 0) return total > 0 ? total : w;
        total += w;
        if ((uint64_t)w < len) break;
    }
    return total;
}

static int64_t sys_readv_generic(R3_GuestImage *image, int fd, uint64_t iov_addr, uint64_t iovcnt, bool iov32) {
    if (iovcnt > 1024) return -LINUX_EINVAL;
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; i++) {
        uint64_t base = 0, len = 0;
        if (iov32) {
            uint32_t b32 = 0, l32 = 0;
            if (!r3_mem_read_u32(image, iov_addr + i * 8, &b32) ||
                !r3_mem_read_u32(image, iov_addr + i * 8 + 4, &l32)) {
                return total > 0 ? total : -EFAULT;
            }
            base = b32; len = l32;
        } else {
            if (!r3_mem_read_u64(image, iov_addr + i * 16, &base) ||
                !r3_mem_read_u64(image, iov_addr + i * 16 + 8, &len)) {
                return total > 0 ? total : -EFAULT;
            }
        }
        if (len == 0) continue;
        int64_t r = sys_read(image, fd, base, len);
        if (r < 0) return total > 0 ? total : r;
        total += r;
        if ((uint64_t)r < len) break;
    }
    return total;
}

static int64_t sys_openat(R3_GuestImage *image, int dirfd, uint64_t path_addr, int flags, int mode) {
    char raw_path[1024];
    char path[1024];
    if (!copy_guest_cstr(image, path_addr, raw_path, sizeof(raw_path))) {
        return -EFAULT;
    }
    if (dirfd >= 0 && raw_path[0] != '/') {
        char dirpath[1024] = {0};
        if (fcntl(dirfd, F_GETPATH, dirpath) == 0 && strstr(dirpath, "/r3_ps") != NULL) {
            char vpath[1280];
            if (strstr(dirpath, "/BAT0") != NULL) {
                snprintf(vpath, sizeof(vpath), "/sys/class/power_supply/BAT0/%s", raw_path);
            } else {
                snprintf(vpath, sizeof(vpath), "/sys/class/power_supply/%s", raw_path);
            }
            int vfd = open_virtual_proc(image, vpath);
            if (vfd >= 0) return vfd;
        }
    }
    if ((strncmp(raw_path, "/proc/", 6) == 0 && strcmp(raw_path, "/proc/self/exe") != 0) ||
        strncmp(raw_path, "/sys/class/power_supply", 23) == 0 ||
        strncmp(raw_path, "/sys/devices/virtual/dmi/id/", 28) == 0 ||
        strcmp(raw_path, "/etc/mtab") == 0 ||
        strcmp(raw_path, "/etc/os-release") == 0 ||
        strcmp(raw_path, "/usr/lib/os-release") == 0) {
        int vfd = open_virtual_proc(image, raw_path);
        if (vfd >= 0) return vfd;
    }
    resolve_guest_path(image, raw_path, path, sizeof(path));
    int darwin_flags = translate_open_flags(flags);
    int fd;
#ifdef _WIN32
    (void)dirfd;
    fd = open(path, darwin_flags, (mode_t)mode);
#else
    if (dirfd == -100 /* AT_FDCWD on Linux */ || path[0] == '/') {
        fd = open(path, darwin_flags, (mode_t)mode);
    } else {
        fd = openat(dirfd, path, darwin_flags, (mode_t)mode);
    }
#endif
    return fd < 0 ? map_darwin_errno(errno) : (int64_t)fd;
}

static int64_t sys_brk(R3_GuestImage *image, uint64_t new_brk) {
    if (image->is_32bit) new_brk &= 0xFFFFFFFFULL;
    if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
    uint64_t cur = image->brk_current;
    if (new_brk >= image->brk_start && new_brk > cur) {
        uint64_t next = (new_brk + 4095ULL) & ~4095ULL;
        uint64_t grow = next - cur;
        if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
        if (r3_mem_map_anon(image, cur, (size_t)grow, PF_R | PF_W) == 0) {
            if (image->lock_initialized) pthread_rwlock_wrlock(&image->mem_lock);
            if (next > image->brk_current) image->brk_current = next;
            cur = image->brk_current;
            if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
        }
        return (int64_t)cur;
    }
    if (image->lock_initialized) pthread_rwlock_unlock(&image->mem_lock);
    return (int64_t)cur;
}

static int64_t sys_mmap(R3_GuestImage *image,
                        uint64_t addr,
                        uint64_t length,
                        uint64_t prot,
                        uint64_t map_flags,
                        int64_t fd,
                        uint64_t offset) {
    if (length == 0) return -LINUX_EINVAL;
    if (image->is_32bit) addr &= 0xFFFFFFFFULL;

    bool is_fixed = (map_flags & 0x10 /* Linux MAP_FIXED */) != 0;
    bool is_anon  = (map_flags & 0x20 /* Linux MAP_ANONYMOUS */) != 0;
    uint64_t aligned_len = (length + 4095ULL) & ~4095ULL;
    uint32_t flags = (uint32_t)(prot & (PF_R | PF_W | PF_X));
    if (flags == 0) flags = PF_R | PF_W;

    uint64_t map_addr = 0;
    if (is_fixed && addr != 0) {
        map_addr = addr & ~4095ULL;
        if (r3_mem_map_anon(image, map_addr, (size_t)aligned_len, flags | PF_W) != 0) {
            return -ENOMEM;
        }
    } else {
        map_addr = r3_mem_alloc_anon(image, (size_t)aligned_len, flags | PF_W);
        if (map_addr == 0) return -ENOMEM;
    }

    if (!is_anon && fd >= 0) {
        uint8_t *dst = r3_mem_translate(image, map_addr, (size_t)length, true);
        if (dst) {
            (void)pread((int)fd, dst, (size_t)length, (off_t)offset);
        }
    }
    return (int64_t)map_addr;
}

static int64_t get_host_uptime_sec(void) {
#ifdef _WIN32
    return (int64_t)(GetTickCount64() / 1000ULL);
#else
    struct timeval bt = {0, 0}, now = {0, 0};
    size_t bsz = sizeof(bt);
    if (sysctlbyname("kern.boottime", &bt, &bsz, NULL, 0) == 0 && gettimeofday(&now, NULL) == 0) {
        int64_t up = (int64_t)(now.tv_sec - bt.tv_sec);
        return up >= 0 ? up : 0;
    }
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec;
#endif
}

static int64_t sys_clock_gettime_generic(R3_GuestImage *image, uint64_t clk_id, uint64_t ts_addr, bool time32) {
    struct timespec ts = {0, 0};
    if (clk_id == 7 /* LINUX_CLOCK_BOOTTIME */) {
#ifdef _WIN32
        uint64_t ms = GetTickCount64();
        ts.tv_sec = (time_t)(ms / 1000ULL);
        ts.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
#else
        struct timeval bt = {0, 0}, now = {0, 0};
        size_t bsz = sizeof(bt);
        if (sysctlbyname("kern.boottime", &bt, &bsz, NULL, 0) == 0 && gettimeofday(&now, NULL) == 0) {
            int64_t sec = (int64_t)(now.tv_sec - bt.tv_sec);
            int64_t usec = (int64_t)(now.tv_usec - bt.tv_usec);
            if (usec < 0) { sec--; usec += 1000000; }
            if (sec < 0) { sec = 0; usec = 0; }
            ts.tv_sec = (time_t)sec;
            ts.tv_nsec = (long)(usec * 1000);
        } else {
            clock_gettime(CLOCK_MONOTONIC, &ts);
        }
#endif
    } else {
        clockid_t darwin_clk = CLOCK_REALTIME;
        if (clk_id == 1 || clk_id == 4 || clk_id == 6) {
            darwin_clk = CLOCK_MONOTONIC;
        }
        if (clock_gettime(darwin_clk, &ts) != 0) {
            return map_darwin_errno(errno);
        }
    }
    if (time32) {
        int32_t s32 = (int32_t)ts.tv_sec;
        int32_t ns32 = (int32_t)ts.tv_nsec;
        if (!r3_mem_write(image, ts_addr, &s32, 4) ||
            !r3_mem_write(image, ts_addr + 4, &ns32, 4)) {
            return -EFAULT;
        }
    } else {
        if (!r3_mem_write_u64(image, ts_addr, (uint64_t)ts.tv_sec) ||
            !r3_mem_write_u64(image, ts_addr + 8, (uint64_t)ts.tv_nsec)) {
            return -EFAULT;
        }
    }
    return 0;
}

/* Linux x86_64 struct stat (144 bytes) */
struct linux_stat_x86_64 {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t __pad0;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime_sec;
    int64_t  st_atime_nsec;
    int64_t  st_mtime_sec;
    int64_t  st_mtime_nsec;
    int64_t  st_ctime_sec;
    int64_t  st_ctime_nsec;
    int64_t  r3_unused[3];
};

/* Linux i386 struct stat64 (96 bytes, 4-byte packed alignment for 64-bit fields) */
struct __attribute__((packed)) linux_stat64_i386 {
    uint64_t st_dev;
    uint32_t __pad0;
    uint32_t __st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint32_t __pad3;
    int64_t  st_size;
    uint32_t st_blksize;
    uint64_t st_blocks;
    uint32_t st_atime_sec;
    uint32_t st_atime_nsec;
    uint32_t st_mtime_sec;
    uint32_t st_mtime_nsec;
    uint32_t st_ctime_sec;
    uint32_t st_ctime_nsec;
    uint64_t st_ino;
};

struct linux_statx_timestamp {
    int64_t  tv_sec;
    uint32_t tv_nsec;
    int32_t  r3_reserved;
};

struct linux_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t r3_spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct linux_statx_timestamp stx_atime;
    struct linux_statx_timestamp stx_btime;
    struct linux_statx_timestamp stx_ctime;
    struct linux_statx_timestamp stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t r3_spare3[12];
};

static void fill_linux_stat64_x86_64(struct linux_stat_x86_64 *dst, const struct stat *src) {
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = (uint64_t)src->st_dev;
    dst->st_ino = (uint64_t)src->st_ino;
    dst->st_nlink = (uint64_t)src->st_nlink;
    dst->st_mode = (uint32_t)src->st_mode;
    dst->st_uid = (uint32_t)src->st_uid;
    dst->st_gid = (uint32_t)src->st_gid;
    dst->st_rdev = (uint64_t)src->st_rdev;
    dst->st_size = (int64_t)src->st_size;
#ifdef _WIN32
    dst->st_blksize = 4096;
    dst->st_blocks = ((int64_t)src->st_size + 511) / 512;
    dst->st_atime_sec = (int64_t)src->st_atime;
    dst->st_mtime_sec = (int64_t)src->st_mtime;
    dst->st_ctime_sec = (int64_t)src->st_ctime;
#else
    dst->st_blksize = (int64_t)src->st_blksize;
    dst->st_blocks = (int64_t)src->st_blocks;
    dst->st_atime_sec = (int64_t)src->st_atimespec.tv_sec;
    dst->st_atime_nsec = (int64_t)src->st_atimespec.tv_nsec;
    dst->st_mtime_sec = (int64_t)src->st_mtimespec.tv_sec;
    dst->st_mtime_nsec = (int64_t)src->st_mtimespec.tv_nsec;
    dst->st_ctime_sec = (int64_t)src->st_ctimespec.tv_sec;
    dst->st_ctime_nsec = (int64_t)src->st_ctimespec.tv_nsec;
#endif
}

static void fill_linux_stat64_i386(struct linux_stat64_i386 *dst, const struct stat *src) {
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = (uint64_t)src->st_dev;
    dst->__st_ino = (uint32_t)src->st_ino;
    dst->st_mode = (uint32_t)src->st_mode;
    dst->st_nlink = (uint32_t)src->st_nlink;
    dst->st_uid = (uint32_t)src->st_uid;
    dst->st_gid = (uint32_t)src->st_gid;
    dst->st_rdev = (uint64_t)src->st_rdev;
    dst->st_size = (int64_t)src->st_size;
#ifdef _WIN32
    dst->st_blksize = 4096;
    dst->st_blocks = (uint64_t)(((int64_t)src->st_size + 511) / 512);
    dst->st_atime_sec = (uint32_t)src->st_atime;
    dst->st_mtime_sec = (uint32_t)src->st_mtime;
    dst->st_ctime_sec = (uint32_t)src->st_ctime;
#else
    dst->st_blksize = (uint32_t)src->st_blksize;
    dst->st_blocks = (uint64_t)src->st_blocks;
    dst->st_atime_sec = (uint32_t)src->st_atimespec.tv_sec;
    dst->st_atime_nsec = (uint32_t)src->st_atimespec.tv_nsec;
    dst->st_mtime_sec = (uint32_t)src->st_mtimespec.tv_sec;
    dst->st_mtime_nsec = (uint32_t)src->st_mtimespec.tv_nsec;
    dst->st_ctime_sec = (uint32_t)src->st_ctimespec.tv_sec;
    dst->st_ctime_nsec = (uint32_t)src->st_ctimespec.tv_nsec;
#endif
    dst->st_ino = (uint64_t)src->st_ino;
}

static int64_t sys_statx(R3_GuestImage *image, int dirfd, uint64_t path_va, int flags, uint64_t buf_va) {
    char raw_path[1024] = {0};
    if (!copy_guest_cstr(image, path_va, raw_path, sizeof(raw_path))) return -EFAULT;

    struct stat st;
    int rc;
    if ((flags & 0x1000 /* AT_EMPTY_PATH */) && raw_path[0] == '\0') {
        rc = fstat(dirfd, &st);
    } else {
        char path[1024];
        resolve_guest_path(image, raw_path, path, sizeof(path));
#ifdef _WIN32
        rc = stat(path, &st);
#else
        int dflags = (flags & 0x100 /* AT_SYMLINK_NOFOLLOW */) ? AT_SYMLINK_NOFOLLOW : 0;
        if (dirfd == -100 || path[0] == '/') {
            rc = (dflags & AT_SYMLINK_NOFOLLOW) ? lstat(path, &st) : stat(path, &st);
        } else {
            rc = fstatat(dirfd, path, &st, dflags);
        }
#endif
    }
    if (rc != 0) return map_darwin_errno(errno);

    struct linux_statx sx;
    memset(&sx, 0, sizeof(sx));
    sx.stx_mask = 0x07ffU; /* STATX_BASIC_STATS */
    sx.stx_nlink = (uint32_t)st.st_nlink;
    sx.stx_uid = (uint32_t)st.st_uid;
    sx.stx_gid = (uint32_t)st.st_gid;
    sx.stx_mode = (uint16_t)st.st_mode;
    sx.stx_ino = (uint64_t)st.st_ino;
    sx.stx_size = (uint64_t)st.st_size;
#ifdef _WIN32
    sx.stx_blksize = 4096;
    sx.stx_blocks = (uint64_t)(((int64_t)st.st_size + 511) / 512);
    sx.stx_atime.tv_sec = st.st_atime;
    sx.stx_mtime.tv_sec = st.st_mtime;
    sx.stx_ctime.tv_sec = st.st_ctime;
#else
    sx.stx_blksize = (uint32_t)st.st_blksize;
    sx.stx_blocks = (uint64_t)st.st_blocks;
    sx.stx_atime.tv_sec = st.st_atimespec.tv_sec;
    sx.stx_atime.tv_nsec = (uint32_t)st.st_atimespec.tv_nsec;
    sx.stx_mtime.tv_sec = st.st_mtimespec.tv_sec;
    sx.stx_mtime.tv_nsec = (uint32_t)st.st_mtimespec.tv_nsec;
    sx.stx_ctime.tv_sec = st.st_ctimespec.tv_sec;
    sx.stx_ctime.tv_nsec = (uint32_t)st.st_ctimespec.tv_nsec;
#endif
    sx.stx_dev_major = (uint32_t)((st.st_dev >> 24) & 0xff);
    sx.stx_dev_minor = (uint32_t)(st.st_dev & 0xffffff);
    return r3_mem_write(image, buf_va, &sx, sizeof(sx)) ? 0 : -EFAULT;
}

static int64_t sys_getcwd(R3_GuestImage *image, uint64_t buf_addr, uint64_t size) {
    if (size == 0) return -LINUX_EINVAL;
    char host_cwd[4096];
    if (!getcwd(host_cwd, sizeof(host_cwd))) return map_darwin_errno(errno);
    size_t len = strlen(host_cwd) + 1;
    if (len > size) return -ERANGE;
    if (!r3_mem_write(image, buf_addr, host_cwd, len)) return -EFAULT;
    return (int64_t)len;
}

typedef struct {
    int fd;
    DIR *dir;
    bool eof;
} R3_DirState;

#define R3_MAX_DIRS 32
static pthread_mutex_t g_dir_lock = PTHREAD_MUTEX_INITIALIZER;
static R3_DirState g_dir_states[R3_MAX_DIRS];

static void r3_dir_close_fd(int fd) {
    pthread_mutex_lock(&g_dir_lock);
    for (int i = 0; i < R3_MAX_DIRS; i++) {
        if (g_dir_states[i].dir && g_dir_states[i].fd == fd) {
            closedir(g_dir_states[i].dir);
            g_dir_states[i].dir = NULL;
            g_dir_states[i].fd = -1;
            g_dir_states[i].eof = false;
        }
    }
    pthread_mutex_unlock(&g_dir_lock);
}

static R3_DirState *r3_dir_get_locked(int fd) {
    for (int i = 0; i < R3_MAX_DIRS; i++) {
        if (g_dir_states[i].dir && g_dir_states[i].fd == fd) {
            return &g_dir_states[i];
        }
    }
    int slot = -1;
    for (int i = 0; i < R3_MAX_DIRS; i++) {
        if (!g_dir_states[i].dir) { slot = i; break; }
    }
    if (slot < 0) return NULL;
#ifdef _WIN32
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    char dir_path[MAX_PATH + 8];
    DWORD plen = GetFinalPathNameByHandleA(h, dir_path, sizeof(dir_path) - 1, FILE_NAME_NORMALIZED);
    if (plen == 0 || plen >= sizeof(dir_path)) return NULL;
    const char *use_p = dir_path;
    if (strncmp(use_p, "\\\\?\\", 4) == 0) use_p += 4;
    DIR *dir = opendir(use_p);
    if (!dir) return NULL;
#else
    int dup_fd = dup(fd);
    if (dup_fd < 0) return NULL;
    DIR *dir = fdopendir(dup_fd);
    if (!dir) {
        close(dup_fd);
        return NULL;
    }
#endif
    g_dir_states[slot].fd = fd;
    g_dir_states[slot].dir = dir;
    g_dir_states[slot].eof = false;
    return &g_dir_states[slot];
}

static int64_t sys_getdents64(R3_GuestImage *image, int fd, uint64_t dirp_addr, uint64_t count) {
    pthread_mutex_lock(&g_dir_lock);
    R3_DirState *ds = r3_dir_get_locked(fd);
    if (!ds) {
        int e = errno;
        pthread_mutex_unlock(&g_dir_lock);
        return map_darwin_errno(e);
    }
    if (ds->eof) {
        pthread_mutex_unlock(&g_dir_lock);
        return 0;
    }

    uint64_t written = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(ds->dir)) != NULL) {
        size_t name_len = strlen(ent->d_name) + 1;
        size_t reclen = (19 + name_len + 7) & ~7ULL;
        if (written + reclen > count) {
            if (written == 0) {
                pthread_mutex_unlock(&g_dir_lock);
                return -LINUX_EINVAL;
            }
            break;
        }
        uint8_t rec[512];
        if (reclen > sizeof(rec)) continue;
        memset(rec, 0, reclen);
        uint64_t ino = (uint64_t)ent->d_ino;
        int64_t off = (int64_t)(written + reclen);
        uint16_t rl = (uint16_t)reclen;
#ifdef _WIN32
        uint8_t dtype = 0; /* DT_UNKNOWN */
#else
        uint8_t dtype = (uint8_t)ent->d_type;
#endif
        memcpy(rec + 0, &ino, 8);
        memcpy(rec + 8, &off, 8);
        memcpy(rec + 16, &rl, 2);
        rec[18] = dtype;
        memcpy(rec + 19, ent->d_name, name_len);
        if (!r3_mem_write(image, dirp_addr + written, rec, reclen)) {
            pthread_mutex_unlock(&g_dir_lock);
            return -EFAULT;
        }
        written += reclen;
    }

    if (ent == NULL) {
        ds->eof = true;
    }
    pthread_mutex_unlock(&g_dir_lock);
    return (int64_t)written;
}

static int64_t sys_uname(R3_GuestImage *image, uint64_t buf_addr, const char *machine) {
    struct linux_utsname uts;
    memset(&uts, 0, sizeof(uts));
    snprintf(uts.sysname, sizeof(uts.sysname), "Linux");
    snprintf(uts.nodename, sizeof(uts.nodename), "rosetta3-macos");
    snprintf(uts.release, sizeof(uts.release), "6.6.0-rosetta3");
    snprintf(uts.version, sizeof(uts.version), "#1 SMP Rosetta3 ELF Translator on macOS");
    snprintf(uts.machine, sizeof(uts.machine), "%s", machine);
    if (!r3_mem_write(image, buf_addr, &uts, sizeof(uts))) {
        return -EFAULT;
    }
    return 0;
}

static int64_t sys_sysinfo(R3_GuestImage *image, uint64_t info_va, bool is32) {
    uint64_t mem_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL;
#ifdef _WIN32
    MEMORYSTATUSEX mst;
    mst.dwLength = sizeof(mst);
    if (GlobalMemoryStatusEx(&mst)) {
        mem_bytes = (uint64_t)mst.ullTotalPhys;
    }
#else
    size_t sz = sizeof(mem_bytes);
    sysctlbyname("hw.memsize", &mem_bytes, &sz, NULL, 0);
#endif
    if (is32) {
        struct __attribute__((packed)) {
            int32_t  uptime;
            uint32_t loads[3];
            uint32_t totalram;
            uint32_t freeram;
            uint32_t sharedram;
            uint32_t bufferram;
            uint32_t totalswap;
            uint32_t freeswap;
            uint16_t procs;
            uint16_t pad;
            uint32_t totalhigh;
            uint32_t freehigh;
            uint32_t mem_unit;
            char     _f[8];
        } si32;
        memset(&si32, 0, sizeof(si32));
        si32.uptime = (int32_t)get_host_uptime_sec();
        si32.mem_unit = 4096;
        si32.totalram = (uint32_t)(mem_bytes / 4096ULL);
        si32.freeram  = si32.totalram / 2;
        si32.bufferram = si32.totalram / 8;
        si32.procs = 32;
        return r3_mem_write(image, info_va, &si32, sizeof(si32)) ? 0 : -EFAULT;
    } else {
        struct {
            int64_t  uptime;
            uint64_t loads[3];
            uint64_t totalram;
            uint64_t freeram;
            uint64_t sharedram;
            uint64_t bufferram;
            uint64_t totalswap;
            uint64_t freeswap;
            uint16_t procs;
            uint16_t pad;
            uint32_t pad2;
            uint64_t totalhigh;
            uint64_t freehigh;
            uint32_t mem_unit;
            char     _f[4];
        } si64;
        memset(&si64, 0, sizeof(si64));
        si64.uptime = get_host_uptime_sec();
        si64.totalram = mem_bytes;
        si64.freeram  = mem_bytes / 2;
        si64.bufferram = mem_bytes / 8;
        si64.procs = 32;
        si64.mem_unit = 1;
        return r3_mem_write(image, info_va, &si64, sizeof(si64)) ? 0 : -EFAULT;
    }
}

static int64_t sys_prlimit64(R3_GuestImage *image, int resource, uint64_t new_va, uint64_t old_va) {
    (void)new_va;
    if (old_va != 0) {
        uint64_t cur = 0xFFFFFFFFFFFFFFFFULL, max = 0xFFFFFFFFFFFFFFFFULL;
        if (resource == 3 /* RLIMIT_STACK */) {
            cur = 8ULL * 1024ULL * 1024ULL;
            max = 64ULL * 1024ULL * 1024ULL;
        } else if (resource == 7 /* RLIMIT_NOFILE */) {
#ifdef _WIN32
            cur = 4096; max = 4096;
#else
            struct rlimit rl;
            if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
                cur = rl.rlim_cur;
                max = rl.rlim_max;
            } else {
                cur = 4096; max = 4096;
            }
#endif
        }
        if (!r3_mem_write_u64(image, old_va, cur) ||
            !r3_mem_write_u64(image, old_va + 8, max)) {
            return -EFAULT;
        }
    }
    return 0;
}

/* 32-bit i386 set_thread_area helper (also used by i386 clone CLONE_SETTLS) */
static int apply_i386_user_desc(R3_GuestImage *image,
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

static void vfork_record_fd_op(R3_X86_64_CPU *cpu, R3_VforkFdOpKind kind, int fd1, int fd2) {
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

static int read_guest_str_array(R3_GuestImage *image, uint64_t arr_va, bool is32,
                                char *out[], size_t max_items) {
    if (arr_va == 0) { out[0] = NULL; return 0; }
    size_t count = 0;
    while (count + 1 < max_items) {
        uint64_t ptr = 0;
        if (is32) {
            uint32_t p32 = 0;
            if (!r3_mem_read_u32(image, arr_va + count * 4ULL, &p32)) break;
            ptr = p32;
        } else {
            if (!r3_mem_read_u64(image, arr_va + count * 8ULL, &ptr)) break;
        }
        if (ptr == 0) break;
        char buf[4096];
        if (!copy_guest_cstr(image, ptr, buf, sizeof(buf))) break;
        out[count++] = strdup(buf);
    }
    out[count] = NULL;
    return (int)count;
}

static int64_t sys_execve(R3_GuestImage *image,
                          R3_SyscallContext *ctx,
                          uint64_t path_va,
                          uint64_t argv_va,
                          uint64_t envp_va,
                          bool is32) {
    char raw_path[1024], resolved[1024];
    if (!copy_guest_cstr(image, path_va, raw_path, sizeof(raw_path))) return -EFAULT;
    resolve_guest_path(image, raw_path, resolved, sizeof(resolved));
    if (access(resolved, X_OK) != 0 && access(raw_path, X_OK) == 0) {
        snprintf(resolved, sizeof(resolved), "%s", raw_path);
    }
    if (access(resolved, F_OK) != 0) {
        return map_darwin_errno(errno);
    }

    char *guest_argv[128] = {0};
    char *guest_envp[128] = {0};
    int argc = read_guest_str_array(image, argv_va, is32, guest_argv, 128);
    int envc = read_guest_str_array(image, envp_va, is32, guest_envp, 128);

    char *spawn_argv[130] = {0};
    char rosetta_bin[1024] = {0};
    const char *spawn_path = resolved;
    bool is_elf = is_elf_magic_file(resolved);

    if (is_elf) {
        find_rosetta3_bin(rosetta_bin, sizeof(rosetta_bin));
        spawn_path = rosetta_bin;
        spawn_argv[0] = rosetta_bin;
        spawn_argv[1] = resolved;
        for (int i = 1; i < argc && i + 1 < 129; i++) {
            spawn_argv[i + 1] = guest_argv[i];
        }
    } else {
        spawn_argv[0] = argc > 0 ? guest_argv[0] : resolved;
        for (int i = 1; i < argc && i < 129; i++) {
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
    if (proc_h == -1) return map_darwin_errno(errno);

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
    char **use_env = (envp_va != 0) ? guest_envp : environ;
    int sp_err = (strchr(spawn_path, '/') != NULL)
        ? posix_spawn(&child_pid, spawn_path, &fa, NULL, spawn_argv, use_env)
        : posix_spawnp(&child_pid, spawn_path, &fa, NULL, spawn_argv, use_env);

    posix_spawn_file_actions_destroy(&fa);
    for (int i = 0; i < argc; i++) free(guest_argv[i]);
    for (int i = 0; i < envc; i++) free(guest_envp[i]);

    if (sp_err != 0) {
        return map_darwin_errno(sp_err);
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

static int64_t sys_clone_common(R3_GuestImage *image,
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
    if (pid < 0) return map_darwin_errno(errno);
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

static int64_t sys_pipe2(R3_GuestImage *image, uint64_t fds_va, int flags) {
    int pfd[2];
    if (pipe(pfd) != 0) return map_darwin_errno(errno);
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

static int64_t sys_nanosleep_generic(R3_GuestImage *image, uint64_t req_va, uint64_t rem_va, bool time32) {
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
    return rc < 0 ? map_darwin_errno(errno) : 0;
}

const char *r3_syscall_name_x86_64(uint64_t nr) {
    switch (nr) {
        case 0:   return "read";
        case 1:   return "write";
        case 2:   return "open";
        case 3:   return "close";
        case 4:   return "stat";
        case 5:   return "fstat";
        case 6:   return "lstat";
        case 7:   return "poll";
        case 8:   return "lseek";
        case 9:   return "mmap";
        case 10:  return "mprotect";
        case 11:  return "munmap";
        case 12:  return "brk";
        case 13:  return "rt_sigaction";
        case 14:  return "rt_sigprocmask";
        case 16:  return "ioctl";
        case 17:  return "pread64";
        case 19:  return "readv";
        case 20:  return "writev";
        case 21:  return "access";
        case 22:  return "pipe";
        case 24:  return "sched_yield";
        case 32:  return "dup";
        case 33:  return "dup2";
        case 35:  return "nanosleep";
        case 39:  return "getpid";
        case 41:  return "socket";
        case 42:  return "connect";
        case 44:  return "sendto";
        case 45:  return "recvfrom";
        case 46:  return "sendmsg";
        case 47:  return "recvmsg";
        case 48:  return "shutdown";
        case 49:  return "bind";
        case 51:  return "getsockname";
        case 52:  return "getpeername";
        case 54:  return "setsockopt";
        case 55:  return "getsockopt";
        case 56:  return "clone";
        case 57:  return "fork";
        case 58:  return "vfork";
        case 60:  return "exit";
        case 61:  return "wait4";
        case 63:  return "uname";
        case 72:  return "fcntl";
        case 79:  return "getcwd";
        case 80:  return "chdir";
        case 89:  return "readlink";
        case 95:  return "umask";
        case 96:  return "gettimeofday";
        case 97:  return "getrlimit";
        case 99:  return "sysinfo";
        case 102: return "getuid";
        case 104: return "getgid";
        case 105: return "setuid";
        case 106: return "setgid";
        case 107: return "geteuid";
        case 108: return "getegid";
        case 110: return "getppid";
        case 115: return "getgroups";
        case 158: return "arch_prctl";
        case 186: return "gettid";
        case 201: return "time";
        case 202: return "futex";
        case 204: return "sched_getaffinity";
        case 213: return "epoll_create";
        case 217: return "getdents64";
        case 218: return "set_tid_address";
        case 228: return "clock_gettime";
        case 229: return "clock_getres";
        case 230: return "clock_nanosleep";
        case 231: return "exit_group";
        case 232: return "epoll_wait";
        case 233: return "epoll_ctl";
        case 257: return "openat";
        case 262: return "newfstatat";
        case 267: return "readlinkat";
        case 269: return "faccessat";
        case 273: return "set_robust_list";
        case 281: return "epoll_pwait";
        case 284: return "eventfd";
        case 290: return "eventfd2";
        case 291: return "epoll_create1";
        case 292: return "dup3";
        case 293: return "pipe2";
        case 302: return "prlimit64";
        case 318: return "getrandom";
        case 332: return "statx";
        case 334: return "rseq";
        case 439: return "faccessat2";
        case R3_SYS_GUI: return "rosetta_gui_cocoa";
        default:  return "unknown";
    }
}

const char *r3_syscall_name_aarch64(uint64_t nr) {
    switch (nr) {
        case 56:  return "openat";
        case 57:  return "close";
        case 62:  return "lseek";
        case 63:  return "read";
        case 64:  return "write";
        case 66:  return "writev";
        case 93:  return "exit";
        case 94:  return "exit_group";
        case 96:  return "set_tid_address";
        case 99:  return "set_robust_list";
        case 113: return "clock_gettime";
        case 160: return "uname";
        case 172: return "getpid";
        case 174: return "getuid";
        case 175: return "geteuid";
        case 176: return "getgid";
        case 177: return "getegid";
        case 214: return "brk";
        case 215: return "munmap";
        case 222: return "mmap";
        case 226: return "mprotect";
        case R3_SYS_GUI: return "rosetta_gui_cocoa";
        default:  return "unknown";
    }
}

int64_t r3_syscall_x86_64(R3_GuestImage *image, R3_SyscallContext *ctx) {
    int64_t ret = -LINUX_ENOSYS;
    switch (ctx->number) {
        case 0: /* read */
            ret = sys_read(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 1: /* write */
            ret = sys_write(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 2: /* open */
            ret = sys_openat(image, -100, ctx->args[0], (int)ctx->args[1], (int)ctx->args[2]);
            break;
        case 3: /* close */
            if (ctx->cpu && ctx->cpu->is_vfork && ctx->cpu->vfork_state) {
                vfork_record_fd_op(ctx->cpu, R3_VFORK_FD_CLOSE, (int)ctx->args[0], 0);
                ret = 0;
                break;
            }
            r3_dir_close_fd((int)ctx->args[0]);
            eventfd_on_close((int)ctx->args[0]);
            ret = close((int)ctx->args[0]) < 0 ? map_darwin_errno(errno) : 0;
            break;
        case 4: /* stat */
        case 6: /* lstat */ {
            char raw_path[1024], path[1024];
            if (!copy_guest_cstr(image, ctx->args[0], raw_path, sizeof(raw_path))) {
                ret = -EFAULT;
                break;
            }
            resolve_guest_path(image, raw_path, path, sizeof(path));
            struct stat st;
            int rc = (ctx->number == 4) ? stat(path, &st) : lstat(path, &st);
            if (rc != 0) { ret = map_darwin_errno(errno); break; }
            struct linux_stat_x86_64 lst;
            fill_linux_stat64_x86_64(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 5: /* fstat */ {
            struct stat st;
            if (fstat((int)ctx->args[0], &st) != 0) { ret = map_darwin_errno(errno); break; }
            struct linux_stat_x86_64 lst;
            fill_linux_stat64_x86_64(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 8: /* lseek */ {
            off_t off = lseek((int)ctx->args[0], (off_t)ctx->args[1], (int)ctx->args[2]);
            ret = off < 0 ? map_darwin_errno(errno) : (int64_t)off;
            break;
        }
        case 9: /* mmap */
            ret = sys_mmap(image, ctx->args[0], ctx->args[1], ctx->args[2],
                           ctx->args[3], (int64_t)ctx->args[4], ctx->args[5]);
            break;
        case 10: /* mprotect */
        case 11: /* munmap */
        case 13: /* rt_sigaction */
        case 14: /* rt_sigprocmask */
        case 105: /* setuid */
        case 106: /* setgid */
        case 131: /* sigaltstack */
        case 157: /* prctl */
        case 273: /* set_robust_list */
            ret = 0;
            break;
        case 334: /* rseq: returning -ENOSYS cleanly lets glibc 2.35+ fall back gracefully */
            ret = -LINUX_ENOSYS;
            break;
        case 16: /* ioctl */
            ret = -ENOTTY;
            break;
        case 12: /* brk */
            ret = sys_brk(image, ctx->args[0]);
            break;
        case 17: /* pread64 */ {
            if (ctx->args[2] == 0) { ret = 0; break; }
            uint8_t *stage = malloc((size_t)ctx->args[2]);
            if (!stage) { ret = -ENOMEM; break; }
            ssize_t n = pread((int)ctx->args[0], stage, (size_t)ctx->args[2], (off_t)ctx->args[3]);
            if (n < 0) {
                int e = errno;
                free(stage);
                ret = map_darwin_errno(e);
                break;
            }
            if (n > 0 && !r3_mem_write(image, ctx->args[1], stage, (size_t)n)) {
                free(stage);
                ret = -EFAULT;
                break;
            }
            free(stage);
            ret = (int64_t)n;
            break;
        }
        case 18: /* pwrite64 */ {
            if (ctx->args[2] == 0) { ret = 0; break; }
            uint8_t *stage = malloc((size_t)ctx->args[2]);
            if (!stage) { ret = -ENOMEM; break; }
            if (!r3_mem_read(image, ctx->args[1], stage, (size_t)ctx->args[2])) {
                free(stage);
                ret = -EFAULT;
                break;
            }
            ssize_t n = pwrite((int)ctx->args[0], stage, (size_t)ctx->args[2], (off_t)ctx->args[3]);
            int e = errno;
            free(stage);
            ret = n < 0 ? map_darwin_errno(e) : (int64_t)n;
            break;
        }
        case 19: /* readv */
            ret = sys_readv_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], false);
            break;
        case 20: /* writev */
            ret = sys_writev_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], false);
            break;
        case 21: /* access */ {
            char raw_path[1024], path[1024];
            if (!copy_guest_cstr(image, ctx->args[0], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw_path, path, sizeof(path));
            ret = access(path, (int)ctx->args[1]) < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 22: /* pipe */
            ret = sys_pipe2(image, ctx->args[0], 0);
            break;
        case 24: /* sched_yield */
            sched_yield();
            ret = 0;
            break;
        case 32: /* dup */ {
            int nfd = dup((int)ctx->args[0]);
            ret = nfd < 0 ? map_darwin_errno(errno) : (int64_t)nfd;
            break;
        }
        case 33: /* dup2 */ {
            if (ctx->cpu && ctx->cpu->is_vfork && ctx->cpu->vfork_state) {
                vfork_record_fd_op(ctx->cpu, R3_VFORK_FD_DUP2, (int)ctx->args[0], (int)ctx->args[1]);
                ret = (int64_t)ctx->args[1];
                break;
            }
            int nfd = dup2((int)ctx->args[0], (int)ctx->args[1]);
            ret = nfd < 0 ? map_darwin_errno(errno) : (int64_t)nfd;
            break;
        }
        case 292: /* dup3 */ {
            int oldfd = (int)ctx->args[0], newfd = (int)ctx->args[1];
            if (oldfd == newfd) { ret = -LINUX_EINVAL; break; }
            if (ctx->cpu && ctx->cpu->is_vfork && ctx->cpu->vfork_state) {
                vfork_record_fd_op(ctx->cpu, R3_VFORK_FD_DUP2, oldfd, newfd);
                ret = (int64_t)newfd;
                break;
            }
            int nfd = dup2(oldfd, newfd);
            if (nfd >= 0 && (ctx->args[2] & LINUX_O_CLOEXEC)) {
                fcntl(nfd, F_SETFD, FD_CLOEXEC);
            }
            ret = nfd < 0 ? map_darwin_errno(errno) : (int64_t)nfd;
            break;
        }
        case 293: /* pipe2 */
            ret = sys_pipe2(image, ctx->args[0], (int)ctx->args[1]);
            break;
        case 35: /* nanosleep */
            ret = sys_nanosleep_generic(image, ctx->args[0], ctx->args[1], false);
            break;
        case 230: /* clock_nanosleep */
            ret = sys_nanosleep_generic(image, ctx->args[2], ctx->args[3], false);
            break;
        case 56: /* clone (x86_64: flags, child_stack, ptid, ctid, newtls) */
            ret = sys_clone_common(image, ctx, ctx->args[0], ctx->args[1],
                                   ctx->args[2], ctx->args[3], ctx->args[4], false);
            break;
        case 57: /* fork */
        case 58: /* vfork */
            ret = sys_clone_common(image, ctx, SIGCHLD, 0, 0, 0, 0, false);
            break;
        case 59: /* execve */
            ret = sys_execve(image, ctx, ctx->args[0], ctx->args[1], ctx->args[2], false);
            break;
        case 61: /* wait4 */ {
            int status = 0;
            pid_t p = waitpid((pid_t)(int)ctx->args[0], &status, (int)ctx->args[2]);
            if (p < 0) { ret = map_darwin_errno(errno); break; }
            if (ctx->args[1] != 0) {
                r3_mem_write_u32(image, ctx->args[1], (uint32_t)status);
            }
            ret = (int64_t)p;
            break;
        }
        case 72: /* fcntl */ {
            int fd = (int)ctx->args[0];
            int cmd = (int)ctx->args[1];
            if (cmd == 0 /* F_DUPFD */) {
#ifdef _WIN32
                int nfd = _dup(fd);
#else
                int nfd = fcntl(fd, F_DUPFD, (int)ctx->args[2]);
#endif
                ret = nfd < 0 ? map_darwin_errno(errno) : (int64_t)nfd;
            } else if (cmd == 1030 /* F_DUPFD_CLOEXEC */) {
#ifdef _WIN32
                int nfd = _dup(fd);
#else
                int nfd = fcntl(fd, F_DUPFD_CLOEXEC, (int)ctx->args[2]);
#endif
                ret = nfd < 0 ? map_darwin_errno(errno) : (int64_t)nfd;
            } else if (cmd == 3 /* F_GETFL */) {
#ifdef _WIN32
                ret = 0;
#else
                int fl = fcntl(fd, F_GETFL);
                if (fl < 0) { ret = map_darwin_errno(errno); break; }
                int lfl = 0;
                if ((fl & O_ACCMODE) == O_WRONLY) lfl |= LINUX_O_WRONLY;
                else if ((fl & O_ACCMODE) == O_RDWR) lfl |= LINUX_O_RDWR;
                if (fl & O_APPEND)   lfl |= LINUX_O_APPEND;
                if (fl & O_NONBLOCK) lfl |= LINUX_O_NONBLOCK;
                ret = (int64_t)lfl;
#endif
            } else if (cmd == 1 /* F_GETFD */) {
#ifdef _WIN32
                ret = 0;
#else
                int fl = fcntl(fd, F_GETFD);
                ret = fl < 0 ? map_darwin_errno(errno) : (int64_t)fl;
#endif
            } else if (cmd == 2 /* F_SETFD */) {
#ifdef _WIN32
                ret = 0;
#else
                ret = fcntl(fd, F_SETFD, (int)ctx->args[2]) < 0 ? map_darwin_errno(errno) : 0;
#endif
            } else if (cmd == 4 /* F_SETFL */) {
#ifdef _WIN32
                ret = 0;
#else
                int lflags = (int)ctx->args[2];
                int dflags = 0;
                if (lflags & LINUX_O_NONBLOCK) dflags |= O_NONBLOCK;
                if (lflags & LINUX_O_APPEND)   dflags |= O_APPEND;
                ret = fcntl(fd, F_SETFL, dflags) < 0 ? map_darwin_errno(errno) : 0;
#endif
            } else if (cmd == 5 /* F_GETLK */) {
                uint16_t funlck = 2; /* Linux F_UNLCK */
                if (ctx->args[2] != 0) r3_mem_write(image, ctx->args[2], &funlck, 2);
                ret = 0;
            } else {
                ret = 0;
            }
            break;
        }
        case 28: /* madvise */
            ret = 0;
            break;
        case 74: /* fsync */
        case 75: /* fdatasync */ {
#ifdef _WIN32
            ret = _commit((int)ctx->args[0]) < 0 ? map_darwin_errno(errno) : 0;
#else
            ret = fsync((int)ctx->args[0]) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 76: /* truncate */ {
            char raw[1024], path[1024];
            if (!copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw, path, sizeof(path));
#ifdef _WIN32
            int fd = _open(path, _O_RDWR | _O_BINARY);
            if (fd < 0) { ret = map_darwin_errno(errno); break; }
            int rc = _chsize_s(fd, (__int64)ctx->args[1]);
            _close(fd);
            ret = rc != 0 ? -LINUX_EINVAL : 0;
#else
            ret = truncate(path, (off_t)ctx->args[1]) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 77: /* ftruncate */ {
#ifdef _WIN32
            ret = _chsize_s((int)ctx->args[0], (__int64)ctx->args[1]) != 0 ? -LINUX_EINVAL : 0;
#else
            ret = ftruncate((int)ctx->args[0], (off_t)ctx->args[1]) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 82: /* rename */
        case 264: /* renameat */ {
            uint64_t old_va = (ctx->number == 82) ? ctx->args[0] : ctx->args[1];
            uint64_t new_va = (ctx->number == 82) ? ctx->args[1] : ctx->args[3];
            char rold[1024], rnew[1024], pold[1024], pnew[1024];
            if (!copy_guest_cstr(image, old_va, rold, sizeof(rold)) ||
                !copy_guest_cstr(image, new_va, rnew, sizeof(rnew))) { ret = -EFAULT; break; }
            resolve_guest_path(image, rold, pold, sizeof(pold));
            resolve_guest_path(image, rnew, pnew, sizeof(pnew));
            ret = rename(pold, pnew) < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 83: /* mkdir */
        case 258: /* mkdirat */ {
            uint64_t pva = (ctx->number == 83) ? ctx->args[0] : ctx->args[1];
            mode_t mode = (mode_t)((ctx->number == 83) ? ctx->args[1] : ctx->args[2]);
            (void)mode;
            char raw[1024], path[1024];
            if (!copy_guest_cstr(image, pva, raw, sizeof(raw))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw, path, sizeof(path));
            ret = mkdir(path, mode) < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 84: /* rmdir */ {
            char raw[1024], path[1024];
            if (!copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw, path, sizeof(path));
            ret = rmdir(path) < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 87: /* unlink */
        case 263: /* unlinkat */ {
            uint64_t pva = (ctx->number == 87) ? ctx->args[0] : ctx->args[1];
            int flags = (ctx->number == 263) ? (int)ctx->args[2] : 0;
            char raw[1024], path[1024];
            if (!copy_guest_cstr(image, pva, raw, sizeof(raw))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw, path, sizeof(path));
            int rc = (flags & 0x200 /* AT_REMOVEDIR */) ? rmdir(path) : unlink(path);
            ret = rc < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 88: /* symlink */
        case 266: /* symlinkat */ {
#ifdef _WIN32
            ret = -LINUX_ENOSYS;
#else
            uint64_t tva = ctx->args[0];
            uint64_t lva = (ctx->number == 88) ? ctx->args[1] : ctx->args[2];
            char tgt[1024], rlnk[1024], plnk[1024];
            if (!copy_guest_cstr(image, tva, tgt, sizeof(tgt)) ||
                !copy_guest_cstr(image, lva, rlnk, sizeof(rlnk))) { ret = -EFAULT; break; }
            resolve_guest_path(image, rlnk, plnk, sizeof(plnk));
            ret = symlink(tgt, plnk) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 90: /* chmod */
        case 268: /* fchmodat */ {
            uint64_t pva = (ctx->number == 90) ? ctx->args[0] : ctx->args[1];
            mode_t mode = (mode_t)((ctx->number == 90) ? ctx->args[1] : ctx->args[2]);
            char raw[1024], path[1024];
            if (!copy_guest_cstr(image, pva, raw, sizeof(raw))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw, path, sizeof(path));
            ret = chmod(path, mode) < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 91: /* fchmod */
#ifdef _WIN32
            ret = 0;
#else
            ret = fchmod((int)ctx->args[0], (mode_t)ctx->args[1]) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        case 92: /* chown */
        case 93: /* fchown */
        case 94: /* lchown */
        case 260: /* fchownat */
            ret = 0;
            break;
        case 62: /* kill */
        case 200: /* tkill */
        case 234: /* tgkill */ {
            int sig = (ctx->number == 234) ? (int)ctx->args[2] : (int)ctx->args[1];
            if (sig == 0) { ret = 0; break; }
#ifdef _WIN32
            ret = 0;
#else
            pid_t pid = (ctx->number == 234) ? (pid_t)ctx->args[0] : (pid_t)ctx->args[0];
            if (pid <= 0) pid = getpid();
            ret = kill(pid, sig) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 79: /* getcwd */
            ret = sys_getcwd(image, ctx->args[0], ctx->args[1]);
            break;
        case 80: /* chdir */ {
            char path[1024];
            if (!copy_guest_cstr(image, ctx->args[0], path, sizeof(path))) { ret = -EFAULT; break; }
            ret = chdir(path) < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 81: /* fchdir */ {
#ifdef _WIN32
            HANDLE h = (HANDLE)_get_osfhandle((int)ctx->args[0]);
            if (h == INVALID_HANDLE_VALUE) { ret = -EBADF; break; }
            char dpath[MAX_PATH + 8];
            DWORD plen = GetFinalPathNameByHandleA(h, dpath, sizeof(dpath) - 1, FILE_NAME_NORMALIZED);
            if (plen == 0 || plen >= sizeof(dpath)) { ret = -EBADF; break; }
            const char *use_p = (strncmp(dpath, "\\\\?\\", 4) == 0) ? (dpath + 4) : dpath;
            ret = _chdir(use_p) < 0 ? map_darwin_errno(errno) : 0;
#else
            ret = fchdir((int)ctx->args[0]) < 0 ? map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 89: /* readlink */
        case 267: /* readlinkat */ {
            uint64_t path_va = (ctx->number == 89) ? ctx->args[0] : ctx->args[1];
            uint64_t buf_va  = (ctx->number == 89) ? ctx->args[1] : ctx->args[2];
            uint64_t bufsiz  = (ctx->number == 89) ? ctx->args[2] : ctx->args[3];
            char raw_path[1024], path[1024];
            if (!copy_guest_cstr(image, path_va, raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            if (strcmp(raw_path, "/proc/self/exe") == 0) {
                size_t elen = strlen(image->exe_path);
                if (elen > bufsiz) elen = (size_t)bufsiz;
                ret = r3_mem_write(image, buf_va, image->exe_path, elen) ? (int64_t)elen : -EFAULT;
                break;
            }
            resolve_guest_path(image, raw_path, path, sizeof(path));
            char host_link[1024];
            size_t cap = bufsiz < sizeof(host_link) ? (size_t)bufsiz : sizeof(host_link);
            ssize_t n = readlink(path, host_link, cap);
            if (n < 0) { ret = map_darwin_errno(errno); break; }
            ret = r3_mem_write(image, buf_va, host_link, (size_t)n) ? (int64_t)n : -EFAULT;
            break;
        }
        case 95: /* umask */
            ret = (int64_t)umask((mode_t)ctx->args[0]);
            break;
        case 96: /* gettimeofday */ {
            struct timeval tv;
            if (gettimeofday(&tv, NULL) != 0) { ret = map_darwin_errno(errno); break; }
            if (ctx->args[0] != 0) {
                if (!r3_mem_write_u64(image, ctx->args[0], (uint64_t)tv.tv_sec) ||
                    !r3_mem_write_u64(image, ctx->args[0] + 8, (uint64_t)tv.tv_usec)) {
                    ret = -EFAULT;
                    break;
                }
            }
            ret = 0;
            break;
        }
        case 97: /* getrlimit */
            ret = sys_prlimit64(image, (int)ctx->args[0], 0, ctx->args[1]);
            break;
        case 99: /* sysinfo */
            ret = sys_sysinfo(image, ctx->args[0], false);
            break;
        case 110: ret = (int64_t)getppid(); break;
        case 137: /* statfs */
        case 138: /* fstatfs */ {
            struct {
                int64_t  f_type;
                int64_t  f_bsize;
                uint64_t f_blocks;
                uint64_t f_bfree;
                uint64_t f_bavail;
                uint64_t f_files;
                uint64_t f_ffree;
                int32_t  f_fsid[2];
                int64_t  f_namelen;
                int64_t  f_frsize;
                int64_t  f_flags;
                int64_t  f_spare[4];
            } lsfs;
            memset(&lsfs, 0, sizeof(lsfs));
#ifdef _WIN32
            ULARGE_INTEGER free_avail, total_bytes, total_free;
            const char *qpath = NULL;
            char raw[1024], path[1024];
            if (ctx->number == 137) {
                if (!copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
                resolve_guest_path(image, raw, path, sizeof(path));
                qpath = path;
            }
            if (!GetDiskFreeSpaceExA(qpath, &free_avail, &total_bytes, &total_free)) {
                ret = -ENOENT;
                break;
            }
            lsfs.f_type    = 0xEF53;
            lsfs.f_bsize   = 4096;
            lsfs.f_blocks  = total_bytes.QuadPart / 4096ULL;
            lsfs.f_bfree   = total_free.QuadPart / 4096ULL;
            lsfs.f_bavail  = free_avail.QuadPart / 4096ULL;
            lsfs.f_files   = 1000000ULL;
            lsfs.f_ffree   = 500000ULL;
            lsfs.f_namelen = 255;
            lsfs.f_frsize  = 4096;
#else
            struct statfs sfs;
            int rc = -1;
            if (ctx->number == 137) {
                char raw[1024], path[1024];
                if (!copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
                resolve_guest_path(image, raw, path, sizeof(path));
                rc = statfs(path, &sfs);
            } else {
                rc = fstatfs((int)ctx->args[0], &sfs);
            }
            if (rc != 0) { ret = map_darwin_errno(errno); break; }
            lsfs.f_type    = 0xEF53; /* ext4/APFS generic positive fs magic */
            lsfs.f_bsize   = (int64_t)sfs.f_bsize;
            lsfs.f_blocks  = sfs.f_blocks;
            lsfs.f_bfree   = sfs.f_bfree;
            lsfs.f_bavail  = sfs.f_bavail;
            lsfs.f_files   = sfs.f_files;
            lsfs.f_ffree   = sfs.f_ffree;
            lsfs.f_namelen = 255;
            lsfs.f_frsize  = (int64_t)sfs.f_bsize;
#endif
            ret = r3_mem_write(image, ctx->args[1], &lsfs, sizeof(lsfs)) ? 0 : -EFAULT;
            break;
        }
        case 115: /* getgroups */ {
            int size = (int)ctx->args[0];
            uint64_t list_addr = ctx->args[1];
            if (size == 0) {
                int n = getgroups(0, NULL);
                ret = n < 0 ? map_darwin_errno(errno) : (int64_t)n;
            } else {
                gid_t *gids = calloc((size_t)size, sizeof(gid_t));
                if (!gids) { ret = -ENOMEM; break; }
                int n = getgroups(size, gids);
                if (n < 0) { int e = errno; free(gids); ret = map_darwin_errno(e); break; }
                if (!r3_mem_write(image, list_addr, gids, (size_t)n * sizeof(uint32_t))) {
                    free(gids);
                    ret = -EFAULT;
                    break;
                }
                free(gids);
                ret = (int64_t)n;
            }
            break;
        }
        case 186: /* gettid */
            ret = ctx->cpu ? (int64_t)ctx->cpu->tid : (int64_t)getpid();
            break;
        case 201: /* time */ {
            time_t t = time(NULL);
            if (ctx->args[0] != 0 && !r3_mem_write_u64(image, ctx->args[0], (uint64_t)t)) {
                ret = -EFAULT;
                break;
            }
            ret = (int64_t)t;
            break;
        }
        case 202: /* futex */
            ret = sys_futex(image, ctx->args[0], (int)ctx->args[1], (uint32_t)ctx->args[2],
                            ctx->args[3], ctx->args[4], (uint32_t)ctx->args[5], false);
            break;
        case 204: /* sched_getaffinity */ {
            int ncpu = 4;
#ifdef _WIN32
            SYSTEM_INFO wsinf;
            GetSystemInfo(&wsinf);
            ncpu = (int)wsinf.dwNumberOfProcessors;
#else
            size_t sz = sizeof(ncpu);
            sysctlbyname("hw.ncpu", &ncpu, &sz, NULL, 0);
#endif
            if (ncpu < 1) ncpu = 1;
            if (ncpu > 64) ncpu = 64;
            uint64_t mask = (ncpu == 64) ? ~0ULL : ((1ULL << ncpu) - 1ULL);
            size_t write_sz = ctx->args[1] < 8 ? (size_t)ctx->args[1] : 8;
            if (write_sz == 0) { ret = -LINUX_EINVAL; break; }
            if (!r3_mem_write(image, ctx->args[2], &mask, write_sz)) { ret = -EFAULT; break; }
            ret = (int64_t)write_sz;
            break;
        }
        case 213: /* epoll_create */
        case 291: /* epoll_create1 */
            ret = sys_epoll_create();
            break;
        case 233: /* epoll_ctl */
            ret = sys_epoll_ctl(image, (int)ctx->args[0], (int)ctx->args[1],
                                (int)ctx->args[2], ctx->args[3]);
            break;
        case 232: /* epoll_wait */
        case 281: /* epoll_pwait */
            ret = sys_epoll_wait(image, (int)ctx->args[0], ctx->args[1],
                                 (int)ctx->args[2], (int)ctx->args[3]);
            break;
        case 284: /* eventfd */
            ret = sys_eventfd((unsigned int)ctx->args[0], 0);
            break;
        case 290: /* eventfd2 */
            ret = sys_eventfd((unsigned int)ctx->args[0], (int)ctx->args[1]);
            break;
        case 217: /* getdents64 */
            ret = sys_getdents64(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 262: /* newfstatat */ {
            int dirfd = (int)ctx->args[0];
            char raw_path[1024] = {0};
            if (!copy_guest_cstr(image, ctx->args[1], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            int flags = (int)ctx->args[3];
            struct stat st;
            int rc;
            if ((flags & 0x1000 /* AT_EMPTY_PATH */) && raw_path[0] == '\0') {
                rc = fstat(dirfd, &st);
            } else {
                char path[1024];
                resolve_guest_path(image, raw_path, path, sizeof(path));
#ifdef _WIN32
                rc = stat(path, &st);
#else
                int dflags = (flags & 0x100 /* AT_SYMLINK_NOFOLLOW */) ? AT_SYMLINK_NOFOLLOW : 0;
                rc = (dirfd == -100 || path[0] == '/')
                    ? ((dflags & AT_SYMLINK_NOFOLLOW) ? lstat(path, &st) : stat(path, &st))
                    : fstatat(dirfd, path, &st, dflags);
#endif
            }
            if (rc != 0) { ret = map_darwin_errno(errno); break; }
            struct linux_stat_x86_64 lst;
            fill_linux_stat64_x86_64(&lst, &st);
            ret = r3_mem_write(image, ctx->args[2], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 269: /* faccessat */
        case 439: /* faccessat2 */ {
            char raw_path[1024], path[1024];
            if (!copy_guest_cstr(image, ctx->args[1], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw_path, path, sizeof(path));
            int dirfd = (int)ctx->args[0];
#ifdef _WIN32
            (void)dirfd;
            int rc = access(path, (int)ctx->args[2]);
#else
            int rc = (dirfd == -100 || path[0] == '/')
                ? access(path, (int)ctx->args[2])
                : faccessat(dirfd, path, (int)ctx->args[2], 0);
#endif
            ret = rc < 0 ? map_darwin_errno(errno) : 0;
            break;
        }
        case 39: /* getpid */
            ret = (int64_t)getpid();
            break;
        case 218: /* set_tid_address */
            if (ctx->cpu) ctx->cpu->clear_child_tid = ctx->args[0];
            ret = ctx->cpu ? (int64_t)ctx->cpu->tid : (int64_t)getpid();
            break;
        case 60: /* exit (single thread) */
            ctx->exited = true;
            ctx->exit_code = (int)(ctx->args[0] & 0xff);
            ret = 0;
            break;
        case 231: /* exit_group (entire process, unless vfork child) */
            ctx->exited = true;
            ctx->exit_code = (int)(ctx->args[0] & 0xff);
            if (!ctx->cpu || !ctx->cpu->is_vfork) {
                ctx->exit_group = true;
                atomic_store(&image->process_exit_code, ctx->exit_code);
                atomic_store(&image->process_exited, true);
            }
            ret = 0;
            break;
        case 63: /* uname */
            ret = sys_uname(image, ctx->args[0], image->is_32bit ? "i686" : "x86_64");
            break;
        case 102: ret = (int64_t)getuid(); break;
        case 104: ret = (int64_t)getgid(); break;
        case 107: ret = (int64_t)geteuid(); break;
        case 108: ret = (int64_t)getegid(); break;
        case 158: /* arch_prctl */
            if (ctx->args[0] == LINUX_ARCH_SET_FS) {
                ctx->fs_base = ctx->args[1];
                ret = 0;
            } else if (ctx->args[0] == LINUX_ARCH_GET_FS) {
                ret = r3_mem_write_u64(image, ctx->args[1], ctx->fs_base) ? 0 : -EFAULT;
            } else if (ctx->args[0] == LINUX_ARCH_SET_GS) {
                ctx->gs_base = ctx->args[1];
                ret = 0;
            } else if (ctx->args[0] == LINUX_ARCH_GET_GS) {
                ret = r3_mem_write_u64(image, ctx->args[1], ctx->gs_base) ? 0 : -EFAULT;
            } else {
                ret = -LINUX_EINVAL;
            }
            break;
        case 228: /* clock_gettime */
            ret = sys_clock_gettime_generic(image, ctx->args[0], ctx->args[1], false);
            break;
        case 229: /* clock_getres */
            if (ctx->args[1] != 0) {
                r3_mem_write_u64(image, ctx->args[1], 0);
                r3_mem_write_u64(image, ctx->args[1] + 8, 1);
            }
            ret = 0;
            break;
        case 257: /* openat */
            ret = sys_openat(image, (int)ctx->args[0], ctx->args[1], (int)ctx->args[2], (int)ctx->args[3]);
            break;
        case 302: /* prlimit64 */
            ret = sys_prlimit64(image, (int)ctx->args[1], ctx->args[2], ctx->args[3]);
            break;
        case 318: /* getrandom */ {
            if (ctx->args[1] == 0) { ret = 0; break; }
            uint8_t *stage = malloc((size_t)ctx->args[1]);
            if (!stage) { ret = -ENOMEM; break; }
            arc4random_buf(stage, (size_t)ctx->args[1]);
            bool ok = r3_mem_write(image, ctx->args[0], stage, (size_t)ctx->args[1]);
            free(stage);
            ret = ok ? (int64_t)ctx->args[1] : -EFAULT;
            break;
        }
        case 332: /* statx */
            ret = sys_statx(image, (int)ctx->args[0], ctx->args[1], (int)ctx->args[2], ctx->args[4]);
            break;
        case 41: /* socket */ {
            int domain = (int)ctx->args[0];
            int type = (int)ctx->args[1] & 0xF;
            int proto = (int)ctx->args[2];
            int fd = socket(domain, type, proto);
            if (fd >= 0) {
                if (ctx->args[1] & LINUX_O_NONBLOCK) fcntl(fd, F_SETFL, O_NONBLOCK);
                if (ctx->args[1] & LINUX_O_CLOEXEC)  fcntl(fd, F_SETFD, FD_CLOEXEC);
            }
            ret = fd < 0 ? map_darwin_errno(errno) : (int64_t)fd;
            break;
        }
        case 7: /* poll */ {
            uint64_t fds_addr = ctx->args[0];
            nfds_t nfds = (nfds_t)ctx->args[1];
            int timeout = (int)ctx->args[2];
            if (nfds > 1024) { ret = -LINUX_EINVAL; break; }
            struct pollfd *pfds = nfds > 0 ? calloc(nfds, sizeof(struct pollfd)) : NULL;
            if (nfds > 0 && !pfds) { ret = -ENOMEM; break; }
            for (nfds_t i = 0; i < nfds; i++) {
                r3_mem_read(image, fds_addr + i * 8, &pfds[i], 8);
            }
            int n = poll(pfds, nfds, timeout);
            if (n >= 0) {
                for (nfds_t i = 0; i < nfds; i++) {
                    r3_mem_write(image, fds_addr + i * 8, &pfds[i], 8);
                }
                ret = (int64_t)n;
            } else {
                ret = map_darwin_errno(errno);
            }
            free(pfds);
            break;
        }
        case 42: /* connect */ {
            int fd = (int)ctx->args[0];
            uint64_t addr_va = ctx->args[1];
            socklen_t addrlen = (socklen_t)ctx->args[2];
            uint16_t family = 0;
            if (!r3_mem_read_u16(image, addr_va, &family)) { ret = -EFAULT; break; }
            if (family == AF_UNIX) {
                struct sockaddr_un un;
                memset(&un, 0, sizeof(un));
                un.sun_family = AF_UNIX;
                size_t path_len = addrlen > 2 ? (size_t)(addrlen - 2) : 0;
                if (path_len >= sizeof(un.sun_path)) path_len = sizeof(un.sun_path) - 1;
                if (!r3_mem_read(image, addr_va + 2, un.sun_path, path_len)) { ret = -EFAULT; break; }
                un.sun_path[path_len] = '\0';
                if (un.sun_path[0] == '\0' && path_len > 1) {
                    memmove(un.sun_path, un.sun_path + 1, path_len - 1);
                    un.sun_path[path_len - 1] = '\0';
                }
                int rc = connect(fd, (struct sockaddr *)&un, (socklen_t)sizeof(un));
                ret = rc < 0 ? map_darwin_errno(errno) : 0;
            } else {
                ret = -LINUX_EAFNOSUPPORT;
            }
            break;
        }
        case 44: /* sendto */ {
            int fd = (int)ctx->args[0];
            uint8_t *buf = r3_mem_translate(image, ctx->args[1], (size_t)ctx->args[2], false);
            if (!buf && ctx->args[2] > 0) { ret = -EFAULT; break; }
            int dmsg_flags = (ctx->args[3] & 0x40) ? MSG_DONTWAIT : 0;
            ssize_t n = send(fd, (const char *)buf, (size_t)ctx->args[2], dmsg_flags);
            ret = n < 0 ? map_darwin_errno(errno) : (int64_t)n;
            break;
        }
        case 45: /* recvfrom */ {
            int fd = (int)ctx->args[0];
            uint8_t *buf = r3_mem_translate(image, ctx->args[1], (size_t)ctx->args[2], true);
            if (!buf && ctx->args[2] > 0) { ret = -EFAULT; break; }
            int dmsg_flags = (ctx->args[3] & 0x40) ? MSG_DONTWAIT : 0;
            ssize_t n = recv(fd, (char *)buf, (size_t)ctx->args[2], dmsg_flags);
            ret = n < 0 ? map_darwin_errno(errno) : (int64_t)n;
            break;
        }
        case 48: /* shutdown */
            ret = shutdown((int)ctx->args[0], (int)ctx->args[1]) < 0 ? map_darwin_errno(errno) : 0;
            break;
        case 46: /* sendmsg */
        case 47: /* recvmsg */ {
            int fd = (int)ctx->args[0];
            uint64_t msg_va = ctx->args[1];
            uint64_t iov_va = 0, iovlen = 0;
            if (!r3_mem_read_u64(image, msg_va + 16, &iov_va) ||
                !r3_mem_read_u64(image, msg_va + 24, &iovlen) ||
                iovlen > 1024) {
                ret = -EFAULT;
                break;
            }
            struct iovec *hiov = iovlen > 0 ? calloc((size_t)iovlen, sizeof(struct iovec)) : NULL;
            if (iovlen > 0 && !hiov) { ret = -ENOMEM; break; }
            bool ok = true;
            for (uint64_t i = 0; i < iovlen; i++) {
                uint64_t base = 0, len = 0;
                if (!r3_mem_read_u64(image, iov_va + i * 16, &base) ||
                    !r3_mem_read_u64(image, iov_va + i * 16 + 8, &len)) {
                    ok = false; break;
                }
                uint8_t *ptr = r3_mem_translate(image, base, (size_t)len, ctx->number == 47);
                if (!ptr && len > 0) { ok = false; break; }
                hiov[i].iov_base = ptr;
                hiov[i].iov_len = (size_t)len;
            }
            if (!ok) { free(hiov); ret = -EFAULT; break; }
            int dmsg_flags = (ctx->args[2] & 0x40 /* Linux MSG_DONTWAIT */) ? MSG_DONTWAIT : 0;
#ifdef _WIN32
            ssize_t n = 0;
            for (uint64_t i = 0; i < iovlen; i++) {
                if (hiov[i].iov_len == 0) continue;
                int r = (ctx->number == 46)
                    ? send(fd, (const char *)hiov[i].iov_base, (int)hiov[i].iov_len, dmsg_flags)
                    : recv(fd, (char *)hiov[i].iov_base, (int)hiov[i].iov_len, dmsg_flags);
                if (r < 0) {
                    if (n == 0) n = -1;
                    break;
                }
                n += r;
                if ((size_t)r < hiov[i].iov_len) break;
            }
#else
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = hiov;
            mh.msg_iovlen = (int)iovlen;
            ssize_t n = (ctx->number == 46)
                ? sendmsg(fd, &mh, dmsg_flags)
                : recvmsg(fd, &mh, dmsg_flags);
#endif
            free(hiov);
            if (n >= 0 && ctx->number == 47) {
                r3_mem_write_u64(image, msg_va + 40, 0);
                r3_mem_write_u32(image, msg_va + 48, 0);
            }
            ret = n < 0 ? map_darwin_errno(errno) : (int64_t)n;
            break;
        }
        case 51: /* getsockname */
        case 52: /* getpeername */
        case 54: /* setsockopt */
        case 55: /* getsockopt */
            ret = 0;
            break;
        case R3_SYS_GUI: /* Rosetta GUI -> macOS Cocoa (AppKit) bridge */
            ret = r3_cocoa_gui_dispatch(image, ctx->args[0], ctx->args[1], ctx->args[2], ctx->args[3], ctx->trace);
            break;
        default:
            ret = -LINUX_ENOSYS;
            break;
    }

    if (ctx->trace) {
        fprintf(stderr, "[rosetta3:syscall:x86_64] %s(%llu) (0x%llx, 0x%llx, 0x%llx) = %lld\n",
                r3_syscall_name_x86_64(ctx->number),
                (unsigned long long)ctx->number,
                (unsigned long long)ctx->args[0],
                (unsigned long long)ctx->args[1],
                (unsigned long long)ctx->args[2],
                (long long)ret);
    }
    return ret;
}

/* ======================== FULL 32-BIT i386 -> 64-BIT SYSCALL BRIDGE ======================== */
const char *r3_syscall_name_i386(uint64_t nr) {
    switch (nr) {
        case 1:   return "exit";
        case 2:   return "fork";
        case 3:   return "read";
        case 4:   return "write";
        case 5:   return "open";
        case 6:   return "close";
        case 7:   return "waitpid";
        case 12:  return "chdir";
        case 13:  return "time";
        case 19:  return "lseek";
        case 20:  return "getpid";
        case 24:  return "getuid";
        case 33:  return "access";
        case 41:  return "dup";
        case 42:  return "pipe";
        case 45:  return "brk";
        case 47:  return "getgid";
        case 49:  return "geteuid";
        case 50:  return "getegid";
        case 54:  return "ioctl";
        case 55:  return "fcntl";
        case 60:  return "umask";
        case 63:  return "dup2";
        case 64:  return "getppid";
        case 78:  return "gettimeofday";
        case 85:  return "readlink";
        case 90:  return "old_mmap";
        case 91:  return "munmap";
        case 102: return "socketcall";
        case 114: return "wait4";
        case 116: return "sysinfo";
        case 120: return "clone";
        case 122: return "uname";
        case 125: return "mprotect";
        case 140: return "_llseek";
        case 145: return "readv";
        case 146: return "writev";
        case 158: return "sched_yield";
        case 162: return "nanosleep";
        case 168: return "poll";
        case 174: return "rt_sigaction";
        case 175: return "rt_sigprocmask";
        case 180: return "pread64";
        case 181: return "pwrite64";
        case 183: return "getcwd";
        case 190: return "vfork";
        case 191: return "ugetrlimit";
        case 192: return "mmap2";
        case 195: return "stat64";
        case 196: return "lstat64";
        case 197: return "fstat64";
        case 199: return "getuid32";
        case 200: return "getgid32";
        case 201: return "geteuid32";
        case 202: return "getegid32";
        case 205: return "getgroups32";
        case 213: return "setuid32";
        case 214: return "setgid32";
        case 220: return "getdents64";
        case 221: return "fcntl64";
        case 224: return "gettid";
        case 240: return "futex";
        case 242: return "sched_getaffinity";
        case 243: return "set_thread_area";
        case 252: return "exit_group";
        case 254: return "epoll_create";
        case 255: return "epoll_ctl";
        case 256: return "epoll_wait";
        case 258: return "set_tid_address";
        case 265: return "clock_gettime";
        case 266: return "clock_getres";
        case 267: return "clock_nanosleep";
        case 295: return "openat";
        case 300: return "fstatat64";
        case 305: return "readlinkat";
        case 307: return "faccessat";
        case 311: return "set_robust_list";
        case 328: return "eventfd2";
        case 329: return "epoll_create1";
        case 330: return "dup3";
        case 331: return "pipe2";
        case 340: return "prlimit64";
        case 355: return "getrandom";
        case 359: return "socket";
        case 362: return "connect";
        case 369: return "sendto";
        case 370: return "sendmsg";
        case 371: return "recvfrom";
        case 372: return "recvmsg";
        case 373: return "shutdown";
        case 383: return "statx";
        case 386: return "rseq";
        case 403: return "clock_gettime64";
        case 406: return "clock_getres_time64";
        case 407: return "clock_nanosleep_time64";
        case 422: return "futex_time64";
        case 439: return "faccessat2";
        case R3_SYS_GUI: return "rosetta_gui_cocoa";
        default:  return "unknown";
    }
}

/* Dispatch 32-bit msghdr32 sendmsg/recvmsg */
static int64_t sys_sendrecvmsg32(R3_GuestImage *image, int fd, uint64_t msg_va, uint32_t flags, bool is_recv) {
    uint32_t iov_va = 0, iovlen = 0;
    if (!r3_mem_read_u32(image, msg_va + 8, &iov_va) ||
        !r3_mem_read_u32(image, msg_va + 12, &iovlen) ||
        iovlen > 1024) {
        return -EFAULT;
    }
    struct iovec *hiov = iovlen > 0 ? calloc(iovlen, sizeof(struct iovec)) : NULL;
    if (iovlen > 0 && !hiov) return -ENOMEM;
    bool ok = true;
    for (uint32_t i = 0; i < iovlen; i++) {
        uint32_t base = 0, len = 0;
        if (!r3_mem_read_u32(image, iov_va + i * 8, &base) ||
            !r3_mem_read_u32(image, iov_va + i * 8 + 4, &len)) {
            ok = false; break;
        }
        uint8_t *ptr = r3_mem_translate(image, base, len, is_recv);
        if (!ptr && len > 0) { ok = false; break; }
        hiov[i].iov_base = ptr;
        hiov[i].iov_len = len;
    }
    if (!ok) { free(hiov); return -EFAULT; }
    int dflags = (flags & 0x40) ? MSG_DONTWAIT : 0;
#ifdef _WIN32
    ssize_t n = 0;
    for (uint32_t i = 0; i < iovlen; i++) {
        if (hiov[i].iov_len == 0) continue;
        int r = is_recv
            ? recv(fd, (char *)hiov[i].iov_base, (int)hiov[i].iov_len, dflags)
            : send(fd, (const char *)hiov[i].iov_base, (int)hiov[i].iov_len, dflags);
        if (r < 0) {
            if (n == 0) n = -1;
            break;
        }
        n += r;
        if ((size_t)r < hiov[i].iov_len) break;
    }
#else
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = hiov;
    mh.msg_iovlen = (int)iovlen;
    ssize_t n = is_recv ? recvmsg(fd, &mh, dflags) : sendmsg(fd, &mh, dflags);
#endif
    int e = errno;
    free(hiov);
    if (n >= 0 && is_recv) {
        r3_mem_write_u32(image, msg_va + 20, 0); /* msg_controllen */
        r3_mem_write_u32(image, msg_va + 24, 0); /* msg_flags */
    }
    return n < 0 ? map_darwin_errno(e) : (int64_t)n;
}

int64_t r3_syscall_i386(R3_GuestImage *image, R3_SyscallContext *ctx) {
    uint64_t orig_nr = ctx->number;
    int64_t ret = -LINUX_ENOSYS;
    bool handled_custom = true;

    /* 1. Handle i386 syscalls whose 32-bit struct layout or arg order differs from x86_64 */
    switch (orig_nr) {
        case 7: /* waitpid(pid, status, options) */ {
            int status = 0;
            pid_t p = waitpid((pid_t)(int32_t)ctx->args[0], &status, (int)ctx->args[2]);
            if (p < 0) { ret = map_darwin_errno(errno); break; }
            if (ctx->args[1] != 0) r3_mem_write_u32(image, ctx->args[1], (uint32_t)status);
            ret = (int64_t)p;
            break;
        }
        case 13: /* time */ {
            time_t t = time(NULL);
            if (ctx->args[0] != 0 && !r3_mem_write_u32(image, ctx->args[0], (uint32_t)t)) {
                ret = -EFAULT;
                break;
            }
            ret = (int64_t)(uint32_t)t;
            break;
        }
        case 78: /* gettimeofday (32-bit timeval) */ {
            struct timeval tv;
            if (gettimeofday(&tv, NULL) != 0) { ret = map_darwin_errno(errno); break; }
            if (ctx->args[0] != 0) {
                if (!r3_mem_write_u32(image, ctx->args[0], (uint32_t)tv.tv_sec) ||
                    !r3_mem_write_u32(image, ctx->args[0] + 4, (uint32_t)tv.tv_usec)) {
                    ret = -EFAULT;
                    break;
                }
            }
            ret = 0;
            break;
        }
        case 90: /* old_mmap(struct mmap_arg_struct32 *) */ {
            uint32_t a[6] = {0};
            if (!r3_mem_read(image, ctx->args[0], a, sizeof(a))) { ret = -EFAULT; break; }
            ret = sys_mmap(image, a[0], a[1], a[2], a[3], (int32_t)a[4], a[5]);
            break;
        }
        case 102: /* socketcall(call, uint32_t *args) */ {
            uint32_t call = (uint32_t)ctx->args[0];
            uint64_t ap = ctx->args[1];
            uint32_t a[6] = {0};
            r3_mem_read(image, ap, a, sizeof(a));
            R3_SyscallContext sc = *ctx;
            sc.trace = false;
            if (call == 1 /* SYS_SOCKET */) {
                sc.number = 41; sc.args[0] = a[0]; sc.args[1] = a[1]; sc.args[2] = a[2];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 3 /* SYS_CONNECT */) {
                sc.number = 42; sc.args[0] = a[0]; sc.args[1] = a[1]; sc.args[2] = a[2];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 9 /* SYS_SEND */) {
                sc.number = 44; sc.args[0] = a[0]; sc.args[1] = a[1]; sc.args[2] = a[2]; sc.args[3] = a[3];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 10 /* SYS_RECV */) {
                sc.number = 45; sc.args[0] = a[0]; sc.args[1] = a[1]; sc.args[2] = a[2]; sc.args[3] = a[3];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 11 /* SYS_SENDTO */) {
                sc.number = 44; sc.args[0] = a[0]; sc.args[1] = a[1]; sc.args[2] = a[2]; sc.args[3] = a[3];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 12 /* SYS_RECVFROM */) {
                sc.number = 45; sc.args[0] = a[0]; sc.args[1] = a[1]; sc.args[2] = a[2]; sc.args[3] = a[3];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 13 /* SYS_SHUTDOWN */) {
                sc.number = 48; sc.args[0] = a[0]; sc.args[1] = a[1];
                ret = r3_syscall_x86_64(image, &sc);
            } else if (call == 6 || call == 7 || call == 14 || call == 15) {
                ret = 0; /* getsockname/getpeername/setsockopt/getsockopt */
            } else if (call == 16 /* SYS_SENDMSG */) {
                ret = sys_sendrecvmsg32(image, (int)a[0], a[1], a[2], false);
            } else if (call == 17 /* SYS_RECVMSG */) {
                ret = sys_sendrecvmsg32(image, (int)a[0], a[1], a[2], true);
            } else {
                ret = -LINUX_ENOSYS;
            }
            break;
        }
        case 116: /* sysinfo (32-bit) */
            ret = sys_sysinfo(image, ctx->args[0], true);
            break;
        case 120: /* clone (i386: flags, newsp, ptid, tls_user_desc*, ctid) */
            ret = sys_clone_common(image, ctx, ctx->args[0], ctx->args[1],
                                   ctx->args[2], ctx->args[4], ctx->args[3], true);
            break;
        case 140: /* _llseek(fd, off_high, off_low, result*, whence) */ {
            uint64_t off64 = ((ctx->args[1] & 0xFFFFFFFFULL) << 32) | (ctx->args[2] & 0xFFFFFFFFULL);
            off_t res = lseek((int)ctx->args[0], (off_t)off64, (int)ctx->args[4]);
            if (res < 0) { ret = map_darwin_errno(errno); break; }
            ret = r3_mem_write_u64(image, ctx->args[3], (uint64_t)res) ? 0 : -EFAULT;
            break;
        }
        case 145: /* readv (32-bit iovec32) */
            ret = sys_readv_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], true);
            break;
        case 146: /* writev (32-bit iovec32) */
            ret = sys_writev_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], true);
            break;
        case 162: /* nanosleep (32-bit timespec) */
            ret = sys_nanosleep_generic(image, ctx->args[0], ctx->args[1], true);
            break;
        case 180: /* pread64 (i386: fd, buf, count, off_low, off_high) */ {
            uint64_t off64 = ((ctx->args[4] & 0xFFFFFFFFULL) << 32) | (ctx->args[3] & 0xFFFFFFFFULL);
            R3_SyscallContext sc = *ctx;
            sc.trace = false; sc.number = 17; sc.args[3] = off64;
            ret = r3_syscall_x86_64(image, &sc);
            break;
        }
        case 181: /* pwrite64 (i386: fd, buf, count, off_low, off_high) */ {
            uint64_t off64 = ((ctx->args[4] & 0xFFFFFFFFULL) << 32) | (ctx->args[3] & 0xFFFFFFFFULL);
            R3_SyscallContext sc = *ctx;
            sc.trace = false; sc.number = 18; sc.args[3] = off64;
            ret = r3_syscall_x86_64(image, &sc);
            break;
        }
        case 191: /* ugetrlimit (32-bit rlimit) */ {
            uint32_t cur = 0xFFFFFFFFU, max = 0xFFFFFFFFU;
            if ((int)ctx->args[0] == 3) { cur = 8 * 1024 * 1024; max = 64 * 1024 * 1024; }
            else if ((int)ctx->args[0] == 7) { cur = 4096; max = 4096; }
            if (ctx->args[1] != 0) {
                r3_mem_write_u32(image, ctx->args[1], cur);
                r3_mem_write_u32(image, ctx->args[1] + 4, max);
            }
            ret = 0;
            break;
        }
        case 192: /* mmap2 (offset in 4096-byte page units!) */
            ret = sys_mmap(image, ctx->args[0], ctx->args[1], ctx->args[2],
                           ctx->args[3], (int32_t)ctx->args[4], ctx->args[5] * 4096ULL);
            break;
        case 195: /* stat64 */
        case 196: /* lstat64 */ {
            char raw_path[1024], path[1024];
            if (!copy_guest_cstr(image, ctx->args[0], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            resolve_guest_path(image, raw_path, path, sizeof(path));
            struct stat st;
            int rc = (orig_nr == 195) ? stat(path, &st) : lstat(path, &st);
            if (rc != 0) { ret = map_darwin_errno(errno); break; }
            struct linux_stat64_i386 lst;
            fill_linux_stat64_i386(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 197: /* fstat64 */ {
            struct stat st;
            if (fstat((int)ctx->args[0], &st) != 0) { ret = map_darwin_errno(errno); break; }
            struct linux_stat64_i386 lst;
            fill_linux_stat64_i386(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 300: /* fstatat64 */ {
            int dirfd = (int32_t)ctx->args[0];
            char raw_path[1024] = {0};
            if (!copy_guest_cstr(image, ctx->args[1], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            int flags = (int)ctx->args[3];
            struct stat st;
            int rc;
            if ((flags & 0x1000) && raw_path[0] == '\0') {
                rc = fstat(dirfd, &st);
            } else {
                char path[1024];
                resolve_guest_path(image, raw_path, path, sizeof(path));
#ifdef _WIN32
                rc = stat(path, &st);
#else
                int dflags = (flags & 0x100) ? AT_SYMLINK_NOFOLLOW : 0;
                rc = (dirfd == -100 || path[0] == '/')
                    ? ((dflags & AT_SYMLINK_NOFOLLOW) ? lstat(path, &st) : stat(path, &st))
                    : fstatat(dirfd, path, &st, dflags);
#endif
            }
            if (rc != 0) { ret = map_darwin_errno(errno); break; }
            struct linux_stat64_i386 lst;
            fill_linux_stat64_i386(&lst, &st);
            ret = r3_mem_write(image, ctx->args[2], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 240: /* futex (32-bit timespec) */
            ret = sys_futex(image, ctx->args[0], (int)ctx->args[1], (uint32_t)ctx->args[2],
                            ctx->args[3], ctx->args[4], (uint32_t)ctx->args[5], true);
            break;
        case 422: /* futex_time64 */
            ret = sys_futex(image, ctx->args[0], (int)ctx->args[1], (uint32_t)ctx->args[2],
                            ctx->args[3], ctx->args[4], (uint32_t)ctx->args[5], false);
            break;
        case 243: /* set_thread_area */
            ret = apply_i386_user_desc(image, ctx->cpu, ctx->args[0], NULL);
            if (ret == 0 && ctx->cpu) ctx->gs_base = ctx->cpu->gs_base;
            break;
        case 265: /* clock_gettime (32-bit timespec) */
            ret = sys_clock_gettime_generic(image, ctx->args[0], ctx->args[1], true);
            break;
        case 403: /* clock_gettime64 (64-bit timespec!) */
            ret = sys_clock_gettime_generic(image, ctx->args[0], ctx->args[1], false);
            break;
        case 266: /* clock_getres (32-bit) */
            if (ctx->args[1] != 0) {
                r3_mem_write_u32(image, ctx->args[1], 0);
                r3_mem_write_u32(image, ctx->args[1] + 4, 1);
            }
            ret = 0;
            break;
        case 406: /* clock_getres_time64 */
            if (ctx->args[1] != 0) {
                r3_mem_write_u64(image, ctx->args[1], 0);
                r3_mem_write_u64(image, ctx->args[1] + 8, 1);
            }
            ret = 0;
            break;
        case 267: /* clock_nanosleep (32-bit) */
            ret = sys_nanosleep_generic(image, ctx->args[2], ctx->args[3], true);
            break;
        case 407: /* clock_nanosleep_time64 */
            ret = sys_nanosleep_generic(image, ctx->args[2], ctx->args[3], false);
            break;
        case 370: /* sendmsg (32-bit msghdr) */
            ret = sys_sendrecvmsg32(image, (int)ctx->args[0], ctx->args[1], (uint32_t)ctx->args[2], false);
            break;
        case 372: /* recvmsg (32-bit msghdr) */
            ret = sys_sendrecvmsg32(image, (int)ctx->args[0], ctx->args[1], (uint32_t)ctx->args[2], true);
            break;
        case 11: /* execve (32-bit) */
            ret = sys_execve(image, ctx, ctx->args[0], ctx->args[1], ctx->args[2], true);
            break;
        default:
            handled_custom = false;
            break;
    }

    /* 2. Direct 1:1 mapping into unified 64-bit syscall engine */
    if (!handled_custom) {
        uint64_t mapped = (uint64_t)-1;
        /* Sign-extend 32-bit AT_FDCWD (-100 = 0xffffff9c) for *at() syscalls */
        R3_SyscallContext sc = *ctx;
        if (orig_nr == 295 || orig_nr == 305 || orig_nr == 307 || orig_nr == 383 || orig_nr == 439) {
            sc.args[0] = (uint64_t)(int64_t)(int32_t)ctx->args[0];
        }
        switch (orig_nr) {
            case 1:   mapped = 60;  break; /* exit */
            case 2:   mapped = 57;  break; /* fork */
            case 3:   mapped = 0;   break; /* read */
            case 4:   mapped = 1;   break; /* write */
            case 5:   mapped = 2;   break; /* open */
            case 6:   mapped = 3;   break; /* close */
            case 12:  mapped = 80;  break; /* chdir */
            case 19:  mapped = 8;   sc.args[1] = (uint64_t)(int64_t)(int32_t)ctx->args[1]; break; /* lseek */
            case 20:  mapped = 39;  break; /* getpid */
            case 24:
            case 199: mapped = 102; break; /* getuid / getuid32 */
            case 33:  mapped = 21;  break; /* access */
            case 41:  mapped = 32;  break; /* dup */
            case 42:  mapped = 22;  break; /* pipe */
            case 45:  mapped = 12;  break; /* brk */
            case 47:
            case 200: mapped = 104; break; /* getgid / getgid32 */
            case 49:
            case 201: mapped = 107; break; /* geteuid / geteuid32 */
            case 50:
            case 202: mapped = 108; break; /* getegid / getegid32 */
            case 54:  mapped = 16;  break; /* ioctl */
            case 55:
            case 221: mapped = 72;  break; /* fcntl / fcntl64 */
            case 60:  mapped = 95;  break; /* umask */
            case 63:  mapped = 33;  break; /* dup2 */
            case 64:  mapped = 110; break; /* getppid */
            case 85:  mapped = 89;  break; /* readlink */
            case 91:  mapped = 11;  break; /* munmap */
            case 114: mapped = 61;  sc.args[0] = (uint64_t)(int64_t)(int32_t)ctx->args[0]; break; /* wait4 */
            case 122: mapped = 63;  break; /* uname */
            case 125: mapped = 10;  break; /* mprotect */
            case 158: mapped = 24;  break; /* sched_yield */
            case 168: mapped = 7;   sc.args[2] = (uint64_t)(int64_t)(int32_t)ctx->args[2]; break; /* poll */
            case 172: mapped = 157; break; /* prctl */
            case 174: mapped = 13;  break; /* rt_sigaction */
            case 175: mapped = 14;  break; /* rt_sigprocmask */
            case 183: mapped = 79;  break; /* getcwd */
            case 186: mapped = 131; break; /* sigaltstack */
            case 190: mapped = 58;  break; /* vfork */
            case 205: mapped = 115; break; /* getgroups32 */
            case 213: mapped = 105; break; /* setuid32 */
            case 214: mapped = 106; break; /* setgid32 */
            case 220: mapped = 217; break; /* getdents64 */
            case 224: mapped = 186; break; /* gettid */
            case 242: mapped = 204; break; /* sched_getaffinity */
            case 252: mapped = 231; break; /* exit_group */
            case 254: mapped = 213; break; /* epoll_create */
            case 255: mapped = 233; break; /* epoll_ctl */
            case 256: mapped = 232; sc.args[3] = (uint64_t)(int64_t)(int32_t)ctx->args[3]; break; /* epoll_wait */
            case 258: mapped = 218; break; /* set_tid_address */
            case 295: mapped = 257; break; /* openat */
            case 305: mapped = 267; break; /* readlinkat */
            case 307: mapped = 269; break; /* faccessat */
            case 311: mapped = 273; break; /* set_robust_list */
            case 328: mapped = 290; break; /* eventfd2 */
            case 329: mapped = 291; break; /* epoll_create1 */
            case 330: mapped = 292; break; /* dup3 */
            case 331: mapped = 293; break; /* pipe2 */
            case 340: mapped = 302; break; /* prlimit64 */
            case 355: mapped = 318; break; /* getrandom */
            case 359: mapped = 41;  break; /* socket */
            case 362: mapped = 42;  break; /* connect */
            case 369: mapped = 44;  break; /* sendto */
            case 371: mapped = 45;  break; /* recvfrom */
            case 373: mapped = 48;  break; /* shutdown */
            case 383: mapped = 332; break; /* statx */
            case 386: mapped = 334; break; /* rseq */
            case 439: mapped = 439; break; /* faccessat2 */
            case R3_SYS_GUI: mapped = R3_SYS_GUI; break;
            default:  break;
        }

        if (mapped != (uint64_t)-1) {
            sc.trace = false;
            sc.number = mapped;
            ret = r3_syscall_x86_64(image, &sc);
            ctx->exited = sc.exited;
            ctx->exit_group = sc.exit_group;
            ctx->exit_code = sc.exit_code;
            ctx->fs_base = sc.fs_base;
            ctx->gs_base = sc.gs_base;
        }
    }

    if (ctx->trace) {
        fprintf(stderr, "[rosetta3:syscall:i386->64] %s(%llu) (0x%llx, 0x%llx, 0x%llx) = %lld\n",
                r3_syscall_name_i386(orig_nr),
                (unsigned long long)orig_nr,
                (unsigned long long)ctx->args[0],
                (unsigned long long)ctx->args[1],
                (unsigned long long)ctx->args[2],
                (long long)ret);
    }
    return ret;
}

int64_t r3_syscall_aarch64(R3_GuestImage *image, R3_SyscallContext *ctx) {
    int64_t ret = -LINUX_ENOSYS;
    uint64_t orig_nr = ctx->number;

    if (orig_nr == 160 /* uname */) {
        ret = sys_uname(image, ctx->args[0], "aarch64");
    } else {
        R3_SyscallContext sc = *ctx;
        uint64_t mapped = (uint64_t)-1;
        switch (orig_nr) {
            case 17:  mapped = 79;  break; /* getcwd */
            case 19:  mapped = 290; break; /* eventfd2 */
            case 20:  mapped = 291; break; /* epoll_create1 */
            case 21:  mapped = 233; break; /* epoll_ctl */
            case 22:  mapped = 281; break; /* epoll_pwait */
            case 23:  mapped = 32;  break; /* dup */
            case 24:  mapped = 292; break; /* dup3 */
            case 25:  mapped = 72;  break; /* fcntl */
            case 29:  mapped = 16;  break; /* ioctl */
            case 48:  mapped = 269; break; /* faccessat */
            case 49:  mapped = 80;  break; /* chdir */
            case 56:  mapped = 257; break; /* openat */
            case 57:  mapped = 3;   break; /* close */
            case 59:  mapped = 293; break; /* pipe2 */
            case 61:  mapped = 217; break; /* getdents64 */
            case 62:  mapped = 8;   break; /* lseek */
            case 63:  mapped = 0;   break; /* read */
            case 64:  mapped = 1;   break; /* write */
            case 65:  mapped = 19;  break; /* readv */
            case 66:  mapped = 20;  break; /* writev */
            case 67:  mapped = 17;  break; /* pread64 */
            case 68:  mapped = 18;  break; /* pwrite64 */
            case 78:  mapped = 267; break; /* readlinkat */
            case 79:  mapped = 262; break; /* newfstatat */
            case 80:  mapped = 5;   break; /* fstat */
            case 93:  mapped = 60;  break; /* exit */
            case 94:  mapped = 231; break; /* exit_group */
            case 96:  mapped = 218; break; /* set_tid_address */
            case 98:  mapped = 202; break; /* futex */
            case 99:  mapped = 273; break; /* set_robust_list */
            case 101: mapped = 35;  break; /* nanosleep */
            case 113: mapped = 228; break; /* clock_gettime */
            case 114: mapped = 229; break; /* clock_getres */
            case 115: mapped = 230; break; /* clock_nanosleep */
            case 123: mapped = 204; break; /* sched_getaffinity */
            case 124: mapped = 24;  break; /* sched_yield */
            case 134: mapped = 13;  break; /* rt_sigaction */
            case 135: mapped = 14;  break; /* rt_sigprocmask */
            case 172: mapped = 39;  break; /* getpid */
            case 173: mapped = 110; break; /* getppid */
            case 174: mapped = 102; break; /* getuid */
            case 175: mapped = 107; break; /* geteuid */
            case 176: mapped = 104; break; /* getgid */
            case 177: mapped = 108; break; /* getegid */
            case 178: mapped = 186; break; /* gettid */
            case 179: mapped = 99;  break; /* sysinfo */
            case 198: mapped = 41;  break; /* socket */
            case 203: mapped = 42;  break; /* connect */
            case 206: mapped = 44;  break; /* sendto */
            case 207: mapped = 45;  break; /* recvfrom */
            case 210: mapped = 48;  break; /* shutdown */
            case 214: mapped = 12;  break; /* brk */
            case 215: mapped = 11;  break; /* munmap */
            case 221: mapped = 59;  break; /* execve */
            case 222: mapped = 9;   break; /* mmap */
            case 226: mapped = 10;  break; /* mprotect */
            case 260: mapped = 61;  break; /* wait4 */
            case 261: mapped = 302; break; /* prlimit64 */
            case 278: mapped = 318; break; /* getrandom */
            case 291: mapped = 332; break; /* statx */
            case 293: mapped = 334; break; /* rseq */
            case 439: mapped = 439; break; /* faccessat2 */
            case R3_SYS_GUI: mapped = R3_SYS_GUI; break;
            default:  break;
        }
        if (mapped != (uint64_t)-1) {
            sc.trace = false;
            sc.number = mapped;
            ret = r3_syscall_x86_64(image, &sc);
            ctx->exited = sc.exited;
            ctx->exit_group = sc.exit_group;
            ctx->exit_code = sc.exit_code;
        }
    }

    if (ctx->trace) {
        fprintf(stderr, "[rosetta3:syscall:aarch64] %s(%llu) (0x%llx, 0x%llx, 0x%llx) = %lld\n",
                r3_syscall_name_aarch64(orig_nr),
                (unsigned long long)orig_nr,
                (unsigned long long)ctx->args[0],
                (unsigned long long)ctx->args[1],
                (unsigned long long)ctx->args[2],
                (long long)ret);
    }
    return ret;
}
