#ifndef ROSETTA3_SYSCALL_INTERNAL_H
#define ROSETTA3_SYSCALL_INTERNAL_H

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
static inline int fcntl(int fd, int cmd, ...) {
    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) return _dup(fd);
    if (cmd == F_GETFD || cmd == F_SETFD || cmd == F_GETFL || cmd == F_SETFL) return 0;
    errno = EINVAL;
    return -1;
}
static inline int r3_win_poll(void *fds, unsigned long nfds, int timeout) {
    int r = WSAPoll((WSAPOLLFD *)fds, (ULONG)nfds, timeout);
    if (r >= 0 || WSAGetLastError() != WSAENOTSOCK) return r;
    WSAPOLLFD *p = (WSAPOLLFD *)fds;
    int ready = 0;
    for (unsigned long i = 0; i < nfds; i++) {
        p[i].revents = 0;
        HANDLE h = (HANDLE)_get_osfhandle((int)p[i].fd);
        if (h == INVALID_HANDLE_VALUE) {
            p[i].revents = 0x0020; /* POLLNVAL */
            ready++;
            continue;
        }
        DWORD ftype = GetFileType(h);
        if (ftype == FILE_TYPE_PIPE) {
            DWORD avail = 0;
            if (PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) {
                if (avail > 0 && (p[i].events & POLLIN)) p[i].revents |= POLLIN;
                if (p[i].events & POLLOUT) p[i].revents |= POLLOUT;
            } else {
                p[i].revents |= 0x0010; /* POLLHUP */
            }
        } else {
            if (p[i].events & POLLIN) p[i].revents |= POLLIN;
            if (p[i].events & POLLOUT) p[i].revents |= POLLOUT;
        }
        if (p[i].revents) ready++;
    }
    if (ready == 0 && timeout > 0) Sleep((DWORD)(timeout > 10 ? 10 : timeout));
    return ready;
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



/* Internal cross-module syscall helpers */
int64_t r3_map_darwin_errno(int e);
int r3_translate_open_flags(int linux_flags);
int r3_translate_open_flags_arch(int linux_flags, bool is_aarch64);
int r3_translate_host_wait_status(int status);
bool r3_copy_guest_cstr(R3_GuestImage *image, uint64_t addr, char *dst, size_t max_len);
void r3_resolve_guest_path(const R3_GuestImage *image, const char *guest_path, char *out, size_t out_sz);

int r3_open_virtual_proc(R3_GuestImage *image, const char *guest_path);
bool r3_try_eventfd_io(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count, bool is_write, int64_t *out_ret);
void r3_eventfd_on_close(int fd);
void r3_dir_close_fd(int fd);

int64_t r3_sys_read(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count);
int64_t r3_sys_write(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count);
int64_t r3_sys_writev_generic(R3_GuestImage *image, int fd, uint64_t iov_addr, uint64_t iovcnt, bool iov32);
int64_t r3_sys_readv_generic(R3_GuestImage *image, int fd, uint64_t iov_addr, uint64_t iovcnt, bool iov32);
int64_t r3_sys_openat(R3_GuestImage *image, int dirfd, uint64_t path_addr, int flags, int mode);
int64_t r3_sys_openat_arch(R3_GuestImage *image, int dirfd, uint64_t path_addr, int flags, int mode, bool is_aarch64);
int64_t r3_sys_brk(R3_GuestImage *image, uint64_t new_brk);
int64_t r3_sys_mmap(R3_GuestImage *image, uint64_t addr, uint64_t length, uint64_t prot, uint64_t map_flags, int64_t fd, uint64_t offset);
int64_t r3_sys_clock_gettime_generic(R3_GuestImage *image, uint64_t clk_id, uint64_t ts_addr, bool time32);
void r3_fill_linux_stat64_x86_64(struct linux_stat_x86_64 *dst, const struct stat *src);
void r3_fill_linux_stat64_i386(struct linux_stat64_i386 *dst, const struct stat *src);
int64_t r3_sys_statx(R3_GuestImage *image, int dirfd, uint64_t path_va, int flags, uint64_t buf_va);
int64_t r3_sys_getcwd(R3_GuestImage *image, uint64_t buf_addr, uint64_t size);
int64_t r3_sys_getdents64(R3_GuestImage *image, int fd, uint64_t dirp_addr, uint64_t count);
int64_t r3_sys_uname(R3_GuestImage *image, uint64_t buf_addr, const char *machine);
int64_t r3_sys_sysinfo(R3_GuestImage *image, uint64_t info_va, bool is32);
int64_t r3_sys_prlimit64(R3_GuestImage *image, int resource, uint64_t new_va, uint64_t old_va);

int64_t r3_sys_futex(R3_GuestImage *image, uint64_t uaddr, int op, uint32_t val, uint64_t timeout_va, uint64_t uaddr2, uint32_t val3, bool time32);
int64_t r3_sys_epoll_create(void);
int64_t r3_sys_epoll_ctl(R3_GuestImage *image, int epfd, int op, int fd, uint64_t ev_addr);
int64_t r3_sys_epoll_wait(R3_GuestImage *image, int epfd, uint64_t ev_addr, int maxevents, int timeout_ms);
int64_t r3_sys_eventfd(unsigned int initval, int flags);
int r3_apply_i386_user_desc(R3_GuestImage *image, R3_X86_64_CPU *cpu, uint64_t u_info_va, R3_TlsDesc *out_desc);
void r3_vfork_record_fd_op(R3_X86_64_CPU *cpu, R3_VforkFdOpKind kind, int fd1, int fd2);
int64_t r3_sys_execve(R3_GuestImage *image, R3_SyscallContext *ctx, uint64_t path_va, uint64_t argv_va, uint64_t envp_va, bool is32);
int64_t r3_sys_clone_common(R3_GuestImage *image, R3_SyscallContext *ctx, uint64_t flags, uint64_t child_stack, uint64_t ptid_va, uint64_t ctid_va, uint64_t newtls, bool is32);
int64_t r3_sys_pipe2(R3_GuestImage *image, uint64_t fds_va, int flags);
int64_t r3_sys_nanosleep_generic(R3_GuestImage *image, uint64_t req_va, uint64_t rem_va, bool time32);
int r3_translate_linux_signal(int lsig);
int64_t r3_sys_rt_sigaction(R3_GuestImage *image, int signum, uint64_t act_va, uint64_t oldact_va);
int64_t r3_sys_tkill(R3_GuestImage *image, int tid, int sig);

#endif
