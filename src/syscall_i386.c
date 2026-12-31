#include "syscall_internal.h"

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
    uint32_t *g_bases = iovlen > 0 ? calloc(iovlen, sizeof(uint32_t)) : NULL;
    if (iovlen > 0 && (!hiov || !g_bases)) { free(hiov); free(g_bases); return -ENOMEM; }
    bool ok = true;
    for (uint32_t i = 0; i < iovlen; i++) {
        uint32_t base = 0, len = 0;
        if (!r3_mem_read_u32(image, iov_va + i * 8, &base) ||
            !r3_mem_read_u32(image, iov_va + i * 8 + 4, &len)) {
            ok = false; break;
        }
        g_bases[i] = base;
        if (len > 0) {
            hiov[i].iov_base = malloc(len);
            if (!hiov[i].iov_base) { ok = false; break; }
            if (!is_recv && !r3_mem_read(image, base, hiov[i].iov_base, len)) {
                ok = false; break;
            }
        }
        hiov[i].iov_len = len;
    }
    if (!ok) {
        for (uint32_t i = 0; i < iovlen; i++) free(hiov[i].iov_base);
        free(hiov); free(g_bases);
        return -EFAULT;
    }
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
    if (n > 0 && is_recv) {
        ssize_t rem = n;
        for (uint32_t i = 0; i < iovlen && rem > 0; i++) {
            size_t chunk = (size_t)rem < hiov[i].iov_len ? (size_t)rem : hiov[i].iov_len;
            if (chunk > 0 && !r3_mem_write(image, g_bases[i], hiov[i].iov_base, chunk)) {
                n = -1;
                e = EFAULT;
                break;
            }
            rem -= (ssize_t)chunk;
        }
    }
    for (uint32_t i = 0; i < iovlen; i++) free(hiov[i].iov_base);
    free(hiov);
    free(g_bases);
    if (n >= 0 && is_recv) {
        r3_mem_write_u32(image, msg_va + 20, 0); /* msg_controllen */
        r3_mem_write_u32(image, msg_va + 24, 0); /* msg_flags */
    }
    return n < 0 ? r3_map_darwin_errno(e) : (int64_t)n;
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
            if (p < 0) { ret = r3_map_darwin_errno(errno); break; }
            if (ctx->args[1] != 0) r3_mem_write_u32(image, ctx->args[1], (uint32_t)r3_translate_host_wait_status(status));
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
            if (gettimeofday(&tv, NULL) != 0) { ret = r3_map_darwin_errno(errno); break; }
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
            ret = r3_sys_mmap(image, a[0], a[1], a[2], a[3], (int32_t)a[4], a[5]);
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
            ret = r3_sys_sysinfo(image, ctx->args[0], true);
            break;
        case 120: /* clone (i386: flags, newsp, ptid, tls_user_desc*, ctid) */
            ret = r3_sys_clone_common(image, ctx, ctx->args[0], ctx->args[1],
                                   ctx->args[2], ctx->args[4], ctx->args[3], true);
            break;
        case 140: /* _llseek(fd, off_high, off_low, result*, whence) */ {
            uint64_t off64 = ((ctx->args[1] & 0xFFFFFFFFULL) << 32) | (ctx->args[2] & 0xFFFFFFFFULL);
            off_t res = lseek((int)ctx->args[0], (off_t)off64, (int)ctx->args[4]);
            if (res < 0) { ret = r3_map_darwin_errno(errno); break; }
            ret = r3_mem_write_u64(image, ctx->args[3], (uint64_t)res) ? 0 : -EFAULT;
            break;
        }
        case 145: /* readv (32-bit iovec32) */
            ret = r3_sys_readv_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], true);
            break;
        case 146: /* writev (32-bit iovec32) */
            ret = r3_sys_writev_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], true);
            break;
        case 162: /* nanosleep (32-bit timespec) */
            ret = r3_sys_nanosleep_generic(image, ctx->args[0], ctx->args[1], true);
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
            ret = r3_sys_mmap(image, ctx->args[0], ctx->args[1], ctx->args[2],
                           ctx->args[3], (int32_t)ctx->args[4], ctx->args[5] * 4096ULL);
            break;
        case 195: /* stat64 */
        case 196: /* lstat64 */ {
            char raw_path[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw_path, path, sizeof(path));
            struct stat st;
            int rc = (orig_nr == 195) ? stat(path, &st) : lstat(path, &st);
            if (rc != 0) { ret = r3_map_darwin_errno(errno); break; }
            struct linux_stat64_i386 lst;
            r3_fill_linux_stat64_i386(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 197: /* fstat64 */ {
            struct stat st;
            if (fstat((int)ctx->args[0], &st) != 0) { ret = r3_map_darwin_errno(errno); break; }
            struct linux_stat64_i386 lst;
            r3_fill_linux_stat64_i386(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 300: /* fstatat64 */ {
            int dirfd = (int32_t)ctx->args[0];
            char raw_path[1024] = {0};
            if (!r3_copy_guest_cstr(image, ctx->args[1], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            int flags = (int)ctx->args[3];
            struct stat st;
            int rc;
            if ((flags & 0x1000) && raw_path[0] == '\0') {
                rc = fstat(dirfd, &st);
            } else {
                char path[1024];
                r3_resolve_guest_path(image, raw_path, path, sizeof(path));
#ifdef _WIN32
                rc = stat(path, &st);
#else
                int dflags = (flags & 0x100) ? AT_SYMLINK_NOFOLLOW : 0;
                rc = (dirfd == -100 || path[0] == '/')
                    ? ((dflags & AT_SYMLINK_NOFOLLOW) ? lstat(path, &st) : stat(path, &st))
                    : fstatat(dirfd, path, &st, dflags);
#endif
            }
            if (rc != 0) { ret = r3_map_darwin_errno(errno); break; }
            struct linux_stat64_i386 lst;
            r3_fill_linux_stat64_i386(&lst, &st);
            ret = r3_mem_write(image, ctx->args[2], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 240: /* futex (32-bit timespec) */
            ret = r3_sys_futex(image, ctx->args[0], (int)ctx->args[1], (uint32_t)ctx->args[2],
                            ctx->args[3], ctx->args[4], (uint32_t)ctx->args[5], true);
            break;
        case 422: /* futex_time64 */
            ret = r3_sys_futex(image, ctx->args[0], (int)ctx->args[1], (uint32_t)ctx->args[2],
                            ctx->args[3], ctx->args[4], (uint32_t)ctx->args[5], false);
            break;
        case 243: /* set_thread_area */
            ret = r3_apply_i386_user_desc(image, ctx->cpu, ctx->args[0], NULL);
            if (ret == 0 && ctx->cpu) ctx->gs_base = ctx->cpu->gs_base;
            break;
        case 265: /* clock_gettime (32-bit timespec) */
            ret = r3_sys_clock_gettime_generic(image, ctx->args[0], ctx->args[1], true);
            break;
        case 403: /* clock_gettime64 (64-bit timespec!) */
            ret = r3_sys_clock_gettime_generic(image, ctx->args[0], ctx->args[1], false);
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
            ret = r3_sys_nanosleep_generic(image, ctx->args[2], ctx->args[3], true);
            break;
        case 407: /* clock_nanosleep_time64 */
            ret = r3_sys_nanosleep_generic(image, ctx->args[2], ctx->args[3], false);
            break;
        case 370: /* sendmsg (32-bit msghdr) */
            ret = sys_sendrecvmsg32(image, (int)ctx->args[0], ctx->args[1], (uint32_t)ctx->args[2], false);
            break;
        case 372: /* recvmsg (32-bit msghdr) */
            ret = sys_sendrecvmsg32(image, (int)ctx->args[0], ctx->args[1], (uint32_t)ctx->args[2], true);
            break;
        case 11: /* execve (32-bit) */
            ret = r3_sys_execve(image, ctx, ctx->args[0], ctx->args[1], ctx->args[2], true);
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

