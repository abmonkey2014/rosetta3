#include "syscall_internal.h"
#ifndef _WIN32
#include <sys/ioctl.h>
#include <termios.h>
#endif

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


int64_t r3_syscall_x86_64(R3_GuestImage *image, R3_SyscallContext *ctx) {
    int64_t ret = -LINUX_ENOSYS;
    switch (ctx->number) {
        case 0: /* read */
            ret = r3_sys_read(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 1: /* write */
            ret = r3_sys_write(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 2: /* open */
            ret = r3_sys_openat(image, -100, ctx->args[0], (int)ctx->args[1], (int)ctx->args[2]);
            break;
        case 3: /* close */
            if (ctx->cpu && ctx->cpu->is_vfork && ctx->cpu->vfork_state) {
                r3_vfork_record_fd_op(ctx->cpu, R3_VFORK_FD_CLOSE, (int)ctx->args[0], 0);
                ret = 0;
                break;
            }
            r3_dir_close_fd((int)ctx->args[0]);
            r3_eventfd_on_close((int)ctx->args[0]);
            ret = close((int)ctx->args[0]) < 0 ? r3_map_darwin_errno(errno) : 0;
            break;
        case 4: /* stat */
        case 6: /* lstat */ {
            char raw_path[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], raw_path, sizeof(raw_path))) {
                ret = -EFAULT;
                break;
            }
            r3_resolve_guest_path(image, raw_path, path, sizeof(path));
            struct stat st;
            int rc = (ctx->number == 4) ? stat(path, &st) : lstat(path, &st);
            if (rc != 0) { ret = r3_map_darwin_errno(errno); break; }
            struct linux_stat_x86_64 lst;
            r3_fill_linux_stat64_x86_64(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 5: /* fstat */ {
            struct stat st;
            if (fstat((int)ctx->args[0], &st) != 0) { ret = r3_map_darwin_errno(errno); break; }
            struct linux_stat_x86_64 lst;
            r3_fill_linux_stat64_x86_64(&lst, &st);
            ret = r3_mem_write(image, ctx->args[1], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 8: /* lseek */ {
            off_t off = lseek((int)ctx->args[0], (off_t)ctx->args[1], (int)ctx->args[2]);
            ret = off < 0 ? r3_map_darwin_errno(errno) : (int64_t)off;
            break;
        }
        case 9: /* mmap */
            ret = r3_sys_mmap(image, ctx->args[0], ctx->args[1], ctx->args[2],
                           ctx->args[3], (int64_t)ctx->args[4], ctx->args[5]);
            break;
        case 10: /* mprotect */ {
            uint32_t pflags = r3_prot_to_pf(ctx->args[2]);
            ret = r3_mem_mprotect(image, ctx->args[0], (size_t)ctx->args[1], pflags) == 0 ? 0 : -LINUX_EINVAL;
            break;
        }
        case 11: /* munmap */
            ret = r3_mem_munmap(image, ctx->args[0], (size_t)ctx->args[1]) == 0 ? 0 : -LINUX_EINVAL;
            break;
        case 13: /* rt_sigaction */
            ret = r3_sys_rt_sigaction(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 15: /* rt_sigreturn */ {
            if (ctx->cpu) {
                uint64_t sp = ctx->cpu->gpr[R3_REG_RSP];
                R3_SigFrame64 frame;
                if (r3_mem_read(image, sp, &frame, sizeof(frame))) {
                    ctx->cpu->rip = frame.rip;
                    ctx->cpu->rflags = frame.rflags;
                    for (int g = 0; g < 16; g++) ctx->cpu->gpr[g] = frame.gpr[g];
                    memcpy(ctx->cpu->xmm, frame.xmm, sizeof(ctx->cpu->xmm));
                    memcpy(ctx->cpu->fpu_st, frame.fpu_st, sizeof(ctx->cpu->fpu_st));
                    ctx->cpu->fpu_top = frame.fpu_top;
                    ctx->cpu->fpu_cw = frame.fpu_cw;
                    ctx->cpu->fpu_sw = frame.fpu_sw;
                    ret = (int64_t)ctx->cpu->gpr[R3_REG_RAX];
                    break;
                }
            }
            ret = 0;
            break;
        }
        case 14: /* rt_sigprocmask */
        case 131: /* sigaltstack */
        case 157: /* prctl */
        case 273: /* set_robust_list */
            ret = 0;
            break;
        case 105: /* setuid */
#ifdef _WIN32
            ret = (ctx->args[0] == 1000) ? 0 : -EPERM;
#else
            ret = setuid((uid_t)ctx->args[0]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        case 106: /* setgid */
#ifdef _WIN32
            ret = (ctx->args[0] == 1000) ? 0 : -EPERM;
#else
            ret = setgid((gid_t)ctx->args[0]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        case 334: /* rseq: returning -ENOSYS cleanly lets glibc 2.35+ fall back gracefully */
            ret = -LINUX_ENOSYS;
            break;
        case 16: /* ioctl */ {
            int fd = (int)ctx->args[0];
            uint64_t req = ctx->args[1];
            uint64_t argp = ctx->args[2];
#ifndef _WIN32
            if (req == 0x5413 /* Linux TIOCGWINSZ */) {
                struct winsize ws;
                if (ioctl(fd, TIOCGWINSZ, &ws) == 0) {
                    ret = r3_mem_write(image, argp, &ws, sizeof(ws)) ? 0 : -EFAULT;
                } else {
                    ret = -ENOTTY;
                }
            } else if (req == 0x5401 /* Linux TCGETS */) {
                struct termios t;
                if (tcgetattr(fd, &t) == 0) {
                    struct {
                        uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
                        uint8_t  c_line;
                        uint8_t  c_cc[32];
                        uint32_t c_ispeed, c_ospeed;
                    } lt;
                    memset(&lt, 0, sizeof(lt));
                    if (t.c_iflag & ICRNL) lt.c_iflag |= 0x0100U;
                    if (t.c_iflag & IXON)  lt.c_iflag |= 0x0400U;
                    if (t.c_oflag & OPOST) lt.c_oflag |= 0x0001U;
                    if (t.c_oflag & ONLCR) lt.c_oflag |= 0x0004U;
                    lt.c_cflag = 0x00BFU; /* CS8 | CREAD | B38400 */
                    if (t.c_lflag & ISIG)   lt.c_lflag |= 0x0001U;
                    if (t.c_lflag & ICANON) lt.c_lflag |= 0x0002U;
                    if (t.c_lflag & ECHO)   lt.c_lflag |= 0x0008U;
                    if (t.c_lflag & ECHOE)  lt.c_lflag |= 0x0010U;
                    if (t.c_lflag & ECHOK)  lt.c_lflag |= 0x0020U;
                    if (t.c_lflag & IEXTEN) lt.c_lflag |= 0x8000U;
                    lt.c_cc[0] = t.c_cc[VINTR];
                    lt.c_cc[1] = t.c_cc[VQUIT];
                    lt.c_cc[2] = t.c_cc[VERASE];
                    lt.c_cc[3] = t.c_cc[VKILL];
                    lt.c_cc[4] = t.c_cc[VEOF];
                    lt.c_cc[5] = t.c_cc[VTIME];
                    lt.c_cc[6] = t.c_cc[VMIN];
                    lt.c_cc[8] = t.c_cc[VSTART];
                    lt.c_cc[9] = t.c_cc[VSTOP];
                    lt.c_cc[10] = t.c_cc[VSUSP];
                    ret = r3_mem_write(image, argp, &lt, sizeof(lt)) ? 0 : -EFAULT;
                } else {
                    ret = -ENOTTY;
                }
            } else if (req == 0x5421 /* Linux FIONBIO */) {
                int nb = 0;
                if (!r3_mem_read(image, argp, &nb, sizeof(nb))) { ret = -EFAULT; break; }
                int fl = fcntl(fd, F_GETFL);
                if (fl < 0) { ret = r3_map_darwin_errno(errno); break; }
                ret = fcntl(fd, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK)) < 0
                    ? r3_map_darwin_errno(errno) : 0;
            } else {
                ret = -ENOTTY;
            }
#else
            (void)fd; (void)req; (void)argp;
            ret = -ENOTTY;
#endif
            break;
        }
        case 12: /* brk */
            ret = r3_sys_brk(image, ctx->args[0]);
            break;
        case 17: /* pread64 */ {
            if (ctx->args[2] == 0) { ret = 0; break; }
            uint8_t *stage = malloc((size_t)ctx->args[2]);
            if (!stage) { ret = -ENOMEM; break; }
            ssize_t n = pread((int)ctx->args[0], stage, (size_t)ctx->args[2], (off_t)ctx->args[3]);
            if (n < 0) {
                int e = errno;
                free(stage);
                ret = r3_map_darwin_errno(e);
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
            ret = n < 0 ? r3_map_darwin_errno(e) : (int64_t)n;
            break;
        }
        case 19: /* readv */
            ret = r3_sys_readv_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], false);
            break;
        case 20: /* writev */
            ret = r3_sys_writev_generic(image, (int)ctx->args[0], ctx->args[1], ctx->args[2], false);
            break;
        case 21: /* access */ {
            char raw_path[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw_path, path, sizeof(path));
            ret = access(path, (int)ctx->args[1]) < 0 ? r3_map_darwin_errno(errno) : 0;
            break;
        }
        case 22: /* pipe */
            ret = r3_sys_pipe2(image, ctx->args[0], 0);
            break;
        case 24: /* sched_yield */
            sched_yield();
            ret = 0;
            break;
        case 32: /* dup */ {
            int nfd = dup((int)ctx->args[0]);
            ret = nfd < 0 ? r3_map_darwin_errno(errno) : (int64_t)nfd;
            break;
        }
        case 33: /* dup2 */ {
            if (ctx->cpu && ctx->cpu->is_vfork && ctx->cpu->vfork_state) {
                r3_vfork_record_fd_op(ctx->cpu, R3_VFORK_FD_DUP2, (int)ctx->args[0], (int)ctx->args[1]);
                ret = (int64_t)ctx->args[1];
                break;
            }
            int nfd = dup2((int)ctx->args[0], (int)ctx->args[1]);
            ret = nfd < 0 ? r3_map_darwin_errno(errno) : (int64_t)nfd;
            break;
        }
        case 292: /* dup3 */ {
            int oldfd = (int)ctx->args[0], newfd = (int)ctx->args[1];
            if (oldfd == newfd) { ret = -LINUX_EINVAL; break; }
            if (ctx->cpu && ctx->cpu->is_vfork && ctx->cpu->vfork_state) {
                r3_vfork_record_fd_op(ctx->cpu, R3_VFORK_FD_DUP2, oldfd, newfd);
                ret = (int64_t)newfd;
                break;
            }
            int nfd = dup2(oldfd, newfd);
            if (nfd >= 0 && (ctx->args[2] & LINUX_O_CLOEXEC)) {
                fcntl(nfd, F_SETFD, FD_CLOEXEC);
            }
            ret = nfd < 0 ? r3_map_darwin_errno(errno) : (int64_t)nfd;
            break;
        }
        case 293: /* pipe2 */
            ret = r3_sys_pipe2(image, ctx->args[0], (int)ctx->args[1]);
            break;
        case 35: /* nanosleep */
            ret = r3_sys_nanosleep_generic(image, ctx->args[0], ctx->args[1], false);
            break;
        case 230: /* clock_nanosleep */
            ret = r3_sys_nanosleep_generic(image, ctx->args[2], ctx->args[3], false);
            break;
        case 56: /* clone (x86_64: flags, child_stack, ptid, ctid, newtls) */
            ret = r3_sys_clone_common(image, ctx, ctx->args[0], ctx->args[1],
                                   ctx->args[2], ctx->args[3], ctx->args[4], false);
            break;
        case 57: /* fork */
        case 58: /* vfork */
            ret = r3_sys_clone_common(image, ctx, SIGCHLD, 0, 0, 0, 0, false);
            break;
        case 59: /* execve */
            ret = r3_sys_execve(image, ctx, ctx->args[0], ctx->args[1], ctx->args[2], false);
            break;
        case 61: /* wait4 */ {
            int status = 0;
            pid_t p = waitpid((pid_t)(int)ctx->args[0], &status, (int)ctx->args[2]);
            if (p < 0) { ret = r3_map_darwin_errno(errno); break; }
            if (ctx->args[1] != 0) {
                r3_mem_write_u32(image, ctx->args[1], (uint32_t)r3_translate_host_wait_status(status));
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
                ret = nfd < 0 ? r3_map_darwin_errno(errno) : (int64_t)nfd;
            } else if (cmd == 1030 /* F_DUPFD_CLOEXEC */) {
#ifdef _WIN32
                int nfd = _dup(fd);
#else
                int nfd = fcntl(fd, F_DUPFD_CLOEXEC, (int)ctx->args[2]);
#endif
                ret = nfd < 0 ? r3_map_darwin_errno(errno) : (int64_t)nfd;
            } else if (cmd == 3 /* F_GETFL */) {
#ifdef _WIN32
                ret = 0;
#else
                int fl = fcntl(fd, F_GETFL);
                if (fl < 0) { ret = r3_map_darwin_errno(errno); break; }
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
                ret = fl < 0 ? r3_map_darwin_errno(errno) : (int64_t)fl;
#endif
            } else if (cmd == 2 /* F_SETFD */) {
#ifdef _WIN32
                ret = 0;
#else
                ret = fcntl(fd, F_SETFD, (int)ctx->args[2]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            } else if (cmd == 4 /* F_SETFL */) {
#ifdef _WIN32
                ret = 0;
#else
                int lflags = (int)ctx->args[2];
                int dflags = 0;
                if (lflags & LINUX_O_NONBLOCK) dflags |= O_NONBLOCK;
                if (lflags & LINUX_O_APPEND)   dflags |= O_APPEND;
                ret = fcntl(fd, F_SETFL, dflags) < 0 ? r3_map_darwin_errno(errno) : 0;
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
            ret = _commit((int)ctx->args[0]) < 0 ? r3_map_darwin_errno(errno) : 0;
#else
            ret = fsync((int)ctx->args[0]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 76: /* truncate */ {
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
#ifdef _WIN32
            int fd = _open(path, _O_RDWR | _O_BINARY);
            if (fd < 0) { ret = r3_map_darwin_errno(errno); break; }
            int rc = _chsize_s(fd, (__int64)ctx->args[1]);
            _close(fd);
            ret = rc != 0 ? -LINUX_EINVAL : 0;
#else
            ret = truncate(path, (off_t)ctx->args[1]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 77: /* ftruncate */ {
#ifdef _WIN32
            ret = _chsize_s((int)ctx->args[0], (__int64)ctx->args[1]) != 0 ? -LINUX_EINVAL : 0;
#else
            ret = ftruncate((int)ctx->args[0], (off_t)ctx->args[1]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 82: /* rename */
        case 264: /* renameat */ {
            int olddir = (ctx->number == 264) ? (int)ctx->args[0] : -100;
            uint64_t old_va = (ctx->number == 82) ? ctx->args[0] : ctx->args[1];
            int newdir = (ctx->number == 264) ? (int)ctx->args[2] : -100;
            uint64_t new_va = (ctx->number == 82) ? ctx->args[1] : ctx->args[3];
            char rold[1024], rnew[1024], pold[1024], pnew[1024];
            if (!r3_copy_guest_cstr(image, old_va, rold, sizeof(rold)) ||
                !r3_copy_guest_cstr(image, new_va, rnew, sizeof(rnew))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, rold, pold, sizeof(pold));
            r3_resolve_guest_path(image, rnew, pnew, sizeof(pnew));
#ifdef _WIN32
            (void)olddir; (void)newdir;
            ret = rename(pold, pnew) < 0 ? r3_map_darwin_errno(errno) : 0;
#else
            int rc = renameat(olddir == -100 ? AT_FDCWD : olddir, pold,
                              newdir == -100 ? AT_FDCWD : newdir, pnew);
            ret = rc < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 83: /* mkdir */
        case 258: /* mkdirat */ {
            int dirfd = (ctx->number == 258) ? (int)ctx->args[0] : -100;
            uint64_t pva = (ctx->number == 83) ? ctx->args[0] : ctx->args[1];
            mode_t mode = (mode_t)((ctx->number == 83) ? ctx->args[1] : ctx->args[2]);
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, pva, raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
#ifdef _WIN32
            (void)dirfd; (void)mode;
            ret = mkdir(path, mode) < 0 ? r3_map_darwin_errno(errno) : 0;
#else
            ret = mkdirat(dirfd == -100 ? AT_FDCWD : dirfd, path, mode) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 84: /* rmdir */ {
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
            ret = rmdir(path) < 0 ? r3_map_darwin_errno(errno) : 0;
            break;
        }
        case 87: /* unlink */
        case 263: /* unlinkat */ {
            int dirfd = (ctx->number == 263) ? (int)ctx->args[0] : -100;
            uint64_t pva = (ctx->number == 87) ? ctx->args[0] : ctx->args[1];
            int flags = (ctx->number == 263) ? (int)ctx->args[2] : 0;
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, pva, raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
#ifdef _WIN32
            (void)dirfd;
            int rc = (flags & 0x200 /* AT_REMOVEDIR */) ? rmdir(path) : unlink(path);
#else
            int hflags = (flags & 0x200 /* AT_REMOVEDIR */) ? AT_REMOVEDIR : 0;
            int rc = unlinkat(dirfd == -100 ? AT_FDCWD : dirfd, path, hflags);
#endif
            ret = rc < 0 ? r3_map_darwin_errno(errno) : 0;
            break;
        }
        case 88: /* symlink */
        case 266: /* symlinkat */ {
#ifdef _WIN32
            ret = -LINUX_ENOSYS;
#else
            uint64_t tva = ctx->args[0];
            int dirfd = (ctx->number == 266) ? (int)ctx->args[1] : -100;
            uint64_t lva = (ctx->number == 88) ? ctx->args[1] : ctx->args[2];
            char tgt[1024], rlnk[1024], plnk[1024];
            if (!r3_copy_guest_cstr(image, tva, tgt, sizeof(tgt)) ||
                !r3_copy_guest_cstr(image, lva, rlnk, sizeof(rlnk))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, rlnk, plnk, sizeof(plnk));
            ret = symlinkat(tgt, dirfd == -100 ? AT_FDCWD : dirfd, plnk) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 90: /* chmod */
        case 268: /* fchmodat */ {
            int dirfd = (ctx->number == 268) ? (int)ctx->args[0] : -100;
            uint64_t pva = (ctx->number == 90) ? ctx->args[0] : ctx->args[1];
            mode_t mode = (mode_t)((ctx->number == 90) ? ctx->args[1] : ctx->args[2]);
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, pva, raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
#ifdef _WIN32
            (void)dirfd;
            ret = chmod(path, mode) < 0 ? r3_map_darwin_errno(errno) : 0;
#else
            ret = fchmodat(dirfd == -100 ? AT_FDCWD : dirfd, path, mode, 0) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 91: /* fchmod */
#ifdef _WIN32
            ret = 0;
#else
            ret = fchmod((int)ctx->args[0], (mode_t)ctx->args[1]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        case 92: /* chown */
        case 94: /* lchown */ {
#ifdef _WIN32
            ret = 0;
#else
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
            uid_t uid = (uid_t)(int32_t)ctx->args[1];
            gid_t gid = (gid_t)(int32_t)ctx->args[2];
            int rc = (ctx->number == 94) ? lchown(path, uid, gid) : chown(path, uid, gid);
            ret = rc < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 93: /* fchown */
#ifdef _WIN32
            ret = 0;
#else
            ret = fchown((int)ctx->args[0], (uid_t)(int32_t)ctx->args[1], (gid_t)(int32_t)ctx->args[2]) < 0
                ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        case 260: /* fchownat */ {
#ifdef _WIN32
            ret = 0;
#else
            int dirfd = (int)ctx->args[0];
            char raw[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[1], raw, sizeof(raw))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw, path, sizeof(path));
            uid_t uid = (uid_t)(int32_t)ctx->args[2];
            gid_t gid = (gid_t)(int32_t)ctx->args[3];
            int lflags = (int)ctx->args[4];
            int hflags = (lflags & 0x100 /* AT_SYMLINK_NOFOLLOW */) ? AT_SYMLINK_NOFOLLOW : 0;
            ret = fchownat(dirfd == -100 ? AT_FDCWD : dirfd, path, uid, gid, hflags) < 0
                ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 62: /* kill */ {
            int lsig = (int)ctx->args[1];
            if (lsig < 0 || lsig > 64) { ret = -LINUX_EINVAL; break; }
#ifdef _WIN32
            ret = (lsig == 0) ? 0 : -LINUX_ENOSYS;
#else
            int hsig = (lsig == 0) ? 0 : r3_translate_linux_signal(lsig);
            if (hsig < 0) { ret = -LINUX_EINVAL; break; }
            pid_t pid = (pid_t)(int)ctx->args[0];
            if (ctx->number != 62 && pid <= 0) pid = getpid();
            ret = kill(pid, hsig) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 79: /* getcwd */
            ret = r3_sys_getcwd(image, ctx->args[0], ctx->args[1]);
            break;
        case 80: /* chdir */ {
            char path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[0], path, sizeof(path))) { ret = -EFAULT; break; }
            ret = chdir(path) < 0 ? r3_map_darwin_errno(errno) : 0;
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
            ret = _chdir(use_p) < 0 ? r3_map_darwin_errno(errno) : 0;
#else
            ret = fchdir((int)ctx->args[0]) < 0 ? r3_map_darwin_errno(errno) : 0;
#endif
            break;
        }
        case 89: /* readlink */
        case 267: /* readlinkat */ {
            uint64_t path_va = (ctx->number == 89) ? ctx->args[0] : ctx->args[1];
            uint64_t buf_va  = (ctx->number == 89) ? ctx->args[1] : ctx->args[2];
            uint64_t bufsiz  = (ctx->number == 89) ? ctx->args[2] : ctx->args[3];
            char raw_path[1024], path[1024];
            if (!r3_copy_guest_cstr(image, path_va, raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            if (strcmp(raw_path, "/proc/self/exe") == 0) {
                size_t elen = strlen(image->exe_path);
                if (elen > bufsiz) elen = (size_t)bufsiz;
                ret = r3_mem_write(image, buf_va, image->exe_path, elen) ? (int64_t)elen : -EFAULT;
                break;
            }
            r3_resolve_guest_path(image, raw_path, path, sizeof(path));
            char host_link[1024];
            size_t cap = bufsiz < sizeof(host_link) ? (size_t)bufsiz : sizeof(host_link);
            ssize_t n = readlink(path, host_link, cap);
            if (n < 0) { ret = r3_map_darwin_errno(errno); break; }
            ret = r3_mem_write(image, buf_va, host_link, (size_t)n) ? (int64_t)n : -EFAULT;
            break;
        }
        case 95: /* umask */
            ret = (int64_t)umask((mode_t)ctx->args[0]);
            break;
        case 96: /* gettimeofday */ {
            struct timeval tv;
            if (gettimeofday(&tv, NULL) != 0) { ret = r3_map_darwin_errno(errno); break; }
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
            ret = r3_sys_prlimit64(image, (int)ctx->args[0], 0, ctx->args[1]);
            break;
        case 98: /* getrusage */ {
            int who = (int)ctx->args[0];
            uint64_t ru_va = ctx->args[1];
            int64_t lru[18];
            memset(lru, 0, sizeof(lru));
#ifndef _WIN32
            struct rusage ru;
            int hwho = (who == -1) ? RUSAGE_CHILDREN : RUSAGE_SELF;
            if (getrusage(hwho, &ru) == 0) {
                lru[0] = (int64_t)ru.ru_utime.tv_sec;
                lru[1] = (int64_t)ru.ru_utime.tv_usec;
                lru[2] = (int64_t)ru.ru_stime.tv_sec;
                lru[3] = (int64_t)ru.ru_stime.tv_usec;
                lru[4] = (int64_t)(ru.ru_maxrss / 1024); /* macOS bytes -> Linux KB */
            }
#else
            (void)who;
#endif
            ret = r3_mem_write(image, ru_va, lru, sizeof(lru)) ? 0 : -EFAULT;
            break;
        }
        case 99: /* sysinfo */
            ret = r3_sys_sysinfo(image, ctx->args[0], false);
            break;
        case 100: /* times */ {
            uint64_t tms_va = ctx->args[0];
            int64_t ltms[4] = {1, 1, 0, 0};
            if (tms_va != 0 && !r3_mem_write(image, tms_va, ltms, sizeof(ltms))) {
                ret = -EFAULT;
            } else {
                ret = 100;
            }
            break;
        }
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
                if (!r3_copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
                r3_resolve_guest_path(image, raw, path, sizeof(path));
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
                if (!r3_copy_guest_cstr(image, ctx->args[0], raw, sizeof(raw))) { ret = -EFAULT; break; }
                r3_resolve_guest_path(image, raw, path, sizeof(path));
                rc = statfs(path, &sfs);
            } else {
                rc = fstatfs((int)ctx->args[0], &sfs);
            }
            if (rc != 0) { ret = r3_map_darwin_errno(errno); break; }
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
                ret = n < 0 ? r3_map_darwin_errno(errno) : (int64_t)n;
            } else {
                gid_t *gids = calloc((size_t)size, sizeof(gid_t));
                if (!gids) { ret = -ENOMEM; break; }
                int n = getgroups(size, gids);
                if (n < 0) { int e = errno; free(gids); ret = r3_map_darwin_errno(e); break; }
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
        case 200: /* tkill */
            ret = r3_sys_tkill(image, (int)ctx->args[0], (int)ctx->args[1]);
            break;
        case 234: /* tgkill */
            ret = r3_sys_tkill(image, (int)ctx->args[1], (int)ctx->args[2]);
            break;
        case 202: /* futex */
            ret = r3_sys_futex(image, ctx->args[0], (int)ctx->args[1], (uint32_t)ctx->args[2],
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
            ret = r3_sys_epoll_create();
            break;
        case 233: /* epoll_ctl */
            ret = r3_sys_epoll_ctl(image, (int)ctx->args[0], (int)ctx->args[1],
                                (int)ctx->args[2], ctx->args[3]);
            break;
        case 232: /* epoll_wait */
        case 281: /* epoll_pwait */
            ret = r3_sys_epoll_wait(image, (int)ctx->args[0], ctx->args[1],
                                 (int)ctx->args[2], (int)ctx->args[3]);
            break;
        case 284: /* eventfd */
            ret = r3_sys_eventfd((unsigned int)ctx->args[0], 0);
            break;
        case 285: /* fallocate */ {
            int fd = (int)ctx->args[0];
            int mode = (int)ctx->args[1];
            off_t off = (off_t)ctx->args[2];
            off_t len = (off_t)ctx->args[3];
            if (mode == 0 && off >= 0 && len >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && st.st_size < off + len) {
                    ret = ftruncate(fd, off + len) < 0 ? r3_map_darwin_errno(errno) : 0;
                } else {
                    ret = 0;
                }
            } else {
                ret = 0;
            }
            break;
        }
        case 290: /* eventfd2 */
            ret = r3_sys_eventfd((unsigned int)ctx->args[0], (int)ctx->args[1]);
            break;
        case 217: /* getdents64 */
            ret = r3_sys_getdents64(image, (int)ctx->args[0], ctx->args[1], ctx->args[2]);
            break;
        case 262: /* newfstatat */ {
            int dirfd = (int)ctx->args[0];
            char raw_path[1024] = {0};
            if (!r3_copy_guest_cstr(image, ctx->args[1], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            int flags = (int)ctx->args[3];
            struct stat st;
            int rc;
            if ((flags & 0x1000 /* AT_EMPTY_PATH */) && raw_path[0] == '\0') {
                rc = fstat(dirfd, &st);
            } else {
                char path[1024];
                r3_resolve_guest_path(image, raw_path, path, sizeof(path));
#ifdef _WIN32
                rc = stat(path, &st);
#else
                int dflags = (flags & 0x100 /* AT_SYMLINK_NOFOLLOW */) ? AT_SYMLINK_NOFOLLOW : 0;
                rc = (dirfd == -100 || path[0] == '/')
                    ? ((dflags & AT_SYMLINK_NOFOLLOW) ? lstat(path, &st) : stat(path, &st))
                    : fstatat(dirfd, path, &st, dflags);
#endif
            }
            if (rc != 0) { ret = r3_map_darwin_errno(errno); break; }
            struct linux_stat_x86_64 lst;
            r3_fill_linux_stat64_x86_64(&lst, &st);
            ret = r3_mem_write(image, ctx->args[2], &lst, sizeof(lst)) ? 0 : -EFAULT;
            break;
        }
        case 269: /* faccessat */
        case 439: /* faccessat2 */ {
            char raw_path[1024], path[1024];
            if (!r3_copy_guest_cstr(image, ctx->args[1], raw_path, sizeof(raw_path))) { ret = -EFAULT; break; }
            r3_resolve_guest_path(image, raw_path, path, sizeof(path));
            int dirfd = (int)ctx->args[0];
#ifdef _WIN32
            (void)dirfd;
            int rc = access(path, (int)ctx->args[2]);
#else
            int rc = (dirfd == -100 || path[0] == '/')
                ? access(path, (int)ctx->args[2])
                : faccessat(dirfd, path, (int)ctx->args[2], 0);
#endif
            ret = rc < 0 ? r3_map_darwin_errno(errno) : 0;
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
            ret = r3_sys_uname(image, ctx->args[0], image->is_32bit ? "i686" : "x86_64");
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
            ret = r3_sys_clock_gettime_generic(image, ctx->args[0], ctx->args[1], false);
            break;
        case 229: /* clock_getres */
            if (ctx->args[1] != 0) {
                r3_mem_write_u64(image, ctx->args[1], 0);
                r3_mem_write_u64(image, ctx->args[1] + 8, 1);
            }
            ret = 0;
            break;
        case 257: /* openat */
            ret = r3_sys_openat(image, (int)ctx->args[0], ctx->args[1], (int)ctx->args[2], (int)ctx->args[3]);
            break;
        case 302: /* prlimit64 */
            ret = r3_sys_prlimit64(image, (int)ctx->args[1], ctx->args[2], ctx->args[3]);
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
            ret = r3_sys_statx(image, (int)ctx->args[0], ctx->args[1], (int)ctx->args[2], ctx->args[4]);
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
            ret = fd < 0 ? r3_map_darwin_errno(errno) : (int64_t)fd;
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
                ret = r3_map_darwin_errno(errno);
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
                ret = rc < 0 ? r3_map_darwin_errno(errno) : 0;
            } else {
                ret = -LINUX_EAFNOSUPPORT;
            }
            break;
        }
        case 44: /* sendto */ {
            int fd = (int)ctx->args[0];
            size_t len = (size_t)ctx->args[2];
            uint8_t stack_buf[4096];
            stack_buf[0] = 0;
            uint8_t *buf = len == 0 ? stack_buf : (len <= sizeof(stack_buf) ? stack_buf : malloc(len));
            if (!buf) { ret = -ENOMEM; break; }
            if (len > 0 && !r3_mem_read(image, ctx->args[1], buf, len)) {
                if (buf != stack_buf) free(buf);
                ret = -EFAULT;
                break;
            }
            int dmsg_flags = (ctx->args[3] & 0x40) ? MSG_DONTWAIT : 0;
            ssize_t n = send(fd, (const char *)buf, len, dmsg_flags);
            int e = errno;
            if (buf != stack_buf) free(buf);
            ret = n < 0 ? r3_map_darwin_errno(e) : (int64_t)n;
            break;
        }
        case 45: /* recvfrom */ {
            int fd = (int)ctx->args[0];
            size_t len = (size_t)ctx->args[2];
            uint8_t stack_buf[4096];
            uint8_t *buf = len == 0 ? stack_buf : (len <= sizeof(stack_buf) ? stack_buf : malloc(len));
            if (!buf) { ret = -ENOMEM; break; }
            int dmsg_flags = (ctx->args[3] & 0x40) ? MSG_DONTWAIT : 0;
            ssize_t n = recv(fd, (char *)buf, len, dmsg_flags);
            int e = errno;
            if (n > 0 && !r3_mem_write(image, ctx->args[1], buf, (size_t)n)) {
                if (buf != stack_buf) free(buf);
                ret = -EFAULT;
                break;
            }
            if (buf != stack_buf) free(buf);
            ret = n < 0 ? r3_map_darwin_errno(e) : (int64_t)n;
            break;
        }
        case 48: /* shutdown */
            ret = shutdown((int)ctx->args[0], (int)ctx->args[1]) < 0 ? r3_map_darwin_errno(errno) : 0;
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
            uint64_t *g_bases = iovlen > 0 ? calloc((size_t)iovlen, sizeof(uint64_t)) : NULL;
            if (iovlen > 0 && (!hiov || !g_bases)) { free(hiov); free(g_bases); ret = -ENOMEM; break; }
            bool ok = true;
            for (uint64_t i = 0; i < iovlen; i++) {
                uint64_t base = 0, len = 0;
                if (!r3_mem_read_u64(image, iov_va + i * 16, &base) ||
                    !r3_mem_read_u64(image, iov_va + i * 16 + 8, &len)) {
                    ok = false; break;
                }
                g_bases[i] = base;
                if (len > 0) {
                    hiov[i].iov_base = malloc((size_t)len);
                    if (!hiov[i].iov_base) { ok = false; break; }
                    if (ctx->number == 46 && !r3_mem_read(image, base, hiov[i].iov_base, (size_t)len)) {
                        ok = false; break;
                    }
                }
                hiov[i].iov_len = (size_t)len;
            }
            if (!ok) {
                for (uint64_t i = 0; i < iovlen; i++) free(hiov[i].iov_base);
                free(hiov); free(g_bases);
                ret = -EFAULT; break;
            }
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
            int saved_err = errno;
            if (n > 0 && ctx->number == 47) {
                ssize_t rem = n;
                for (uint64_t i = 0; i < iovlen && rem > 0; i++) {
                    size_t chunk = (size_t)rem < hiov[i].iov_len ? (size_t)rem : hiov[i].iov_len;
                    if (chunk > 0 && !r3_mem_write(image, g_bases[i], hiov[i].iov_base, chunk)) {
                        n = -1;
                        saved_err = EFAULT;
                        break;
                    }
                    rem -= (ssize_t)chunk;
                }
            }
            for (uint64_t i = 0; i < iovlen; i++) free(hiov[i].iov_base);
            free(hiov);
            free(g_bases);
            if (n >= 0 && ctx->number == 47) {
                r3_mem_write_u64(image, msg_va + 40, 0);
                r3_mem_write_u32(image, msg_va + 48, 0);
            }
            ret = n < 0 ? r3_map_darwin_errno(saved_err) : (int64_t)n;
            break;
        }
        case 51: /* getsockname */
        case 52: /* getpeername */ {
            int fd = (int)ctx->args[0];
            uint64_t addr_va = ctx->args[1];
            uint64_t len_va  = ctx->args[2];
            uint32_t ulen = 0;
            if (!r3_mem_read_u32(image, len_va, &ulen)) { ret = -EFAULT; break; }
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            socklen_t slen = sizeof(ss);
            int r = (ctx->number == 51)
                ? getsockname(fd, (struct sockaddr *)&ss, &slen)
                : getpeername(fd, (struct sockaddr *)&ss, &slen);
            if (r < 0) { ret = r3_map_darwin_errno(errno); break; }
            uint8_t lss[128];
            memset(lss, 0, sizeof(lss));
            uint16_t lfam = (uint16_t)ss.ss_family;
            size_t copy_len = (slen > 0 && (size_t)slen > sizeof(lss)) ? sizeof(lss) : (slen > 0 ? (size_t)slen : 0);
            memcpy(lss, &ss, copy_len);
#ifndef _WIN32
            if (ss.ss_family == AF_INET6) lfam = 10; /* Linux AF_INET6 */
            if (copy_len >= sizeof(lfam)) memcpy(lss, &lfam, sizeof(lfam)); /* overwrite Darwin (len, family) with Linux uint16_t sa_family */
#else
            (void)lfam;
#endif
            uint32_t out_len = ulen < (uint32_t)copy_len ? ulen : (uint32_t)copy_len;
            if (out_len > 0 && !r3_mem_write(image, addr_va, lss, out_len)) { ret = -EFAULT; break; }
            if (!r3_mem_write_u32(image, len_va, (uint32_t)slen)) { ret = -EFAULT; break; }
            ret = 0;
            break;
        }
        case 53: /* socketpair */ {
#ifdef _WIN32
            ret = -LINUX_ENOSYS;
#else
            int dom = (int)ctx->args[0];
            int typ = (int)ctx->args[1] & 0xF;
            int proto = (int)ctx->args[2];
            int hdom = (dom == 1) ? AF_UNIX : ((dom == 10) ? AF_INET6 : dom);
            int htyp = (typ == 5 /* SOCK_SEQPACKET */) ? SOCK_STREAM : typ;
            int sv[2] = {-1, -1};
            if (socketpair(hdom, htyp, proto, sv) < 0) {
                ret = r3_map_darwin_errno(errno);
            } else {
                int32_t gsv[2] = {sv[0], sv[1]};
                if (!r3_mem_write(image, ctx->args[3], gsv, sizeof(gsv))) {
                    close(sv[0]); close(sv[1]);
                    ret = -EFAULT;
                } else {
                    ret = 0;
                }
            }
#endif
            break;
        }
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
