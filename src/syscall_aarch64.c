#include "syscall_internal.h"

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


int64_t r3_syscall_aarch64(R3_GuestImage *image, R3_SyscallContext *ctx) {
    int64_t ret = -LINUX_ENOSYS;
    uint64_t orig_nr = ctx->number;

    if (orig_nr == 160 /* uname */) {
        ret = r3_sys_uname(image, ctx->args[0], "aarch64");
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
            case 34:  mapped = 258; break; /* mkdirat */
            case 35:  mapped = 263; break; /* unlinkat */
            case 36:  mapped = 266; break; /* symlinkat */
            case 38:  mapped = 264; break; /* renameat */
            case 48:  mapped = 269; break; /* faccessat */
            case 49:  mapped = 80;  break; /* chdir */
            case 53:  mapped = 268; break; /* fchmodat */
            case 54:  mapped = 260; break; /* fchownat */
            case 56:  return r3_sys_openat_arch(image, (int)ctx->args[0], ctx->args[1], (int)ctx->args[2], (int)ctx->args[3], true); /* openat */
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
