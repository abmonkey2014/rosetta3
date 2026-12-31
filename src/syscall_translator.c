#include "syscall_internal.h"

int64_t r3_map_darwin_errno(int e) {
    switch (e) {
        case 0:            return 0;
        case EAGAIN:       return -LINUX_EAGAIN;
#if defined(EDEADLK) && EDEADLK != 35
        case EDEADLK:      return -35;
#endif
        case ENAMETOOLONG: return -LINUX_ENAMETOOLONG;
#if defined(ENOLCK) && ENOLCK != 37
        case ENOLCK:       return -37;
#endif
        case ENOSYS:       return -LINUX_ENOSYS;
        case ENOTEMPTY:    return -LINUX_ENOTEMPTY;
#if defined(ELOOP) && ELOOP != 40
        case ELOOP:        return -40;
#endif
#if defined(EOPNOTSUPP) && EOPNOTSUPP != 95
        case EOPNOTSUPP:   return -95;
#endif
#if defined(ENOTSOCK) && ENOTSOCK != 88
        case ENOTSOCK:     return -88;
#endif
#if defined(EDESTADDRREQ) && EDESTADDRREQ != 89
        case EDESTADDRREQ: return -89;
#endif
#if defined(EMSGSIZE) && EMSGSIZE != 90
        case EMSGSIZE:     return -90;
#endif
#if defined(EPROTOTYPE) && EPROTOTYPE != 91
        case EPROTOTYPE:   return -91;
#endif
#if defined(ENOPROTOOPT) && ENOPROTOOPT != 92
        case ENOPROTOOPT:  return -92;
#endif
#if defined(EPROTONOSUPPORT) && EPROTONOSUPPORT != 93
        case EPROTONOSUPPORT: return -93;
#endif
        case EAFNOSUPPORT: return -LINUX_EAFNOSUPPORT;
        case EADDRINUSE:   return -LINUX_EADDRINUSE;
#ifdef EADDRNOTAVAIL
        case EADDRNOTAVAIL: return -99;
#endif
#ifdef ENETDOWN
        case ENETDOWN:     return -100;
#endif
#ifdef ENETUNREACH
        case ENETUNREACH:  return -101;
#endif
#ifdef ENETRESET
        case ENETRESET:    return -102;
#endif
#ifdef ECONNABORTED
        case ECONNABORTED: return -103;
#endif
        case ECONNRESET:   return -LINUX_ECONNRESET;
#ifdef ENOBUFS
        case ENOBUFS:      return -105;
#endif
        case EISCONN:      return -LINUX_EISCONN;
        case ENOTCONN:     return -LINUX_ENOTCONN;
        case ETIMEDOUT:    return -LINUX_ETIMEDOUT;
        case ECONNREFUSED: return -LINUX_ECONNREFUSED;
#ifdef EHOSTDOWN
        case EHOSTDOWN:    return -112;
#endif
#ifdef EHOSTUNREACH
        case EHOSTUNREACH: return -113;
#endif
        case EALREADY:     return -LINUX_EALREADY;
        case EINPROGRESS:  return -LINUX_EINPROGRESS;
#ifdef ESTALE
        case ESTALE:       return -116;
#endif
#ifdef EDQUOT
        case EDQUOT:       return -122;
#endif
#ifdef ECANCELED
        case ECANCELED:    return -125;
#endif
        default:           return -(int64_t)e;
    }
}

int r3_translate_open_flags_arch(int linux_flags, bool is_aarch64) {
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
    if (linux_flags & LINUX_O_CLOEXEC)   darwin_flags |= O_CLOEXEC;
    int dir_bit      = is_aarch64 ? 0x4000 : LINUX_O_DIRECTORY;
    int nofollow_bit = is_aarch64 ? 0x8000 : 0x20000;
    if (linux_flags & dir_bit)           darwin_flags |= O_DIRECTORY;
    if (linux_flags & nofollow_bit)      darwin_flags |= O_NOFOLLOW;
#ifdef O_SYNC
    if (linux_flags & (0x101000 /* O_SYNC / O_DSYNC */)) darwin_flags |= O_SYNC;
#endif
#ifdef _WIN32
    darwin_flags |= _O_BINARY;
#endif
    return darwin_flags;
}

int r3_translate_open_flags(int linux_flags) {
    return r3_translate_open_flags_arch(linux_flags, false);
}

int r3_translate_host_wait_status(int status) {
#ifdef _WIN32
    return status;
#else
    if (WIFEXITED(status)) return status;
    int hsig = 0;
    if (WIFSIGNALED(status)) hsig = WTERMSIG(status);
    else if (WIFSTOPPED(status)) hsig = WSTOPSIG(status);
    else return status;
    int lsig = hsig;
    switch (hsig) {
        case SIGBUS:  lsig = 7;  break;
        case SIGUSR1: lsig = 10; break;
        case SIGUSR2: lsig = 12; break;
        case SIGCHLD: lsig = 17; break;
        case SIGCONT: lsig = 18; break;
        case SIGSTOP: lsig = 19; break;
        case SIGTSTP: lsig = 20; break;
        case SIGURG:  lsig = 23; break;
        case SIGIO:   lsig = 29; break;
        case SIGSYS:  lsig = 31; break;
        default: break;
    }
    if (WIFSIGNALED(status)) return (lsig & 0x7f) | (status & 0x80);
    return (lsig << 8) | 0x7f;
#endif
}

bool r3_copy_guest_cstr(R3_GuestImage *image, uint64_t addr, char *dst, size_t max_len) {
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


void r3_resolve_guest_path(const R3_GuestImage *image, const char *guest_path, char *out, size_t out_sz) {
    if (strcmp(guest_path, "/proc/self/exe") == 0 && image && image->exe_path[0] != '\0') {
        snprintf(out, out_sz, "%s", image->exe_path);
        return;
    }
    if (strcmp(guest_path, "/dev/shm") == 0) {
        mkdir("/tmp/r3_shm", 0777);
        snprintf(out, out_sz, "/tmp/r3_shm");
        return;
    }
    if (strncmp(guest_path, "/dev/shm/", 9) == 0) {
        mkdir("/tmp/r3_shm", 0777);
        snprintf(out, out_sz, "/tmp/r3_shm/%s", guest_path + 9);
        return;
    }
    if (image && image->sysroot[0] != '\0' &&
        (strncmp(guest_path, "/lib/", 5) == 0 ||
         strncmp(guest_path, "/lib32/", 7) == 0 ||
         strncmp(guest_path, "/lib64/", 7) == 0 ||
         strncmp(guest_path, "/usr/bin/", 9) == 0 ||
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

