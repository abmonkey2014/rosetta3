#include "syscall_internal.h"

int64_t r3_map_darwin_errno(int e) {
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

int r3_translate_open_flags(int linux_flags) {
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

