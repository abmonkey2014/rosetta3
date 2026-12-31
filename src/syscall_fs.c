#include "syscall_internal.h"

int r3_open_virtual_proc(R3_GuestImage *image, const char *guest_path) {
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


int64_t r3_sys_read(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count) {
    int64_t efd_ret = 0;
    if (r3_try_eventfd_io(image, fd, buf_addr, count, false, &efd_ret)) {
        return efd_ret;
    }
    if (count == 0) return 0;
    uint8_t stack_buf[4096];
    uint8_t *stage = count <= sizeof(stack_buf) ? stack_buf : malloc((size_t)count);
    if (!stage) return -ENOMEM;
    ssize_t ret = read(fd, stage, (size_t)count);
    if (ret < 0) {
        int e = errno;
        if (stage != stack_buf) free(stage);
        return r3_map_darwin_errno(e);
    }
    if (ret > 0 && !r3_mem_write(image, buf_addr, stage, (size_t)ret)) {
        if (stage != stack_buf) free(stage);
        return -EFAULT;
    }
    if (stage != stack_buf) free(stage);
    return (int64_t)ret;
}

int64_t r3_sys_write(R3_GuestImage *image, int fd, uint64_t buf_addr, uint64_t count) {
    int64_t efd_ret = 0;
    if (r3_try_eventfd_io(image, fd, buf_addr, count, true, &efd_ret)) {
        return efd_ret;
    }
    if (count == 0) return 0;
    uint8_t stack_buf[4096];
    uint8_t *stage = count <= sizeof(stack_buf) ? stack_buf : malloc((size_t)count);
    if (!stage) return -ENOMEM;
    if (!r3_mem_read(image, buf_addr, stage, (size_t)count)) {
        if (stage != stack_buf) free(stage);
        return -EFAULT;
    }
    ssize_t ret = write(fd, stage, (size_t)count);
    int e = errno;
    if (stage != stack_buf) free(stage);
    return ret < 0 ? r3_map_darwin_errno(e) : (int64_t)ret;
}

int64_t r3_sys_writev_generic(R3_GuestImage *image, int fd, uint64_t iov_addr, uint64_t iovcnt, bool iov32) {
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
        int64_t w = r3_sys_write(image, fd, base, len);
        if (w < 0) return total > 0 ? total : w;
        total += w;
        if ((uint64_t)w < len) break;
    }
    return total;
}

int64_t r3_sys_readv_generic(R3_GuestImage *image, int fd, uint64_t iov_addr, uint64_t iovcnt, bool iov32) {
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
        int64_t r = r3_sys_read(image, fd, base, len);
        if (r < 0) return total > 0 ? total : r;
        total += r;
        if ((uint64_t)r < len) break;
    }
    return total;
}

int64_t r3_sys_openat_arch(R3_GuestImage *image, int dirfd, uint64_t path_addr, int flags, int mode, bool is_aarch64) {
    char raw_path[1024];
    char path[1024];
    if (!r3_copy_guest_cstr(image, path_addr, raw_path, sizeof(raw_path))) {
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
            int vfd = r3_open_virtual_proc(image, vpath);
            if (vfd >= 0) return vfd;
        }
    }
    if ((strncmp(raw_path, "/proc/", 6) == 0 && strcmp(raw_path, "/proc/self/exe") != 0) ||
        strncmp(raw_path, "/sys/class/power_supply", 23) == 0 ||
        strncmp(raw_path, "/sys/devices/virtual/dmi/id/", 28) == 0 ||
        strcmp(raw_path, "/etc/mtab") == 0 ||
        strcmp(raw_path, "/etc/os-release") == 0 ||
        strcmp(raw_path, "/usr/lib/os-release") == 0) {
        int vfd = r3_open_virtual_proc(image, raw_path);
        if (vfd >= 0) return vfd;
    }
    r3_resolve_guest_path(image, raw_path, path, sizeof(path));
    int darwin_flags = r3_translate_open_flags_arch(flags, is_aarch64);
    int fd;
#ifdef _WIN32
    if (dirfd != -100 && path[0] != '/' && path[0] != '\\' && !(path[0] && path[1] == ':')) {
        HANDLE dh = (HANDLE)_get_osfhandle(dirfd);
        char dir_buf[MAX_PATH + 8];
        DWORD dlen = (dh != INVALID_HANDLE_VALUE)
            ? GetFinalPathNameByHandleA(dh, dir_buf, sizeof(dir_buf) - 1, FILE_NAME_NORMALIZED)
            : 0;
        if (dlen > 0 && dlen < sizeof(dir_buf)) {
            const char *dp = (strncmp(dir_buf, "\\\\?\\", 4) == 0) ? dir_buf + 4 : dir_buf;
            char joined[1400];
            snprintf(joined, sizeof(joined), "%s\\%s", dp, path);
            fd = open(joined, darwin_flags, (mode_t)mode);
        } else {
            fd = open(path, darwin_flags, (mode_t)mode);
        }
    } else {
        fd = open(path, darwin_flags, (mode_t)mode);
    }
#else
    if (dirfd == -100 /* AT_FDCWD on Linux */ || path[0] == '/') {
        fd = open(path, darwin_flags, (mode_t)mode);
    } else {
        fd = openat(dirfd, path, darwin_flags, (mode_t)mode);
    }
#endif
    return fd < 0 ? r3_map_darwin_errno(errno) : (int64_t)fd;
}

int64_t r3_sys_openat(R3_GuestImage *image, int dirfd, uint64_t path_addr, int flags, int mode) {
    return r3_sys_openat_arch(image, dirfd, path_addr, flags, mode, false);
}

int64_t r3_sys_brk(R3_GuestImage *image, uint64_t new_brk) {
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

int64_t r3_sys_mmap(R3_GuestImage *image,
                        uint64_t addr,
                        uint64_t length,
                        uint64_t prot,
                        uint64_t map_flags,
                        int64_t fd,
                        uint64_t offset) {
    if (length == 0) return -LINUX_EINVAL;
    if (image->is_32bit) addr &= 0xFFFFFFFFULL;

    bool is_shared = (map_flags & 0x01 /* Linux MAP_SHARED */) != 0;
    bool is_fixed  = (map_flags & 0x10 /* Linux MAP_FIXED */) != 0;
    bool is_anon   = (map_flags & 0x20 /* Linux MAP_ANONYMOUS */) != 0;
    if (is_fixed && (addr == 0 || (addr & 4095ULL) != 0)) {
        return -LINUX_EINVAL;
    }
    uint64_t aligned_len = (length + 4095ULL) & ~4095ULL;
    uint32_t flags = r3_prot_to_pf(prot);
    if (is_shared && !is_anon && fd >= 0) {
        uint64_t out_addr = 0;
        int src = r3_mem_map_shared_fd(image, is_fixed ? addr : 0, (size_t)aligned_len, flags, (int)fd, (off_t)offset, &out_addr);
        if (src == 0) return (int64_t)out_addr;
        if (prot & 0x2 /* PROT_WRITE */) return r3_map_darwin_errno(-src);
    }
    uint32_t init_flags = (!is_anon && fd >= 0) ? (flags | PF_W) : flags;

    uint64_t map_addr = 0;
    if (is_fixed) {
        map_addr = addr;
        if (r3_mem_map_anon(image, map_addr, (size_t)aligned_len, init_flags) != 0) {
            return -ENOMEM;
        }
    } else {
        map_addr = r3_mem_alloc_anon(image, (size_t)aligned_len, init_flags);
        if (map_addr == 0) return -ENOMEM;
    }

    if (!is_anon && fd >= 0) {
        uint8_t *stage = malloc((size_t)length);
        if (!stage) {
            r3_mem_munmap(image, map_addr, (size_t)aligned_len);
            return -ENOMEM;
        }
        ssize_t n = pread((int)fd, stage, (size_t)length, (off_t)offset);
        if (n < 0) {
            int e = errno;
            free(stage);
            r3_mem_munmap(image, map_addr, (size_t)aligned_len);
            return r3_map_darwin_errno(e);
        }
        if (n > 0) {
            r3_mem_write(image, map_addr, stage, (size_t)n);
        }
        free(stage);
        if (init_flags != flags) {
            r3_mem_mprotect(image, map_addr, (size_t)aligned_len, flags);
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

int64_t r3_sys_clock_gettime_generic(R3_GuestImage *image, uint64_t clk_id, uint64_t ts_addr, bool time32) {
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
            return r3_map_darwin_errno(errno);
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

void r3_fill_linux_stat64_x86_64(struct linux_stat_x86_64 *dst, const struct stat *src) {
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

void r3_fill_linux_stat64_i386(struct linux_stat64_i386 *dst, const struct stat *src) {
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

int64_t r3_sys_statx(R3_GuestImage *image, int dirfd, uint64_t path_va, int flags, uint64_t buf_va) {
    char raw_path[1024] = {0};
    if (!r3_copy_guest_cstr(image, path_va, raw_path, sizeof(raw_path))) return -EFAULT;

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
        if (dirfd == -100 || path[0] == '/') {
            rc = (dflags & AT_SYMLINK_NOFOLLOW) ? lstat(path, &st) : stat(path, &st);
        } else {
            rc = fstatat(dirfd, path, &st, dflags);
        }
#endif
    }
    if (rc != 0) return r3_map_darwin_errno(errno);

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

int64_t r3_sys_getcwd(R3_GuestImage *image, uint64_t buf_addr, uint64_t size) {
    if (size == 0) return -LINUX_EINVAL;
    char host_cwd[4096];
    if (!getcwd(host_cwd, sizeof(host_cwd))) return r3_map_darwin_errno(errno);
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

#define R3_MAX_DIRS 256
static pthread_mutex_t g_dir_lock = PTHREAD_MUTEX_INITIALIZER;
static R3_DirState g_dir_states[R3_MAX_DIRS];

void r3_dir_close_fd(int fd) {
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

int64_t r3_sys_getdents64(R3_GuestImage *image, int fd, uint64_t dirp_addr, uint64_t count) {
    pthread_mutex_lock(&g_dir_lock);
    R3_DirState *ds = r3_dir_get_locked(fd);
    if (!ds) {
        int e = errno;
        pthread_mutex_unlock(&g_dir_lock);
        return r3_map_darwin_errno(e);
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

int64_t r3_sys_uname(R3_GuestImage *image, uint64_t buf_addr, const char *machine) {
    struct linux_utsname uts;
    memset(&uts, 0, sizeof(uts));
    snprintf(uts.sysname, sizeof(uts.sysname), "Linux");
    if (gethostname(uts.nodename, sizeof(uts.nodename) - 1) != 0 || uts.nodename[0] == '\0') {
        snprintf(uts.nodename, sizeof(uts.nodename), "rosetta3-macos");
    }
    uts.nodename[sizeof(uts.nodename) - 1] = '\0';
    snprintf(uts.release, sizeof(uts.release), "6.6.0-rosetta3");
    snprintf(uts.version, sizeof(uts.version), "#1 SMP Rosetta3 ELF Translator on macOS");
    snprintf(uts.machine, sizeof(uts.machine), "%s", machine);
    if (!r3_mem_write(image, buf_addr, &uts, sizeof(uts))) {
        return -EFAULT;
    }
    return 0;
}

int64_t r3_sys_sysinfo(R3_GuestImage *image, uint64_t info_va, bool is32) {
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

int64_t r3_sys_prlimit64(R3_GuestImage *image, int resource, uint64_t new_va, uint64_t old_va) {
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
