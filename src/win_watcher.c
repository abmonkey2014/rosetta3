#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int has_elf_magic(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    unsigned char m[4] = {0};
    int ok = (fread(m, 1, 4, fp) == 4 && m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F');
    fclose(fp);
    return ok;
}

static int ends_with_ci(const char *s, const char *suf) {
    size_t sl = strlen(s), xl = strlen(suf);
    return sl >= xl && _stricmp(s + sl - xl, suf) == 0;
}

static int should_skip(const char *path) {
    if (strstr(path, "\\sysroot") || strstr(path, "\\build\\") ||
        strstr(path, "\\.git\\") || strstr(path, "\\AppData\\")) return 1;
    if (ends_with_ci(path, ".elf") || ends_with_ci(path, ".exe") ||
        ends_with_ci(path, ".dll") || ends_with_ci(path, ".so") ||
        ends_with_ci(path, ".o") || ends_with_ci(path, ".a") ||
        strstr(path, ".so.") != NULL) return 1;
    return 0;
}

int main(int argc, char *argv[]) {
    const char *watch_dir = (argc > 1) ? argv[1] : getenv("USERPROFILE");
    if (!watch_dir || !watch_dir[0]) return 1;

    HANDLE hDir = CreateFileA(
        watch_dir,
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );
    if (hDir == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[rosetta3-watcher] Failed to watch %s\n", watch_dir);
        return 1;
    }

    fprintf(stderr, "[rosetta3-watcher] Watching %s for ELF binaries...\n", watch_dir);

    BYTE buf[16384];
    DWORD bytesReturned = 0;
    while (ReadDirectoryChangesW(
               hDir, buf, sizeof(buf), TRUE,
               FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
               &bytesReturned, NULL, NULL)) {
        FILE_NOTIFY_INFORMATION *fni = (FILE_NOTIFY_INFORMATION *)buf;
        for (;;) {
            if (fni->Action == FILE_ACTION_ADDED || fni->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                char rel[MAX_PATH] = {0};
                int wlen = (int)(fni->FileNameLength / sizeof(WCHAR));
                WideCharToMultiByte(CP_UTF8, 0, fni->FileName, wlen, rel, sizeof(rel) - 1, NULL, NULL);
                char full[MAX_PATH * 2];
                snprintf(full, sizeof(full), "%s\\%s", watch_dir, rel);
                if (!should_skip(full) && has_elf_magic(full)) {
                    char dst[MAX_PATH * 2 + 8];
                    snprintf(dst, sizeof(dst), "%s.elf", full);
                    if (GetFileAttributesA(dst) == INVALID_FILE_ATTRIBUTES) {
                        MoveFileA(full, dst);
                    }
                }
            }
            if (fni->NextEntryOffset == 0) break;
            fni = (FILE_NOTIFY_INFORMATION *)((BYTE *)fni + fni->NextEntryOffset);
        }
    }

    CloseHandle(hDir);
    return 0;
}

#endif /* _WIN32 */
