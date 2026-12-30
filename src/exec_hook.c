#ifdef __linux__
#error "are you fucking stupid you are on linux just exec a elf"
#endif

#include <fcntl.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ROSETTA3_DEFAULT_BIN "/usr/local/bin/rosetta3"

static bool is_elf_file(const char *path) {
    if (!path || path[0] == '\0') return false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    unsigned char magic[4] = {0};
    ssize_t n = read(fd, magic, sizeof(magic));
    close(fd);
    return (n == 4 &&
            magic[0] == 0x7f &&
            magic[1] == 'E' &&
            magic[2] == 'L' &&
            magic[3] == 'F');
}

static const char *get_rosetta3_path(void) {
    static char home_bin[1024];
    const char *env = getenv("ROSETTA3_BIN");
    if (env && env[0] != '\0' && access(env, X_OK) == 0) {
        return env;
    }
    if (access(ROSETTA3_DEFAULT_BIN, X_OK) == 0) {
        return ROSETTA3_DEFAULT_BIN;
    }
    const char *home = getenv("HOME");
    if (home && home[0] != '\0') {
        snprintf(home_bin, sizeof(home_bin), "%s/.local/bin/rosetta3", home);
        if (access(home_bin, X_OK) == 0) {
            return home_bin;
        }
    }
    return ROSETTA3_DEFAULT_BIN;
}

static bool is_already_rosetta3(const char *path) {
    if (!path) return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strcmp(base, "rosetta3") == 0;
}

static char **build_rosetta_argv(const char *r3_bin, const char *elf_path, char *const argv[]) {
    size_t argc = 0;
    if (argv) {
        while (argv[argc] != NULL) argc++;
    }
    /* [rosetta3, --argv0, argv[0], elf_path, argv[1], argv[2], ..., NULL] */
    bool has_argv0 = (argc > 0 && argv[0] != NULL && argv[0][0] != '\0');
    char **new_argv = calloc(argc + 5, sizeof(char *));
    if (!new_argv) return NULL;
    size_t out_i = 0;
    new_argv[out_i++] = (char *)r3_bin;
    if (has_argv0) {
        new_argv[out_i++] = "--argv0";
        new_argv[out_i++] = argv[0];
    }
    new_argv[out_i++] = (char *)elf_path;
    for (size_t i = 1; i < argc; i++) {
        new_argv[out_i++] = argv[i];
    }
    new_argv[out_i] = NULL;
    return new_argv;
}

/* Interposed execve(): intercepts calls to ELF binaries and routes them through rosetta3. */
int r3_hook_execve(const char *path, char *const argv[], char *const envp[]) {
    if (!is_already_rosetta3(path) && is_elf_file(path)) {
        const char *r3_bin = get_rosetta3_path();
        if (access(r3_bin, X_OK) == 0) {
            char **new_argv = build_rosetta_argv(r3_bin, path, argv);
            if (new_argv) {
                if (getenv("ROSETTA3_HOOK_TRACE")) {
                    fprintf(stderr, "[rosetta3:hook] Intercepted execve(\"%s\") -> %s\n", path, r3_bin);
                }
                int rc = execve(r3_bin, new_argv, envp);
                free(new_argv);
                return rc;
            }
        }
    }
    return execve(path, argv, envp);
}

/* Interposed posix_spawn(): same ELF interception for spawn-based callers. */
int r3_hook_posix_spawn(pid_t *pid,
                        const char *path,
                        const posix_spawn_file_actions_t *file_actions,
                        const posix_spawnattr_t *attrp,
                        char *const argv[],
                        char *const envp[]) {
    if (!is_already_rosetta3(path) && is_elf_file(path)) {
        const char *r3_bin = get_rosetta3_path();
        if (access(r3_bin, X_OK) == 0) {
            char **new_argv = build_rosetta_argv(r3_bin, path, argv);
            if (new_argv) {
                if (getenv("ROSETTA3_HOOK_TRACE")) {
                    fprintf(stderr, "[rosetta3:hook] Intercepted posix_spawn(\"%s\") -> %s\n", path, r3_bin);
                }
                int rc = posix_spawn(pid, r3_bin, file_actions, attrp, new_argv, envp);
                free(new_argv);
                return rc;
            }
        }
    }
    return posix_spawn(pid, path, file_actions, attrp, argv, envp);
}

/* macOS dyld interpose table */
typedef struct {
    const void *replacement;
    const void *replacee;
} r3_interpose_t;

__attribute__((used, section("__DATA,__interpose")))
static const r3_interpose_t r3_interposers[] = {
    { (const void *)r3_hook_execve,      (const void *)execve },
    { (const void *)r3_hook_posix_spawn, (const void *)posix_spawn },
};
