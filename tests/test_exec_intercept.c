#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <program> [args...]\n", argv[0]);
        return 1;
    }
    /* Calls raw execve() directly — knows nothing about rosetta3.
     * When run with DYLD_INSERT_LIBRARIES=librosetta3_hook.dylib,
     * ELF targets are transparently intercepted and run via rosetta3. */
    execve(argv[1], &argv[1], environ);
    perror("execve");
    return 127;
}
