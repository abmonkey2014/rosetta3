# Rosetta3 — macOS ELF Binary Translator (C11 + Objective-C)

A Rosetta2-style userspace ELF translator for **macOS Apple Silicon (`arm64`)** that runs Linux `x86_64` and `i386` (32-bit → 64-bit) ELF binaries — both static and dynamically linked (`ld-musl-x86_64.so.1`) — with an ARM64 `MAP_JIT` block compiler, Linux→Darwin syscall bridge, XQuartz auto-launch, custom Cocoa (`AppKit`) GUI bridge, and Finder/zsh integration.

## Features
- **ELF32 & ELF64 Loader** (`src/elf_loader.c`): `ET_EXEC` and `ET_DYN` (PIE), up-converting `ELF32`/`i386` into a unified 64-bit runtime, plus `PT_INTERP` dynamic linker loading via `ROSETTA3_SYSROOT`.
- **Execution Engine + ARM64 `MAP_JIT`** (`src/x86_64_exec.c`, `src/jit_arm64.c`):
  - Userspace `x86_64` GPR/RFLAGS/16×XMM SSE/SSE2 + x87 interpreter with unlimited instruction count (optional `R3_MAX_INSNS`).
  - Native Apple Silicon `MAP_JIT` basic-block compiler for flag-safe register/immediate sequences (`R3_JIT_STATS=1` to print stats, `R3_NO_JIT=1` to compare).
  - 32-bit `i386` mode with `int 0x80` → 64-bit syscall translation.
- **Linux → macOS Syscall Translator** (`src/syscall_translator.c`):
  - Filesystem & process: `read`, `write`, `writev`, `pread64`, `open`/`openat`, `close`, `lseek`, `stat`/`lstat`/`fstat`/`newfstatat`, `getdents64`, `getcwd`, `chdir`, `access`, `readlink`, `fcntl` (`F_GETFL`/`F_SETFL`/`F_GETFD`/`F_SETFD`), `umask`, `brk`, `mmap`, `munmap`, `mprotect`, `arch_prctl`, `rt_sigaction`/`rt_sigprocmask`, `clock_gettime`, `gettimeofday`, `time`, `uname`, `getrandom`, `getpid`/`getppid`/`getuid`/`getgid`/`geteuid`/`getegid`/`getgroups`, `exit`/`exit_group`.
  - X11 / Networking: `socket`, `connect` (with Linux abstract Unix socket → Darwin path translation), `poll`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `shutdown`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt` with Darwin `EAGAIN` → Linux `EAGAIN` (`11`) mapping.
- **GUI Translation**:
  - Built-in `SYS_GUI (500)` → **macOS Cocoa (`AppKit`)** bridge (`src/R3CocoaBridge.m`).
  - Automatic background **XQuartz** launch (`open -g -a /Applications/Utilities/XQuartz.app`) for X11 apps.
- **macOS Integration**:
  - `Rosetta3.app`: default Finder handler for `.elf` files (auto-detects **GUI** vs. **CLI**; GUI launches directly, CLI opens an auto-closing Terminal window).
  - `rosetta3-watcher` LaunchAgent (`src/elf_watcher.m`): real-time `FSEvents` watcher that auto-renames extensionless ELF binaries in `~` (your Home folder) to `.elf` and attaches the executable icon.
  - `librosetta3_hook.dylib` (`src/exec_hook.c`): `DYLD_INSERT_LIBRARIES` `execve()`/`posix_spawn()` ELF interposer.
  - `scripts/rosetta3-hook.zsh`: zsh suffix alias + fallback handler for `.elf` files.
- **Linux compile guard**: compiling on Linux intentionally fails with `#error`.

## Build & Install
```sh
make install     # builds, ad-hoc signs with MAP_JIT entitlements, installs CLI/App/Hook/Watcher
make test        # runs hello_x86_64.elf, math_x86_64.elf, gui_x86_64.elf, hello_i386.elf
make test-hook   # verifies execve() ELF interception via librosetta3_hook.dylib
```

## Usage
```sh
rosetta3 --info
rosetta3 --inspect path/to/binary.elf
rosetta3 --detect-type path/to/binary.elf
rosetta3 --fix-elf path/to/file-or-dir
R3_JIT_STATS=1 rosetta3 --trace path/to/binary.elf [args...]
```

## Verified Linux Binaries
- **BusyBox 1.35.0 (`x86_64-linux-musl` & `i386` / `aarch64` / `glibc`)**: `uname -a`, `arch`, `echo`, `pwd`, `ls`, `ls -la`, `id`, `date`, `stat`, `free`, `nproc`, `sh`
- **`fastfetch` (`x86_64` dynamic `glibc` ELF64)**: runs live via `ld-linux-x86-64.so.2` with real host chip, uptime, and VM memory reporting
- **`xeyes 1.3.1` (`x86_64` dynamic ELF64)**: runs live via `ld-musl-x86_64.so.1` + XQuartz
- **Spin-off 32→64 SwiftUI GUI**: `32-bit-to-64-bit`
