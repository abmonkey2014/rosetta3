# Rosetta3: macOS ELF Binary Translator (C11 + Objective-C)

> **Disclaimer:** Rosetta3 is an independent hobby project and is **not** made by, affiliated with, or endorsed by Apple Inc.
>
> **Rosetta3 Is Not an Emulator.**

A Rosetta2-style userspace ELF translator for **macOS Apple Silicon (`arm64`)**, **macOS Intel (`x86_64`)**, and **Windows (`x64`)** that runs Linux `x86_64`, `i386` (32-bit → 64-bit), and `AArch64` ELF binaries (plus Windows PE32/PE32+ executables). It handles both static and dynamically linked binaries (`ld-musl-x86_64.so.1` / `ld-linux-x86-64.so.2`), with native JIT block compilation on both ARM64 and x86_64 hosts, Linux→Darwin/Win32 syscall translation, XQuartz auto-launch, Cocoa/Win32 GUI bridge, and Finder/zsh/Explorer integration.

## Features
- **ELF32 & ELF64 Loader** (`src/elf_loader.c`): `ET_EXEC` and `ET_DYN` (PIE), up-converting `ELF32`/`i386` into a unified 64-bit runtime, plus `PT_INTERP` dynamic linker loading via `ROSETTA3_SYSROOT`.
- **Execution Engine + Cross-Platform JIT** (`src/x86_64_exec.c`, `src/jit_arm64.c`, `src/jit_x86_64.c`):
  - Userspace `x86_64` GPR/RFLAGS/16×XMM SSE/SSE2 + x87 interpreter with unlimited instruction count (optional `R3_MAX_INSNS`).
  - Native basic-block JIT compilers for **Apple Silicon ARM64 (`MAP_JIT`)**, **macOS Intel (`x86_64` W^X `mmap`/`mprotect`)**, and **Windows x64 (`VirtualAlloc`/`PAGE_EXECUTE_READ`)** (`R3_JIT_STATS=1` to print stats, `R3_NO_JIT=1` to compare).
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
make mac-intel   # builds macOS Intel (x86_64) binary + x86_64 JIT into build/intel/
make pkg         # builds macOS arm64 .pkg installer (with versioned XQuartz bundles)
make pkg-intel   # builds macOS x86_64 .pkg installer
make win64       # cross-compiles Windows x64 binaries (with x86_64 JIT) via mingw-w64
make msi         # builds Windows x64 .msi installer via wixl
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
- **BusyBox 1.35.0 (`x86_64-linux-musl` & `i386` / `aarch64` / `glibc`)**: all **402 applets** verified (`uname -a`, `arch`, `echo`, `pwd`, `ls`, `id`, `date`, `stat`, `free`, `nproc`, `sh`, `awk`, `sed`, `tar`, `find`, etc.)
- **Alpine Linux 3.20 `x86_64` musl suite (118 `--version` sweeps + 40+ functional workloads)**:
  - **Languages & Shells**: `python3` (3.12.13), `lua5.4`, `dash`, `bash`, `bc`, `gawk`
  - **Dev Tools, VCS & Search**: `git` (`2.45.4`: `init`, `add`, `commit`, `log`), `ripgrep` (`rg 14.1.0`), `fd` (`10.0.0`), `tree` (`2.1.1`), `make` (`4.4.1`), `diff`, `patch`
  - **Networking & Crypto**: `curl` (`8.14.1`), `openssl` (`3.3.7`: `dgst -sha256`, `rand`), `socat`, `rsync` (`3.4.3`)
  - **Editors & Multiplexers**: `vim` (`9.1`), `nano` (`8.0`), `tmux` (`3.4`), `xxd`
  - **Databases & Data**: `sqlite3` (in-memory & on-disk DBs), `jq`
  - **GNU Coreutils / Text**: `find` (`findutils 4.9.0`), `grep`, `sed`, `sort`, `uniq`, `wc`, `cut`, `tr`, `sha256sum`, `md5sum`, `base64`, `file`
  - **Archives & Compression**: `7zz` (`23.01`), `zstd` (`1.5.6`), `lz4`, `tar` (`1.35`), `gzip`, `bzip2`, `xz`
- **`ffmpeg 6.1.1` & `ffprobe 6.1.1` (`x86_64` dynamic `musl` ELF64)**: `lavfi` synthetic video/audio generation, `mjpeg` + `pcm_s16le` (AVI), `mpeg4` + `aac` (MP4), `libmp3lame` (MP3), `flac`, `png` (`scale` + `hflip` + `volume` filters), and `ffprobe -of json`
- **Rust `x86_64-unknown-linux-musl` CLI Suite**:
  - `hyperfine` (`1.18.0`: full shell-spawning calibration & benchmark runs)
  - `dust` (`1.1.1`), `tokei` (`12.1.2`), `sd` (`1.0.0`), `hexyl` (`0.14.0`), `just` (`1.36.0`), `zoxide` (`0.9.6`), `bat` (`0.24.0`)
- **Toybox `0.8.15` (`x86_64` & `AArch64` static ELFs)**: verified (`--version`, `uname -m`)
- **`fastfetch` (`x86_64` dynamic `glibc` ELF64)**: runs live via `ld-linux-x86-64.so.2` with real host chip, uptime, and VM memory reporting
- **`xeyes 1.3.1` (`x86_64` dynamic ELF64)**: runs live via `ld-musl-x86_64.so.1` + XQuartz
- **Mozilla Firefox `132.0.2` (`x86_64` dynamic `musl` ELF64 via Alpine 3.20 `APKINDEX` sysroot)**: `--version`, `--headless` multi-process startup (`shared_memory_posix` `/dev/shm` + `fallocate` + `MAP_SHARED` + `socketpair`), and live XQuartz X11/GTK3 window creation
- **KDE Applications `24.02.2` (`x86_64` dynamic Qt6 / KF6 `musl` ELF64 via Alpine 3.20 `APKINDEX` sysroot)**:
  - `kcolorchooser 24.02.2` (live XQuartz X11 window + `--version`), `kdialog 24.02.2`, `kfind 24.02.2`, `kmag 24.02.2`, `kwrite 24.02.2`, `kolourpaint 24.02.2`, `gwenview 24.02.2`, and `kdf` (`--help`)
