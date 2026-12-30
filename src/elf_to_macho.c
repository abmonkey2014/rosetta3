#include "elf_to_macho.h"
#include "elf_loader.h"

#include <dirent.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int find_rosetta_root(char *out, size_t out_sz) {
    const char *env = getenv("ROSETTA3_HOME");
    if (env && env[0] != '\0') {
        char probe[PATH_MAX];
        snprintf(probe, sizeof(probe), "%s/src/elf_loader.c", env);
        if (access(probe, R_OK) == 0) {
            snprintf(out, out_sz, "%s", env);
            return 0;
        }
    }
    if (access("src/elf_loader.c", R_OK) == 0 && getcwd(out, out_sz) != NULL) {
        return 0;
    }
    return -1;
}

static bool ends_with(const char *s, const char *suffix) {
    size_t sl = strlen(s), xl = strlen(suffix);
    return sl >= xl && strcmp(s + sl - xl, suffix) == 0;
}

static int run_spawn_argv(const char *prog, char *const argv[], char *err_buf, size_t err_sz) {
    pid_t pid = 0;
    int sp = posix_spawnp(&pid, prog, NULL, NULL, argv, environ);
    if (sp != 0) {
        snprintf(err_buf, err_sz, "Failed to spawn %s: %s", prog, strerror(sp));
        return -1;
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        snprintf(err_buf, err_sz, "Command %s failed (status=%d)", prog, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        return -1;
    }
    return 0;
}

static void escape_objc_str(const char *in, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; in[i] != '\0' && j + 2 < out_sz; i++) {
        if (in[i] == '\\' || in[i] == '"') {
            out[j++] = '\\';
        }
        out[j++] = in[i];
    }
    out[j] = '\0';
}

int r3_convert_elf_to_macho(const char *elf_path,
                            const char *output_path,
                            char *err_buf,
                            size_t err_buf_size) {
    if (!elf_path || !elf_path[0]) {
        snprintf(err_buf, err_buf_size, "Missing input ELF path");
        return -EINVAL;
    }

    char rosetta_root[PATH_MAX] = {0};
    if (find_rosetta_root(rosetta_root, sizeof(rosetta_root)) != 0) {
        snprintf(err_buf, err_buf_size,
                 "Cannot locate Rosetta3 source tree in $HOME (or set ROSETTA3_HOME)");
        return -ENOENT;
    }

    /* Validate the input ELF first using our loader */
    R3_GuestImage img;
    const char *gargv[] = { elf_path, NULL };
    const char *genvp[] = { NULL };
    if (r3_elf_load(elf_path, 1, gargv, genvp, &img, err_buf, err_buf_size) != 0) {
        return -ENOEXEC;
    }
    bool is_dynamic = img.has_interp;
    bool is_32bit = img.is_32bit;
    char sysroot_src[PATH_MAX] = {0};
    if (is_dynamic && img.sysroot[0] != '\0') {
        snprintf(sysroot_src, sizeof(sysroot_src), "%s", img.sysroot);
    }
    uint16_t machine = img.header.e_machine;
    r3_elf_free(&img);

    /* Derive default output path if omitted */
    char out_buf[PATH_MAX];
    if (output_path && output_path[0] != '\0') {
        snprintf(out_buf, sizeof(out_buf), "%s", output_path);
    } else {
        char copy[PATH_MAX];
        snprintf(copy, sizeof(copy), "%s", elf_path);
        char *base = basename(copy);
        snprintf(out_buf, sizeof(out_buf), "%s", base);
        if (ends_with(out_buf, ".elf")) {
            out_buf[strlen(out_buf) - 4] = '\0';
        }
        strcat(out_buf, ".macho");
    }

    bool is_app_bundle = ends_with(out_buf, ".app");
    char final_bin[PATH_MAX];
    char libs_dest[PATH_MAX] = {0};
    char app_name[PATH_MAX] = "ConvertedELF";

    if (is_app_bundle) {
        char copy[PATH_MAX];
        snprintf(copy, sizeof(copy), "%s", out_buf);
        char *b = basename(copy);
        snprintf(app_name, sizeof(app_name), "%s", b);
        if (ends_with(app_name, ".app")) app_name[strlen(app_name) - 4] = '\0';

        char macos_dir[PATH_MAX], res_dir[PATH_MAX];
        snprintf(macos_dir, sizeof(macos_dir), "%s/Contents/MacOS", out_buf);
        snprintf(res_dir, sizeof(res_dir), "%s/Contents/Resources", out_buf);
        char *mk_argv[] = {"mkdir", "-p", macos_dir, res_dir, NULL};
        if (run_spawn_argv("mkdir", mk_argv, err_buf, err_buf_size) != 0) return -1;

        snprintf(final_bin, sizeof(final_bin), "%s/Contents/MacOS/%s", out_buf, app_name);
        if (is_dynamic) {
            snprintf(libs_dest, sizeof(libs_dest), "%s/Contents/Resources/sysroot", out_buf);
        }
    } else {
        snprintf(final_bin, sizeof(final_bin), "%s", out_buf);
        if (is_dynamic) {
            snprintf(libs_dest, sizeof(libs_dest), "%s.libs", out_buf);
        }
    }

    /* Read input ELF bytes to embed inside the generated Mach-O */
    FILE *fp = fopen(elf_path, "rb");
    if (!fp) {
        snprintf(err_buf, err_buf_size, "Failed to read '%s': %s", elf_path, strerror(errno));
        return -errno;
    }
    fseek(fp, 0, SEEK_END);
    long elf_sz_l = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (elf_sz_l <= 0) {
        fclose(fp);
        snprintf(err_buf, err_buf_size, "Input ELF file is empty");
        return -EINVAL;
    }
    size_t elf_sz = (size_t)elf_sz_l;
    uint8_t *elf_bytes = malloc(elf_sz);
    if (!elf_bytes || fread(elf_bytes, 1, elf_sz, fp) != elf_sz) {
        free(elf_bytes);
        fclose(fp);
        snprintf(err_buf, err_buf_size, "Failed to read input ELF bytes");
        return -EIO;
    }
    fclose(fp);

    /* Generate temporary C stub that embeds the ELF in __ROSETTA,__elf and boots it via Rosetta3 */
    char stub_dir[] = "/tmp/rosetta3_conv.XXXXXX";
    if (!mkdtemp(stub_dir)) {
        free(elf_bytes);
        snprintf(err_buf, err_buf_size, "Failed to create temporary directory");
        return -errno;
    }

    char payload_bin[PATH_MAX];
    snprintf(payload_bin, sizeof(payload_bin), "%s/payload.elf", stub_dir);
    FILE *pfp = fopen(payload_bin, "wb");
    if (!pfp || fwrite(elf_bytes, 1, elf_sz, pfp) != elf_sz) {
        if (pfp) fclose(pfp);
        free(elf_bytes);
        snprintf(err_buf, err_buf_size, "Failed to write temporary payload");
        return -EIO;
    }
    fclose(pfp);
    free(elf_bytes);

    char stub_m[PATH_MAX];
    snprintf(stub_m, sizeof(stub_m), "%s/stub.m", stub_dir);
    FILE *sfp = fopen(stub_m, "w");
    if (!sfp) {
        snprintf(err_buf, err_buf_size, "Failed to create converter stub");
        return -EIO;
    }

    char orig_base_copy[PATH_MAX];
    snprintf(orig_base_copy, sizeof(orig_base_copy), "%s", elf_path);
    char *orig_base = basename(orig_base_copy);
    const char *stage_name = (strncmp(orig_base, "busybox", 7) == 0) ? "busybox" : orig_base;
    char esc_stage[PATH_MAX * 2];
    escape_objc_str(stage_name, esc_stage, sizeof(esc_stage));

    const char *rel_libs_expr = is_app_bundle
        ? "[exeDir stringByAppendingPathComponent:@\"../Resources/sysroot\"]"
        : "[exePath stringByAppendingString:@\".libs\"]";

    fprintf(sfp,
            "#import <Foundation/Foundation.h>\n"
            "#import \"R3Translator.h\"\n"
            "#include <mach-o/getsect.h>\n"
            "#include <mach-o/ldsyms.h>\n"
            "#include <unistd.h>\n"
            "\n"
            "int main(int argc, const char *argv[]) {\n"
            "    @autoreleasepool {\n"
            "        size_t sz = 0;\n"
            "        const uint8_t *elfData = getsectiondata(&_mh_execute_header, \"__ROSETTA\", \"__elf\", &sz);\n"
            "        if (!elfData || sz == 0) {\n"
            "            fprintf(stderr, \"Converted Mach-O error: missing __ROSETTA,__elf section\\n\");\n"
            "            return 1;\n"
            "        }\n"
            "        NSString *exePath = @(argv[0]);\n"
            "        NSString *exeDir = exePath.stringByDeletingLastPathComponent;\n"
            "        NSString *libsDir = %s;\n"
            "        if ([[NSFileManager defaultManager] fileExistsAtPath:libsDir]) {\n"
            "            setenv(\"ROSETTA3_SYSROOT\", libsDir.fileSystemRepresentation, 0);\n"
            "        }\n"
            "        NSString *tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:\n"
            "                            [NSString stringWithFormat:@\"r3_%%d\", (int)getpid()]];\n"
            "        [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];\n"
            "        NSString *tmpElf = [tmpDir stringByAppendingPathComponent:@\"%s\"];\n"
            "        NSData *data = [NSData dataWithBytesNoCopy:(void *)elfData length:sz freeWhenDone:NO];\n"
            "        if (![data writeToFile:tmpElf atomically:YES]) {\n"
            "            fprintf(stderr, \"Converted Mach-O error: failed to stage ELF payload\\n\");\n"
            "            return 1;\n"
            "        }\n"
            "        NSMutableArray<NSString *> *args = [NSMutableArray array];\n"
            "        for (int i = 1; i < argc; i++) [args addObject:@(argv[i])];\n"
            "        R3Translator *t = [[R3Translator alloc] init];\n"
            "        int exitCode = 0;\n"
            "        NSError *err = nil;\n"
            "        BOOL ok = [t runBinaryAtPath:tmpElf arguments:args exitCode:&exitCode error:&err];\n"
            "        [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];\n"
            "        if (!ok) {\n"
            "            fprintf(stderr, \"%%s\\n\", err.localizedDescription.UTF8String);\n"
            "            return 1;\n"
            "        }\n"
            "        return exitCode;\n"
            "    }\n"
            "}\n",
            rel_libs_expr, esc_stage);
    fclose(sfp);

    /* Copy bundled sysroot libraries if the input ELF is dynamically linked */
    if (is_dynamic && sysroot_src[0] != '\0' && access(sysroot_src, R_OK) == 0) {
        char *rm_libs[] = {"rm", "-rf", libs_dest, NULL};
        (void)run_spawn_argv("rm", rm_libs, err_buf, err_buf_size);
        char *cp_libs[] = {"cp", "-R", sysroot_src, libs_dest, NULL};
        if (run_spawn_argv("cp", cp_libs, err_buf, err_buf_size) != 0) {
            return -1;
        }
        printf("[rosetta3:convert] Bundled Linux shared libraries -> %s\n", libs_dest);
    }

    /* Compile native arm64 Mach-O embedding the original ELF in __ROSETTA,__elf */
    char inc_flag[PATH_MAX + 4], sect_arg[PATH_MAX + 32], ent_path[PATH_MAX];
    char o_elf[PATH_MAX], o_pe[PATH_MAX], o_w32[PATH_MAX];
    char o_sysc[PATH_MAX], o_sfs[PATH_MAX], o_spr[PATH_MAX], o_sx64[PATH_MAX], o_si386[PATH_MAX], o_sa64[PATH_MAX];
    char o_x64[PATH_MAX], o_x87[PATH_MAX], o_0f[PATH_MAX], o_a64[PATH_MAX], o_jit[PATH_MAX], o_jitx[PATH_MAX];
    char o_cocoa[PATH_MAX], o_trans[PATH_MAX];
    snprintf(inc_flag, sizeof(inc_flag), "-I%s/src", rosetta_root);
    snprintf(sect_arg, sizeof(sect_arg), "-Wl,-sectcreate,__ROSETTA,__elf,%s", payload_bin);
    snprintf(ent_path, sizeof(ent_path), "%s/entitlements.plist", rosetta_root);
    snprintf(o_elf,   sizeof(o_elf),   "%s/build/elf_loader.o", rosetta_root);
    snprintf(o_pe,    sizeof(o_pe),    "%s/build/pe_loader.o", rosetta_root);
    snprintf(o_w32,   sizeof(o_w32),   "%s/build/win32_thunk.o", rosetta_root);
    snprintf(o_sysc,  sizeof(o_sysc),  "%s/build/syscall_translator.o", rosetta_root);
    snprintf(o_sfs,   sizeof(o_sfs),   "%s/build/syscall_fs.o", rosetta_root);
    snprintf(o_spr,   sizeof(o_spr),   "%s/build/syscall_proc.o", rosetta_root);
    snprintf(o_sx64,  sizeof(o_sx64),  "%s/build/syscall_x86_64.o", rosetta_root);
    snprintf(o_si386, sizeof(o_si386), "%s/build/syscall_i386.o", rosetta_root);
    snprintf(o_sa64,  sizeof(o_sa64),  "%s/build/syscall_aarch64.o", rosetta_root);
    snprintf(o_x64,   sizeof(o_x64),   "%s/build/x86_64_exec.o", rosetta_root);
    snprintf(o_x87,   sizeof(o_x87),   "%s/build/x86_64_x87.o", rosetta_root);
    snprintf(o_0f,    sizeof(o_0f),    "%s/build/x86_64_0f.o", rosetta_root);
    snprintf(o_a64,   sizeof(o_a64),   "%s/build/aarch64_exec.o", rosetta_root);
    snprintf(o_jit,   sizeof(o_jit),   "%s/build/jit_arm64.o", rosetta_root);
    snprintf(o_jitx,  sizeof(o_jitx),  "%s/build/jit_x86_64.o", rosetta_root);
    snprintf(o_cocoa, sizeof(o_cocoa), "%s/build/R3CocoaBridge.o", rosetta_root);
    snprintf(o_trans, sizeof(o_trans), "%s/build/R3Translator.o", rosetta_root);

    char *clang_argv[] = {
        "clang", "-fobjc-arc", "-O2", inc_flag,
        o_elf, o_pe, o_w32, o_sysc, o_sfs, o_spr, o_sx64, o_si386, o_sa64,
        o_x64, o_x87, o_0f, o_a64, o_jit, o_jitx, o_cocoa, o_trans,
        stub_m, sect_arg,
        "-framework", "Foundation", "-framework", "AppKit",
        "-framework", "UniformTypeIdentifiers", "-framework", "CoreServices",
        "-framework", "IOKit", "-framework", "CoreFoundation",
        "-o", final_bin, NULL
    };
    int rc = run_spawn_argv("clang", clang_argv, err_buf, err_buf_size);
    if (rc == 0) {
        char *cs_argv[] = {"codesign", "--force", "--entitlements", ent_path, "--sign", "-", final_bin, NULL};
        rc = run_spawn_argv("codesign", cs_argv, err_buf, err_buf_size);
    }

    char *rm_stub[] = {"rm", "-rf", stub_dir, NULL};
    char rm_err[128] = {0};
    (void)run_spawn_argv("rm", rm_stub, rm_err, sizeof(rm_err));

    if (rc != 0) return -1;

    if (is_app_bundle) {
        char plist_path[PATH_MAX];
        snprintf(plist_path, sizeof(plist_path), "%s/Contents/Info.plist", out_buf);
        FILE *pl = fopen(plist_path, "w");
        if (pl) {
            fprintf(pl,
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    "<plist version=\"1.0\"><dict>\n"
                    "  <key>CFBundleExecutable</key><string>%s</string>\n"
                    "  <key>CFBundleIdentifier</key><string>org.rosetta3.converted.%s</string>\n"
                    "  <key>CFBundleName</key><string>%s</string>\n"
                    "  <key>CFBundlePackageType</key><string>APPL</string>\n"
                    "  <key>CFBundleShortVersionString</key><string>1.0</string>\n"
                    "  <key>NSHighResolutionCapable</key><true/>\n"
                    "</dict></plist>\n",
                    app_name, app_name, app_name);
            fclose(pl);
        }
        char *cs_app[] = {"codesign", "--force", "--deep", "--entitlements", ent_path, "--sign", "-", out_buf, NULL};
        (void)run_spawn_argv("codesign", cs_app, rm_err, sizeof(rm_err));
    }

    printf("[rosetta3:convert] Converted %s %s (%zu bytes) -> macOS arm64 Mach-O: %s\n",
           is_32bit ? "ELF32" : "ELF64",
           r3_elf_machine_name(machine),
           elf_sz,
           out_buf);
    return 0;
}
