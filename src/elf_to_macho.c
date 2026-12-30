#include "elf_to_macho.h"
#include "elf_loader.h"

#include <dirent.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool find_rosetta_in_dir(const char *dir, char *out, size_t out_sz, int depth) {
    if (depth > 4) return false;
    char probe[PATH_MAX];
    snprintf(probe, sizeof(probe), "%s/src/elf_loader.c", dir);
    if (access(probe, R_OK) == 0) {
        snprintf(out, out_sz, "%s", dir);
        return true;
    }
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (strcmp(ent->d_name, "Library") == 0 || strcmp(ent->d_name, "Applications") == 0) continue;
        if (ent->d_type != DT_DIR && ent->d_type != DT_UNKNOWN) continue;
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", dir, ent->d_name);
        if (find_rosetta_in_dir(sub, out, out_sz, depth + 1)) {
            closedir(d);
            return true;
        }
    }
    closedir(d);
    return false;
}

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
    const char *home = getenv("HOME");
    if (home && home[0] != '\0' && find_rosetta_in_dir(home, out, out_sz, 0)) {
        return 0;
    }
    return -1;
}

static bool ends_with(const char *s, const char *suffix) {
    size_t sl = strlen(s), xl = strlen(suffix);
    return sl >= xl && strcmp(s + sl - xl, suffix) == 0;
}

static int run_shell_cmd(const char *cmd, char *err_buf, size_t err_sz) {
    int rc = system(cmd);
    if (rc != 0) {
        snprintf(err_buf, err_sz, "Command failed (rc=%d): %s", rc, cmd);
        return -1;
    }
    return 0;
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

        char mkdir_cmd[PATH_MAX * 3];
        snprintf(mkdir_cmd, sizeof(mkdir_cmd),
                 "mkdir -p \"%s/Contents/MacOS\" \"%s/Contents/Resources\"",
                 out_buf, out_buf);
        if (run_shell_cmd(mkdir_cmd, err_buf, err_buf_size) != 0) return -1;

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
    char stub_dir[PATH_MAX];
    snprintf(stub_dir, sizeof(stub_dir), "/tmp/rosetta3_conv_%d", (int)getpid());
    mkdir(stub_dir, 0700);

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
            rel_libs_expr, stage_name);
    fclose(sfp);

    /* Copy bundled sysroot libraries if the input ELF is dynamically linked */
    if (is_dynamic && sysroot_src[0] != '\0' && access(sysroot_src, R_OK) == 0) {
        char cp_cmd[PATH_MAX * 3];
        snprintf(cp_cmd, sizeof(cp_cmd),
                 "rm -rf \"%s\" && cp -R \"%s\" \"%s\"",
                 libs_dest, sysroot_src, libs_dest);
        if (run_shell_cmd(cp_cmd, err_buf, err_buf_size) != 0) {
            return -1;
        }
        printf("[rosetta3:convert] Bundled Linux shared libraries -> %s\n", libs_dest);
    }

    /* Compile native arm64 Mach-O embedding the original ELF in __ROSETTA,__elf */
    char cmd[PATH_MAX * 8];
    snprintf(cmd, sizeof(cmd),
             "clang -fobjc-arc -O2 -I\"%s/src\" "
             "\"%s/build/elf_loader.o\" \"%s/build/pe_loader.o\" \"%s/build/win32_thunk.o\" "
             "\"%s/build/syscall_translator.o\" "
             "\"%s/build/x86_64_exec.o\" \"%s/build/aarch64_exec.o\" \"%s/build/jit_arm64.o\" "
             "\"%s/build/R3CocoaBridge.o\" \"%s/build/R3Translator.o\" "
             "\"%s\" "
             "-Wl,-sectcreate,__ROSETTA,__elf,\"%s\" "
             "-framework Foundation -framework AppKit -framework UniformTypeIdentifiers -framework CoreServices -framework IOKit -framework CoreFoundation "
             "-o \"%s\" && "
             "codesign --force --entitlements \"%s/entitlements.plist\" --sign - \"%s\"",
             rosetta_root,
             rosetta_root, rosetta_root, rosetta_root,
             rosetta_root,
             rosetta_root, rosetta_root, rosetta_root,
             rosetta_root, rosetta_root,
             stub_m,
             payload_bin,
             final_bin,
             rosetta_root, final_bin);

    int rc = run_shell_cmd(cmd, err_buf, err_buf_size);

    /* Clean up temporary stub directory */
    char rm_cmd[PATH_MAX * 2];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf \"%s\"", stub_dir);
    (void)system(rm_cmd);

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
        char sign_app[PATH_MAX * 2];
        snprintf(sign_app, sizeof(sign_app),
                 "codesign --force --deep --entitlements \"%s/entitlements.plist\" --sign - \"%s\"",
                 rosetta_root, out_buf);
        (void)system(sign_app);
    }

    printf("[rosetta3:convert] Converted %s %s (%zu bytes) -> macOS arm64 Mach-O: %s\n",
           is_32bit ? "ELF32" : "ELF64",
           r3_elf_machine_name(machine),
           elf_sz,
           out_buf);
    return 0;
}
