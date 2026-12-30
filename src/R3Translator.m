#import <AppKit/AppKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "R3Translator.h"
#import "R3CocoaBridge.h"

#include "elf_loader.h"
#include "pe_loader.h"
#include "x86_64_exec.h"
#include "aarch64_exec.h"
#include <sys/sysctl.h>
#include <unistd.h>

static NSString *const R3ErrorDomain = @"org.rosetta3.translator";

@implementation R3Translator

+ (BOOL)isAppleRosettaInstalled {
    NSFileManager *fm = [NSFileManager defaultManager];
    /* oahd is Apple's Rosetta 2 translation daemon installed under /Library/Apple/usr/libexec/oah */
    return [fm fileExistsAtPath:@"/Library/Apple/usr/libexec/oah/libRosettaRuntime"] ||
           [fm fileExistsAtPath:@"/Library/Apple/usr/share/rosetta/rosetta"];
}

+ (nullable NSString *)ensureXQuartzRunningInBackground {
    const char *envDisplay = getenv("DISPLAY");
    if (envDisplay && envDisplay[0] != '\0') {
        return @(envDisplay);
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *xquartzApp = @"/Applications/Utilities/XQuartz.app";
    if (![fm fileExistsAtPath:xquartzApp]) {
        return nil;
    }

    /* Already listening on :0? */
    if ([fm fileExistsAtPath:@"/tmp/.X11-unix/X0"]) {
        return @":0";
    }

    /* Launch XQuartz hidden in the background (-g) so it doesn't steal focus */
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/open"];
    task.arguments = @[@"-g", @"-a", xquartzApp];
    NSError *launchErr = nil;
    if (![task launchAndReturnError:&launchErr]) {
        return nil;
    }
    [task waitUntilExit];

    /* Wait briefly for the X11 Unix socket to come up (up to 3s) */
    for (int i = 0; i < 30; i++) {
        if ([fm fileExistsAtPath:@"/tmp/.X11-unix/X0"]) {
            return @":0";
        }
        usleep(100000);
    }
    return @":0";
}

static BOOL isELFMagicAtPath(NSString *path) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return NO;
    NSData *magic = [fh readDataOfLength:4];
    [fh closeFile];
    if (magic.length != 4) return NO;
    const uint8_t *b = (const uint8_t *)magic.bytes;
    return b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F';
}

+ (NSInteger)normalizeELFAtPath:(NSString *)path error:(NSError **)error {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir]) {
        if (error) {
            *error = [NSError errorWithDomain:R3ErrorDomain
                                         code:-1
                                     userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Path not found: %@", path]}];
        }
        return -1;
    }

    NSMutableArray<NSString *> *targets = [NSMutableArray array];
    if (isDir) {
        NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:path error:error];
        if (!entries) return -1;
        for (NSString *entry in entries) {
            [targets addObject:[path stringByAppendingPathComponent:entry]];
        }
    } else {
        [targets addObject:path];
    }

    NSWorkspace *ws = [NSWorkspace sharedWorkspace];
    NSImage *defaultExecIcon = [ws iconForContentType:UTTypeUnixExecutable];
    NSInteger updated = 0;

    for (NSString *item in targets) {
        BOOL itemIsDir = NO;
        if (![fm fileExistsAtPath:item isDirectory:&itemIsDir] || itemIsDir) continue;
        if (!isELFMagicAtPath(item)) continue;

        NSString *finalPath = item;
        if (![item.pathExtension.lowercaseString isEqualToString:@"elf"]) {
            NSString *renamed = [item stringByAppendingString:@".elf"];
            if (![fm fileExistsAtPath:renamed]) {
                NSError *mvErr = nil;
                if ([fm moveItemAtPath:item toPath:renamed error:&mvErr]) {
                    finalPath = renamed;
                    printf("[rosetta3:finder] Renamed %s -> %s\n",
                           item.lastPathComponent.UTF8String,
                           renamed.lastPathComponent.UTF8String);
                }
            }
        }

        /* Preserve any custom icon already attached; otherwise apply default executable icon */
        NSImage *customIcon = nil;
        NSURL *url = [NSURL fileURLWithPath:finalPath];
        id hasCustom = nil;
        [url getResourceValue:&hasCustom forKey:NSURLCustomIconKey error:nil];
        if ([hasCustom isKindOfClass:[NSImage class]]) {
            customIcon = (NSImage *)hasCustom;
        }
        if (!customIcon && defaultExecIcon) {
            [ws setIcon:defaultExecIcon forFile:finalPath options:0];
        }
        updated++;
    }
    return updated;
}

+ (BOOL)isGUIBinaryAtPath:(NSString *)path {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!data || data.length < 64) return NO;

    /* 1. Check for common Linux GUI shared-library names in dynamic ELF binaries */
    NSArray<NSString *> *guiMarkers = @[
        @"libX11.so", @"libxcb.so", @"libXt.so", @"libXext.so",
        @"libwayland-client.so", @"libgtk-", @"libgdk-",
        @"libQt5Gui.so", @"libQt6Gui.so", @"libSDL2", @"libSDL3", @"libglfw.so"
    ];
    for (NSString *marker in guiMarkers) {
        NSData *needle = [marker dataUsingEncoding:NSUTF8StringEncoding];
        if ([data rangeOfData:needle options:0 range:NSMakeRange(0, data.length)].location != NSNotFound) {
            return YES;
        }
    }

    /* 2. Check for Rosetta's own SYS_GUI (500 = 0x1F4) syscall pattern:
     *    mov eax, 500  =>  b8 f4 01 00 00 */
    const uint8_t sysGuiMov[] = { 0xB8, 0xF4, 0x01, 0x00, 0x00 };
    NSData *sysGuiNeedle = [NSData dataWithBytes:sysGuiMov length:sizeof(sysGuiMov)];
    if ([data rangeOfData:sysGuiNeedle options:0 range:NSMakeRange(0, data.length)].location != NSNotFound) {
        return YES;
    }

    return NO;
}

+ (NSString *)hostEnvironmentSummary {
    NSOperatingSystemVersion v = [[NSProcessInfo processInfo] operatingSystemVersion];
    char arch[64] = {0};
    size_t sz = sizeof(arch);
    sysctlbyname("hw.machine", arch, &sz, NULL, 0);
    if (arch[0] == '\0') {
        strlcpy(arch, "unknown", sizeof(arch));
    }
    BOOL hasAppleRosetta = [self isAppleRosettaInstalled];
    return [NSString stringWithFormat:
            @"Rosetta2-style ELF Translator v2.00 (rosetta3)\n"
            @"  Host OS:              macOS %ld.%ld.%ld (%s)\n"
            @"  Apple Rosetta 2:      %@\n"
            @"  Built-in ELF Loader:  ELF32/ELF64 little-endian (ET_EXEC, ET_DYN)\n"
            @"  Execution Engine:     x86_64 + i386(32->64) + ARM64 MAP_JIT (C11)\n"
            @"  Syscall Bridge:       Linux x86_64 / AArch64 -> macOS Darwin POSIX\n"
            @"  GUI Translation:      Linux GUI syscall (500) -> macOS Cocoa (AppKit)\n"
            @"  Host Controller:      Objective-C (Foundation / AppKit / ARC)",
            (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion,
            arch,
            hasAppleRosetta ? @"installed" : @"not detected (userspace engine active)"];
}

- (NSError *)makeErrorWithCode:(NSInteger)code message:(NSString *)message {
    return [NSError errorWithDomain:R3ErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

- (BOOL)inspectBinaryAtPath:(NSString *)path error:(NSError **)error {
    R3_GuestImage image;
    char errBuf[512] = {0};
    const char *argv0 = path.fileSystemRepresentation;
    const char *argv[] = { argv0, NULL };
    const char *envp[] = { NULL };

    if (r3_is_pe_file(argv0)) {
        R3_PEImports *imp = NULL;
        int rc = r3_pe_load(argv0, 1, argv, &image, &imp, errBuf, sizeof(errBuf));
        if (rc != 0) {
            if (error) {
                *error = [self makeErrorWithCode:rc message:errBuf[0] ? @(errBuf) : @"Failed to load PE binary"];
            }
            return NO;
        }
        r3_pe_dump_info(argv0, &image, imp);
        image.pe_imports = imp;
        r3_elf_free(&image);
        return YES;
    }

    int rc = r3_elf_load(argv0, 1, argv, envp, &image, errBuf, sizeof(errBuf));
    if (rc != 0) {
        if (error) {
            NSString *msg = errBuf[0] ? @(errBuf) : @"Failed to load ELF64 binary";
            *error = [self makeErrorWithCode:rc message:msg];
        }
        return NO;
    }

    r3_elf_dump_info(&image);
    r3_elf_free(&image);
    return YES;
}

- (BOOL)runBinaryAtPath:(NSString *)path
              arguments:(NSArray<NSString *> *)arguments
               exitCode:(int *)outExitCode
                  error:(NSError **)error {
    NSMutableArray<NSString *> *fullArgs = [NSMutableArray arrayWithObject:path];
    if (arguments.count > 0) {
        [fullArgs addObjectsFromArray:arguments];
    }

    int argc = (int)fullArgs.count;
    const char **argv = calloc((size_t)argc + 1, sizeof(const char *));
    for (int i = 0; i < argc; i++) {
        argv[i] = fullArgs[(NSUInteger)i].UTF8String;
    }
    const char *hostDisplay = getenv("DISPLAY");
    const char *hostShell   = getenv("SHELL");
    const char *hostUser    = getenv("USER");
    const char *hostHome    = getenv("HOME");
    const char *hostTerm    = getenv("TERM");
    const char *hostTermProg = getenv("TERM_PROGRAM");
    const char *hostTermVer  = getenv("TERM_PROGRAM_VERSION");
    const char *hostColor    = getenv("COLORTERM");
    const char *hostLang     = getenv("LANG");
    const char *hostQtPlat   = getenv("QT_QPA_PLATFORM");
    const char *hostXdgRt    = getenv("XDG_RUNTIME_DIR");
    const char *hostDbus     = getenv("DBUS_SESSION_BUS_ADDRESS");
    const char *hostXauth    = getenv("XAUTHORITY");
    char displayEnv[256] = {0}, shellEnv[256] = {0}, userEnv[128] = {0}, homeEnv[512] = {0}, termEnv[128] = {0};
    char termProgEnv[128] = {0}, termVerEnv[128] = {0}, colorEnv[128] = {0}, langEnv[128] = {0};
    char qtPlatEnv[128] = {0}, xdgRtEnv[256] = {0}, dbusEnv[256] = {0}, xauthEnv[512] = {0};
    const char *envp[24];
    int envIdx = 0;
    snprintf(termEnv, sizeof(termEnv), "TERM=%s", (hostTerm && hostTerm[0]) ? hostTerm : "xterm-256color");
    envp[envIdx++] = termEnv;
    envp[envIdx++] = "PATH=/usr/bin:/bin";
    if (hostShell && hostShell[0])       { snprintf(shellEnv, sizeof(shellEnv), "SHELL=%s", hostShell); envp[envIdx++] = shellEnv; }
    if (hostUser && hostUser[0])         { snprintf(userEnv, sizeof(userEnv), "USER=%s", hostUser); envp[envIdx++] = userEnv; }
    if (hostHome && hostHome[0])         { snprintf(homeEnv, sizeof(homeEnv), "HOME=%s", hostHome); envp[envIdx++] = homeEnv; }
    if (hostTermProg && hostTermProg[0]) { snprintf(termProgEnv, sizeof(termProgEnv), "TERM_PROGRAM=%s", hostTermProg); envp[envIdx++] = termProgEnv; }
    if (hostTermVer && hostTermVer[0])   { snprintf(termVerEnv, sizeof(termVerEnv), "TERM_PROGRAM_VERSION=%s", hostTermVer); envp[envIdx++] = termVerEnv; }
    if (hostColor && hostColor[0])       { snprintf(colorEnv, sizeof(colorEnv), "COLORTERM=%s", hostColor); envp[envIdx++] = colorEnv; }
    if (hostLang && hostLang[0])         { snprintf(langEnv, sizeof(langEnv), "LANG=%s", hostLang); envp[envIdx++] = langEnv; }
    if (hostQtPlat && hostQtPlat[0])     { snprintf(qtPlatEnv, sizeof(qtPlatEnv), "QT_QPA_PLATFORM=%s", hostQtPlat); envp[envIdx++] = qtPlatEnv; }
    if (hostXdgRt && hostXdgRt[0])       { snprintf(xdgRtEnv, sizeof(xdgRtEnv), "XDG_RUNTIME_DIR=%s", hostXdgRt); envp[envIdx++] = xdgRtEnv; }
    if (hostDbus && hostDbus[0])         { snprintf(dbusEnv, sizeof(dbusEnv), "DBUS_SESSION_BUS_ADDRESS=%s", hostDbus); envp[envIdx++] = dbusEnv; }
    if (hostXauth && hostXauth[0])       { snprintf(xauthEnv, sizeof(xauthEnv), "XAUTHORITY=%s", hostXauth); envp[envIdx++] = xauthEnv; }
    if (hostDisplay && hostDisplay[0] != '\0') {
        snprintf(displayEnv, sizeof(displayEnv), "DISPLAY=%s", hostDisplay);
        envp[envIdx++] = displayEnv;
    } else {
        NSString *autoDisplay = [R3Translator ensureXQuartzRunningInBackground];
        if (autoDisplay.length > 0) {
            snprintf(displayEnv, sizeof(displayEnv), "DISPLAY=%s", autoDisplay.UTF8String);
            envp[envIdx++] = displayEnv;
        }
    }
    envp[envIdx] = NULL;

    R3_GuestImage image;
    char errBuf[512] = {0};
    int rc = 0;
    if (r3_is_pe_file(path.fileSystemRepresentation)) {
        R3_PEImports *imp = NULL;
        rc = r3_pe_load(path.fileSystemRepresentation, argc, argv, &image, &imp, errBuf, sizeof(errBuf));
        if (rc == 0) image.pe_imports = imp;
    } else {
        rc = r3_elf_load(path.fileSystemRepresentation, argc, argv, envp, &image, errBuf, sizeof(errBuf));
    }
    free(argv);

    if (rc != 0) {
        if (error) {
            NSString *msg = errBuf[0] ? @(errBuf) : @"Failed to load ELF64 binary";
            *error = [self makeErrorWithCode:rc message:msg];
        }
        return NO;
    }

    if (image.has_interp && image.interp_entry == 0) {
        NSString *msg = [NSString stringWithFormat:
                         @"Dynamic ELF interpreter '%s' not found in sysroot '%s'. Set ROSETTA3_SYSROOT (64-bit) or ROSETTA3_SYSROOT32 (32-bit) to a Linux sysroot.",
                         image.interp_path, image.sysroot];
        r3_elf_free(&image);
        if (error) {
            *error = [self makeErrorWithCode:-1 message:msg];
        }
        return NO;
    }

    r3_cocoa_gui_set_headless(self.headlessGUI ? true : false);
    signal(SIGPIPE, SIG_IGN);

    int exitCode = 0;
    if (image.header.e_machine == EM_X86_64 || image.header.e_machine == EM_386) {
        rc = r3_x86_64_run(&image, self.traceSyscalls ? true : false, &exitCode, errBuf, sizeof(errBuf));
    } else if (image.header.e_machine == EM_AARCH64) {
        rc = r3_aarch64_run(&image, self.traceSyscalls ? true : false, &exitCode, errBuf, sizeof(errBuf));
    } else {
        r3_elf_free(&image);
        if (error) {
            *error = [self makeErrorWithCode:-1
                                     message:@"Unsupported ELF architecture (supported: x86_64, i386, AArch64/ARM64)."];
        }
        return NO;
    }

    r3_cocoa_gui_cleanup();
    r3_elf_free(&image);

    if (rc != 0) {
        if (error) {
            NSString *msg = errBuf[0] ? @(errBuf) : @"Execution error in Rosetta3 engine";
            *error = [self makeErrorWithCode:rc message:msg];
        }
        return NO;
    }

    if (outExitCode) {
        *outExitCode = exitCode;
    }
    return YES;
}

@end
