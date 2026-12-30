#ifdef __linux__
#error "are you fucking stupid you are on linux just exec a elf"
#endif

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import "R3Translator.h"
#include "elf_to_macho.h"

static void launchCLIInTerminal(NSString *elfPath) {
    NSString *r3Bin = [NSHomeDirectory() stringByAppendingPathComponent:@".local/bin/rosetta3"];
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:r3Bin]) {
        r3Bin = [[NSProcessInfo processInfo] arguments].firstObject;
    }
    NSString *escapedR3 = [r3Bin stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
    NSString *escapedElf = [elfPath stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
    /* Runs the CLI binary in a new Terminal window and closes the window cleanly when done */
    NSString *cmd = [NSString stringWithFormat:@"'%@' '%@'; exit", escapedR3, escapedElf];
    NSString *escapedCmd = [cmd stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"];
    escapedCmd = [escapedCmd stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
    NSString *script = [NSString stringWithFormat:
                        @"tell application \"Terminal\"\n"
                        @"  activate\n"
                        @"  do script \"%@\"\n"
                        @"end tell", escapedCmd];

    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/osascript"];
    task.arguments = @[@"-e", script];
    [task launchAndReturnError:nil];
}

@interface R3AppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation R3AppDelegate

- (void)application:(NSApplication *)sender openFiles:(NSArray<NSString *> *)filenames {
    for (NSString *path in filenames) {
        if ([R3Translator isGUIBinaryAtPath:path]) {
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                R3Translator *t = [[R3Translator alloc] init];
                int exitCode = 0;
                NSError *err = nil;
                [t runBinaryAtPath:path arguments:@[] exitCode:&exitCode error:&err];
                dispatch_async(dispatch_get_main_queue(), ^{
                    [NSApp terminate:nil];
                });
            });
        } else {
            launchCLIInTerminal(path);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                [NSApp terminate:nil];
            });
        }
    }
    [sender replyToOpenOrPrint:NSApplicationDelegateReplySuccess];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    /* If launched from Finder without a file, close quietly after a moment */
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [NSApp terminate:nil];
    });
}

@end

static void printUsage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s [--trace] [--headless-gui] [--rosetta2|--no-rosetta2] <elf-binary> [args...]\n"
            "  %s --convert <elf-binary> [-o <output-macho-or-.app>]\n"
            "  %s --inspect <elf-binary>\n"
            "  %s --detect-type <elf-binary>\n"
            "  %s --fix-elf <file-or-directory>\n"
            "  %s --info\n",
            prog, prog, prog, prog, prog, prog);
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        /* When Finder launches Rosetta3.app directly (no CLI args or only -psn_*),
         * run as a Cocoa delegate to handle double-clicked .elf files. */
        BOOL launchedByFinder = (argc == 1) || (argc == 2 && strncmp(argv[1], "-psn_", 5) == 0);
        NSString *exePath = @(argv[0]);
        if (launchedByFinder && [exePath containsString:@"Rosetta3.app/"]) {
            NSApplication *app = [NSApplication sharedApplication];
            R3AppDelegate *delegate = [[R3AppDelegate alloc] init];
            app.delegate = delegate;
            [app run];
            return 0;
        }

        if (argc < 2) {
            printUsage(argv[0]);
            return 1;
        }

        BOOL inspectOnly = NO;
        BOOL trace = NO;
        BOOL headlessGUI = NO;
        BOOL noRosetta2 = (getenv("R3_NO_ROSETTA2") != NULL);
        BOOL useRosetta2 = !noRosetta2;
        int binaryIdx = 1;

        while (binaryIdx < argc && argv[binaryIdx][0] == '-') {
            NSString *flag = @(argv[binaryIdx]);
            if ([flag isEqualToString:@"--info"]) {
                puts([R3Translator hostEnvironmentSummary].UTF8String);
                return 0;
            } else if ([flag isEqualToString:@"--convert"] || [flag isEqualToString:@"convert"]) {
                if (binaryIdx + 1 >= argc) {
                    printUsage(argv[0]);
                    return 1;
                }
                const char *inElf = argv[binaryIdx + 1];
                const char *outPath = NULL;
                if (binaryIdx + 3 < argc && strcmp(argv[binaryIdx + 2], "-o") == 0) {
                    outPath = argv[binaryIdx + 3];
                }
                char errBuf[1024] = {0};
                if (r3_convert_elf_to_macho(inElf, outPath, errBuf, sizeof(errBuf)) != 0) {
                    fprintf(stderr, "rosetta3: %s\n", errBuf[0] ? errBuf : "Conversion failed");
                    return 1;
                }
                return 0;
            } else if ([flag isEqualToString:@"--inspect"]) {
                inspectOnly = YES;
                binaryIdx++;
            } else if ([flag isEqualToString:@"--detect-type"]) {
                if (binaryIdx + 1 >= argc) {
                    printUsage(argv[0]);
                    return 1;
                }
                BOOL isGUI = [R3Translator isGUIBinaryAtPath:@(argv[binaryIdx + 1])];
                puts(isGUI ? "GUI" : "CLI");
                return 0;
            } else if ([flag isEqualToString:@"--trace"]) {
                trace = YES;
                binaryIdx++;
            } else if ([flag isEqualToString:@"--headless-gui"]) {
                headlessGUI = YES;
                binaryIdx++;
            } else if ([flag isEqualToString:@"--rosetta2"]) {
                useRosetta2 = YES;
                binaryIdx++;
            } else if ([flag isEqualToString:@"--no-rosetta2"]) {
                noRosetta2 = YES;
                useRosetta2 = NO;
                binaryIdx++;
            } else if ([flag isEqualToString:@"--argv0"]) {
                if (binaryIdx + 1 >= argc) {
                    printUsage(argv[0]);
                    return 1;
                }
                setenv("ROSETTA3_ARGV0", argv[binaryIdx + 1], 1);
                binaryIdx += 2;
            } else if ([flag isEqualToString:@"--fix-elf"]) {
                if (binaryIdx + 1 >= argc) {
                    printUsage(argv[0]);
                    return 1;
                }
                NSError *fixErr = nil;
                NSInteger count = [R3Translator normalizeELFAtPath:@(argv[binaryIdx + 1]) error:&fixErr];
                if (count < 0) {
                    fprintf(stderr, "rosetta3: %s\n", fixErr.localizedDescription.UTF8String);
                    return 1;
                }
                printf("Normalized %ld ELF file(s).\n", (long)count);
                return 0;
            } else if ([flag isEqualToString:@"--help"] || [flag isEqualToString:@"-h"]) {
                printUsage(argv[0]);
                return 0;
            } else {
                fprintf(stderr, "Unknown option: %s\n", argv[binaryIdx]);
                printUsage(argv[0]);
                return 1;
            }
        }

        if (binaryIdx >= argc) {
            printUsage(argv[0]);
            return 1;
        }

        NSString *binaryPath = @(argv[binaryIdx]);
#if defined(__aarch64__)
        if (useRosetta2 && !inspectOnly && !getenv("R3_IN_ROSETTA2") && [R3Translator isAppleRosettaInstalled]) {
            /* Route x86_64 and i386 (32->64) ELFs through rosetta3-x86_64 under Apple Rosetta 2 */
            bool is_x86_elf = false;
            FILE *efp = fopen(binaryPath.UTF8String, "rb");
            if (efp) {
                uint8_t eh[20] = {0};
                if (fread(eh, 1, sizeof(eh), efp) == sizeof(eh) &&
                    eh[0] == 0x7f && eh[1] == 'E' && eh[2] == 'L' && eh[3] == 'F') {
                    uint16_t mach = (uint16_t)eh[18] | ((uint16_t)eh[19] << 8);
                    is_x86_elf = (mach == 62 /* EM_X86_64 */ || mach == 3 /* EM_386 */);
                }
                fclose(efp);
            }
            if (is_x86_elf) {
                NSFileManager *fm = [NSFileManager defaultManager];
                NSString *selfDir = [exePath stringByDeletingLastPathComponent];
                NSArray<NSString *> *candidates = @[
                    [selfDir stringByAppendingPathComponent:@"rosetta3-x86_64"],
                    @"/usr/local/bin/rosetta3-x86_64",
                    [NSHomeDirectory() stringByAppendingPathComponent:@".local/bin/rosetta3-x86_64"],
                ];
                for (NSString *cand in candidates) {
                    if ([fm isExecutableFileAtPath:cand]) {
                        setenv("R3_IN_ROSETTA2", "1", 1);
                        char **r2argv = calloc((size_t)argc + 1, sizeof(char *));
                        if (r2argv) {
                            int j = 0;
                            r2argv[j++] = (char *)cand.UTF8String;
                            for (int i = 1; i < argc; i++) {
                                if (strcmp(argv[i], "--rosetta2") == 0) continue;
                                r2argv[j++] = (char *)argv[i];
                            }
                            r2argv[j] = NULL;
                            execv(cand.UTF8String, r2argv);
                            free(r2argv);
                        }
                        break;
                    }
                }
            }
        }
#else
        (void)useRosetta2;
        (void)noRosetta2;
#endif
        R3Translator *translator = [[R3Translator alloc] init];
        translator.traceSyscalls = trace;
        translator.headlessGUI = headlessGUI;

        NSError *error = nil;
        if (inspectOnly) {
            if (![translator inspectBinaryAtPath:binaryPath error:&error]) {
                fprintf(stderr, "rosetta3: %s\n", error.localizedDescription.UTF8String);
                return 1;
            }
            return 0;
        }

        NSMutableArray<NSString *> *guestArgs = [NSMutableArray array];
        for (int i = binaryIdx + 1; i < argc; i++) {
            [guestArgs addObject:@(argv[i])];
        }

        int exitCode = 0;
        if (![translator runBinaryAtPath:binaryPath
                               arguments:guestArgs
                                exitCode:&exitCode
                                   error:&error]) {
            fprintf(stderr, "rosetta3: %s\n", error.localizedDescription.UTF8String);
            return 1;
        }

        return exitCode;
    }
}
