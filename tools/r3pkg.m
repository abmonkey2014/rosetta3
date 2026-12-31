#ifdef __linux__
#error "are you fucking stupid you are on linux just exec a elf"
#endif

#import <Foundation/Foundation.h>
#include <sys/stat.h>

static int run_tool(NSString *launchPath, NSArray<NSString *> *args, NSString *cwd) {
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:launchPath];
    task.arguments = args;
    if (cwd) {
        task.currentDirectoryURL = [NSURL fileURLWithPath:cwd];
    }
    NSError *err = nil;
    if (![task launchAndReturnError:&err]) {
        fprintf(stderr, "r3-packager: failed to launch %s: %s\n",
                launchPath.UTF8String, err.localizedDescription.UTF8String);
        return 1;
    }
    [task waitUntilExit];
    return task.terminationStatus;
}

static BOOL copy_item(NSString *src, NSString *dst) {
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:dst error:nil];
    NSString *parent = [dst stringByDeletingLastPathComponent];
    NSError *err = nil;
    if (![fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:&err]) {
        fprintf(stderr, "r3-packager: mkdir %s failed: %s\n",
                parent.UTF8String, err.localizedDescription.UTF8String);
        return NO;
    }
    if (![fm copyItemAtPath:src toPath:dst error:&err]) {
        fprintf(stderr, "r3-packager: copy %s -> %s failed: %s\n",
                src.UTF8String, dst.UTF8String, err.localizedDescription.UTF8String);
        return NO;
    }
    return YES;
}

static int build_darwin_pkg(NSString *root, NSString *buildSubdir, NSString *arch, NSString *version) {
    NSString *buildDir = [root stringByAppendingPathComponent:buildSubdir];
    NSString *pkgRoot = [buildDir stringByAppendingPathComponent:@"pkgroot"];
    NSString *compPkg = [buildDir stringByAppendingPathComponent:@"rosetta3-component.pkg"];
    NSString *outPkg = [buildDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Rosetta3-%@-%@.pkg", version, arch]];

    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:pkgRoot error:nil];
    [fm removeItemAtPath:compPkg error:nil];
    [fm removeItemAtPath:outPkg error:nil];

    NSDictionary<NSString *, NSString *> *files = @{
        [buildSubdir stringByAppendingPathComponent:@"rosetta3"]: @"usr/local/bin/rosetta3",
        [buildSubdir stringByAppendingPathComponent:@"rosetta3-watcher"]: @"usr/local/bin/rosetta3-watcher",
        [buildSubdir stringByAppendingPathComponent:@"librosetta3_hook.dylib"]: @"usr/local/lib/librosetta3_hook.dylib",
        @"entitlements.plist": @"usr/local/share/rosetta3/entitlements.plist",
        @"scripts/rosetta3-hook.zsh": @"usr/local/share/rosetta3/rosetta3-hook.zsh",
        [buildSubdir stringByAppendingPathComponent:@"Rosetta3.app"]: @"Applications/Rosetta3.app",
    };

    for (NSString *relSrc in files) {
        NSString *src = [root stringByAppendingPathComponent:relSrc];
        NSString *dst = [pkgRoot stringByAppendingPathComponent:files[relSrc]];
        if (!copy_item(src, dst)) return 1;
    }

    NSString *r2Helper = [buildDir stringByAppendingPathComponent:@"rosetta3-x86_64"];
    if ([fm fileExistsAtPath:r2Helper]) {
        NSString *dst = [pkgRoot stringByAppendingPathComponent:@"usr/local/bin/rosetta3-x86_64"];
        if (!copy_item(r2Helper, dst)) return 1;
    }

    /* Bundle versioned XQuartz installers (if present in packaging/darwin/xquartz) */
    NSString *xqSrcDir = [root stringByAppendingPathComponent:@"packaging/darwin/xquartz"];
    NSArray<NSString *> *xqItems = [fm contentsOfDirectoryAtPath:xqSrcDir error:nil];
    for (NSString *item in xqItems) {
        if ([item hasSuffix:@".pkg"]) {
            NSString *src = [xqSrcDir stringByAppendingPathComponent:item];
            NSString *dst = [pkgRoot stringByAppendingPathComponent:
                [@"usr/local/share/rosetta3/xquartz" stringByAppendingPathComponent:item]];
            if (!copy_item(src, dst)) return 1;
        }
    }

    NSString *entitlements = [root stringByAppendingPathComponent:@"entitlements.plist"];
    NSMutableArray<NSString *> *signTargets = [@[
        [pkgRoot stringByAppendingPathComponent:@"usr/local/bin/rosetta3"],
        [pkgRoot stringByAppendingPathComponent:@"usr/local/bin/rosetta3-watcher"],
        [pkgRoot stringByAppendingPathComponent:@"usr/local/lib/librosetta3_hook.dylib"],
    ] mutableCopy];
    NSString *r2Installed = [pkgRoot stringByAppendingPathComponent:@"usr/local/bin/rosetta3-x86_64"];
    if ([fm fileExistsAtPath:r2Installed]) {
        [signTargets addObject:r2Installed];
    }
    for (NSString *t in signTargets) {
        if (run_tool(@"/usr/bin/codesign",
                     @[@"--force", @"--entitlements", entitlements, @"--sign", @"-", t], root) != 0) {
            return 1;
        }
    }
    NSString *appTarget = [pkgRoot stringByAppendingPathComponent:@"Applications/Rosetta3.app"];
    if (run_tool(@"/usr/bin/codesign",
                 @[@"--force", @"--deep", @"--entitlements", entitlements, @"--sign", @"-", appTarget], root) != 0) {
        return 1;
    }

    NSString *postinstall = [root stringByAppendingPathComponent:@"packaging/darwin/postinstall"];
    chmod(postinstall.UTF8String, 0755);

    NSString *compPlist = [buildDir stringByAppendingPathComponent:@"components.plist"];
    [fm removeItemAtPath:compPlist error:nil];
    if (run_tool(@"/usr/bin/pkgbuild", @[@"--analyze", @"--root", pkgRoot, compPlist], root) == 0 &&
        [fm fileExistsAtPath:compPlist]) {
        NSMutableArray *arr = [NSMutableArray arrayWithContentsOfFile:compPlist];
        for (NSUInteger i = 0; i < arr.count; i++) {
            if ([arr[i] isKindOfClass:[NSDictionary class]]) {
                NSMutableDictionary *d = [arr[i] mutableCopy];
                d[@"BundleIsRelocatable"] = @NO;
                arr[i] = d;
            }
        }
        [arr writeToFile:compPlist atomically:YES];
    }

    NSMutableArray<NSString *> *pkgbuildArgs = [@[
        @"--root", pkgRoot,
        @"--scripts", [root stringByAppendingPathComponent:@"packaging/darwin"],
        @"--identifier", @"org.rosetta3.pkg",
        @"--version", version,
        @"--install-location", @"/",
    ] mutableCopy];
    if ([fm fileExistsAtPath:compPlist]) {
        [pkgbuildArgs addObjectsFromArray:@[@"--component-plist", compPlist]];
    }
    [pkgbuildArgs addObject:compPkg];

    if (run_tool(@"/usr/bin/pkgbuild", pkgbuildArgs, root) != 0) {
        return 1;
    }

    NSString *distTemplate = [NSString stringWithContentsOfFile:
        [root stringByAppendingPathComponent:@"packaging/darwin/Distribution.xml"]
        encoding:NSUTF8StringEncoding error:nil];
    NSString *distPath = [buildDir stringByAppendingPathComponent:@"Distribution.xml"];
    if (distTemplate) {
        NSString *patched = [distTemplate stringByReplacingOccurrencesOfString:@"hostArchitectures=\"arm64\""
                                                                    withString:[NSString stringWithFormat:@"hostArchitectures=\"%@\"", arch]];
        [patched writeToFile:distPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } else {
        distPath = [root stringByAppendingPathComponent:@"packaging/darwin/Distribution.xml"];
    }

    if (run_tool(@"/usr/bin/productbuild", @[
            @"--distribution", distPath,
            @"--resources", root,
            @"--package-path", buildDir,
            outPkg
        ], root) != 0) {
        return 1;
    }

    printf("Created %s\n", outPkg.UTF8String);
    return 0;
}

static int build_windows_msi(NSString *root, NSString *arch, NSString *version) {
    NSString *buildDir = [root stringByAppendingPathComponent:@"build"];
    BOOL isX86 = [arch isEqualToString:@"x86"];
    NSString *wxs = [root stringByAppendingPathComponent:
        isX86 ? @"packaging/windows/rosetta3-x86.wxs" : @"packaging/windows/rosetta3.wxs"];
    NSString *msiArch = isX86 ? @"x86" : @"x64";
    NSString *outMsi = [buildDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Rosetta3-%@-%@.msi", version, msiArch]];

    NSString *wixlPath = @"/opt/homebrew/bin/wixl";
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:wixlPath]) {
        wixlPath = @"/usr/local/bin/wixl";
    }
    if (run_tool(wixlPath, @[@"--arch", msiArch, @"-v", wxs, @"-o", outMsi], root) != 0) {
        return 1;
    }
    printf("Created %s\n", outMsi.UTF8String);
    return 0;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        BOOL doPkg = NO;
        BOOL doMsi = NO;
        NSString *version = @"2.01";
        NSString *arch = @"arm64";
        NSString *buildSubdir = @"build";
        NSString *root = [[NSFileManager defaultManager] currentDirectoryPath];

        for (int i = 1; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if ([arg isEqualToString:@"--pkg"]) {
                doPkg = YES;
            } else if ([arg isEqualToString:@"--msi"]) {
                doMsi = YES;
            } else if ([arg isEqualToString:@"--all"]) {
                doPkg = YES;
                doMsi = YES;
            } else if ([arg isEqualToString:@"--version"] && i + 1 < argc) {
                version = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--arch"] && i + 1 < argc) {
                arch = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--build-dir"] && i + 1 < argc) {
                buildSubdir = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--root"] && i + 1 < argc) {
                root = [NSString stringWithUTF8String:argv[++i]];
            } else {
                fprintf(stderr, "Usage: %s [--pkg] [--msi] [--all] [--arch arm64|x86_64] [--build-dir DIR] [--version X.YY] [--root DIR]\n", argv[0]);
                return 2;
            }
        }

        if (!doPkg && !doMsi) {
            doPkg = YES;
            doMsi = YES;
        }

        if (doPkg && build_darwin_pkg(root, buildSubdir, arch, version) != 0) return 1;
        if (doMsi && build_windows_msi(root, arch, version) != 0) return 1;
    }
    return 0;
}
