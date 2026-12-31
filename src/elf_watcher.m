#ifdef __linux__
#error "are you fucking stupid you are on linux just exec a elf"
#endif

#import <AppKit/AppKit.h>
#import <CoreServices/CoreServices.h>
#import <Foundation/Foundation.h>
#import "R3Translator.h"

static BOOL shouldSkipPath(NSString *path) {
    NSString *base = path.lastPathComponent;
    if (base.length == 0 || [base hasPrefix:@"."]) return YES;
    /* Never rename shared libraries, sysroot files, system/app dirs, or relocatable object files */
    if ([path containsString:@"/sysroot"] || [path containsString:@"/build/"] ||
        [path containsString:@"/Library/"] || [path containsString:@"/Applications/"] ||
        [path containsString:@"/.git/"] || [path containsString:@"/node_modules/"]) return YES;
    if ([base containsString:@".so."] || [base.pathExtension.lowercaseString isEqualToString:@"so"]) return YES;
    if ([base.pathExtension.lowercaseString isEqualToString:@"o"]) return YES;
    if ([base.pathExtension.lowercaseString isEqualToString:@"a"]) return YES;
    if ([base.pathExtension.lowercaseString isEqualToString:@"elf"]) return YES;
    return NO;
}

static void handleFileEvent(ConstFSEventStreamRef streamRef,
                            void *clientCallBackInfo,
                            size_t numEvents,
                            void *eventPaths,
                            const FSEventStreamEventFlags eventFlags[],
                            const FSEventStreamEventId eventIds[]) {
    (void)streamRef;
    (void)clientCallBackInfo;
    (void)numEvents;
    (void)eventFlags;
    (void)eventIds;

    @autoreleasepool {
        NSArray<NSString *> *paths = (__bridge NSArray<NSString *> *)eventPaths;
        for (NSString *path in paths) {
            if (shouldSkipPath(path)) continue;
            NSError *err = nil;
            [R3Translator normalizeELFAtPath:path error:&err];
            fflush(stdout);
            fflush(stderr);
        }
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *home = NSHomeDirectory();
        NSMutableArray<NSString *> *watchDirs = [NSMutableArray array];
        if (argc > 1) {
            for (int i = 1; i < argc; i++) {
                [watchDirs addObject:@(argv[i])];
            }
        } else {
            NSArray<NSString *> *defaults = @[
                [home stringByAppendingPathComponent:@"Downloads"]
            ];
            NSFileManager *fm = [NSFileManager defaultManager];
            for (NSString *dir in defaults) {
                if ([fm fileExistsAtPath:dir]) {
                    [watchDirs addObject:dir];
                }
            }
        }

        if (watchDirs.count == 0) {
            fprintf(stderr, "rosetta3-watcher: no directories to watch\n");
            return 1;
        }

        FSEventStreamContext ctx = { 0, NULL, NULL, NULL, NULL };
        FSEventStreamRef stream = FSEventStreamCreate(
            NULL,
            &handleFileEvent,
            &ctx,
            (__bridge CFArrayRef)watchDirs,
            kFSEventStreamEventIdSinceNow,
            0.25,
            kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes
        );

        if (!stream) {
            fprintf(stderr, "rosetta3-watcher: failed to create FSEventStream\n");
            return 1;
        }

        dispatch_queue_t q = dispatch_queue_create("org.rosetta3.elf-watcher", DISPATCH_QUEUE_SERIAL);
        FSEventStreamSetDispatchQueue(stream, q);
        FSEventStreamStart(stream);

        fprintf(stderr, "[rosetta3-watcher] Watching %lu folder(s) for ELF binaries...\n",
                (unsigned long)watchDirs.count);
        fflush(stderr);

        dispatch_main();
        return 0;
    }
}
