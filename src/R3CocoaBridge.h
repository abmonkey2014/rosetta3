#import <Foundation/Foundation.h>
#include "elf_loader.h"
#include "gui_abi.h"
#include <stdbool.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

@interface R3CocoaBridge : NSObject

@property (nonatomic, assign) BOOL headless;
@property (nonatomic, assign) BOOL trace;

+ (instancetype)sharedBridge;

/// Translates a guest GUI syscall into native macOS Cocoa (AppKit) operations.
- (int64_t)handleSyscallWithImage:(R3_GuestImage *)image
                          command:(uint64_t)cmd
                             arg1:(uint64_t)arg1
                             arg2:(uint64_t)arg2
                             arg3:(uint64_t)arg3;

/// Cleans up all open native Cocoa windows created by the guest binary.
- (void)closeAllWindows;

@end

/// C entry point callable from syscall_translator.c
int64_t r3_cocoa_gui_dispatch(R3_GuestImage *image,
                              uint64_t cmd,
                              uint64_t arg1,
                              uint64_t arg2,
                              uint64_t arg3,
                              bool trace);

void r3_cocoa_gui_set_headless(bool headless);
void r3_cocoa_gui_cleanup(void);

NS_ASSUME_NONNULL_END
