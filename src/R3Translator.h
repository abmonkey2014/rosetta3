#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface R3Translator : NSObject

@property (nonatomic, assign) BOOL traceSyscalls;
@property (nonatomic, assign) BOOL headlessGUI;

/// Checks whether Apple's Rosetta binary translation runtime is present on this Mac.
+ (BOOL)isAppleRosettaInstalled;

/// Ensures XQuartz is running in the background if installed; returns active DISPLAY value or nil.
+ (nullable NSString *)ensureXQuartzRunningInBackground;

/// Inspects a file (or directory of files): if it has ELF magic (\x7fELF), renames it to
/// end in `.elf` and assigns its embedded/default executable icon in Finder.
+ (NSInteger)normalizeELFAtPath:(NSString *)path error:(NSError *_Nullable *_Nullable)error;

/// Heuristically checks whether an ELF binary is a GUI app (links X11/Wayland/GTK/Qt/SDL
/// or uses the Rosetta SYS_GUI 500 bridge) vs a CLI app.
+ (BOOL)isGUIBinaryAtPath:(NSString *)path;

/// Returns a short description of the host macOS environment and supported ELF engines.
+ (NSString *)hostEnvironmentSummary;

/// Parses and prints metadata for an ELF64 binary without executing it.
- (BOOL)inspectBinaryAtPath:(NSString *)path error:(NSError *_Nullable *_Nullable)error;

/// Loads, translates, and executes an ELF64 binary on macOS.
/// Returns YES if the binary exited cleanly and populates `outExitCode`.
- (BOOL)runBinaryAtPath:(NSString *)path
              arguments:(NSArray<NSString *> *)arguments
               exitCode:(int *)outExitCode
                  error:(NSError *_Nullable *_Nullable)error;

@end

NS_ASSUME_NONNULL_END
