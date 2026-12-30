#import "R3CocoaBridge.h"
#import <AppKit/AppKit.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static NSColor *colorFromARGB(uint32_t argb) {
    CGFloat a = ((argb >> 24) & 0xFF) / 255.0;
    CGFloat r = ((argb >> 16) & 0xFF) / 255.0;
    CGFloat g = ((argb >> 8)  & 0xFF) / 255.0;
    CGFloat b = (argb         & 0xFF) / 255.0;
    return [NSColor colorWithSRGBRed:r green:g blue:b alpha:a];
}

static BOOL copyGuestString(R3_GuestImage *image, uint64_t addr, char *dst, size_t maxLen) {
    if (addr == 0 || maxLen == 0) return NO;
    for (size_t i = 0; i < maxLen - 1; i++) {
        uint8_t ch = 0;
        if (!r3_mem_read_u8(image, addr + i, &ch)) return NO;
        dst[i] = (char)ch;
        if (ch == '\0') return YES;
    }
    dst[maxLen - 1] = '\0';
    return YES;
}

@interface R3DrawOp : NSObject
@property (nonatomic, assign) BOOL isText;
@property (nonatomic, assign) NSRect rect;
@property (nonatomic, assign) BOOL filled;
@property (nonatomic, strong) NSColor *color;
@property (nonatomic, copy, nullable) NSString *text;
@property (nonatomic, assign) CGFloat fontSize;
@end

@implementation R3DrawOp
@end

@interface R3CanvasView : NSView
@property (nonatomic, strong) NSMutableArray<R3DrawOp *> *ops;
@end

@implementation R3CanvasView

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        _ops = [NSMutableArray array];
    }
    return self;
}

- (BOOL)isFlipped {
    /* Use top-left origin to match Linux/X11/Wayland GUI coordinates */
    return YES;
}

- (void)drawRect:(NSRect)dirtyRect {
    [super drawRect:dirtyRect];
    [[NSColor windowBackgroundColor] setFill];
    NSRectFill(dirtyRect);

    for (R3DrawOp *op in self.ops) {
        if (op.isText) {
            if (!op.text) continue;
            NSDictionary *attrs = @{
                NSFontAttributeName: [NSFont systemFontOfSize:op.fontSize > 0 ? op.fontSize : 14.0
                                                       weight:NSFontWeightMedium],
                NSForegroundColorAttributeName: op.color ?: [NSColor labelColor]
            };
            [op.text drawAtPoint:op.rect.origin withAttributes:attrs];
        } else {
            NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:op.rect xRadius:4.0 yRadius:4.0];
            if (op.filled) {
                [op.color setFill];
                [path fill];
            } else {
                [op.color setStroke];
                [path setLineWidth:1.5];
                [path stroke];
            }
        }
    }
}

@end

@interface R3WindowRecord : NSObject <NSWindowDelegate>
@property (nonatomic, assign) uint32_t windowID;
@property (nonatomic, strong, nullable) NSWindow *window;
@property (nonatomic, strong, nullable) R3CanvasView *canvas;
@property (nonatomic, strong) NSMutableArray<NSValue *> *eventQueue;
@property (nonatomic, assign) int32_t width;
@property (nonatomic, assign) int32_t height;
@end

@implementation R3WindowRecord

- (instancetype)initWithID:(uint32_t)winID width:(int32_t)w height:(int32_t)h {
    self = [super init];
    if (self) {
        _windowID = winID;
        _width = w;
        _height = h;
        _eventQueue = [NSMutableArray array];
    }
    return self;
}

- (void)pushEvent:(R3_GuiEvent)evt {
    [self.eventQueue addObject:[NSValue valueWithBytes:&evt objCType:@encode(R3_GuiEvent)]];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    R3_GuiEvent evt = { R3_EVT_CLOSE, self.windowID, 0, 0 };
    [self pushEvent:evt];
}

- (void)handleButtonClick:(NSButton *)sender {
    R3_GuiEvent evt = { R3_EVT_BUTTON_CLICK, self.windowID, (uint32_t)sender.tag, 0 };
    [self pushEvent:evt];
}

@end

@interface R3CocoaBridge ()
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, R3WindowRecord *> *windows;
@property (nonatomic, assign) uint32_t nextWindowID;
@property (nonatomic, assign) BOOL appInitialized;
@end

@implementation R3CocoaBridge

+ (instancetype)sharedBridge {
    static R3CocoaBridge *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[R3CocoaBridge alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _windows = [NSMutableDictionary dictionary];
        _nextWindowID = 1;
        _headless = NO;
        _trace = NO;
        _appInitialized = NO;
    }
    return self;
}

- (void)ensureAppInitialized {
    if (self.headless || self.appInitialized) return;
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    self.appInitialized = YES;
}

- (void)pumpEvents {
    if (self.headless || !self.appInitialized) return;
    NSEvent *event = nil;
    while ((event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                       untilDate:[NSDate distantPast]
                                          inMode:NSDefaultRunLoopMode
                                         dequeue:YES]) != nil) {
        [NSApp sendEvent:event];
    }
    [NSApp updateWindows];
}

- (int64_t)handleSyscallWithImage:(R3_GuestImage *)image
                          command:(uint64_t)cmd
                             arg1:(uint64_t)arg1
                             arg2:(uint64_t)arg2
                             arg3:(uint64_t)arg3 {
    switch (cmd) {
        case R3_GUI_CREATE_WINDOW: {
            int32_t w = (int32_t)arg1;
            int32_t h = (int32_t)arg2;
            if (w <= 0 || h <= 0 || w > 4096 || h > 4096) return -EINVAL;

            char titleBuf[256] = "Rosetta ELF Window";
            if (arg3 != 0 && !copyGuestString(image, arg3, titleBuf, sizeof(titleBuf))) {
                return -EFAULT;
            }
            NSString *title = @(titleBuf);
            uint32_t winID = self.nextWindowID++;
            R3WindowRecord *rec = [[R3WindowRecord alloc] initWithID:winID width:w height:h];

            if (!self.headless) {
                [self ensureAppInitialized];
                NSRect frame = NSMakeRect(0, 0, w, h);
                NSWindowStyleMask style = NSWindowStyleMaskTitled |
                                          NSWindowStyleMaskClosable |
                                          NSWindowStyleMaskMiniaturizable |
                                          NSWindowStyleMaskResizable;
                NSWindow *win = [[NSWindow alloc] initWithContentRect:frame
                                                            styleMask:style
                                                              backing:NSBackingStoreBuffered
                                                                defer:NO];
                win.title = title;
                win.delegate = rec;
                [win center];

                R3CanvasView *canvas = [[R3CanvasView alloc] initWithFrame:frame];
                win.contentView = canvas;
                rec.window = win;
                rec.canvas = canvas;
            }

            self.windows[@(winID)] = rec;
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSWindow created id=%u size=%dx%d title=\"%s\"%s\n",
                        winID, w, h, titleBuf, self.headless ? " (headless)" : "");
            }
            return (int64_t)winID;
        }

        case R3_GUI_SET_TITLE: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            char titleBuf[256] = {0};
            if (!copyGuestString(image, arg2, titleBuf, sizeof(titleBuf))) return -EFAULT;
            if (rec.window) rec.window.title = @(titleBuf);
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSWindow(%u).title = \"%s\"\n", rec.windowID, titleBuf);
            }
            return 0;
        }

        case R3_GUI_DRAW_RECT: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            R3_GuiRect r;
            if (!r3_mem_read(image, arg2, &r, sizeof(r))) return -EFAULT;
            if (rec.canvas) {
                R3DrawOp *op = [[R3DrawOp alloc] init];
                op.isText = NO;
                op.rect = NSMakeRect(r.x, r.y, r.w, r.h);
                op.filled = (r.filled != 0);
                op.color = colorFromARGB(r.argb);
                [rec.canvas.ops addObject:op];
                rec.canvas.needsDisplay = YES;
            }
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSBezierPath rect(%d,%d,%d,%d) argb=0x%08x filled=%u\n",
                        r.x, r.y, r.w, r.h, r.argb, r.filled);
            }
            return 0;
        }

        case R3_GUI_DRAW_TEXT: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            R3_GuiText t;
            if (!r3_mem_read(image, arg2, &t, sizeof(t))) return -EFAULT;
            char textBuf[512] = {0};
            if (!copyGuestString(image, t.text_ptr, textBuf, sizeof(textBuf))) return -EFAULT;
            if (rec.canvas) {
                R3DrawOp *op = [[R3DrawOp alloc] init];
                op.isText = YES;
                op.rect = NSMakeRect(t.x, t.y, 0, 0);
                op.fontSize = (CGFloat)(t.font_size > 0 ? t.font_size : 14);
                op.color = colorFromARGB(t.argb);
                op.text = @(textBuf);
                [rec.canvas.ops addObject:op];
                rec.canvas.needsDisplay = YES;
            }
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSAttributedString draw(\"%s\") at (%d,%d) size=%u\n",
                        textBuf, t.x, t.y, t.font_size);
            }
            return 0;
        }

        case R3_GUI_ADD_BUTTON: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            R3_GuiWidget w;
            if (!r3_mem_read(image, arg2, &w, sizeof(w))) return -EFAULT;
            char textBuf[256] = {0};
            if (!copyGuestString(image, w.text_ptr, textBuf, sizeof(textBuf))) return -EFAULT;
            if (rec.canvas) {
                NSButton *btn = [NSButton buttonWithTitle:@(textBuf)
                                                   target:rec
                                                   action:@selector(handleButtonClick:)];
                btn.frame = NSMakeRect(w.x, w.y, w.w, w.h);
                btn.tag = (NSInteger)w.widget_id;
                btn.bezelStyle = NSBezelStyleRounded;
                [rec.canvas addSubview:btn];
            }
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSButton(\"%s\") id=%u frame=(%d,%d,%d,%d)\n",
                        textBuf, w.widget_id, w.x, w.y, w.w, w.h);
            }
            return (int64_t)w.widget_id;
        }

        case R3_GUI_ADD_LABEL: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            R3_GuiWidget w;
            if (!r3_mem_read(image, arg2, &w, sizeof(w))) return -EFAULT;
            char textBuf[512] = {0};
            if (!copyGuestString(image, w.text_ptr, textBuf, sizeof(textBuf))) return -EFAULT;
            if (rec.canvas) {
                NSTextField *label = [NSTextField labelWithString:@(textBuf)];
                label.frame = NSMakeRect(w.x, w.y, w.w, w.h);
                [rec.canvas addSubview:label];
            }
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSTextField(\"%s\") frame=(%d,%d,%d,%d)\n",
                        textBuf, w.x, w.y, w.w, w.h);
            }
            return 0;
        }

        case R3_GUI_PRESENT: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            if (rec.window) {
                [rec.window makeKeyAndOrderFront:nil];
                [NSApp activateIgnoringOtherApps:YES];
                [rec.canvas displayIfNeeded];
                [self pumpEvents];
            }
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSWindow(%u) makeKeyAndOrderFront\n", rec.windowID);
            }
            return 0;
        }

        case R3_GUI_POLL_EVENT: {
            R3WindowRecord *rec = self.windows[@((uint32_t)arg1)];
            if (!rec) return -ENOENT;
            [self pumpEvents];
            if (rec.eventQueue.count == 0) {
                return 0;
            }
            NSValue *val = rec.eventQueue.firstObject;
            [rec.eventQueue removeObjectAtIndex:0];
            R3_GuiEvent evt;
            [val getValue:&evt];
            if (!r3_mem_write(image, arg2, &evt, sizeof(evt))) return -EFAULT;
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSEvent -> guest type=%u win=%u target=%u\n",
                        evt.type, evt.window_id, evt.target_id);
            }
            return 1;
        }

        case R3_GUI_CLOSE_WINDOW: {
            NSNumber *key = @((uint32_t)arg1);
            R3WindowRecord *rec = self.windows[key];
            if (!rec) return -ENOENT;
            if (rec.window) {
                [rec.window close];
                rec.window = nil;
            }
            [self.windows removeObjectForKey:key];
            if (self.trace) {
                fprintf(stderr, "[rosetta:cocoa] NSWindow(%u) closed\n", (uint32_t)arg1);
            }
            return 0;
        }

        default:
            return -ENOSYS;
    }
}

- (void)closeAllWindows {
    for (R3WindowRecord *rec in self.windows.allValues) {
        if (rec.window) {
            rec.window.delegate = nil;
            [rec.window close];
            rec.window = nil;
        }
    }
    [self.windows removeAllObjects];
}

@end

int64_t r3_cocoa_gui_dispatch(R3_GuestImage *image,
                              uint64_t cmd,
                              uint64_t arg1,
                              uint64_t arg2,
                              uint64_t arg3,
                              bool trace) {
    @autoreleasepool {
        R3CocoaBridge *bridge = [R3CocoaBridge sharedBridge];
        bridge.trace = trace ? YES : NO;
        return [bridge handleSyscallWithImage:image command:cmd arg1:arg1 arg2:arg2 arg3:arg3];
    }
}

void r3_cocoa_gui_set_headless(bool headless) {
    @autoreleasepool {
        [R3CocoaBridge sharedBridge].headless = headless ? YES : NO;
    }
}

void r3_cocoa_gui_cleanup(void) {
    @autoreleasepool {
        [[R3CocoaBridge sharedBridge] closeAllWindows];
    }
}
