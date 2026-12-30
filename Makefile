UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
$(error are you fucking stupid you are on linux just exec a elf)
endif

CC := clang
CFLAGS := -std=c11 -Wall -Wextra -O2 -Isrc
OBJCFLAGS := -fobjc-arc -Wall -Wextra -O2 -Isrc
LDFLAGS := -framework Foundation -framework AppKit -framework UniformTypeIdentifiers -framework CoreServices -framework IOKit -framework CoreFoundation

BUILD_DIR := build
BIN := $(BUILD_DIR)/rosetta3
WATCHER := $(BUILD_DIR)/rosetta3-watcher
HOOK_DYLIB := $(BUILD_DIR)/librosetta3_hook.dylib
HOOK_TEST := $(BUILD_DIR)/test_exec_intercept
TEST_GEN := $(BUILD_DIR)/gen_test_elf
TEST_HELLO := $(BUILD_DIR)/hello_x86_64.elf
TEST_MATH := $(BUILD_DIR)/math_x86_64.elf
TEST_GUI := $(BUILD_DIR)/gui_x86_64.elf
TEST_I386 := $(BUILD_DIR)/hello_i386.elf

C_SRCS := src/elf_loader.c src/pe_loader.c src/win32_thunk.c src/syscall_translator.c src/x86_64_exec.c src/aarch64_exec.c src/jit_arm64.c src/elf_to_macho.c
OBJC_SRCS := src/R3CocoaBridge.m src/R3Translator.m src/main.m

C_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(C_SRCS))
OBJC_OBJS := $(patsubst src/%.m,$(BUILD_DIR)/%.o,$(OBJC_SRCS))

.PHONY: all app hook watcher install test test-hook win64 msi pkg dist clean

all: $(BIN) $(HOOK_DYLIB) $(WATCHER)

watcher: $(WATCHER)

$(WATCHER): $(C_OBJS) $(BUILD_DIR)/R3CocoaBridge.o $(BUILD_DIR)/R3Translator.o src/elf_watcher.m
	$(CC) $(OBJCFLAGS) $(C_OBJS) $(BUILD_DIR)/R3CocoaBridge.o $(BUILD_DIR)/R3Translator.o src/elf_watcher.m $(LDFLAGS) -o $@
	codesign --force --sign - $@

hook: $(HOOK_DYLIB)

$(HOOK_DYLIB): src/exec_hook.c | $(BUILD_DIR)
	$(CC) -dynamiclib -Wall -Wextra -O2 -o $@ $<

$(HOOK_TEST): tests/test_exec_intercept.c | $(BUILD_DIR)
	$(CC) -Wall -Wextra -O2 -o $@ $<

test-hook: $(BIN) $(HOOK_DYLIB) $(HOOK_TEST)
	@echo "=== Raw execve() WITHOUT hook (expected failure: Exec format error) ==="
	-$(HOOK_TEST) tests/bin/busybox-x86_64.elf uname -a
	@echo "=== Raw execve() WITH librosetta3_hook.dylib (transparent ELF interception) ==="
	ROSETTA3_HOOK_TRACE=1 ROSETTA3_BIN=$(CURDIR)/$(BIN) DYLD_INSERT_LIBRARIES=$(CURDIR)/$(HOOK_DYLIB) $(HOOK_TEST) tests/bin/busybox-x86_64.elf uname -a
	@echo "=== Raw execve() to normal Mach-O (/bin/echo) WITH hook (pass-through) ==="
	ROSETTA3_HOOK_TRACE=1 ROSETTA3_BIN=$(CURDIR)/$(BIN) DYLD_INSERT_LIBRARIES=$(CURDIR)/$(HOOK_DYLIB) $(HOOK_TEST) /bin/echo "Normal macOS binary passed straight through!"

app: $(BIN)
	@mkdir -p $(BUILD_DIR)/Rosetta3.app/Contents/MacOS
	@cp $(BIN) $(BUILD_DIR)/Rosetta3.app/Contents/MacOS/rosetta3
	@printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0"><dict>' \
		'  <key>CFBundleExecutable</key><string>rosetta3</string>' \
		'  <key>CFBundleIdentifier</key><string>org.rosetta3.elf-runner</string>' \
		'  <key>CFBundleName</key><string>Rosetta3</string>' \
		'  <key>CFBundlePackageType</key><string>APPL</string>' \
		'  <key>CFBundleShortVersionString</key><string>1.1</string>' \
		'  <key>CFBundleDocumentTypes</key><array><dict>' \
		'    <key>CFBundleTypeName</key><string>Linux ELF Binary</string>' \
		'    <key>CFBundleTypeRole</key><string>Viewer</string>' \
		'    <key>CFBundleTypeExtensions</key><array><string>elf</string></array>' \
		'    <key>LSHandlerRank</key><string>Default</string>' \
		'  </dict></array>' \
		'</dict></plist>' > $(BUILD_DIR)/Rosetta3.app/Contents/Info.plist
	@echo "Built $(BUILD_DIR)/Rosetta3.app (default handler for .elf files)"

install: app $(HOOK_DYLIB) $(WATCHER)
	@mkdir -p "$$HOME/.local/bin" "$$HOME/.local/lib" "$$HOME/Applications" "$$HOME/Library/LaunchAgents"
	@cp $(BIN) "$$HOME/.local/bin/rosetta3"
	@cp $(WATCHER) "$$HOME/.local/bin/rosetta3-watcher"
	@cp $(HOOK_DYLIB) "$$HOME/.local/lib/librosetta3_hook.dylib"
	@codesign --force --entitlements entitlements.plist --sign - "$$HOME/.local/bin/rosetta3" "$$HOME/.local/bin/rosetta3-watcher" "$$HOME/.local/lib/librosetta3_hook.dylib"
	@rm -rf "$$HOME/Applications/Rosetta3.app"
	@cp -R $(BUILD_DIR)/Rosetta3.app "$$HOME/Applications/Rosetta3.app"
	@codesign --force --deep --entitlements entitlements.plist --sign - "$$HOME/Applications/Rosetta3.app"
	@/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$$HOME/Applications/Rosetta3.app"
	@printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0"><dict>' \
		'  <key>Label</key><string>org.rosetta3.elf-watcher</string>' \
		'  <key>ProgramArguments</key><array>' \
		'    <string>'"$$HOME"'/.local/bin/rosetta3-watcher</string>' \
		'  </array>' \
		'  <key>RunAtLoad</key><true/>' \
		'  <key>KeepAlive</key><true/>' \
		'  <key>StandardErrorPath</key><string>'"$$HOME"'/Library/Logs/rosetta3-watcher.log</string>' \
		'</dict></plist>' > "$$HOME/Library/LaunchAgents/org.rosetta3.elf-watcher.plist"
	@launchctl unload "$$HOME/Library/LaunchAgents/org.rosetta3.elf-watcher.plist" 2>/dev/null || true
	@launchctl load "$$HOME/Library/LaunchAgents/org.rosetta3.elf-watcher.plist"
	@echo "Installed & ad-hoc signed rosetta3, Rosetta3.app, hook dylib, and live ELF watcher LaunchAgent"

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c src/%.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/jit_arm64.o: src/x86_64_exec.h
$(BUILD_DIR)/syscall_translator.o: src/x86_64_exec.h

$(BUILD_DIR)/%.o: src/%.m | $(BUILD_DIR)
	$(CC) $(OBJCFLAGS) -c $< -o $@

$(BIN): $(C_OBJS) $(OBJC_OBJS)
	$(CC) $(C_OBJS) $(OBJC_OBJS) $(LDFLAGS) -o $@

$(TEST_GEN): tests/gen_test_elf.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@

test: $(BIN) $(TEST_GEN)
	$(TEST_GEN) $(BUILD_DIR)
	@echo "=== Host Info ==="
	$(BIN) --info
	@echo "=== Inspect hello_x86_64.elf ==="
	$(BIN) --inspect $(TEST_HELLO)
	@echo "=== Run hello_x86_64.elf (with syscall trace) ==="
	$(BIN) --trace $(TEST_HELLO)
	@echo "=== Run math_x86_64.elf ==="
	$(BIN) $(TEST_MATH)
	@echo "=== Run gui_x86_64.elf (headless Cocoa GUI translation trace) ==="
	$(BIN) --trace --headless-gui $(TEST_GUI)
	@echo "=== Inspect & Run hello_i386.elf (32-bit i386 -> 64-bit translation) ==="
	$(BIN) --inspect $(TEST_I386)
	$(BIN) --trace $(TEST_I386)
	@echo "=== Run threads_x86_64.elf (clone + futex multithreading) ==="
	$(BIN) $(BUILD_DIR)/threads_x86_64.elf
	@echo "=== Run tls_i386.elf (32-bit set_thread_area + %gs:0) ==="
	$(BIN) $(BUILD_DIR)/tls_i386.elf
	@echo "=== Inspect & Run hello_aarch64.elf (AArch64 / ARM64 routing) ==="
	$(BIN) --inspect $(BUILD_DIR)/hello_aarch64.elf
	$(BIN) --trace $(BUILD_DIR)/hello_aarch64.elf
	@echo "=== Inspect & Run hello_win64.exe (Windows PE32+ routing) ==="
	$(BIN) --inspect $(BUILD_DIR)/hello_win64.exe
	$(BIN) --trace $(BUILD_DIR)/hello_win64.exe
	@echo "=== Run x86_fixes_x86_64.elf (RCL/RCR, OF, LZCNT, POPCNT, CMOV32) ==="
	$(BIN) $(BUILD_DIR)/x86_fixes_x86_64.elf

clean:
	rm -rf $(BUILD_DIR)

WIN_CC := x86_64-w64-mingw32-gcc
WIN_CFLAGS := -std=c11 -Wall -Wextra -O2 -Isrc
WIN_DIR := $(BUILD_DIR)/win64
WIN_C_SRCS := src/elf_loader.c src/pe_loader.c src/win32_thunk.c src/syscall_translator.c src/x86_64_exec.c src/aarch64_exec.c src/jit_arm64.c src/win_gui_bridge.c src/win_host_main.c
WIN_C_OBJS := $(patsubst src/%.c,$(WIN_DIR)/%.o,$(WIN_C_SRCS))

$(WIN_DIR):
	mkdir -p $(WIN_DIR)

$(WIN_DIR)/%.o: src/%.c | $(WIN_DIR)
	$(WIN_CC) $(WIN_CFLAGS) -c $< -o $@

$(WIN_DIR)/rosetta3.exe: $(WIN_C_OBJS)
	$(WIN_CC) -static $(WIN_C_OBJS) -o $@ -lws2_32 -lgdi32 -luser32 -ladvapi32 -lpthread

$(WIN_DIR)/rosetta3-watcher.exe: $(WIN_DIR)/win_watcher.o
	$(WIN_CC) -static $< -o $@ -mwindows -luser32 -ladvapi32

win64: $(WIN_DIR)/rosetta3.exe $(WIN_DIR)/rosetta3-watcher.exe

msi: win64
	wixl --arch x64 -v packaging/windows/rosetta3.wxs -o $(BUILD_DIR)/Rosetta3-1.00-x64.msi
	@ls -lh $(BUILD_DIR)/Rosetta3-1.00-x64.msi

pkg: app $(HOOK_DYLIB) $(WATCHER)
	@rm -rf $(BUILD_DIR)/pkgroot $(BUILD_DIR)/rosetta3-component.pkg $(BUILD_DIR)/Rosetta3-1.00-arm64.pkg
	@mkdir -p $(BUILD_DIR)/pkgroot/usr/local/bin $(BUILD_DIR)/pkgroot/usr/local/lib $(BUILD_DIR)/pkgroot/usr/local/share/rosetta3 $(BUILD_DIR)/pkgroot/Applications
	@cp $(BIN) $(BUILD_DIR)/pkgroot/usr/local/bin/rosetta3
	@cp $(WATCHER) $(BUILD_DIR)/pkgroot/usr/local/bin/rosetta3-watcher
	@cp $(HOOK_DYLIB) $(BUILD_DIR)/pkgroot/usr/local/lib/librosetta3_hook.dylib
	@cp entitlements.plist $(BUILD_DIR)/pkgroot/usr/local/share/rosetta3/entitlements.plist
	@cp -R $(BUILD_DIR)/Rosetta3.app $(BUILD_DIR)/pkgroot/Applications/Rosetta3.app
	@codesign --force --entitlements entitlements.plist --sign - $(BUILD_DIR)/pkgroot/usr/local/bin/rosetta3 $(BUILD_DIR)/pkgroot/usr/local/bin/rosetta3-watcher $(BUILD_DIR)/pkgroot/usr/local/lib/librosetta3_hook.dylib
	@codesign --force --deep --entitlements entitlements.plist --sign - $(BUILD_DIR)/pkgroot/Applications/Rosetta3.app
	@chmod +x packaging/darwin/postinstall
	pkgbuild --root $(BUILD_DIR)/pkgroot --scripts packaging/darwin --identifier org.rosetta3.pkg --version 1.00 --install-location / $(BUILD_DIR)/rosetta3-component.pkg
	productbuild --distribution packaging/darwin/Distribution.xml --resources . --package-path $(BUILD_DIR) $(BUILD_DIR)/Rosetta3-1.00-arm64.pkg
	@ls -lh $(BUILD_DIR)/Rosetta3-1.00-arm64.pkg

dist: pkg msi
