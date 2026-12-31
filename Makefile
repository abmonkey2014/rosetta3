UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
$(error are you fucking stupid you are on linux just exec a elf)
endif

ARCH ?= $(shell uname -m)
ARCH_FLAG := -arch $(ARCH)

CC := clang
CFLAGS := -std=c11 -Wall -Wextra -O2 -Isrc $(ARCH_FLAG)
OBJCFLAGS := -fobjc-arc -Wall -Wextra -O2 -Isrc $(ARCH_FLAG)
LDFLAGS := $(ARCH_FLAG) -framework Foundation -framework AppKit -framework UniformTypeIdentifiers -framework CoreServices -framework IOKit -framework CoreFoundation

BUILD_DIR ?= build
BIN := $(BUILD_DIR)/rosetta3
WATCHER := $(BUILD_DIR)/rosetta3-watcher
HOOK_DYLIB := $(BUILD_DIR)/librosetta3_hook.dylib
HOOK_TEST := $(BUILD_DIR)/test_exec_intercept
TEST_GEN := $(BUILD_DIR)/gen_test_elf
TEST_HELLO := $(BUILD_DIR)/hello_x86_64.elf
TEST_MATH := $(BUILD_DIR)/math_x86_64.elf
TEST_GUI := $(BUILD_DIR)/gui_x86_64.elf
TEST_I386 := $(BUILD_DIR)/hello_i386.elf

C_SRCS := src/elf_loader.c src/pe_loader.c src/win32_thunk.c \
	src/syscall_translator.c src/syscall_fs.c src/syscall_proc.c src/syscall_x86_64.c src/syscall_i386.c src/syscall_aarch64.c \
	src/x86_64_exec.c src/x86_64_x87.c src/x86_64_0f.c \
	src/aarch64_exec.c src/jit_arm64.c src/jit_x86_64.c src/elf_to_macho.c
OBJC_SRCS := src/R3CocoaBridge.m src/R3Translator.m src/main.m

C_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(C_SRCS))
OBJC_OBJS := $(patsubst src/%.m,$(BUILD_DIR)/%.o,$(OBJC_SRCS))

.PHONY: all app hook watcher install test test-hook pkg-tool mac-intel pkg-intel win64 win32 msi msi-x86 pkg dist clean FORCE

FORCE:

ifeq ($(ARCH),arm64)
R2_HELPER := $(BUILD_DIR)/rosetta3-x86_64
else
R2_HELPER :=
endif

all: $(BIN) $(HOOK_DYLIB) $(WATCHER) $(R2_HELPER)

$(BUILD_DIR)/rosetta3-x86_64: FORCE | $(BUILD_DIR)
	$(MAKE) ARCH=x86_64 BUILD_DIR=build/intel build/intel/rosetta3
	cp build/intel/rosetta3 $@

watcher: $(WATCHER)

$(WATCHER): $(C_OBJS) $(BUILD_DIR)/R3CocoaBridge.o $(BUILD_DIR)/R3Translator.o src/elf_watcher.m
	$(CC) $(OBJCFLAGS) $(C_OBJS) $(BUILD_DIR)/R3CocoaBridge.o $(BUILD_DIR)/R3Translator.o src/elf_watcher.m $(LDFLAGS) -o $@
	codesign --force --sign - $@

hook: $(HOOK_DYLIB)

$(HOOK_DYLIB): src/exec_hook.c | $(BUILD_DIR)
	$(CC) $(ARCH_FLAG) -dynamiclib -Wall -Wextra -O2 -o $@ $<

$(HOOK_TEST): tests/test_exec_intercept.c | $(BUILD_DIR)
	$(CC) -Wall -Wextra -O2 -o $@ $<

test-hook: $(BIN) $(HOOK_DYLIB) $(HOOK_TEST) $(TEST_GEN)
	@$(TEST_GEN) $(BUILD_DIR)
	@echo "=== Raw execve() WITHOUT hook (expected failure: Exec format error) ==="
	-$(HOOK_TEST) $(BUILD_DIR)/hello_x86_64.elf
	@echo "=== Raw execve() WITH librosetta3_hook.dylib (transparent ELF interception) ==="
	@out=$$(ROSETTA3_HOOK_TRACE=1 ROSETTA3_BIN=$(CURDIR)/$(BIN) DYLD_INSERT_LIBRARIES=$(CURDIR)/$(HOOK_DYLIB) $(HOOK_TEST) $(BUILD_DIR)/hello_x86_64.elf) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Hello from an x86_64 Linux ELF binary"
	@echo "=== Raw execve() to normal Mach-O (/bin/echo) WITH hook (pass-through) ==="
	@out=$$(ROSETTA3_HOOK_TRACE=1 ROSETTA3_BIN=$(CURDIR)/$(BIN) DYLD_INSERT_LIBRARIES=$(CURDIR)/$(HOOK_DYLIB) $(HOOK_TEST) /bin/echo "Normal macOS binary passed straight through!") && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Normal macOS binary passed straight through!"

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
		'  <key>CFBundleShortVersionString</key><string>2.01</string>' \
		'  <key>CFBundleDocumentTypes</key><array><dict>' \
		'    <key>CFBundleTypeName</key><string>Linux ELF Binary</string>' \
		'    <key>CFBundleTypeRole</key><string>Viewer</string>' \
		'    <key>CFBundleTypeExtensions</key><array><string>elf</string></array>' \
		'    <key>LSHandlerRank</key><string>Default</string>' \
		'  </dict></array>' \
		'</dict></plist>' > $(BUILD_DIR)/Rosetta3.app/Contents/Info.plist
	@echo "Built $(BUILD_DIR)/Rosetta3.app (default handler for .elf files)"

install: app $(HOOK_DYLIB) $(WATCHER) $(R2_HELPER)
	@mkdir -p "$$HOME/.local/bin" "$$HOME/.local/lib" "$$HOME/Applications" "$$HOME/Library/LaunchAgents"
	@cp $(BIN) "$$HOME/.local/bin/rosetta3"
	@if [ -f "$(BUILD_DIR)/rosetta3-x86_64" ]; then cp "$(BUILD_DIR)/rosetta3-x86_64" "$$HOME/.local/bin/rosetta3-x86_64" && codesign --force --entitlements entitlements.plist --sign - "$$HOME/.local/bin/rosetta3-x86_64"; fi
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
		'  <key>RunAtLoad</key><false/>' \
		'  <key>KeepAlive</key><false/>' \
		'  <key>StandardErrorPath</key><string>'"$$HOME"'/Library/Logs/rosetta3-watcher.log</string>' \
		'</dict></plist>' > "$$HOME/Library/LaunchAgents/org.rosetta3.elf-watcher.plist"
	@launchctl unload "$$HOME/Library/LaunchAgents/org.rosetta3.elf-watcher.plist" 2>/dev/null || true
	@echo "Installed & ad-hoc signed rosetta3, Rosetta3.app, and hook dylib (watcher stopped/disabled)"

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/jit_arm64.o: src/x86_64_exec.h
$(BUILD_DIR)/jit_x86_64.o: src/jit_x86_64.c src/jit_arm64.h src/x86_64_exec.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@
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
	@out=$$($(BIN) --trace $(TEST_HELLO)) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Hello from an x86_64 Linux ELF binary"
	@echo "=== Run math_x86_64.elf ==="
	@out=$$($(BIN) $(TEST_MATH)) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Sum(1..10) = 55"
	@echo "=== Run gui_x86_64.elf (headless Cocoa GUI translation trace) ==="
	@out=$$($(BIN) --trace --headless-gui $(TEST_GUI)) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "GUI ELF executed and translated all Cocoa calls successfully!"
	@echo "=== Inspect & Run hello_i386.elf (32-bit i386 -> 64-bit translation) ==="
	$(BIN) --inspect $(TEST_I386)
	@out=$$($(BIN) --trace $(TEST_I386)) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Hello from a 32-bit i386 Linux ELF"
	@echo "=== Run threads_x86_64.elf (clone + futex multithreading) ==="
	@out=$$($(BIN) $(BUILD_DIR)/threads_x86_64.elf) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "result=42"
	@echo "=== Run tls_i386.elf (32-bit set_thread_area + %gs:0) ==="
	@out=$$($(BIN) $(BUILD_DIR)/tls_i386.elf) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "0x12345678 verified!"
	@echo "=== Inspect & Run hello_aarch64.elf (AArch64 / ARM64 routing) ==="
	$(BIN) --inspect $(BUILD_DIR)/hello_aarch64.elf
	@out=$$($(BIN) --trace $(BUILD_DIR)/hello_aarch64.elf) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Hello from an AArch64 (ARM64) Linux ELF"
	@echo "=== Inspect & Run hello_win64.exe (Windows PE32+ routing) ==="
	$(BIN) --inspect $(BUILD_DIR)/hello_win64.exe
	@out=$$($(BIN) --trace $(BUILD_DIR)/hello_win64.exe) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "Hello from a Windows PE32+ (.exe)"
	@echo "=== Run x86_fixes_x86_64.elf (RCL/RCR, OF, LZCNT, POPCNT, CMOV32) ==="
	@out=$$($(BIN) $(BUILD_DIR)/x86_fixes_x86_64.elf) && printf '%s\n' "$$out" && printf '%s\n' "$$out" | grep -q "All x86_64 fixes verified"

clean:
	rm -rf $(BUILD_DIR)

WIN_CC := x86_64-w64-mingw32-gcc
WIN_CFLAGS := -std=c11 -Wall -Wextra -O2 -Isrc
WIN_DIR := $(BUILD_DIR)/win64
WIN_C_SRCS := src/elf_loader.c src/pe_loader.c src/win32_thunk.c \
	src/syscall_translator.c src/syscall_fs.c src/syscall_proc.c src/syscall_x86_64.c src/syscall_i386.c src/syscall_aarch64.c \
	src/x86_64_exec.c src/x86_64_x87.c src/x86_64_0f.c \
	src/aarch64_exec.c src/jit_arm64.c src/jit_x86_64.c src/win_gui_bridge.c src/win_host_main.c
WIN_C_OBJS := $(patsubst src/%.c,$(WIN_DIR)/%.o,$(WIN_C_SRCS))

$(WIN_DIR):
	mkdir -p $(WIN_DIR)

$(WIN_DIR)/%.o: src/%.c | $(WIN_DIR)
	$(WIN_CC) $(WIN_CFLAGS) -c $< -o $@

$(WIN_DIR)/rosetta3.exe: $(WIN_C_OBJS)
	$(WIN_CC) -static $(WIN_C_OBJS) -o $@ -lws2_32 -lgdi32 -luser32 -ladvapi32 -lpthread

$(WIN_DIR)/rosetta3-watcher.exe: $(WIN_DIR)/win_watcher.o
	$(WIN_CC) -static $< -o $@ -mwindows -luser32 -ladvapi32

PKG_TOOL := $(BUILD_DIR)/r3-packager
VERSION := 2.01

$(PKG_TOOL): tools/r3pkg.m | $(BUILD_DIR)
	$(CC) $(OBJCFLAGS) $< -framework Foundation -o $@

pkg-tool: $(PKG_TOOL)

win64: $(WIN_DIR)/rosetta3.exe $(WIN_DIR)/rosetta3-watcher.exe

WIN32_CC := i686-w64-mingw32-gcc
WIN32_DIR := $(BUILD_DIR)/win32
WIN32_C_OBJS := $(patsubst src/%.c,$(WIN32_DIR)/%.o,$(WIN_C_SRCS))

$(WIN32_DIR):
	mkdir -p $(WIN32_DIR)

$(WIN32_DIR)/%.o: src/%.c | $(WIN32_DIR)
	$(WIN32_CC) $(WIN_CFLAGS) -c $< -o $@

$(WIN32_DIR)/rosetta3.exe: $(WIN32_C_OBJS)
	$(WIN32_CC) -static $(WIN32_C_OBJS) -o $@ -lws2_32 -lgdi32 -luser32 -ladvapi32 -lpthread

$(WIN32_DIR)/rosetta3-watcher.exe: $(WIN32_DIR)/win_watcher.o
	$(WIN32_CC) -static $< -o $@ -mwindows -luser32 -ladvapi32

win32: $(WIN32_DIR)/rosetta3.exe $(WIN32_DIR)/rosetta3-watcher.exe

msi: win64 $(PKG_TOOL)
	$(PKG_TOOL) --msi --arch x64 --version $(VERSION)
	@ls -lh $(BUILD_DIR)/Rosetta3-$(VERSION)-x64.msi

msi-x86: win32 $(PKG_TOOL)
	$(PKG_TOOL) --msi --arch x86 --version $(VERSION)
	@ls -lh $(BUILD_DIR)/Rosetta3-$(VERSION)-x86.msi

pkg: app $(HOOK_DYLIB) $(WATCHER) $(PKG_TOOL) $(R2_HELPER)
	$(PKG_TOOL) --pkg --arch $(ARCH) --build-dir $(BUILD_DIR) --version $(VERSION)
	@ls -lh $(BUILD_DIR)/Rosetta3-$(VERSION)-$(ARCH).pkg

mac-intel:
	$(MAKE) ARCH=x86_64 BUILD_DIR=build/intel all app

pkg-intel: $(PKG_TOOL)
	$(MAKE) ARCH=x86_64 BUILD_DIR=build/intel all app
	$(PKG_TOOL) --pkg --arch x86_64 --build-dir build/intel --version $(VERSION)
	@cp build/intel/Rosetta3-$(VERSION)-x86_64.pkg build/Rosetta3-$(VERSION)-x86_64.pkg
	@ls -lh build/Rosetta3-$(VERSION)-x86_64.pkg

dist: pkg pkg-intel msi msi-x86
