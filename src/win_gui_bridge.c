#ifdef _WIN32

#include "elf_loader.h"
#include "gui_abi.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool g_headless = false;
static HWND g_windows[32];
static int g_win_count = 0;

void r3_cocoa_gui_set_headless(bool headless) {
    g_headless = headless;
}

void r3_cocoa_gui_cleanup(void) {
    for (int i = 0; i < g_win_count; i++) {
        if (g_windows[i]) {
            DestroyWindow(g_windows[i]);
            g_windows[i] = NULL;
        }
    }
    g_win_count = 0;
}

static bool read_cstr(R3_GuestImage *image, uint64_t va, char *out, size_t cap) {
    if (!va || !out || cap == 0) return false;
    for (size_t i = 0; i < cap - 1; i++) {
        uint8_t c = 0;
        if (!r3_mem_read_u8(image, va + i, &c)) { out[i] = '\0'; return false; }
        out[i] = (char)c;
        if (c == '\0') return true;
    }
    out[cap - 1] = '\0';
    return true;
}

static LRESULT CALLBACK r3_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CLOSE || msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    if (msg == WM_COMMAND && HIWORD(wp) == BN_CLICKED) {
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int64_t r3_cocoa_gui_dispatch(R3_GuestImage *image,
                              uint64_t cmd,
                              uint64_t arg1,
                              uint64_t arg2,
                              uint64_t arg3,
                              bool trace) {
    (void)trace;
    if (cmd == R3_GUI_CREATE_WINDOW) {
        int w = (int)arg1, h = (int)arg2;
        char title[256] = "Rosetta3";
        read_cstr(image, arg3, title, sizeof(title));
        if (g_win_count >= 31) return -1;
        int id = ++g_win_count;
        if (g_headless) {
            fprintf(stderr, "[rosetta:win32gui] Window created id=%d size=%dx%d title=\"%s\" (headless)\n",
                    id, w, h, title);
            return id;
        }
        WNDCLASSA wc = {0};
        wc.lpfnWndProc = r3_wnd_proc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "Rosetta3WinClass";
        wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
        RegisterClassA(&wc);
        HWND hwnd = CreateWindowExA(0, "Rosetta3WinClass", title,
                                    WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                    w + 16, h + 39, NULL, NULL, wc.hInstance, NULL);
        g_windows[id - 1] = hwnd;
        return id;
    }
    if (cmd == R3_GUI_DRAW_RECT) {
        R3_GuiRect r;
        if (!r3_mem_read(image, arg2, &r, sizeof(r))) return -1;
        if (g_headless) {
            fprintf(stderr, "[rosetta:win32gui] FillRect(%d,%d,%d,%d) argb=0x%08x\n",
                    r.x, r.y, r.w, r.h, r.argb);
        } else if (arg1 >= 1 && (int)arg1 <= g_win_count && g_windows[arg1 - 1]) {
            HDC hdc = GetDC(g_windows[arg1 - 1]);
            COLORREF col = RGB((r.argb >> 16) & 0xFF, (r.argb >> 8) & 0xFF, r.argb & 0xFF);
            HBRUSH br = CreateSolidBrush(col);
            RECT rc = { r.x, r.y, r.x + r.w, r.y + r.h };
            FillRect(hdc, &rc, br);
            DeleteObject(br);
            ReleaseDC(g_windows[arg1 - 1], hdc);
        }
        return 0;
    }
    if (cmd == R3_GUI_DRAW_TEXT) {
        R3_GuiText t;
        if (!r3_mem_read(image, arg2, &t, sizeof(t))) return -1;
        char txt[256] = {0};
        read_cstr(image, t.text_ptr, txt, sizeof(txt));
        if (g_headless) {
            fprintf(stderr, "[rosetta:win32gui] DrawText(\"%s\") at (%d,%d)\n", txt, t.x, t.y);
        } else if (arg1 >= 1 && (int)arg1 <= g_win_count && g_windows[arg1 - 1]) {
            HDC hdc = GetDC(g_windows[arg1 - 1]);
            TextOutA(hdc, t.x, t.y, txt, (int)strlen(txt));
            ReleaseDC(g_windows[arg1 - 1], hdc);
        }
        return 0;
    }
    if (cmd == R3_GUI_ADD_LABEL || cmd == R3_GUI_ADD_BUTTON) {
        R3_GuiWidget w;
        if (!r3_mem_read(image, arg2, &w, sizeof(w))) return -1;
        char txt[256] = {0};
        read_cstr(image, w.text_ptr, txt, sizeof(txt));
        if (g_headless) {
            fprintf(stderr, "[rosetta:win32gui] %s(\"%s\") frame=(%d,%d,%d,%d)\n",
                    cmd == R3_GUI_ADD_BUTTON ? "Button" : "Label", txt, w.x, w.y, w.w, w.h);
        } else if (arg1 >= 1 && (int)arg1 <= g_win_count && g_windows[arg1 - 1]) {
            const char *cls = (cmd == R3_GUI_ADD_BUTTON) ? "BUTTON" : "STATIC";
            CreateWindowExA(0, cls, txt, WS_CHILD | WS_VISIBLE,
                            w.x, w.y, w.w, w.h, g_windows[arg1 - 1],
                            (HMENU)(uintptr_t)w.widget_id, GetModuleHandleA(NULL), NULL);
        }
        return (int64_t)w.widget_id;
    }
    if (cmd == R3_GUI_PRESENT) {
        if (g_headless) {
            fprintf(stderr, "[rosetta:win32gui] Window(%llu) ShowWindow\n", (unsigned long long)arg1);
        } else if (arg1 >= 1 && (int)arg1 <= g_win_count && g_windows[arg1 - 1]) {
            ShowWindow(g_windows[arg1 - 1], SW_SHOW);
            UpdateWindow(g_windows[arg1 - 1]);
            MSG msg;
            while (GetMessageA(&msg, NULL, 0, 0) > 0) {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }
        }
        return 0;
    }
    if (cmd == R3_GUI_CLOSE_WINDOW) {
        if (g_headless) {
            fprintf(stderr, "[rosetta:win32gui] Window(%llu) closed\n", (unsigned long long)arg1);
        } else if (arg1 >= 1 && (int)arg1 <= g_win_count && g_windows[arg1 - 1]) {
            DestroyWindow(g_windows[arg1 - 1]);
            g_windows[arg1 - 1] = NULL;
        }
        return 0;
    }
    return 0;
}

#endif /* _WIN32 */
