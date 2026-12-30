#ifndef ROSETTA3_GUI_ABI_H
#define ROSETTA3_GUI_ABI_H

#include <stdint.h>

/* Custom Linux-style syscall number used by Rosetta ELF binaries for GUI translation */
#define R3_SYS_GUI 500

/* GUI bridge commands (passed in arg0 of R3_SYS_GUI) */
enum {
    R3_GUI_CREATE_WINDOW = 1, /* arg1=width, arg2=height, arg3=title_ptr -> win_id */
    R3_GUI_SET_TITLE     = 2, /* arg1=win_id, arg2=title_ptr -> 0 */
    R3_GUI_DRAW_RECT     = 3, /* arg1=win_id, arg2=R3_GuiRect* -> 0 */
    R3_GUI_DRAW_TEXT     = 4, /* arg1=win_id, arg2=R3_GuiText* -> 0 */
    R3_GUI_ADD_BUTTON    = 5, /* arg1=win_id, arg2=R3_GuiWidget* -> button_id */
    R3_GUI_ADD_LABEL     = 6, /* arg1=win_id, arg2=R3_GuiWidget* -> 0 */
    R3_GUI_PRESENT       = 7, /* arg1=win_id -> 0 */
    R3_GUI_POLL_EVENT    = 8, /* arg1=win_id, arg2=R3_GuiEvent* -> 1 if event, 0 if none */
    R3_GUI_CLOSE_WINDOW  = 9, /* arg1=win_id -> 0 */
};

/* Event types returned by R3_GUI_POLL_EVENT */
enum {
    R3_EVT_NONE         = 0,
    R3_EVT_CLOSE        = 1,
    R3_EVT_BUTTON_CLICK = 2,
    R3_EVT_KEY_DOWN     = 3,
};

typedef struct __attribute__((packed)) {
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    uint32_t argb;   /* 0xAARRGGBB */
    uint32_t filled; /* 1 = filled, 0 = stroke */
} R3_GuiRect;

typedef struct __attribute__((packed)) {
    int32_t  x;
    int32_t  y;
    uint32_t font_size;
    uint32_t argb;   /* 0xAARRGGBB */
    uint64_t text_ptr;
} R3_GuiText;

typedef struct __attribute__((packed)) {
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    uint32_t widget_id;
    uint32_t reserved;
    uint64_t text_ptr;
} R3_GuiWidget;

typedef struct __attribute__((packed)) {
    uint32_t type;
    uint32_t window_id;
    uint32_t target_id;
    uint32_t key_code;
} R3_GuiEvent;

#endif /* ROSETTA3_GUI_ABI_H */
