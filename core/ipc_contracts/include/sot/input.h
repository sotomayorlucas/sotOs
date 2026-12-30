/* SPDX-License-Identifier: MIT
 * sot/input.h · eventos de entrada, driver virtio-input -> compositor.
 * El registro es el evento evdev tal cual lo entrega virtio-input (8 bytes).
 * Solo el compositor recibe este anillo: ningún sotBox ve scancodes globales.
 */
#pragma once
#include <stdint.h>

typedef struct sot_input_event {
    uint16_t type;   /* EV_KEY = 1, EV_SYN = 0, ... */
    uint16_t code;   /* KEY_* de evdev */
    uint32_t value;  /* 0 suelta, 1 pulsa, 2 repite */
} sot_input_event_t;

#define SOT_EV_SYN 0
#define SOT_EV_KEY 1

/* Subconjunto de códigos evdev usados por el compositor y los clientes. */
#define SOT_KEY_ESC 1
#define SOT_KEY_BACKSPACE 14
#define SOT_KEY_TAB 15
#define SOT_KEY_ENTER 28
#define SOT_KEY_LEFTCTRL 29
#define SOT_KEY_LEFTSHIFT 42
#define SOT_KEY_RIGHTSHIFT 54
#define SOT_KEY_LEFTALT 56
#define SOT_KEY_SPACE 57
#define SOT_KEY_CAPSLOCK 58
#define SOT_KEY_F1 59
#define SOT_KEY_RIGHTCTRL 97
#define SOT_KEY_RIGHTALT 100
#define SOT_KEY_HOME 102
#define SOT_KEY_UP 103
#define SOT_KEY_PAGEUP 104
#define SOT_KEY_LEFT 105
#define SOT_KEY_RIGHT 106
#define SOT_KEY_END 107
#define SOT_KEY_DOWN 108
#define SOT_KEY_PAGEDOWN 109
#define SOT_KEY_DELETE 111
#define SOT_KEY_LEFTMETA 125
#define SOT_KEY_RIGHTMETA 126

#define SOT_MOD_SHIFT 1u
#define SOT_MOD_CTRL  4u
#define SOT_MOD_ALT   8u
#define SOT_MOD_SUPER 64u
