/* SPDX-License-Identifier: MIT
 * sot/input.h · eventos de entrada, driver virtio-input -> compositor.
 * El registro es el evento evdev tal cual lo entrega virtio-input (8 bytes).
 * Solo el compositor recibe este anillo: ningún sotBox ve scancodes globales.
 *
 * El campo `type` es el tipo del evento. Teclado y puntero comparten el anillo
 * (un solo escritor: el driver) y se distinguen por él:
 *   SOT_EV_KEY  tecla (code < 0x100) o botón del puntero (SOT_BTN_*)
 *   SOT_EV_ABS  posición absoluta; el driver ya la normalizó a [0, SOT_ABS_MAX]
 *               con el rango que declara el dispositivo, así que el consumidor
 *               no necesita conocer el dispositivo para escalarla a píxeles
 *   SOT_EV_REL  movimiento relativo; hoy solo la rueda (SOT_REL_WHEEL)
 *   SOT_EV_SYN  fin de un grupo: lo acumulado desde el SYN anterior es un
 *               solo movimiento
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
#define SOT_EV_REL 2            /* agregado en v0.2 (puntero) */
#define SOT_EV_ABS 3            /* agregado en v0.2 (puntero) */

/* Puntero (v0.2). Los códigos son los de evdev. */
#define SOT_REL_WHEEL 8
#define SOT_ABS_X 0
#define SOT_ABS_Y 1
#define SOT_ABS_MAX 32767u      /* valor máximo de un SOT_EV_ABS ya normalizado */
#define SOT_BTN_LEFT   0x110
#define SOT_BTN_RIGHT  0x111
#define SOT_BTN_MIDDLE 0x112

/* Subconjunto de códigos evdev usados por el compositor y los clientes. */
#define SOT_KEY_ESC 1
#define SOT_KEY_1 2             /* 1 a 4 son consecutivas (v1.1) */
#define SOT_KEY_BACKSPACE 14
#define SOT_KEY_TAB 15
#define SOT_KEY_ENTER 28
#define SOT_KEY_T 20             /* T, L y M: atajos del mosaico de Z Server (v1.4) */
#define SOT_KEY_LEFTCTRL 29
#define SOT_KEY_L 38
#define SOT_KEY_LEFTSHIFT 42
#define SOT_KEY_C 46
#define SOT_KEY_V 47
#define SOT_KEY_M 50
#define SOT_KEY_RIGHTSHIFT 54
#define SOT_KEY_LEFTALT 56
#define SOT_KEY_SPACE 57
#define SOT_KEY_CAPSLOCK 58
#define SOT_KEY_F1 59
#define SOT_KEY_F11 87
#define SOT_KEY_F12 88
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
