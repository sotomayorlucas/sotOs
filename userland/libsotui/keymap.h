/* SPDX-License-Identifier: MIT
 * keymap.h · evdev -> bytes de terminal (distribución US).
 * Reescrito para Clementina: las tablas de sotOs (virtio_input.c) terminaban en
 * Space y descartaban flechas, Home/End y Supr. TODO(clementina): distribución
 * es/latam y Caps Lock.
 */
#pragma once
#include <stdint.h>
#include <sot/input.h>

/* Escribe en `out` (>= 8 bytes) la secuencia de la tecla; devuelve la longitud. */
static inline int keymap_bytes(uint32_t code, uint32_t mods, char *out)
{
    static const char lo[] = "\0\0331234567890-=\177\tqwertyuiop[]\r\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
    static const char up[] = "\0\033!@#$%^&*()_+\177\tQWERTYUIOP{}\r\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";
    const char *seq = 0;
    switch (code) {
    case SOT_KEY_UP: seq = "\033[A"; break;
    case SOT_KEY_DOWN: seq = "\033[B"; break;
    case SOT_KEY_RIGHT: seq = "\033[C"; break;
    case SOT_KEY_LEFT: seq = "\033[D"; break;
    case SOT_KEY_HOME: seq = "\033[H"; break;
    case SOT_KEY_END: seq = "\033[F"; break;
    case SOT_KEY_DELETE: seq = "\033[3~"; break;
    case SOT_KEY_PAGEUP: seq = "\033[5~"; break;
    case SOT_KEY_PAGEDOWN: seq = "\033[6~"; break;
    }
    if (seq) { int n = 0; while (seq[n]) { out[n] = seq[n]; n++; } return n; }
    if (code >= sizeof lo - 1) return 0;
    char c = (mods & SOT_MOD_SHIFT) ? up[code] : lo[code];
    if (!c) return 0;
    if (mods & SOT_MOD_CTRL) {
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 1);
        else if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 1);
        else if (c == '[') c = 27;
    }
    out[0] = c;
    return 1;
}
