#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El mapa de teclado que wayland_bridge entrega es xkb de verdad.

Carga userland/wayland_bridge/keymap.xkb con la libxkbcommon del host (la misma
biblioteca que usa un cliente Wayland real para interpretar wl_keyboard.keymap)
y comprueba que compila y que traduce teclas como se espera, con y sin los
modificadores que manda el compositor.

Si el host no tiene libxkbcommon.so.0 la prueba NO pasa: avisa y sale con 77,
que tests/run_all.sh informa como omitida.
"""
import ctypes
import ctypes.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYMAP = os.path.join(ROOT, 'userland', 'wayland_bridge', 'keymap.xkb')

# evdev (sot/input.h) y máscara de modificadores del compositor
KEY_A, KEY_1, KEY_ENTER, KEY_SLASH = 30, 2, 28, 53
MOD_SHIFT, MOD_CTRL = 1, 4


def main():
    try:
        xkb = ctypes.CDLL('libxkbcommon.so.0')
    except OSError:
        print('wl_keymap_check: OMITIDA, el host no tiene libxkbcommon.so.0')
        return 77
    xkb.xkb_context_new.restype = ctypes.c_void_p
    xkb.xkb_keymap_new_from_string.restype = ctypes.c_void_p
    xkb.xkb_keymap_new_from_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
    xkb.xkb_state_new.restype = ctypes.c_void_p
    xkb.xkb_state_new.argtypes = [ctypes.c_void_p]
    xkb.xkb_state_update_mask.argtypes = [ctypes.c_void_p] + [ctypes.c_uint32] * 6
    xkb.xkb_state_key_get_utf8.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t]
    xkb.xkb_state_key_get_one_sym.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    xkb.xkb_state_key_get_one_sym.restype = ctypes.c_uint32

    with open(KEYMAP, 'rb') as f:
        text = f.read()
    ctx = xkb.xkb_context_new(1)                      # XKB_CONTEXT_NO_DEFAULT_INCLUDES: nada del sistema
    keymap = xkb.xkb_keymap_new_from_string(ctx, text, 1, 0)   # XKB_KEYMAP_FORMAT_TEXT_V1
    ok = True

    def check(name, cond):
        nonlocal ok
        ok &= bool(cond)
        print(('  ok   ' if cond else '  FALLA ') + name)

    check('libxkbcommon compila el mapa (%d bytes)' % len(text), keymap)
    if not keymap:
        return 1
    state = xkb.xkb_state_new(keymap)

    def utf8(evdev_code, mods):
        xkb.xkb_state_update_mask(state, mods, 0, 0, 0, 0, 0)
        buf = ctypes.create_string_buffer(16)
        xkb.xkb_state_key_get_utf8(state, evdev_code + 8, buf, 16)
        return buf.value.decode()

    check("KEY_A sin modificadores es 'a'", utf8(KEY_A, 0) == 'a')
    check("KEY_A con el bit de Shift del compositor es 'A'", utf8(KEY_A, MOD_SHIFT) == 'A')
    check("KEY_1 con Shift es '!'", utf8(KEY_1, MOD_SHIFT) == '!')
    check("KEY_SLASH es '/' y con Shift '?'", utf8(KEY_SLASH, 0) == '/' and utf8(KEY_SLASH, MOD_SHIFT) == '?')
    xkb.xkb_state_update_mask(state, 0, 0, 0, 0, 0, 0)
    check('KEY_ENTER es Return', xkb.xkb_state_key_get_one_sym(state, KEY_ENTER + 8) == 0xff0d)
    check('una tecla que el mapa no define no produce simbolo', xkb.xkb_state_key_get_one_sym(state, 200 + 8) == 0)
    check("Control+a es el caracter de control 0x01", utf8(KEY_A, MOD_CTRL) == '\x01')
    print('wl_keymap_check: ' + ('ok' if ok else 'FALLA'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
