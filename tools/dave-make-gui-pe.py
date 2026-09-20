#!/usr/bin/env python3
"""
daVE · genera el PE32+ con GUI · Hito 6.

QUE HACE EL BINARIO

El ciclo que tiene TODO programa de Windows con ventana, entero:

  1. NtUserRegisterClassExWOW("daVEwnd", wndproc)
  2. NtUserCreateWindowEx(clase, "daVE")
  3. NtUserShowWindow
  4. NtUserGetMessage  →  WM_CREATE, WM_PAINT, WM_QUIT
  5. en el WM_PAINT: NtUserBeginPaint → escribir en el bitmap → NtUserEndPaint
  6. salir cuando GetMessage devuelve 0

Y de paso, ANTES de todo, lo que hace una muestra evasiva:

  0. NtUserFindWindowEx("OLLYDBG")   · ¿hay un depurador abierto?

POR QUE POR `syscall` CRUDO

Porque daVE todavia no sintetiza user32.dll, y esta dicho en dave/nt/win.h.
Pero ademas porque ES un camino real: un binario que quiere saltear los hooks
de userland llama a win32k directo, igual que llama a ntdll directo.  Los
numeros salen de win32u.dll y no se inventan.

Uso:  tools/dave-make-gui-pe.py <salida.exe>
"""
import struct, sys, os, re

IMAGE_BASE = 0x140000000
SEC_ALIGN, FILE_ALIGN = 0x1000, 0x200
TEXT_RVA, TEXT_RAW_OFF, SIZE_HDRS, SIZE_IMAGE = 0x1000, 0x400, 0x400, 0x2000

MSG_OK   = b"daVE/gui: ventana creada, pintada y cerrada\n"
MSG_FAIL = b"daVE/gui: no se pudo crear la ventana\n"
MSG_DBG  = b"daVE/gui: DEPURADOR detectado - me voy\n"

WM_PAINT = 0x000F

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def i32(v): return struct.pack("<i", v)

def utf16(s): return s.encode("utf-16-le") + b"\x00\x00"

def build_text(nt, w32):
    """Marco (rsp tras el `sub`):
         +0x20..+0x80  argumentos 5..15
         +0x90         IO_STATUS_BLOCK
         +0xA0         MSG (48)
         +0xE0         PAINTSTRUCT (72 · daVE no lo lee, pero el hueco va)
         +0x140        UNICODE_STRING clase
         +0x150        UNICODE_STRING titulo
         +0x160        UNICODE_STRING clase-de-depurador
         +0x170        WNDCLASSEXW (80)
       rbx = consola · r13 = hwnd
    """
    c = bytearray(); fix = []; lbl = {}
    def e(b): c.extend(b)
    def rel(op, n, label):
        fix.append((len(c), n, label)); e(op + i32(0))
    def here(name): lbl[name] = len(c)
    def us_at(off, strlbl, nchars):
        # UNICODE_STRING: Length(2) MaximumLength(2) relleno(4) Buffer(8)
        e(b"\x66\xC7\x84\x24" + u32(off) + struct.pack("<H", nchars * 2))
        e(b"\x66\xC7\x84\x24" + u32(off + 2) + struct.pack("<H", nchars * 2 + 2))
        rel(b"\x48\x8D\x05", 7, strlbl)                 # lea rax,[rip+str]
        e(b"\x48\x89\x84\x24" + u32(off + 8))          # mov [rsp+off+8],rax

    IOSB, MSGB, PS = 0x90, 0xA0, 0xE0
    UCLS, UTIT, UDBG, WC = 0x140, 0x150, 0x160, 0x170

    e(b"\x48\x81\xEC" + u32(0x200))                     # sub rsp,0x200
    e(b"\x48\x89\xCB")                                   # mov rbx,rcx

    # --- 0) ¿hay un depurador abierto? -----------------------------------
    us_at(UDBG, "s_dbg", 7)                                 # "OLLYDBG"
    e(b"\x45\x31\xC0")                                   # r8 = 0
    e(b"\x4C\x8D\x84\x24" + u32(UDBG))                  # r8 = &us(dbg)... se pisa abajo
    e(b"\x48\x31\xC9")                                   # rcx = 0 (parent)
    e(b"\x48\x31\xD2")                                   # rdx = 0 (child)
    e(b"\x45\x31\xC9")                                   # r9 = 0 (titulo)
    e(b"\x48\xC7\x44\x24\x20" + u32(0))                # arg5 = 0
    e(b"\xB8" + u32(w32["NtUserFindWindowEx"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x48\x85\xC0")                                   # test rax,rax
    rel(b"\x0F\x85", 6, "hay_debug")                      # jnz → me voy

    # --- 1) registrar la clase -------------------------------------------
    for k in range(0, 80, 8):
        e(b"\x48\xC7\x84\x24" + u32(WC + k) + u32(0))
    e(b"\xC7\x84\x24" + u32(WC) + u32(80))               # cbSize
    rel(b"\x48\x8D\x05", 7, "wndproc")
    e(b"\x48\x89\x84\x24" + u32(WC + 8))                # lpfnWndProc
    us_at(UCLS, "s_cls", 7)                                 # "daVEwnd"
    e(b"\x48\x8D\x8C\x24" + u32(WC))                    # rcx = &wc
    e(b"\x48\x8D\x94\x24" + u32(UCLS))                  # rdx = &us(cls)
    e(b"\x45\x31\xC0\x45\x31\xC9")
    for off in (0x20, 0x28, 0x30):
        e(b"\x48\xC7\x44\x24" + bytes([off]) + u32(0))
    e(b"\xB8" + u32(w32["NtUserRegisterClassExWOW"]))
    rel(b"\xE8", 5, "stub")

    # --- 2) crear la ventana ---------------------------------------------
    us_at(UTIT, "s_tit", 4)                                 # "daVE"
    e(b"\x48\x31\xC9")                                   # rcx = ExStyle 0
    e(b"\x48\x8D\x94\x24" + u32(UCLS))                  # rdx = &us(cls)
    e(b"\x45\x31\xC0")                                   # r8 = ClassVersion
    e(b"\x4C\x8D\x8C\x24" + u32(UTIT))                  # r9 = &us(titulo)
    vals = [0x10000000, 10, 20, 320, 240, 0, 0, 0, 0, 0, 0]
    for k, v in enumerate(vals):
        e(b"\x48\xC7\x84\x24" + u32(0x20 + k * 8) + u32(v))
    e(b"\xB8" + u32(w32["NtUserCreateWindowEx"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x49\x89\xC5")                                   # mov r13,rax (hwnd)
    e(b"\x4D\x85\xED")                                   # test r13,r13
    rel(b"\x0F\x84", 6, "fallo")

    # --- 3) mostrarla ----------------------------------------------------
    e(b"\x4C\x89\xE9")                                   # rcx = r13
    e(b"\x48\xC7\xC2" + u32(5))                          # SW_SHOW
    e(b"\xB8" + u32(w32["NtUserShowWindow"]))
    rel(b"\xE8", 5, "stub")

    # --- 4) el bucle de mensajes -----------------------------------------
    here("bucle")
    e(b"\x48\x8D\x8C\x24" + u32(MSGB))                  # rcx = &msg
    e(b"\x48\x31\xD2\x45\x31\xC0\x45\x31\xC9")
    e(b"\xB8" + u32(w32["NtUserGetMessage"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x48\x85\xC0")                                   # test rax,rax
    rel(b"\x0F\x84", 6, "sali")                           # 0 → WM_QUIT

    e(b"\x8B\x84\x24" + u32(MSGB + 8))                   # eax = msg.message
    e(b"\x83\xF8" + bytes([WM_PAINT]))                    # cmp eax,WM_PAINT
    rel(b"\x0F\x85", 6, "bucle")                          # jne → otra vuelta

    # --- 5) pintar -------------------------------------------------------
    e(b"\x4C\x89\xE9")                                   # rcx = hwnd
    e(b"\x48\x8D\x94\x24" + u32(PS))                    # rdx = &ps
    e(b"\xB8" + u32(w32["NtUserBeginPaint"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x48\x85\xC0")
    rel(b"\x0F\x84", 6, "bucle")
    # Escribir 64 pixeles · «pintar» tiene que dejar algo escrito.
    e(b"\x48\x89\xC7")                                   # rdi = hdc (bitmap)
    e(b"\x31\xC9")                                        # ecx = 0
    here("pinta")
    e(b"\xC7\x04\x8F" + u32(0x00FF8000))                 # mov [rdi+rcx*4],color
    e(b"\xFF\xC1")                                        # inc ecx
    e(b"\x83\xF9\x40")                                   # cmp ecx,64
    rel(b"\x0F\x8C", 6, "pinta")

    e(b"\x4C\x89\xE9")
    e(b"\x48\x8D\x94\x24" + u32(PS))
    e(b"\xB8" + u32(w32["NtUserEndPaint"]))
    rel(b"\xE8", 5, "stub")
    rel(b"\xE9", 5, "bucle")

    here("sali")
    e(b"\x4C\x89\xE9")
    e(b"\xB8" + u32(w32["NtUserDestroyWindow"]))
    rel(b"\xE8", 5, "stub")
    rel(b"\x48\x8D\x35", 7, "msg_ok")
    e(b"\xBA" + u32(len(MSG_OK)))
    rel(b"\xE9", 5, "emit")

    here("hay_debug")
    rel(b"\x48\x8D\x35", 7, "msg_dbg")
    e(b"\xBA" + u32(len(MSG_DBG)))
    rel(b"\xE9", 5, "emit")

    here("fallo")
    rel(b"\x48\x8D\x35", 7, "msg_fail")
    e(b"\xBA" + u32(len(MSG_FAIL)))

    here("emit")
    e(b"\x48\x8D\x84\x24" + u32(IOSB))
    e(b"\x48\x89\x44\x24\x20")
    e(b"\x48\x89\x74\x24\x28")
    e(b"\x48\x89\x54\x24\x30")
    e(b"\x48\xC7\x44\x24\x38" + u32(0))
    e(b"\x48\xC7\x44\x24\x40" + u32(0))
    e(b"\x48\x89\xD9")
    e(b"\x31\xD2\x45\x31\xC0\x45\x31\xC9")
    e(b"\xB8" + u32(nt["NtWriteFile"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x48\x31\xC9\x48\x31\xD2")
    e(b"\xB8" + u32(nt["NtTerminateProcess"]))
    rel(b"\xE8", 5, "stub")
    e(b"\xEB\xFE")

    here("stub")
    e(b"\x4C\x8B\xD1\x0F\x05\xC3")

    # El wndproc · daVE no lo llama todavia (no hay DispatchMessage real) y
    # esta DICHO.  Existe porque la clase lo lleva y un programa de verdad lo
    # tiene: devolver 0 es lo que hace un DefWindowProc para lo que no maneja.
    while len(c) % 16: e(b"\x90")
    here("wndproc")
    e(b"\x31\xC0\xC3")                                   # xor eax,eax · ret

    while len(c) % 8: e(b"\x00")
    here("s_cls"); e(utf16("daVEwnd"))
    while len(c) % 8: e(b"\x00")
    here("s_tit"); e(utf16("daVE"))
    while len(c) % 8: e(b"\x00")
    here("s_dbg"); e(utf16("OLLYDBG"))
    while len(c) % 8: e(b"\x00")
    here("msg_ok");   e(MSG_OK)
    while len(c) % 8: e(b"\x00")
    here("msg_fail"); e(MSG_FAIL)
    while len(c) % 8: e(b"\x00")
    here("msg_dbg");  e(MSG_DBG)

    for at, n, name in fix:
        c[at + n - 4: at + n] = i32(lbl[name] - (at + n))
    return bytes(c)

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    d = os.path.join(os.path.dirname(__file__), "..", "dave")
    def load(f):
        return dict((m.group(2), int(m.group(1)))
                    for m in re.finditer(r'\{\s*(\d+),\s*"(\w+)"\s*\}',
                                         open(os.path.join(d, f)).read()))
    tbl = load("nt_syscalls_26100.c")
    w32 = load("nt_syscalls_win32k.c")
    for n in ("NtWriteFile", "NtTerminateProcess"):
        if n not in tbl: print("falta %s" % n); return 1
    for n in ("NtUserRegisterClassExWOW", "NtUserCreateWindowEx",
              "NtUserShowWindow", "NtUserGetMessage", "NtUserBeginPaint",
              "NtUserEndPaint", "NtUserDestroyWindow", "NtUserFindWindowEx"):
        if n not in w32: print("falta %s en la tabla de win32k" % n); return 1

    text = build_text(tbl, w32)
    # Dos paginas de seccion · la parte de APC hizo pasar los 512 bytes de un
    # FileAlignment.  El tope esta aqui para que el desbordamiento se diga en
    # el generador y no aparezca como un fault en QEMU.
    RAW = FILE_ALIGN * 4   # el ciclo de ventana ocupa mas que un inyector
    if len(text) > RAW:
        print("no entra en una seccion (%d > %d)" % (len(text), RAW)); return 1

    hdr = bytearray(SIZE_HDRS)
    hdr[0:2] = b"MZ"; struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = 0x80; hdr[pe:pe+4] = b"PE\0\0"
    struct.pack_into("<H", hdr, pe+4,  0x8664)
    struct.pack_into("<H", hdr, pe+6,  1)
    struct.pack_into("<H", hdr, pe+20, 240)
    struct.pack_into("<H", hdr, pe+22, 0x0022)
    opt = pe + 24
    struct.pack_into("<H", hdr, opt,     0x020B)
    struct.pack_into("<I", hdr, opt+16,  TEXT_RVA)
    struct.pack_into("<Q", hdr, opt+24,  IMAGE_BASE)
    struct.pack_into("<I", hdr, opt+32,  SEC_ALIGN)
    struct.pack_into("<I", hdr, opt+36,  FILE_ALIGN)
    struct.pack_into("<H", hdr, opt+40,  6)
    struct.pack_into("<I", hdr, opt+56,  SIZE_IMAGE)
    struct.pack_into("<I", hdr, opt+60,  SIZE_HDRS)
    struct.pack_into("<H", hdr, opt+68,  3)
    struct.pack_into("<I", hdr, opt+108, 16)
    sec = opt + 240
    hdr[sec:sec+8] = b".text\0\0\0"
    struct.pack_into("<I", hdr, sec+8,  len(text))
    struct.pack_into("<I", hdr, sec+12, TEXT_RVA)
    struct.pack_into("<I", hdr, sec+16, RAW)
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0x60000020)

    body = bytearray(RAW); body[0:len(text)] = text
    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · %d bytes · ventana por syscall crudo de win32k"
          % (sys.argv[1], len(text)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
