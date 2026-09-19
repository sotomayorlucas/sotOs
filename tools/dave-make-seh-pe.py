#!/usr/bin/env python3
"""
daVE · genera el PE32+ que FALLA A PROPOSITO Y SOBREVIVE.

QUE HACE EL BINARIO

El anti-debug mas viejo que hay, entero:

  1. RtlAddVectoredExceptionHandler(first=1, manejador)
  2. `int3`                       · una excepcion de punto de ruptura
  3. el manejador pone Rip justo despues del int3 y devuelve
     EXCEPTION_CONTINUE_EXECUTION
  4. el programa SIGUE y lo dice

POR QUE ESTO ES UNA MEDICION Y NO UN JUGUETE

Sin depurador, esa excepcion vuelve al programa.  CON depurador, se la queda
el depurador y el programa nunca la ve.  Una muestra que no recibe su propia
excepcion sabe que la estan mirando — y se va.

Un sandbox que mata al proceso en el primer fault produce el MISMO resultado
que un depurador: el binario no sigue.  O sea que sin excepciones, daVE es
indistinguible de lo que la muestra esta buscando.

Uso:  tools/dave-make-seh-pe.py <salida.exe>
"""
import struct, sys, os, re

IMAGE_BASE = 0x140000000
SEC_ALIGN, FILE_ALIGN = 0x1000, 0x200
TEXT_RVA, TEXT_RAW_OFF, SIZE_HDRS, SIZE_IMAGE = 0x1000, 0x400, 0x400, 0x2000

MSG_OK   = b"daVE/seh: sobrevivi a mi propio int3\n"
MSG_FAIL = b"daVE/seh: no se registro el manejador\n"

EXCEPTION_CONTINUE_EXECUTION = 0xFFFFFFFF

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def i32(v): return struct.pack("<i", v)

def build_text(sys_, veh_rva):
    """El manejador y el cuerpo, en el MISMO .text.

       Marco (rsp tras el `sub`):
         +0x20..+0x40  argumentos 5..8
         +0x50         IO_STATUS_BLOCK
    """
    c = bytearray(); fix = []; lbl = {}
    def e(b): c.extend(b)
    def rel(op, n, label):
        fix.append((len(c), n, label)); e(op + i32(0))
    def here(name): lbl[name] = len(c)

    IOSB = 0x50

    e(b"\x48\x81\xEC\xC8\x00\x00\x00")            # sub rsp,0xC8
    e(b"\x48\x89\xCB")                                 # mov rbx,rcx (consola)

    # --- 1) RtlAddVectoredExceptionHandler(1, manejador) ------------------
    #
    # Se llama POR LA IAT · el .exe importa de ntdll.dll, que es como lo hace
    # un binario de verdad y de paso ejercita el camino de resolucion.
    e(b"\x48\xC7\xC1" + u32(1))                       # rcx = 1 (first)
    rel(b"\x48\x8D\x15", 7, "manejador")               # lea rdx,[rip+manejador]
    rel(b"\xFF\x15", 6, "iat_veh")                      # call [rip+IAT]
    e(b"\x48\x85\xC0")                                 # test rax,rax
    rel(b"\x0F\x84", 6, "fallo")                        # jz fallo

    # --- 2) EL int3 ------------------------------------------------------
    here("el_int3")
    e(b"\xCC")                                           # int3
    # Aqui vuelve el manejador · si daVE mata la caja, esto no se ejecuta.
    rel(b"\x48\x8D\x35", 7, "msg_ok")
    e(b"\xBA" + u32(len(MSG_OK)))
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
    e(b"\xB8" + u32(sys_["NtWriteFile"]))
    rel(b"\xE8", 5, "stub")

    e(b"\x48\x31\xC9\x48\x31\xD2")
    e(b"\xB8" + u32(sys_["NtTerminateProcess"]))
    rel(b"\xE8", 5, "stub")
    e(b"\xEB\xFE")

    here("stub")
    e(b"\x4C\x8B\xD1\x0F\x05\xC3")

    # --- EL MANEJADOR ----------------------------------------------------
    #
    # int (*)(EXCEPTION_POINTERS *p)  · ms_abi, el puntero en rcx.
    #   p->rec en +0, p->ctx en +8.
    #
    # Lo unico que hace es adelantar el Rip del CONTEXT un byte (el `int3`
    # mide uno) y devolver CONTINUE_EXECUTION.  Sin adelantarlo, NtContinue
    # devolveria AL MISMO int3 y el programa giraria para siempre.
    #
    # Que este `++` sea CORRECTO depende de que el sistema entregue el Rip
    # APUNTANDO AL int3, y un int3 es un TRAP: el procesador guarda el RIP ya
    # adelantado.  Windows lo retrocede antes de entregar la excepcion, justo
    # para que este idioma funcione — y daVE tuvo que aprender a hacerlo:
    # entregando el RIP crudo, este `++` salta el primer byte de la
    # instruccion siguiente y se ejecuta otra cosa, valida y equivocada.
    while len(c) % 16: e(b"\x90")
    here("manejador")
    e(b"\x48\x8B\x51\x08")                            # mov rdx,[rcx+8]  (ctx)
    e(b"\x48\x8B\x82" + u32(0xF8))                     # mov rax,[rdx+0xF8] (Rip)
    e(b"\x48\xFF\xC0")                                 # inc rax
    e(b"\x48\x89\x82" + u32(0xF8))                     # mov [rdx+0xF8],rax
    e(b"\xB8" + u32(EXCEPTION_CONTINUE_EXECUTION))       # eax = -1
    e(b"\xC3")                                           # ret

    while len(c) % 8: e(b"\x90")
    here("msg_ok");   e(MSG_OK)
    while len(c) % 8: e(b"\x00")
    here("msg_fail"); e(MSG_FAIL)

    # La IAT · una sola entrada.
    while len(c) % 8: e(b"\x00")
    here("iat_veh"); e(b"\x00" * 8)
    iat_at = lbl["iat_veh"]

    for at, n, name in fix:
        c[at + n - 4: at + n] = i32(lbl[name] - (at + n))
    return bytes(c), iat_at, lbl["manejador"]

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    src = os.path.join(os.path.dirname(__file__), "..", "dave", "nt_syscalls_26100.c")
    tbl = dict((m.group(2), int(m.group(1)))
               for m in re.finditer(r'\{\s*(\d+),\s*"(\w+)"\s*\}', open(src).read()))
    for n in ("NtWriteFile", "NtTerminateProcess"):
        if n not in tbl: print("falta %s" % n); return 1

    text, iat_at, veh_at = build_text(tbl, 0)

    # ── LA TABLA DE IMPORTACIONES ────────────────────────────────────────
    #
    # Se arma a mano y va DESPUES del codigo, en la misma seccion.  Es la
    # forma en que un binario de verdad llama a ntdll —no con `syscall`
    # crudo— y de paso ejercita el camino de resolucion de la IAT de daVE,
    # que es el mismo que usan los binarios del oraculo.
    #
    # IMAGE_IMPORT_DESCRIPTOR (20 B): OriginalFirstThunk(4) TimeDateStamp(4)
    # ForwarderChain(4) Name(4) FirstThunk(4), y un descriptor en cero al
    # final.  El `FirstThunk` apunta a la IAT que el codigo llama por
    # `call [rip+...]`.
    blob = bytearray(text)
    while len(blob) % 8: blob.append(0)

    ilt_at = len(blob); blob += b"\x00" * 16          # un thunk + terminador
    # IMAGE_IMPORT_BY_NAME = Hint(2) + Name[]
    ibn_at = len(blob); blob += struct.pack("<H", 0) + b"RtlAddVectoredExceptionHandler\x00"
    while len(blob) % 8: blob.append(0)
    dll_at = len(blob); blob += b"ntdll.dll\x00"
    while len(blob) % 4: blob.append(0)
    desc_at = len(blob)
    blob += struct.pack("<IIIII", TEXT_RVA + ilt_at, 0, 0,
                        TEXT_RVA + dll_at, TEXT_RVA + iat_at)
    blob += b"\x00" * 20                              # descriptor terminador

    # El ILT y la IAT apuntan los dos al mismo IMAGE_IMPORT_BY_NAME · es lo
    # que hace el enlazador, y daVE lee el ILT si esta y la IAT si no.
    struct.pack_into("<Q", blob, ilt_at, TEXT_RVA + ibn_at)
    struct.pack_into("<Q", blob, iat_at,  TEXT_RVA + ibn_at)

    text = bytes(blob)
    if len(text) > FILE_ALIGN * 2:
        print("no entra (%d)" % len(text)); return 1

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
    # Data directory 1 = IMPORT
    struct.pack_into("<II", hdr, opt+112+8, TEXT_RVA + desc_at, 40)
    sec = opt + 240
    hdr[sec:sec+8] = b".text\0\0\0"
    struct.pack_into("<I", hdr, sec+8,  len(text))
    struct.pack_into("<I", hdr, sec+12, TEXT_RVA)
    struct.pack_into("<I", hdr, sec+16, FILE_ALIGN * 2)
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0xE0000020)   # CODE|EXEC|READ|WRITE

    body = bytearray(FILE_ALIGN * 2); body[0:len(text)] = text
    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · %d bytes · int3 + manejador vectorizado · IAT de 1 entrada"
          % (sys.argv[1], len(text)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
