#!/usr/bin/env python3
"""
daVE · HITO 7 · un PE32 que IMPORTA de ntdll, en vez de hacer `int 0x2E` a mano.

POR QUE ESTE Y NO EL OTRO

`wow32.exe` entra al NT Executive por la puerta cruda, que es lo que hace el
malware para saltear los hooks de userland.  Este hace lo CONTRARIO y por eso
hace falta: llama por la tabla de importaciones, que es lo que hace el 99% del
software y lo que ejercita la mitad del cargador que la puerta cruda saltea —
el directorio de importaciones, la IAT, la busqueda por nombre en las
exportaciones del ntdll32 sintetizado, y el `call [iat]` indirecto.

Sin un binario asi, «daVE sintetiza un ntdll32 con 147 exportaciones» es una
afirmacion sobre un archivo que nadie abrio.

EL STUB QUE VA A EJECUTAR

    mov eax, <numero>
    lea edx, [esp+4]     ; saltea la direccion de retorno del `call`
    int 0x2E
    ret <argc*4>         ; stdcall · el callee limpia

O sea que este binario empuja los argumentos y hace `call [iat]`, y el stub
del ntdll32 se encarga del resto.  Los argumentos quedan donde el `ret N` del
stub los va a limpiar, que es lo que hace que el `add esp, N` del llamante NO
tenga que estar — y ponerlo seria un error que solo se ve como una pila que se
desalinea de a poco.

Uso:  tools/dave-make-wow32-imp-pe.py <salida.exe>
"""
import struct, sys

IMAGE_BASE   = 0x00500000
SEC_ALIGN    = 0x1000
FILE_ALIGN   = 0x200
TEXT_RVA     = 0x1000
IDATA_RVA    = 0x2000
TEXT_RAW_OFF = 0x400
IDATA_RAW    = 0x600
SIZE_HDRS    = 0x400
SIZE_IMAGE   = 0x3000

IMPORTS = ["NtWriteFile", "NtTerminateProcess"]
MSG = b"daVE/PE32-imp: llame por la TABLA DE IMPORTACIONES, no por la puerta cruda\n"

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def u16(v): return struct.pack("<H", v & 0xFFFF)

def build():
    # La IAT primero · su direccion la necesita el codigo.
    # Layout de .idata:
    #   +0x00  descriptor de ntdll.dll (20 bytes) + terminador (20)
    #   +0x28  OriginalFirstThunk[] (n+1 dwords)
    #   ...    FirstThunk[] (n+1 dwords)  ← LA IAT
    #   ...    IMAGE_IMPORT_BY_NAME por cada uno
    #   ...    "ntdll.dll"
    n = len(IMPORTS)
    oft_off  = 0x28
    iat_off  = oft_off + (n + 1) * 4
    names_off = iat_off + (n + 1) * 4
    idata = bytearray(0x200)

    name_rvas = []
    at = names_off
    for nm in IMPORTS:
        name_rvas.append(IDATA_RVA + at)
        idata[at:at+2] = u16(0)                      # Hint
        idata[at+2:at+2+len(nm)] = nm.encode()
        at += 2 + len(nm) + 1
        at = (at + 1) & ~1                           # alineado a 2
    dll_rva = IDATA_RVA + at
    idata[at:at+10] = b"ntdll.dll\0"
    at += 10

    for i, r in enumerate(name_rvas):
        idata[oft_off + i*4 : oft_off + i*4 + 4] = u32(r)
        idata[iat_off + i*4 : iat_off + i*4 + 4] = u32(r)
    # El terminador de los dos arreglos ya es cero.

    # El descriptor.
    idata[0:4]   = u32(IDATA_RVA + oft_off)          # OriginalFirstThunk
    idata[4:8]   = u32(0)                            # TimeDateStamp
    idata[8:12]  = u32(0)                            # ForwarderChain
    idata[12:16] = u32(dll_rva)                      # Name
    idata[16:20] = u32(IDATA_RVA + iat_off)          # FirstThunk (la IAT)
    # idata[20:40] queda en cero · el descriptor terminador.

    IAT = IMAGE_BASE + IDATA_RVA + iat_off
    code = bytearray()
    def emit(b): code.extend(b)
    def push_imm(v): emit(b"\x68" + u32(v))

    emit(b"\x89\xCB")                                # mov ebx, ecx  (consola)
    emit(b"\x83\xEC\x08")                            # sub esp, 8
    emit(b"\x89\xE5")                                # mov ebp, esp  (IOSB)

    push_imm(0)                                      # Key
    push_imm(0)                                      # ByteOffset
    push_imm(len(MSG))                               # Length
    push_msg = len(code)
    push_imm(0)                                      # Buffer (se parcha)
    emit(b"\x55")                                    # push ebp → IoStatusBlock
    push_imm(0); push_imm(0); push_imm(0)            # ApcContext/Routine/Event
    emit(b"\x53")                                    # push ebx → FileHandle
    # `call [IAT+0]` · la llamada INDIRECTA por la tabla de importaciones, que
    # es lo que este binario existe para ejercitar.
    emit(b"\xFF\x15" + u32(IAT + 0))
    # NO hay `add esp, N` · el `ret 0x24` del stub ya limpio.  Ponerlo aqui
    # desalinearia la pila de a poco, que es de los errores mas dificiles de
    # ver porque el programa sigue andando un rato.

    push_imm(0)                                      # ExitStatus
    push_imm(0xFFFFFFFF)                             # NtCurrentProcess()
    emit(b"\xFF\x15" + u32(IAT + 4))                 # call [IAT+4]
    emit(b"\xEB\xFE")

    while len(code) % 4: emit(b"\x90")
    msg_at = len(code)
    emit(MSG)
    code[push_msg + 1: push_msg + 5] = u32(IMAGE_BASE + TEXT_RVA + msg_at)
    return bytes(code), bytes(idata)

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    text, idata = build()
    if len(text) > FILE_ALIGN: print("el codigo no entra"); return 1

    hdr = bytearray(SIZE_HDRS)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = 0x80
    hdr[pe:pe+4] = b"PE\0\0"
    struct.pack_into("<H", hdr, pe+4,  0x014C)
    struct.pack_into("<H", hdr, pe+6,  2)
    struct.pack_into("<H", hdr, pe+20, 224)
    struct.pack_into("<H", hdr, pe+22, 0x0102)
    opt = pe + 24
    struct.pack_into("<H", hdr, opt,      0x010B)
    struct.pack_into("<I", hdr, opt+16,   TEXT_RVA)
    struct.pack_into("<I", hdr, opt+28,   IMAGE_BASE)
    struct.pack_into("<I", hdr, opt+32,   SEC_ALIGN)
    struct.pack_into("<I", hdr, opt+36,   FILE_ALIGN)
    struct.pack_into("<H", hdr, opt+40,   6)
    struct.pack_into("<I", hdr, opt+56,   SIZE_IMAGE)
    struct.pack_into("<I", hdr, opt+60,   SIZE_HDRS)
    struct.pack_into("<H", hdr, opt+68,   3)
    struct.pack_into("<I", hdr, opt+92,   16)
    # DataDirectory[1] · IMPORT · en opt+96 + 1*8
    struct.pack_into("<I", hdr, opt+96+8,  IDATA_RVA)
    struct.pack_into("<I", hdr, opt+96+12, 40)
    sec = opt + 224
    hdr[sec:sec+8] = b".text\0\0\0"
    struct.pack_into("<I", hdr, sec+8,  len(text))
    struct.pack_into("<I", hdr, sec+12, TEXT_RVA)
    struct.pack_into("<I", hdr, sec+16, FILE_ALIGN)
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0x60000020)
    sec += 40
    hdr[sec:sec+8] = b".idata\0\0"
    struct.pack_into("<I", hdr, sec+8,  len(idata))
    struct.pack_into("<I", hdr, sec+12, IDATA_RVA)
    struct.pack_into("<I", hdr, sec+16, len(idata))
    struct.pack_into("<I", hdr, sec+20, IDATA_RAW)
    struct.pack_into("<I", hdr, sec+36, 0xC0000040)   # DATA|READ|WRITE

    body = bytearray(IDATA_RAW - SIZE_HDRS + len(idata))
    body[0:len(text)] = text
    body[IDATA_RAW - SIZE_HDRS: IDATA_RAW - SIZE_HDRS + len(idata)] = idata
    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · PE32 con IMPORTACIONES · %d bytes de codigo · importa %s"
          % (sys.argv[1], len(text), ", ".join(IMPORTS)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
