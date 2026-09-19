#!/usr/bin/env python3
"""
daVE · genera el PE32+ minimo del Hito 1a.

QUE ES Y POR QUE NO ES UN BINARIO DE mingw

Este .exe no importa nada: ejecuta `syscall` DIRECTAMENTE.  Es a proposito, y
por dos razones:

  · el Hito 1a no tiene ntdll todavia, y fabricar media ntdll para probar el
    cargador seria probar dos cosas a la vez;
  · el camino de `syscall` crudo es el que el goal pide EXPLICITAMENTE —es lo
    que hace el malware para saltear los hooks de userland— asi que probarlo
    primero no es un atajo: es el caso dificil.

LOS STUBS SON LOS DE ntdll, NO UNOS PARECIDOS

    4c 8b d1        mov r10, rcx
    b8 NN 00 00 00  mov eax, <numero>
    0f 05           syscall
    c3              ret

Copiado de ntdll 10.0.26100.9444.  Y se llaman con `call`, no en linea: lo que
hace que los argumentos del quinto en adelante caigan en [rsp+0x28] es
justamente la direccion de retorno que empuja el `call`.  En linea caerian en
[rsp+0x20] y el decodificador leeria el shadow space.

CONVENCION DE ENTRADA DEL HITO 1a

daVE deja el HANDLE de la consola en rcx antes de arrancar la caja.  Es un
andamio declarado: el Hito 2 lo reemplaza por NtCreateFile sobre \\Device\\ConDrv.
Mientras tanto esta escrito aqui y en dave/box/, en los dos lados, porque un
andamio que solo esta en un lado es el que nadie quita.

Uso:  tools/dave-make-hello-pe.py <salida.exe>
"""
import struct, sys

IMAGE_BASE   = 0x140000000
SEC_ALIGN    = 0x1000
FILE_ALIGN   = 0x200
TEXT_RVA     = 0x1000
TEXT_RAW_OFF = 0x400
SIZE_HDRS    = 0x400
SIZE_IMAGE   = 0x2000

SYS_NT_WRITE_FILE       = 8    # build 26100 · extraido de ntdll real
SYS_NT_TERMINATE_PROCESS = 44

MSG = b"daVE: hola desde un PE32+ sobre sotOs\n"

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def i32(v): return struct.pack("<i", v)

def build_text():
    """Devuelve (bytes, entry_off).  Todo es relativo al inicio de .text."""
    # Primera pasada con placeholders para conocer los tamaños; los tamaños de
    # todas las instrucciones son fijos, asi que se calculan de antemano.
    code = bytearray()

    def emit(b): code.extend(b)

    # --- _start ---------------------------------------------------------
    emit(b"\x48\x83\xEC\x68")                  # sub rsp, 0x68
    emit(b"\x48\x8D\x44\x24\x50")              # lea rax,[rsp+0x50]   IOSB
    emit(b"\x48\x89\x44\x24\x20")              # mov [rsp+0x20],rax   arg5
    lea_msg_at = len(code)
    emit(b"\x48\x8D\x05" + i32(0))             # lea rax,[rip+msg]    (parchea)
    emit(b"\x48\x89\x44\x24\x28")              # mov [rsp+0x28],rax   arg6
    emit(b"\x48\xC7\x44\x24\x30" + u32(len(MSG)))   # mov q[rsp+0x30],LEN arg7
    emit(b"\x48\xC7\x44\x24\x38" + u32(0))     # mov q[rsp+0x38],0    arg8
    emit(b"\x48\xC7\x44\x24\x40" + u32(0))     # mov q[rsp+0x40],0    arg9
    emit(b"\x31\xD2")                          # xor edx,edx          Event
    emit(b"\x45\x31\xC0")                      # xor r8d,r8d          ApcRoutine
    emit(b"\x45\x31\xC9")                      # xor r9d,r9d          ApcContext
    call_write_at = len(code)
    emit(b"\xE8" + i32(0))                     # call stub_write
    emit(b"\x48\x31\xC9")                      # xor rcx,rcx          self
    emit(b"\x48\x31\xD2")                      # xor rdx,rdx          exit 0
    call_exit_at = len(code)
    emit(b"\xE8" + i32(0))                     # call stub_exit
    emit(b"\xEB\xFE")                          # jmp $   (no deberia volver)

    # --- stubs ----------------------------------------------------------
    stub_write = len(code)
    emit(b"\x4C\x8B\xD1")                      # mov r10,rcx
    emit(b"\xB8" + u32(SYS_NT_WRITE_FILE))     # mov eax,8
    emit(b"\x0F\x05")                          # syscall
    emit(b"\xC3")                              # ret

    stub_exit = len(code)
    emit(b"\x4C\x8B\xD1")
    emit(b"\xB8" + u32(SYS_NT_TERMINATE_PROCESS))
    emit(b"\x0F\x05")
    emit(b"\xC3")

    # --- datos ----------------------------------------------------------
    while len(code) % 8: emit(b"\x90")
    msg_at = len(code)
    emit(MSG)

    # --- parcheo de los rel32 -------------------------------------------
    # rel32 = destino - (direccion de la instruccion siguiente)
    def patch(at, insn_len, target):
        code[at + insn_len - 4: at + insn_len] = i32(target - (at + insn_len))

    patch(lea_msg_at,   7, msg_at)
    patch(call_write_at, 5, stub_write)
    patch(call_exit_at,  5, stub_exit)
    return bytes(code), 0

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    text, entry_off = build_text()
    if len(text) > FILE_ALIGN:
        print("el codigo no entra en una seccion de FileAlignment"); return 1

    hdr = bytearray(SIZE_HDRS)
    # DOS
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    # PE
    pe = 0x80
    hdr[pe:pe+4] = b"PE\0\0"
    struct.pack_into("<H", hdr, pe+4,  0x8664)   # Machine AMD64
    struct.pack_into("<H", hdr, pe+6,  1)        # NumberOfSections
    struct.pack_into("<H", hdr, pe+20, 240)      # SizeOfOptionalHeader
    struct.pack_into("<H", hdr, pe+22, 0x0022)   # EXECUTABLE | LARGE_ADDRESS
    opt = pe + 24
    struct.pack_into("<H", hdr, opt,      0x020B)          # PE32+
    struct.pack_into("<I", hdr, opt+16,   TEXT_RVA + entry_off)
    struct.pack_into("<Q", hdr, opt+24,   IMAGE_BASE)
    struct.pack_into("<I", hdr, opt+32,   SEC_ALIGN)
    struct.pack_into("<I", hdr, opt+36,   FILE_ALIGN)
    struct.pack_into("<H", hdr, opt+40,   6)               # MajorOSVersion
    struct.pack_into("<I", hdr, opt+56,   SIZE_IMAGE)
    struct.pack_into("<I", hdr, opt+60,   SIZE_HDRS)
    struct.pack_into("<H", hdr, opt+68,   3)               # Subsystem · CUI
    struct.pack_into("<I", hdr, opt+108,  16)              # NumberOfRvaAndSizes
    sec = opt + 240
    hdr[sec:sec+8] = b".text\0\0\0"
    struct.pack_into("<I", hdr, sec+8,  len(text))         # VirtualSize
    struct.pack_into("<I", hdr, sec+12, TEXT_RVA)
    struct.pack_into("<I", hdr, sec+16, FILE_ALIGN)        # SizeOfRawData
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0x60000020)        # CODE|EXEC|READ

    body = bytearray(FILE_ALIGN)
    body[0:len(text)] = text

    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · %d bytes de codigo · entry RVA 0x%x · mensaje %d bytes"
          % (sys.argv[1], len(text), TEXT_RVA + entry_off, len(MSG)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
