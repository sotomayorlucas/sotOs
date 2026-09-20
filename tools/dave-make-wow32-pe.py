#!/usr/bin/env python3
"""
daVE · genera el PE32 DE 32 BITS del Hito 7.

QUE ES Y POR QUE NO IMPORTA NADA

Es el gemelo de `dave-make-hello-pe.py` con el ancho cambiado: un PE32 de
verdad —Machine=i386, Magic=0x10B— que no importa ni una funcion y entra al
NT Executive por `int 0x2E`, que es LA puerta de syscall de la NT de 32 bits.

Elegir `int 0x2E` en vez de inventar una instruccion propia tiene una
consecuencia concreta: cualquier binario de 32 bits compilado por cualquiera
entra por el mismo camino, sin que daVE tenga que prepararle nada.  Es la
misma decision que el `syscall` crudo del Hito 1a y por la misma razon — es el
camino que el goal pide explicitamente.

LA CONVENCION ES `stdcall` Y ESO CAMBIA TODO

En 64 bits los cuatro primeros argumentos van en registros; en 32 van TODOS en
la pila, de cuatro en cuatro y empujados al reves.  Sin direccion de retorno,
porque la puerta no es un `call`: es una instruccion que falla a proposito y
daVE la reconoce decodificando los dos bytes.

Quien vuelve a ensancharlos a qwords para la MISMA tabla Nt* es el thunk de
daVE (dave/nt/frame.c) — no este binario.

CONVENCION DE ENTRADA

daVE deja el HANDLE de la consola en rcx, o sea en ECX visto desde 32 bits.
Es el mismo andamio declarado que usa hello_syscall.exe.

Uso:  tools/dave-make-wow32-pe.py <salida.exe>
"""
import struct, sys

IMAGE_BASE   = 0x00400000      # POR DEBAJO DE 4 GiB · en modo compatibilidad
                               # los registros son de 32 bits y una imagen mas
                               # arriba seria inalcanzable para su propio codigo
SEC_ALIGN    = 0x1000
FILE_ALIGN   = 0x200
TEXT_RVA     = 0x1000
TEXT_RAW_OFF = 0x400
SIZE_HDRS    = 0x400
SIZE_IMAGE   = 0x2000

SYS_NT_WRITE_FILE        = 8    # build 26100 · el MISMO numero que el de 64
SYS_NT_TERMINATE_PROCESS = 44   # bits: una sola tabla, que es la restriccion

MSG = b"daVE/PE32: un binario de 32 bits sobre sotOs\n"

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)

def build_text():
    code = bytearray()
    def emit(b): code.extend(b)
    def push_imm(v): emit(b"\x68" + u32(v))

    # ECX trae el handle de consola · se guarda en EBX, que sobrevive a todo
    # lo que sigue porque nadie lo toca.
    emit(b"\x89\xCB")                            # mov ebx, ecx
    # Un IO_STATUS_BLOCK de 8 bytes en la pila.
    emit(b"\x83\xEC\x08")                        # sub esp, 8
    emit(b"\x89\xE5")                            # mov ebp, esp   (→ IOSB)

    # NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
    #             Buffer, Length, ByteOffset, Key) · al reves.
    push_imm(0)                                  # Key
    push_imm(0)                                  # ByteOffset
    push_imm(len(MSG))                           # Length
    push_msg_at = len(code)
    push_imm(0)                                  # Buffer   (se parcha)
    emit(b"\x55")                                # push ebp → IoStatusBlock
    push_imm(0)                                  # ApcContext
    push_imm(0)                                  # ApcRoutine
    push_imm(0)                                  # Event
    emit(b"\x53")                                # push ebx → FileHandle
    emit(b"\xB8" + u32(SYS_NT_WRITE_FILE))       # mov eax, 8
    emit(b"\xCD\x2E")                            # int 0x2E · LA PUERTA
    emit(b"\x83\xC4\x24")                        # add esp, 0x24  (9 dwords)

    # NtTerminateProcess(ProcessHandle, ExitStatus) · -1 = «yo mismo», y el
    # thunk lo tiene que ensanchar CON SIGNO: con ceros quedaria
    # 0x00000000FFFFFFFF, que no es «yo mismo» sino un handle que no existe.
    push_imm(0)                                  # ExitStatus
    push_imm(0xFFFFFFFF)                         # ProcessHandle = NtCurrentProcess()
    emit(b"\xB8" + u32(SYS_NT_TERMINATE_PROCESS))
    emit(b"\xCD\x2E")
    emit(b"\xEB\xFE")                            # jmp $  (no deberia volver)

    while len(code) % 4: emit(b"\x90")
    msg_at = len(code)
    emit(MSG)

    # El `push imm32` del buffer lleva una direccion ABSOLUTA: en 32 bits no
    # hay direccionamiento relativo al puntero de instruccion, asi que la base
    # de la imagen tiene que estar fijada — y lo esta, porque daVE no le pone
    # ASLR a lo que carga (divergencia ya anotada).
    code[push_msg_at + 1: push_msg_at + 5] = u32(IMAGE_BASE + TEXT_RVA + msg_at)
    return bytes(code), 0

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    text, entry_off = build_text()
    if len(text) > FILE_ALIGN:
        print("el codigo no entra en una seccion de FileAlignment"); return 1

    hdr = bytearray(SIZE_HDRS)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = 0x80
    hdr[pe:pe+4] = b"PE\0\0"
    struct.pack_into("<H", hdr, pe+4,  0x014C)   # Machine · i386
    struct.pack_into("<H", hdr, pe+6,  1)        # NumberOfSections
    struct.pack_into("<H", hdr, pe+20, 224)      # SizeOfOptionalHeader (PE32)
    struct.pack_into("<H", hdr, pe+22, 0x0102)   # EXECUTABLE | 32BIT_MACHINE
    opt = pe + 24
    struct.pack_into("<H", hdr, opt,      0x010B)          # PE32
    struct.pack_into("<I", hdr, opt+16,   TEXT_RVA + entry_off)
    # ImageBase en opt+28 y de CUATRO bytes · en PE32+ esta en opt+24 y mide
    # ocho.  Es una de las dos diferencias reales entre las dos cabeceras.
    struct.pack_into("<I", hdr, opt+28,   IMAGE_BASE)
    struct.pack_into("<I", hdr, opt+32,   SEC_ALIGN)
    struct.pack_into("<I", hdr, opt+36,   FILE_ALIGN)
    struct.pack_into("<H", hdr, opt+40,   6)               # MajorOSVersion
    struct.pack_into("<I", hdr, opt+56,   SIZE_IMAGE)
    struct.pack_into("<I", hdr, opt+60,   SIZE_HDRS)
    struct.pack_into("<H", hdr, opt+68,   3)               # Subsystem · CUI
    # …y la otra: NumberOfRvaAndSizes en opt+92, no en opt+108.
    struct.pack_into("<I", hdr, opt+92,   16)
    sec = opt + 224
    hdr[sec:sec+8] = b".text\0\0\0"
    struct.pack_into("<I", hdr, sec+8,  len(text))
    struct.pack_into("<I", hdr, sec+12, TEXT_RVA)
    struct.pack_into("<I", hdr, sec+16, FILE_ALIGN)
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0x60000020)        # CODE|EXEC|READ

    body = bytearray(FILE_ALIGN)
    body[0:len(text)] = text
    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · PE32 (i386) · %d bytes de codigo · base 0x%x · entry RVA 0x%x"
          % (sys.argv[1], len(text), IMAGE_BASE, TEXT_RVA + entry_off))
    return 0

if __name__ == "__main__":
    sys.exit(main())
