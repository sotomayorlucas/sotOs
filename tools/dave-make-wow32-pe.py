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

EL PUNTERO A LOS ARGUMENTOS VA EN EDX

Asi llamaba ntdll de 32 bits al kernel hasta XP:

    mov eax, <numero>
    lea edx, [esp+4]     ; saltea la direccion de retorno que dejo el `call`
    int 0x2E
    ret <argc*4>

Este binario no usa `call` —entra derecho a la puerta— asi que le alcanza con
`mov edx, esp`.  Pero el puntero va en EDX igual, porque es la convencion: un
PE32 de verdad llama por un stub y ahi ESP apunta a la direccion de retorno.

LA CONVENCION ES `stdcall` Y ESO CAMBIA TODO

En 64 bits los cuatro primeros argumentos van en registros; en 32 van TODOS en
la pila, de cuatro en cuatro y empujados al reves.  Sin direccion de retorno,
porque la puerta no es un `call`: es una instruccion que falla a proposito y
daVE la reconoce decodificando los dos bytes.

Quien vuelve a ensancharlos a qwords para la MISMA tabla Nt* es el thunk de
daVE (dave/nt/frame.c) — no este binario.

EL IO_STATUS_BLOCK NO MIDE LO MISMO PARA LOS DOS ANCHOS

    32 bits: { NTSTATUS Status; ULONG     Information; }       ·  8 bytes
    64 bits: { union{NTSTATUS;PVOID}; ULONG_PTR Information; } · 16 bytes

`Information` —los bytes que la operacion transfirio de verdad— esta en +4
para un llamador de 32 bits y en +8 para uno de 64.  Este binario reserva los
OCHO bytes que le corresponden y despues LEE `[ebp+4]`, que es el unico modo
de que la diferencia sea observable desde afuera: si daVE escribe el layout de
64, ahi no hay nada y ademas le piso ocho bytes de su propia pila.

No es un detalle de formato.  Es el motivo por el que WoW64 de verdad lleva
una tabla de thunks POR PARAMETRO en vez de una regla global.

DOS CAMINOS INDEPENDIENTES AL MISMO PEB

Hay dos maneras de que un binario de 32 bits encuentre su PEB:

    mov eax, fs:[0x30]                       ; el descriptor de segmento
    NtQueryInformationProcess(ProcessBasicInformation)->PebBaseAddress

La segunda existe porque `fs:[0x30]` es la instruccion que todo el mundo mira,
asi que quien no quiere exhibirla usa la syscall.  Las dos tienen que dar EL
MISMO valor, y este binario las compara — que es un oraculo de verdad y no una
aserciion sobre mi propia idea: daVE no puede acertar las dos por casualidad
desde sitios distintos del codigo.

Y `PROCESS_BASIC_INFORMATION` tambien tiene dos tamanios:

    32 bits: Reserved1(4) PebBaseAddress(4) Reserved2[2](8)
             UniqueProcessId(4) Reserved3(4)   = 24 bytes · Peb en +4
    64 bits: los mismos campos de ocho          = 48 bytes · Peb en +8

Si daVE contesta el de 64, la llamada ni siquiera llega a escribir: el largo
declarado no cuadra y vuelve INFO_LENGTH_MISMATCH sobre un buffer que era del
tamanio correcto.  El sintoma parece «la clase no esta soportada».

El handle que se pasa es `-1` —«yo mismo»—, asi que la llamada ademas ejercita
la extension CON SIGNO del pseudo-handle: con ceros quedaria
0x00000000FFFFFFFF, que es un handle que no existe.

LA PUERTA DE WoW64 · `call dword ptr fs:[0xC0]`

Hay DOS caminos de 32 bits al kernel, y este binario usa los dos a proposito:

    int 0x2E                        ; la puerta CRUDA
    call dword ptr fs:[0xC0]        ; el trampolin de WoW64

`fs:[0xC0]` es `TEB32->WOW32Reserved`, y ahi vive la direccion del trampolin.
Es por donde llama el ntdll32 de Windows, o sea por donde llama el 99% del
software de 32 bits — y es TAMBIEN el camino que una muestra busca para
ejecutar codigo de 64 bits desde un proceso de 32 («Heaven's Gate»).

Que daVE distinga los dos sale gratis: el `int 0x2E` del trampolin esta en una
direccion que daVE eligio, asi que un fault con ese RIP vino por ahi y
cualquier otro es la puerta cruda.  Contarlos juntos daria un numero con dos
significados.

El puntero a los argumentos se arma ANTES del `call`, porque el `call` empuja
una direccion de retorno y EDX ya tiene que estar puesto.  El trampolin son
tres bytes —`int 0x2E` y `ret`— y el `ret` es el suyo, no el del stub.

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
SYS_NT_QUERY_INFO_PROCESS = 25  # NtQueryInformationProcess

MSG  = b"daVE/PE32: un binario de 32 bits sobre sotOs\n"
# LA COMPROBACION ANTI-DEPURADOR MAS COMUN QUE EXISTE EN 32 BITS
#
#     mov eax, fs:[0x30]        ; el PEB
#     movzx eax, byte [eax+2]   ; PEB->BeingDebugged
#
# Dos instrucciones, sin importar nada, y todo el malware de 32 bits las hace.
# El binario elige rama con el resultado — que es justo lo que la cadena de
# deception existe para poder transformar.
MSG_LIMPIO = b"daVE/PE32: fs:[0x30]->PEB->BeingDebugged = 0 - nadie me mira\n"
MSG_MIRADO = b"daVE/PE32: fs:[0x30]->PEB->BeingDebugged = 1 - EVASION\n"
# EL IO_STATUS_BLOCK DE 32 BITS · ver el comentario de arriba.
MSG_IOSB_OK  = b"daVE/PE32: IOSB.Information = los bytes que escribi - layout de 32\n"
MSG_IOSB_BAD = b"daVE/PE32: IOSB.Information NO cuadra - me escribieron el de 64\n"
# DOS CAMINOS AL MISMO PEB · ver el comentario de abajo.
MSG_PBI_OK  = b"daVE/PE32: PBI.PebBaseAddress == fs:[0x30] - los dos caminos coinciden\n"
MSG_PBI_BAD = b"daVE/PE32: PBI.PebBaseAddress != fs:[0x30] - me contestaron en 64\n"
# LA PUERTA DE WoW64 · ver el comentario de abajo.
MSG_WOW = b"daVE/PE32: entre por fs:[0xC0] - la puerta de WoW64, no la cruda\n"

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)

def emit_print():
    """Emite el bloque que imprime lo que hay en [esp+0]=len y [esp+4]=ptr.

    Sale dos veces —una para el veredicto del IOSB y otra para el del
    BeingDebugged— porque en 32 bits no hay direccionamiento relativo al
    puntero de instruccion y una subrutina pediria fijar su direccion a mano.
    Para un generador de sesenta lineas, repetirlo es mas honesto que inventar
    un mecanismo de enlace."""
    p = bytearray()
    p += b"\x58"                                  # pop eax   → len
    p += b"\x5A"                                  # pop edx   → ptr
    p += b"\x68" + u32(0)                         # push Key
    p += b"\x68" + u32(0)                         # push ByteOffset
    p += b"\x50"                                  # push eax  → Length
    p += b"\x52"                                  # push edx  → Buffer
    p += b"\x55"                                  # push ebp  → IoStatusBlock
    p += b"\x68" + u32(0)                         # ApcContext
    p += b"\x68" + u32(0)                         # ApcRoutine
    p += b"\x68" + u32(0)                         # Event
    p += b"\x53"                                  # push ebx  → FileHandle
    p += b"\xB8" + u32(SYS_NT_WRITE_FILE)
    p += b"\x89\xE2"                              # mov edx, esp
    p += b"\xCD\x2E"
    p += b"\x83\xC4\x24"                          # add esp, 0x24
    return bytes(p)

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
    emit(b"\x89\xE2")                            # mov edx, esp  → argumentos
    emit(b"\xCD\x2E")                            # int 0x2E · LA PUERTA
    emit(b"\x83\xC4\x24")                        # add esp, 0x24  (9 dwords)

    # ── LA COMPROBACION DEL IO_STATUS_BLOCK · ver el comentario de arriba ──
    #
    # `Information` esta en [ebp+4] para un llamador de 32 bits.  Si daVE
    # escribio el layout de 64, ahi no hay nada que se parezca al largo — y de
    # paso le escribio ocho bytes en [ebp+8..15], que es pila ajena.
    emit(b"\x8B\x45\x04")                        # mov eax, [ebp+4]
    emit(b"\x3D" + u32(len(MSG)))                # cmp eax, len(MSG)
    jne_iosb = len(code)
    emit(b"\x75\x00")                            # jne  mal   (se parcha)
    push_iosb_ok = len(code)
    emit(b"\x68" + u32(0))                        # push <MSG_IOSB_OK>
    emit(b"\x68" + u32(len(MSG_IOSB_OK)))
    jmp_iosb = len(code)
    emit(b"\xEB\x00")                            # jmp  imprimir (se parcha)
    iosb_mal_at = len(code)
    push_iosb_bad = len(code)
    emit(b"\x68" + u32(0))                        # push <MSG_IOSB_BAD>
    emit(b"\x68" + u32(len(MSG_IOSB_BAD)))
    iosb_print_at = len(code)
    emit(emit_print())                            # [esp]=len, [esp+4]=ptr

    # ── DOS CAMINOS AL MISMO PEB · ver el comentario de arriba ────────────
    #
    # NtQueryInformationProcess(NtCurrentProcess(), ProcessBasicInformation,
    #                           &pbi, 24, NULL) · al reves, y con `-1` como
    # handle para que el thunk tenga que ensancharlo CON SIGNO.
    emit(b"\x83\xEC\x18")                        # sub esp, 24   → PBI
    emit(b"\x89\xE6")                            # mov esi, esp
    # SE ENVENENA EL CAMPO ANTES DE PREGUNTAR · la pila trae lo que trae, y
    # una comparacion contra basura puede coincidir por casualidad.  Con un
    # valor imposible, «coinciden» solo puede significar que daVE lo escribio.
    emit(b"\xC7\x46\x04" + u32(0xDEADBEEF))      # mov [esi+4], 0xDEADBEEF
    push_imm(0)                                   # ReturnLength = NULL
    push_imm(24)                                  # Length · el de 32 BITS
    emit(b"\x56")                                # push esi → Buffer
    push_imm(0)                                   # ProcessBasicInformation
    push_imm(0xFFFFFFFF)                          # NtCurrentProcess()
    emit(b"\xB8" + u32(SYS_NT_QUERY_INFO_PROCESS))
    emit(b"\x89\xE2")                            # mov edx, esp
    emit(b"\xCD\x2E")
    emit(b"\x83\xC4\x14")                        # add esp, 0x14 (5 dwords)
    emit(b"\x8B\x46\x04")                        # mov eax, [esi+4] → Peb
    emit(b"\x83\xC4\x18")                        # add esp, 24  (libera PBI)
    emit(b"\x64\x8B\x15\x30\x00\x00\x00")      # mov edx, fs:[0x30]
    emit(b"\x39\xD0")                            # cmp eax, edx
    jne_pbi = len(code)
    emit(b"\x75\x00")                            # jne mal (se parcha)
    push_pbi_ok = len(code)
    emit(b"\x68" + u32(0))
    emit(b"\x68" + u32(len(MSG_PBI_OK)))
    jmp_pbi = len(code)
    emit(b"\xEB\x00")
    pbi_mal_at = len(code)
    push_pbi_bad = len(code)
    emit(b"\x68" + u32(0))
    emit(b"\x68" + u32(len(MSG_PBI_BAD)))
    pbi_print_at = len(code)
    emit(emit_print())

    # NtTerminateProcess se llama al FINAL de la rama elegida · `-1` es «yo
    # mismo», y el thunk lo tiene que ensanchar CON SIGNO: con ceros quedaria
    # 0x00000000FFFFFFFF, que no es «yo mismo» sino un handle que no existe.

    # ── LA PUERTA DE WoW64 · ver el comentario de arriba ─────────────────
    #
    # La MISMA NtWriteFile, por el otro camino.  EDX se arma antes del `call`
    # porque el `call` empuja una direccion de retorno.
    push_imm(0)                                   # Key
    push_imm(0)                                   # ByteOffset
    push_imm(len(MSG_WOW))                        # Length
    push_wow_at = len(code)
    push_imm(0)                                   # Buffer (se parcha)
    emit(b"\x55")                                # push ebp → IoStatusBlock
    push_imm(0); push_imm(0); push_imm(0)          # ApcContext/Routine/Event
    emit(b"\x53")                                # push ebx → FileHandle
    emit(b"\xB8" + u32(SYS_NT_WRITE_FILE))
    emit(b"\x89\xE2")                            # mov edx, esp  → ANTES del call
    emit(b"\x64\xFF\x15\xC0\x00\x00\x00")      # call dword ptr fs:[0xC0]
    emit(b"\x83\xC4\x24")                        # add esp, 0x24

    # ── la comprobacion anti-depurador · ver el comentario de MSG_LIMPIO ──
    emit(b"\x64\xA1\x30\x00\x00\x00")        # mov eax, fs:[0x30]  (PEB)
    emit(b"\x0F\xB6\x40\x02")                # movzx eax, byte [eax+2]
    emit(b"\x85\xC0")                        # test eax, eax
    jz_at = len(code)
    emit(b"\x74\x00")                        # jz limpio  (se parcha)
    # rama MIRADO
    push_mirado = len(code)
    emit(b"\x68" + u32(0))                    # push <MSG_MIRADO>
    emit(b"\x68" + u32(len(MSG_MIRADO)))      # push len
    jmp_at = len(code)
    emit(b"\xEB\x00")                        # jmp print  (se parcha)
    limpio_at = len(code)
    push_limpio = len(code)
    emit(b"\x68" + u32(0))                    # push <MSG_LIMPIO>
    emit(b"\x68" + u32(len(MSG_LIMPIO)))      # push len
    print_at = len(code)
    emit(emit_print())                        # [esp+0]=len, [esp+4]=ptr

    # NtTerminateProcess(NtCurrentProcess(), 0) · ver abajo.
    push_imm(0)
    push_imm(0xFFFFFFFF)
    emit(b"\xB8" + u32(SYS_NT_TERMINATE_PROCESS))
    emit(b"\x89\xE2")                        # mov edx, esp
    emit(b"\xCD\x2E")
    emit(b"\xEB\xFE")

    code[jz_at + 1]       = (limpio_at     - (jz_at + 2))       & 0xFF
    code[jmp_at + 1]      = (print_at      - (jmp_at + 2))      & 0xFF
    code[jne_iosb + 1]    = (iosb_mal_at   - (jne_iosb + 2))    & 0xFF
    code[jmp_iosb + 1]    = (iosb_print_at - (jmp_iosb + 2))    & 0xFF
    code[jne_pbi + 1]     = (pbi_mal_at    - (jne_pbi + 2))     & 0xFF
    code[jmp_pbi + 1]     = (pbi_print_at  - (jmp_pbi + 2))     & 0xFF

    while len(code) % 4: emit(b"\x90")
    msg_at = len(code)
    emit(MSG)
    mirado_at = len(code)
    emit(MSG_MIRADO)
    limpio_msg_at = len(code)
    emit(MSG_LIMPIO)
    iosb_ok_at = len(code)
    emit(MSG_IOSB_OK)
    iosb_bad_at = len(code)
    emit(MSG_IOSB_BAD)
    pbi_ok_at = len(code)
    emit(MSG_PBI_OK)
    pbi_bad_at = len(code)
    emit(MSG_PBI_BAD)
    wow_at = len(code)
    emit(MSG_WOW)
    code[push_mirado + 1: push_mirado + 5] = u32(IMAGE_BASE + TEXT_RVA + mirado_at)
    code[push_limpio + 1: push_limpio + 5] = u32(IMAGE_BASE + TEXT_RVA + limpio_msg_at)
    code[push_iosb_ok  + 1: push_iosb_ok  + 5] = u32(IMAGE_BASE + TEXT_RVA + iosb_ok_at)
    code[push_iosb_bad + 1: push_iosb_bad + 5] = u32(IMAGE_BASE + TEXT_RVA + iosb_bad_at)
    code[push_pbi_ok  + 1: push_pbi_ok  + 5] = u32(IMAGE_BASE + TEXT_RVA + pbi_ok_at)
    code[push_pbi_bad + 1: push_pbi_bad + 5] = u32(IMAGE_BASE + TEXT_RVA + pbi_bad_at)
    code[push_wow_at  + 1: push_wow_at  + 5] = u32(IMAGE_BASE + TEXT_RVA + wow_at)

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
    # El tamanio CRUDO de la seccion tiene que ser multiplo de FileAlignment,
    # no igual a el · con las dos comprobaciones el codigo pasa de 0x200.
    raw_size = ((len(text) + FILE_ALIGN - 1) // FILE_ALIGN) * FILE_ALIGN
    if raw_size > SEC_ALIGN:
        print("el codigo no entra en una pagina"); return 1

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
    struct.pack_into("<I", hdr, sec+16, raw_size)
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0x60000020)        # CODE|EXEC|READ

    body = bytearray(raw_size)
    body[0:len(text)] = text
    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · PE32 (i386) · %d bytes de codigo · base 0x%x · entry RVA 0x%x"
          % (sys.argv[1], len(text), IMAGE_BASE, TEXT_RVA + entry_off))
    return 0

if __name__ == "__main__":
    sys.exit(main())
