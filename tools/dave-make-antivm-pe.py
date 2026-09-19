#!/usr/bin/env python3
"""
daVE · genera el PE32+ anti-VM del Hito 5.

QUE HACE EL BINARIO

Lo que hace una muestra evasiva antes de decidir si corre:

  1. NtSetInformationThread(ThreadHideFromDebugger)  · «que el depurador no me vea»
  2. NtQueryInformationProcess(ProcessDebugPort)     · «¿me estan depurando?»
  3. NtQuerySystemInformation(SystemBasicInformation)· «¿cuantos nucleos hay?»

y despues elige rama:

    puerto de depuracion != 0   → EVASION
    menos de 2 nucleos          → EVASION
    en otro caso                → PAYLOAD

Imprime cual tomo y termina.  Eso es el criterio de aceptacion del Hito 5:
bajo la politica limpia tiene que imprimir PAYLOAD y bajo la honey EVASION, y
el grafo tiene que haber visto las dos corridas y la diferencia.

POR QUE NO ES UN JUGUETE

Las tres comprobaciones son las de verdad, con los numeros de syscall del
build 26100 extraidos de un ntdll real y las clases de informacion tomadas de
um/winternl.h.  Lo unico sintetico es que imprime su decision en vez de
cifrar archivos.

Uso:  tools/dave-make-antivm-pe.py <salida.exe>
"""
import struct, sys

IMAGE_BASE = 0x140000000
SEC_ALIGN, FILE_ALIGN = 0x1000, 0x200
TEXT_RVA, TEXT_RAW_OFF, SIZE_HDRS, SIZE_IMAGE = 0x1000, 0x400, 0x400, 0x2000

SYS_WRITE_FILE   = 8
SYS_SET_INFO_THR = 13
SYS_QUERY_PROC   = 25
SYS_TERMINATE    = 44
SYS_QUERY_SYS    = 54

PROCESS_DEBUG_PORT        = 7
SYSTEM_BASIC_INFORMATION  = 0
THREAD_HIDE_FROM_DEBUGGER = 17
SBI_NPROC_OFF             = 56      # um/winternl.h:318 · 24 + 4*8

MSG_PAYLOAD = b"daVE/antivm: PAYLOAD\n"
MSG_EVASION = b"daVE/antivm: EVASION\n"

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def i32(v): return struct.pack("<i", v)

def build_text():
    """Marco de pila (rsp tras el `sub`):
         +0x20..+0x48  argumentos 5..9 de las llamadas
         +0x50         IO_STATUS_BLOCK (16 B)
         +0x60         DebugPort (8 B)
         +0x70         SYSTEM_BASIC_INFORMATION (64 B)  → nucleos en +0x70+56
       El handle de consola viaja en rbx (callee-saved · los stubs no lo tocan).
    """
    c = bytearray()
    fix = []                      # (offset, insn_len, etiqueta)
    lbl = {}

    def e(b): c.extend(b)
    def rel(op, n, label):
        fix.append((len(c), n, label)); e(op + i32(0))

    IOSB, PORT, SBI = 0x50, 0x60, 0x70

    # --- prologo -------------------------------------------------------
    e(b"\x48\x83\xEC\xF8" if False else b"\x48\x81\xEC\xC8\x00\x00\x00")  # sub rsp,0xC8
    e(b"\x48\x89\xCB")                                    # mov rbx,rcx  (handle)

    # --- 1) NtSetInformationThread(GetCurrentThread=-2, 17, NULL, 0) ---
    e(b"\x48\xC7\xC1\xFE\xFF\xFF\xFF")                    # mov rcx,-2
    e(b"\x48\xC7\xC2" + u32(THREAD_HIDE_FROM_DEBUGGER))   # mov rdx,17
    e(b"\x45\x31\xC0")                                    # xor r8d,r8d
    e(b"\x45\x31\xC9")                                    # xor r9d,r9d
    e(b"\xB8" + u32(SYS_SET_INFO_THR))                    # mov eax,13
    rel(b"\xE8", 5, "stub")

    # --- 2) NtQueryInformationProcess(-1, 7, rsp+PORT, 8, NULL) --------
    e(b"\x48\xC7\x44\x24\x20" + u32(0))                   # mov q[rsp+0x20],0  (RetLen)
    e(b"\x48\xC7\xC1\xFF\xFF\xFF\xFF")                    # mov rcx,-1
    e(b"\x48\xC7\xC2" + u32(PROCESS_DEBUG_PORT))          # mov rdx,7
    e(b"\x4C\x8D\x44\x24" + bytes([PORT]))                # lea r8,[rsp+PORT]
    e(b"\x41\xB9" + u32(8))                               # mov r9d,8
    e(b"\xB8" + u32(SYS_QUERY_PROC))                      # mov eax,25
    rel(b"\xE8", 5, "stub")

    # --- 3) NtQuerySystemInformation(0, rsp+SBI, 64, NULL) -------------
    e(b"\x48\xC7\xC1" + u32(SYSTEM_BASIC_INFORMATION))    # mov rcx,0
    e(b"\x48\x8D\x54\x24" + bytes([SBI]))                 # lea rdx,[rsp+SBI]
    e(b"\x41\xB8" + u32(64))                              # mov r8d,64
    e(b"\x45\x31\xC9")                                    # xor r9d,r9d
    e(b"\xB8" + u32(SYS_QUERY_SYS))                       # mov eax,54
    rel(b"\xE8", 5, "stub")

    # --- decidir -------------------------------------------------------
    e(b"\x48\x83\x7C\x24" + bytes([PORT]) + b"\x00")      # cmpq [rsp+PORT],0
    rel(b"\x0F\x85", 6, "evasion")                        # jne evasion
    # movzbl [rsp+SBI+56],eax · SBI+56 = 0xA8 NO entra en un disp8 (que es
    # CON SIGNO: 0xA8 se leeria como -88 y apuntaria por debajo de rsp).  Hay
    # que usar la forma de disp32, y el sintoma de no hacerlo seria leer basura
    # de la pila como si fuera el numero de nucleos.
    e(b"\x0F\xB6\x84\x24" + u32(SBI + SBI_NPROC_OFF))
    e(b"\x83\xF8\x02")                                    # cmp eax,2
    rel(b"\x0F\x8C", 6, "evasion")                        # jl evasion

    # payload
    rel(b"\x48\x8D\x35", 7, "msg_payload")                # lea rsi,[rip+payload]
    e(b"\xBA" + u32(len(MSG_PAYLOAD)))                    # mov edx,len
    rel(b"\xE9", 5, "emit")

    lbl_here = lambda name: lbl.__setitem__(name, len(c))
    lbl_here("evasion")
    rel(b"\x48\x8D\x35", 7, "msg_evasion")                # lea rsi,[rip+evasion]
    e(b"\xBA" + u32(len(MSG_EVASION)))                    # mov edx,len

    # --- emitir · NtWriteFile(rbx, 0,0,0, iosb, rsi, rdx, 0, 0) --------
    lbl_here("emit")
    e(b"\x48\x8D\x44\x24" + bytes([IOSB]))                # lea rax,[rsp+IOSB]
    e(b"\x48\x89\x44\x24\x20")                            # mov [rsp+0x20],rax  arg5
    e(b"\x48\x89\x74\x24\x28")                            # mov [rsp+0x28],rsi  arg6
    e(b"\x48\x89\x54\x24\x30")                            # mov [rsp+0x30],rdx  arg7
    e(b"\x48\xC7\x44\x24\x38" + u32(0))                   # mov q[rsp+0x38],0   arg8
    e(b"\x48\xC7\x44\x24\x40" + u32(0))                   # mov q[rsp+0x40],0   arg9
    e(b"\x48\x89\xD9")                                    # mov rcx,rbx  (handle)
    e(b"\x31\xD2")                                        # xor edx,edx
    e(b"\x45\x31\xC0")                                    # xor r8d,r8d
    e(b"\x45\x31\xC9")                                    # xor r9d,r9d
    e(b"\xB8" + u32(SYS_WRITE_FILE))                      # mov eax,8
    rel(b"\xE8", 5, "stub")

    # --- terminar ------------------------------------------------------
    e(b"\x48\x31\xC9")                                    # xor rcx,rcx
    e(b"\x48\x31\xD2")                                    # xor rdx,rdx
    e(b"\xB8" + u32(SYS_TERMINATE))                       # mov eax,44
    rel(b"\xE8", 5, "stub")
    e(b"\xEB\xFE")                                        # jmp $

    # --- el stub, uno solo ---------------------------------------------
    # eax ya trae el numero · el stub solo hace el mov r10,rcx y el syscall.
    lbl_here("stub")
    e(b"\x4C\x8B\xD1")                                    # mov r10,rcx
    e(b"\x0F\x05")                                        # syscall
    e(b"\xC3")                                            # ret

    while len(c) % 8: e(b"\x90")
    lbl_here("msg_payload"); e(MSG_PAYLOAD)
    while len(c) % 8: e(b"\x00")
    lbl_here("msg_evasion"); e(MSG_EVASION)

    for at, n, name in fix:
        tgt = lbl[name]
        c[at + n - 4: at + n] = i32(tgt - (at + n))
    return bytes(c)

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    text = build_text()
    if len(text) > FILE_ALIGN:
        print("no entra en una seccion de FileAlignment (%d)" % len(text)); return 1

    hdr = bytearray(SIZE_HDRS)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = 0x80
    hdr[pe:pe+4] = b"PE\0\0"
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
    struct.pack_into("<I", hdr, sec+16, FILE_ALIGN)
    struct.pack_into("<I", hdr, sec+20, TEXT_RAW_OFF)
    struct.pack_into("<I", hdr, sec+36, 0x60000020)

    body = bytearray(FILE_ALIGN)
    body[0:len(text)] = text
    with open(sys.argv[1], "wb") as f:
        f.write(bytes(hdr) + bytes(body))
    print("%s · %d bytes de codigo · 3 comprobaciones + 2 ramas"
          % (sys.argv[1], len(text)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
