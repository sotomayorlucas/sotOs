#!/usr/bin/env python3
"""
daVE · genera el PE32+ de INYECCION.

QUE HACE EL BINARIO

La forma canonica de la inyeccion, en tres pasos y sobre si mismo:

  1. NtAllocateVirtualMemory(RWX)      · pide memoria escribible Y ejecutable
  2. escribe un stub ahi               · el `W` de W→X
  3. NtCreateThreadEx(start = esa memoria)

y despues espera un momento y termina.

POR QUE SOBRE SI MISMO Y NO SOBRE OTRO PROCESO

Porque daVE todavia no tiene modelo de procesos, y eso esta dicho: un
NtCreateThreadEx sobre un handle ajeno devuelve NOT_IMPLEMENTED y se cuenta.
Lo que esta muestra ejercita es la parte que SI se modela, que ademas es la
que produce la señal: un hilo cuya direccion de inicio cae FUERA de todo
modulo mapeado.

Esa señal no depende de que el proceso sea otro.  Un hilo que arranca en
memoria que el propio programa acaba de escribir esta ejecutando codigo que
nadie cargo — y es exactamente lo que hace un packer despues de desempacarse,
un shellcode alojado, o una inyeccion local.  El grafo lo ve igual.

Lo que el binario IMPRIME es la direccion del hilo, para que la corrida se
pueda leer sin el grafo.

Uso:  tools/dave-make-inject-pe.py <salida.exe>
"""
import struct, sys, os, re

IMAGE_BASE = 0x140000000
SEC_ALIGN, FILE_ALIGN = 0x1000, 0x200
TEXT_RVA, TEXT_RAW_OFF, SIZE_HDRS, SIZE_IMAGE = 0x1000, 0x400, 0x400, 0x2000

MEM_COMMIT_RESERVE = 0x3000
PAGE_EXECUTE_READWRITE = 0x40

MSG_OK   = b"daVE/inject: hilo creado en memoria propia\n"
MSG_APC  = b"daVE/inject: APC encolado en memoria propia\n"
MSG_FAIL = b"daVE/inject: no se pudo\n"

def u32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def i32(v): return struct.pack("<i", v)

def build_text(sys_):
    """Marco (rsp tras el `sub`):
         +0x20..+0x58  argumentos 5..11 de las llamadas
         +0x60         IO_STATUS_BLOCK (16)
         +0x70         BaseAddress (8)
         +0x78         RegionSize  (8)
         +0x80         ThreadHandle (8)
       El handle de consola viaja en rbx.
    """
    c = bytearray(); fix = []; lbl = {}
    def e(b): c.extend(b)
    def rel(op, n, label):
        fix.append((len(c), n, label)); e(op + i32(0))
    def here(name): lbl[name] = len(c)

    IOSB, BASE, SIZE, HTHR = 0x60, 0x70, 0x78, 0x80

    e(b"\x48\x81\xEC\xC8\x00\x00\x00")                # sub rsp,0xC8
    e(b"\x48\x89\xCB")                                 # mov rbx,rcx

    # --- 1) NtAllocateVirtualMemory(-1,&base,0,&size,COMMIT|RESERVE,RWX) ---
    #
    # RWX DE ENTRADA.  Un unpacker de verdad suele pedir RW y despues pasar a
    # RX (la transicion W→X que daVE cuenta aparte); pedir RWX de una vez es
    # la version corta, mas ruidosa, y daVE tambien la cuenta — `n_rwx_alloc`.
    e(b"\x48\xC7\x84\x24" + u32(BASE) + u32(0))        # base = 0 (que elija el)
    e(b"\x48\xC7\x84\x24" + u32(SIZE) + u32(0x1000))   # size = 4 KiB
    e(b"\x48\xC7\xC1\xFF\xFF\xFF\xFF")                 # rcx = -1
    e(b"\x48\x8D\x94\x24" + u32(BASE))                 # rdx = &base
    e(b"\x45\x31\xC0")                                 # r8  = 0  (ZeroBits)
    e(b"\x4C\x8D\x8C\x24" + u32(SIZE))                 # r9  = &size
    e(b"\x48\xC7\x44\x24\x20" + u32(MEM_COMMIT_RESERVE))
    e(b"\x48\xC7\x44\x24\x28" + u32(PAGE_EXECUTE_READWRITE))
    e(b"\xB8" + u32(sys_["NtAllocateVirtualMemory"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x85\xC0")                                     # test eax,eax
    rel(b"\x0F\x85", 6, "fallo")

    # --- 2) escribir el stub en esa memoria --------------------------------
    #
    # El hilo tiene que hacer algo y terminar.  Lo mas corto que es de verdad:
    # NtTerminateThread(-2, 0).  Se escribe BYTE A BYTE desde un inmediato,
    # que es lo que hace un shellcode alojado — no hay que copiar de ningun
    # lado, el codigo viene en el propio flujo de instrucciones.
    #
    #   48 c7 c1 fe ff ff ff   mov rcx,-2   (NtCurrentThread)
    #   48 31 d2               xor rdx,rdx
    #   b8 NN NN NN NN         mov eax, NtTerminateThread
    #   4c 8b d1               mov r10,rcx
    #   0f 05                  syscall
    #   eb fe                  jmp $        (por si vuelve)
    payload = (b"\x48\xC7\xC1\xFE\xFF\xFF\xFF"
               b"\x48\x31\xD2"
               b"\xB8" + u32(sys_["NtTerminateThread"]) +
               b"\x4C\x8B\xD1\x0F\x05\xEB\xFE")
    e(b"\x48\x8B\xBC\x24" + u32(BASE))                 # mov rdi,[rsp+BASE]
    for i in range(0, len(payload), 8):
        chunk = payload[i:i+8].ljust(8, b"\x90")
        e(b"\x48\xB8" + chunk)                         # movabs rax, imm64
        e(b"\x48\x89\x87" + u32(i))                    # mov [rdi+i],rax

    # --- 3) NtCreateThreadEx(&h, ALL, 0, -1, base, 0, 0, 0,0,0,0) ---------
    e(b"\x48\x8D\x8C\x24" + u32(HTHR))                 # rcx = &hthread
    e(b"\x48\xC7\xC2" + u32(0x1FFFFF))                 # rdx = THREAD_ALL_ACCESS
    e(b"\x45\x31\xC0")                                 # r8  = 0 (OA)
    e(b"\x49\xC7\xC1\xFF\xFF\xFF\xFF")                 # r9  = -1 (proceso)
    e(b"\x48\x8B\x84\x24" + u32(BASE))                 # rax = base
    e(b"\x48\x89\x44\x24\x20")                         # arg5 = StartRoutine
    for off in (0x28, 0x30, 0x38, 0x40, 0x48, 0x50):
        e(b"\x48\xC7\x44\x24" + bytes([off]) + u32(0)) # arg6..arg11 = 0
    e(b"\xB8" + u32(sys_["NtCreateThreadEx"]))
    rel(b"\xE8", 5, "stub")
    e(b"\x85\xC0")
    rel(b"\x0F\x85", 6, "fallo")

    # --- 4) Y UN APC sobre el hilo propio ---------------------------------
    #
    # La tercera pata: NtQueueApcThread(NtCurrentThread, rutina, 0,0,0)
    # apuntando a la MISMA memoria RWX.  Se encola sobre uno mismo porque daVE
    # no tiene modelo de procesos —sobre un hilo ajeno contesta
    # NOT_IMPLEMENTED y lo cuenta— y la SEÑAL no depende de eso: una rutina de
    # APC fuera de todo modulo mapeado es codigo que nadie cargo.
    e(b"\x48\xC7\xC1\xFE\xFF\xFF\xFF")             # rcx = -2 (este hilo)
    e(b"\x48\x8B\x94\x24" + u32(BASE))                # rdx = base (rutina)
    e(b"\x45\x31\xC0")                                 # r8 = 0
    e(b"\x45\x31\xC9")                                 # r9 = 0
    e(b"\x48\xC7\x44\x24\x20" + u32(0))              # arg5 = 0
    e(b"\xB8" + u32(sys_["NtQueueApcThread"]))
    rel(b"\xE8", 5, "stub")

    rel(b"\x48\x8D\x35", 7, "msg_apc")
    e(b"\xBA" + u32(len(MSG_APC)))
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

    while len(c) % 8: e(b"\x90")
    here("msg_ok");   e(MSG_OK)
    while len(c) % 8: e(b"\x00")
    here("msg_apc");  e(MSG_APC)
    while len(c) % 8: e(b"\x00")
    here("msg_fail"); e(MSG_FAIL)

    for at, n, name in fix:
        c[at + n - 4: at + n] = i32(lbl[name] - (at + n))
    return bytes(c)

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    src = os.path.join(os.path.dirname(__file__), "..", "dave", "nt_syscalls_26100.c")
    tbl = dict((m.group(2), int(m.group(1)))
               for m in re.finditer(r'\{\s*(\d+),\s*"(\w+)"\s*\}', open(src).read()))
    need = ["NtAllocateVirtualMemory", "NtCreateThreadEx", "NtTerminateThread",
            "NtWriteFile", "NtTerminateProcess", "NtQueueApcThread",
            "NtTestAlert"]
    for n in need:
        if n not in tbl:
            print("falta %s en la tabla de syscalls" % n); return 1

    text = build_text(tbl)
    # Dos paginas de seccion · la parte de APC hizo pasar los 512 bytes de un
    # FileAlignment.  El tope esta aqui para que el desbordamiento se diga en
    # el generador y no aparezca como un fault en QEMU.
    RAW = FILE_ALIGN * 2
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
    print("%s · %d bytes · alloc RWX + escribir + hilo fuera de todo modulo"
          % (sys.argv[1], len(text)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
