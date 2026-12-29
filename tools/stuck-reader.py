#!/usr/bin/env python3
"""coherence-gate atascado · un lector que no lee: stuck-reader.py TUBO SALIDA SEÑAL

Llena el TUBO (una FIFO) antes de que QEMU la abra, asi que lo que la UART escriba no entra.  Cuando existe el archivo
SEÑAL, tira el relleno y copia lo demas a SALIDA hasta que lo maten.  Avisa con SEÑAL.listo que ya esta lleno."""
import fcntl
import os
import select
import sys
import time

F_SETPIPE_SZ = 1031
pipe, out, signal = sys.argv[1:4]
fd = os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
fcntl.fcntl(fd, F_SETPIPE_SZ, 4096)
junk = 0
try:
    while True:
        junk += os.write(fd, b"\0")
except BlockingIOError:
    pass
open(signal + ".listo", "w").close()
while not os.path.exists(signal):
    time.sleep(0.05)
with open(out, "wb", buffering=0) as f:
    while True:
        select.select([fd], [], [])
        data = os.read(fd, 4096)
        skip = min(junk, len(data))
        junk -= skip
        f.write(data[skip:])
