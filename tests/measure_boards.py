#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Las mediciones de docs/ARCHITECTURE.md, sección 9: tamaños, arranque y latencia en esta placa.

No es una prueba: no aprueba ni falla nada. Mide la imagen que está armada y escribe los renglones
de la tabla, para que los números del documento se puedan volver a sacar con un comando y no queden
de una versión vieja. Sirven para comparar órdenes de magnitud entre las dos emulaciones; no dicen
nada de un procesador real. Correr con la máquina libre.

Uso: SOTOS_ARCH=aarch64|riscv64 measure_boards.py [arranques, 5] [pedidos, 200]
"""
import os
import socket
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
from qemu_harness import Qemu
from smoke_qemu import READ_0_2, host_port

COMMON = ('mercury_gate', 'mercury_shadow', 'net_stack', 'sotfs', 'sot_trace', 'sot_web', 'sotsh_orch', 'z_core', 'z_wm', 'lucas_slot')


def sizes(path):
    """(.text + .data) de un ELF, en bytes, con `size` de binutils."""
    out = subprocess.run(['size', path], capture_output=True, text=True).stdout.split('\n')
    text, data = out[1].split()[:2]
    return int(text) + int(data)


def main():
    boots = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    asks = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    image = os.path.join(board.BUILD, 'loader.img')
    print('placa: %s' % board.BOARD)
    print('imagen del sistema: %.1f MB' % (os.path.getsize(image) / 1e6))
    elfs = sorted(f for f in os.listdir(board.BUILD) if f.endswith('.elf'))
    print('ELF de PDs en la imagen: %d; .text + .data de todos: %.0f KB' % (len(elfs), sum(sizes(os.path.join(board.BUILD, f)) for f in elfs) / 1024))
    for name in COMMON:
        path = os.path.join(board.BUILD, name + '.elf')
        if os.path.exists(path):
            print('  %-16s %.1f KB' % (name, sizes(path) / 1024))
    took = []
    for _ in range(boots):
        start = time.monotonic()
        q = Qemu()
        try:
            q.wait_serial('mercury_gate: listo', 90, split_ok=True)
            q.wait_serial('mercury_shadow: listo', 90, split_ok=True)
            took.append(time.monotonic() - start)
        finally:
            q.close()
    print('de lanzar QEMU a que el gate y Shadow Twin dicen "listo": mediana %.2f s de %d (%s)'
          % (statistics.median(took), boots, ', '.join('%.2f' % t for t in sorted(took))))
    q = Qemu()
    try:
        q.wait_serial('mercury_gate: listo', 90, split_ok=True)
        q.wait_serial('mercury_shadow: listo', 90, split_ok=True)
        time.sleep(6)
        s = socket.create_connection(('127.0.0.1', host_port(q, 0)), timeout=5)
        s.settimeout(5)
        times = []
        for _ in range(asks):
            start = time.monotonic()
            s.sendall(bytes.fromhex(READ_0_2))
            s.recv(300)
            times.append((time.monotonic() - start) * 1000)
        s.close()
        times.sort()
        print('una lectura Modbus por una conexion ya abierta (%d seguidas): mediana %.0f ms, p95 %.0f ms'
              % (asks, statistics.median(times), times[int(len(times) * 0.95) - 1]))
    finally:
        q.close()


if __name__ == '__main__':
    main()
