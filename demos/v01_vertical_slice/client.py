#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cliente de la demo: hace de operador legítimo y de atacante contra el sotBox.

Manda una secuencia de pedidos Modbus/TCP a 127.0.0.1:15020 y explica qué
debería verse en cada ventana del escritorio. No tiene lógica de prueba: las
comprobaciones automáticas están en tests/smoke_qemu.py.

uso: client.py [puerto]
"""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 15020

STEPS = [
    ('Lectura valida de 2 registros',
     '000100000006010300000002',
     'mercury-ui: ACEPTA y SALE en verde. sotBox: "#1 fc=03 lee".'),
    ('Escritura valida: registro 100 = 0x0abc',
     '000200000006010600640abc',
     'sotBox: "ESCRIBE dir=100". El legado la ejecuto porque el contrato la acepta.'),
    ('Fuera de contrato: Protocol ID = 1',
     '000400010006010300000002',
     'hardening: RECHAZA en ambar, la conexion se corta y NO aparece en el sotBox.\n'
     '   deception: SENUELO en violeta y vuelve una excepcion creible.\n'
     '   En ambos: Shadow Twin marca TIPO-I en rojo (libmodbus lo habria aceptado).'),
    ('Fuera de contrato: codigo de funcion 0x63',
     '000500000006016300000002',
     'RECHAZA con E_ENUM en el offset 7.'),
    ('Escritura valida: registro 200 = 0x1234',
     '000700000006010600c81234',
     'Con "mercury attenuate ro" en sotsh: ATENUA y vuelve excepcion 01; no llega al sotBox.'),
]


def send(request):
    try:
        s = socket.create_connection(('127.0.0.1', PORT), timeout=3)
    except OSError as e:
        return 'no pude conectar (%s). Esta corriendo demos/v01_vertical_slice/run.sh?' % e
    s.settimeout(2)
    try:
        s.sendall(bytes.fromhex(request))
        data = s.recv(300)
        return data.hex() if data else '(conexion cerrada por la frontera, sin respuesta)'
    except socket.timeout:
        return '(sin respuesta)'
    finally:
        s.close()


for title, request, expect in STEPS:
    print('\n== ' + title)
    print('   pedido   : ' + request)
    print('   respuesta: ' + send(request))
    print('   mirar    : ' + expect)
    time.sleep(1.5)
print('\nProba cambiar el perfil con Super+Space (sot-launcher) y volver a correr este cliente.')
