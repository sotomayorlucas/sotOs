#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prueba de humo del corte vertical v0.1, del escritorio interactivo de v0.2 y
del segundo protocolo de v0.4, sobre la imagen real en QEMU.

No hay dobles: el cliente Modbus corre en el host y habla por TCP con el
dispositivo virtio-net del invitado; las teclas entran por el dispositivo
virtio-keyboard y el puntero por el dispositivo virtio-tablet; lo que se
verifica son las respuestas que vuelven por la red, el serie de depuración y
píxeles de la pantalla.

Todo pasa en UN arranque de la imagen del escritorio, con los tres slots a la
vez: red -> Mercury -> slot 0 (un proceso Linux sobre LucAs, Modbus/TCP), red ->
Mercury -> slot 1 (un Linux entero en una nanoVM de sotHyper), red -> Mercury ->
slot 2 (otro proceso sobre LucAs: una estacion remota DNP3 sobre opendnp3 sin
modificar), Shadow Twin auditando los dos slots LucAs, y el camino completo de
una ventana Wayland que nace dentro de la nanoVM: wl_demo (cliente Wayland de
socket) -> wl_proxy (en el invitado) -> tunel por una consola virtio ->
wayland_bridge en el VMM -> compositor, con puntero, foco por clic y Super+Esc.

Las tramas DNP3 que se mandan, y las que se espera que arme el gate (negativas
y señuelos, con sus CRC), salen de tests/dnp3_test_frames.py, que no comparte
codigo con el sistema.

El invitado de la nanoVM no tiene serie: lo que se sabe de el se sabe por la
red y por los pixeles de la pantalla. Lo que informa sotsh de ese slot lo lee
tests/smoke_nanovm_mercury.py, en el perfil donde sotsh habla por el serie.

Cada afirmación de confinamiento se prueba en los dos sentidos: lo válido tiene
que pasar y lo inválido tiene que no pasar. Varias son diferenciales (el mismo
pedido bajo dos perfiles tiene que dar resultados distintos), así que una
frontera que no hiciera nada no las aprueba.

En una placa sin sotHyper (hoy, RISC-V: tests/board.py) el slot 1 no existe. Ahí
se corre todo lo demás, se comprueba que el puerto del slot 1 no llega a ningún
lado, y lo que depende de la nanoVM (su red, sus ventanas, su ciclo de vida) se
informa como OMITIDO, con el motivo. El escritorio tiene entonces tres ventanas
en la columna derecha y no cuatro; las coordenadas que se miran valen para los
dos casos, salvo donde se indica.

uso: tests/smoke_qemu.py [--keep-screenshots DIR]
"""
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import dnp3_frames
import resp_frames as resp
from dnp3_guest_on_linux import CLASS_0 as DNP3_CLASS_0
from dnp3_test_frames import FRAMES as DNP3
from qemu_harness import Qemu

READ_0_2 = '000100000006010300000002'        # leer 2 registros desde 0
WRITE_100 = '000200000006010600640abc'       # escribir 0x0abc en el registro 100
READ_100 = '000300000006010300640001'
WRITE_200 = '000700000006010600c81234'       # escribir 0x1234 en el registro 200
READ_200 = '000800000006010300c80001'
WRITE_201 = '000700000006010600c904d4'       # un valor que ninguna otra parte de la prueba escribe
READ_201 = '000800000006010300c90001'
BAD_PROTO = '000400010006010300000002'       # Protocol ID = 1: fuera de contrato
WRITE_300 = '0009000000060106012c5678'       # escribir 0x5678 en el registro 300
READ_300 = '000a000000060103012c0001'
WRITE_SLOT1 = '000200000006010600640bcd'     # escribir 0x0bcd en el registro 100 (se usa en el slot 1)
READ_0_3 = '000b00000006010300000003'        # leer 3 registros desde 0
# Lo que la tabla de señuelos del slot 0 (mercury/gate/decoy_tables.c) tiene en los registros 0 a 2.
DECOY_0_3 = '000b0000000901030605dc05f5060e'

TEAL = (0x22, 0xA0, 0x90)
AMBER = (0xD0, 0x8A, 0x20)
PURPLE = (0xB0, 0x50, 0xC8)

# ---- escritorio interactivo: geometría del mosaico en 1280x800 ----
# La columna derecha (desde x = 648) tiene cuatro ventanas de 194 píxeles de alto, debajo de la
# barra de 24: slot 0 (y = 24), mercury-ui (218), wl_demo del slot 1 (412) y slot 2 (606).
# Hasta v0.3 eran tres; el slot 2 se agregó al final y las demás se achicaron.
# Sin slot 1 vuelven a ser tres, de 258 de alto: slot 0 (24), mercury-ui (282) y slot 2 (541).
# Los puntos de abajo que se usan en los dos casos caen en la misma ventana en ambos: el borde
# del slot 0 (1277, 200), SLOT2_FRAME y PARK.
SLOT0_FRAME = (1277, 200)                # borde derecho del marco de la ventana del slot 0
SLOT0_INSIDE = (900, 150)                # contenido de la ventana del slot 0
OPERATOR_FRAME = (2, 400)                # borde izquierdo del marco de la terminal del operador
# Ventana principal de wl_demo (slot 1, la nanoVM): la tercera de la columna derecha.
DEMO_ORIGIN = (652, 432)                 # esquina de su contenido
DEMO_CLICK_BOX = (652 + 40, 432 + 80)    # centro del cuadro que cambia con cada clic
DEMO_KEY_BOX = (652 + 104, 432 + 80)     # centro del cuadro que cambia con cada tecla
DEMO_NEUTRAL = (1100, 590)               # contenido de wl_demo donde no hay nada
DEMO_FRAME = (1278, 500)                 # borde derecho de su marco
SLOT2_FRAME = (1278, 700)                # borde derecho del marco de la ventana del slot 2
# Segunda ventana de wl_demo: flotante, sobre la terminal.
FLOAT_TITLE = (300, 334)
FLOAT_BORDER = (241, 450)                # su borde izquierdo
FLOAT_MOVE = (200, 120)                  # cuánto se la arrastra
PARK = (900, 330)                        # donde se deja el puntero (sobre mercury-ui) para que no tape lo que se mide
RED, GREEN, WHITE_BOX = (0xD0, 0x30, 0x30), (0x30, 0xB0, 0x40), (0xF0, 0xF0, 0xF0)
YELLOW = (0xD0, 0xC0, 0x30)
BAR = (0x18, 0x24, 0x30)

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def host_port(q, slot):
    """El puerto del host que QEMU reenvía al puerto TCP de ese slot."""
    return (q.host_port, q.host_port1, q.host_port2, q.host_port3, q.host_port4)[slot]


def exchange(q, requests, wait=3.0, slot=0):
    """Abre una conexión al puerto del slot, manda cada pedido y devuelve lo que volvió por cada uno
    ('' = cerraron)."""
    out = []
    s = socket.create_connection(('127.0.0.1', host_port(q, slot)), timeout=5)
    s.settimeout(wait)
    try:
        for r in requests:
            s.sendall(bytes.fromhex(r))
            try:
                out.append(s.recv(300).hex())
            except socket.timeout:
                out.append('timeout')
            except ConnectionError:
                out.append('')
    finally:
        s.close()
    return out


def wait_slot1(q, timeout=180):
    """Espera a que el servidor del invitado de la nanoVM conteste por la red. Mientras Linux
    arranca, el VMM no tiene a quién conectarse y el gate corta cada intento."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if exchange(q, [READ_0_2], slot=1)[0] == '00010000000701030400000001':
            return True
        time.sleep(2)
    return False


def two_slots(q, tmp):
    """La misma frontera gobierna dos slots a la vez: LucAs (:502) y la nanoVM de sotHyper (:5020)."""
    print('dos slots en un mismo arranque: red -> Mercury -> slot 1 (nanoVM sotHyper)')
    check('el invitado Linux de la nanoVM arranca y su servidor contesta por el puerto del slot 1', wait_slot1(q))
    check('y su cliente Wayland abre una ventana en el escritorio',
          wait_pixel(q, DEMO_CLICK_BOX, RED, tmp, timeout=60) == RED, str(pixel(q, *DEMO_CLICK_BOX, tmp)))
    time.sleep(1.0)
    check('con el marco del perfil vigente (deception): tambien este slot esta gobernado por Mercury',
          dimmed(pixel(q, *DEMO_FRAME, tmp), PURPLE), str(pixel(q, *DEMO_FRAME, tmp)))
    r = exchange(q, [WRITE_SLOT1, READ_100], slot=1)
    check('una escritura por :5020 queda en el legado de la nanoVM', r[1] == '0003000000050103020bcd', r[1])
    r = exchange(q, [READ_100])
    check('y no en el del slot 0: son dos servidores, cada uno detras de su puerto',
          r[0] == '0003000000050103020064', r[0])

    print('atenuacion por slot')
    q.type('mercury attenuate slot1 ro\n')
    time.sleep(1.5)
    r1 = exchange(q, [WRITE_200, READ_200], slot=1)
    r0 = exchange(q, [WRITE_200, READ_200])
    check('con el slot 1 en solo lectura (deception), su escritura recibe un eco señuelo del gate y no llega al invitado',
          r1[0] == WRITE_200 and r1[1] == '00080000000501030200c8', r1)
    check('y la misma escritura al slot 0 pasa: su atenuacion no cambio',
          r0[0] == WRITE_200 and r0[1] == '0008000000050103021234', r0)
    q.type('mercury attenuate slot1 rw\n')
    time.sleep(1.5)
    r1 = exchange(q, [WRITE_200, READ_200], slot=1)
    check('control: con rw la escritura al slot 1 si llega', r1[1] == '0008000000050103021234', r1)

    print('sot-launcher: perfil, atenuacion y ciclo de vida de los slots')
    q.key('meta_l', 'spc')                       # Super+Space abre el lanzador
    time.sleep(0.8)
    q.key('7')                                   # "Slot 1 (nanoVM): solo lectura"
    time.sleep(1.5)
    r1 = exchange(q, [WRITE_300, READ_300], slot=1)
    r0 = exchange(q, [WRITE_300, READ_300])
    check('desde el lanzador: solo lectura para el slot 1, y solo para el',
          r1[0] == WRITE_300 and r1[1] == '000a00000005010302012c' and r0[1] == '000a0000000501030256' + '78',
          (r1, r0))
    q.key('6')                                   # "Slot 1 (nanoVM): lectura y escritura"
    time.sleep(1.5)
    r1 = exchange(q, [WRITE_300, READ_300], slot=1)
    check('y de vuelta a lectura y escritura', r1[1] == '000a0000000501030256' + '78', r1)
    q.key('meta_l', 'spc')
    time.sleep(0.6)

    print('el perfil vale para todos; Shadow Twin no audita el slot 1')
    alerts = q.serial().count('alerta TIPO-I')
    r = exchange(q, [BAD_PROTO], slot=1)
    check('fuera de contrato por :5020 en deception: senuelo del gate', r[0] == '000400000003018304', r[0])
    q.type('mercury profile hardening\n')
    time.sleep(1.5)
    r = exchange(q, [BAD_PROTO], slot=1)
    check('y en hardening: sin respuesta y conexion cortada', r[0] == '', r[0])
    q.type('mercury attenuate slot1 ro\n')
    time.sleep(1.5)
    r = exchange(q, [WRITE_200], slot=1)
    check('en hardening no hay señuelos: la escritura atenuada recibe la excepcion ILLEGAL FUNCTION',
          r[0] == '000700000003018601', r[0])
    q.type('mercury attenuate slot1 rw\n')
    time.sleep(1.5)
    time.sleep(2)
    check('los rechazos del slot 1 no generan alertas de Shadow Twin: no tiene gemelo',
          q.serial().count('alerta TIPO-I') == alerts, q.serial().count('alerta TIPO-I'))
    r = exchange(q, [BAD_PROTO])
    time.sleep(2)
    check('control: el mismo pedido por :502 si la genera',
          r[0] == '' and q.serial().count('alerta TIPO-I') == alerts + 1, q.serial().count('alerta TIPO-I'))
    check('al volver a hardening, el marco de la ventana de la nanoVM vuelve a su color',
          dimmed(pixel(q, *DEMO_FRAME, tmp), AMBER), str(pixel(q, *DEMO_FRAME, tmp)))


def dnp3_ask(q, frames, wait=3.0):
    """Una conexión nueva a :20000 (slot 2): manda cada trama y devuelve lo que volvió por cada una, en
    bytes. b'' = cerraron la conexión; None = sigue abierta y nadie contestó."""
    out = []
    s = socket.create_connection(('127.0.0.1', host_port(q, 2)), timeout=5)
    s.settimeout(wait)
    try:
        for frame in frames:
            try:
                s.sendall(frame)
                out.append(s.recv(600))
            except socket.timeout:
                out.append(None)
            except OSError:
                out.append(b'')
    finally:
        s.close()
    return out


def dnp3_user(reply):
    """(función, IIN1, IIN2, objetos) de una respuesta DNP3 bien armada, o None."""
    parts = dnp3_frames.deblock(reply) if reply else None
    if parts is None or len(parts[1]) < 5:
        return None
    user = parts[1]
    return user[2], user[3], user[4], user[5:]


def dnp3_slot(q, tmp):
    """El slot 2 habla DNP3: la misma frontera, otro contrato, otra atenuación y otros señuelos."""
    def restarted(reply):
        """¿La estación avisa que no le borraron el bit de reinicio (IIN1.7)?"""
        user = dnp3_user(reply)
        return bool(user and user[1] & 0x80)

    def serial_grows(text, count, timeout=20):
        deadline = time.time() + timeout
        while q.serial().count(text) < count and time.time() < deadline:
            time.sleep(0.5)
        return q.serial().count(text)

    print('segundo protocolo: red -> Mercury -> slot 2 (LucAs, opendnp3 sin modificar), DNP3 por :20000')
    check('el slot 2 tiene su ventana, con marco de sotBox', near(pixel(q, *SLOT2_FRAME, tmp), AMBER), str(pixel(q, *SLOT2_FRAME, tmp)))
    r = dnp3_ask(q, [DNP3['READ_CLASS0'], DNP3['DIRECT_OPERATE']])
    read = dnp3_user(r[0])
    check('una lectura DNP3 valida llega al legado y vuelve: su telemetria, con los CRC de enlace bien',
          read and read[0] == dnp3_frames.RESPONSE and read[2] == 0 and read[3] == DNP3_CLASS_0, r[0])
    operated = dnp3_user(r[1])
    check('un control valido se ejecuta: el legado contesta el eco de su objeto',
          operated and operated[2] == 0 and operated[3] == dnp3_frames.crob(1), r[1])
    check('los mismos bytes por el puerto de Modbus no pertenecen a ese contrato: se corta',
          exchange(q, [DNP3['READ_CLASS0'].hex()])[0] == '')
    check('y un pedido Modbus por :20000 tampoco pertenece al de DNP3', dnp3_ask(q, [bytes.fromhex(READ_0_2)]) == [b''])

    print('DNP3: atenuacion semantica, solo lectura')
    q.type('slot 2 start\n')                    # el legado arranca de nuevo: vuelve a avisar que reinicio
    time.sleep(2.5)
    q.type('mercury attenuate slot2 ro\n')
    time.sleep(1.5)
    # La segunda lectura es otra (y con otra secuencia): opendnp3 no contesta un pedido idéntico al anterior.
    r = dnp3_ask(q, [DNP3['READ_CLASS0'], DNP3['WRITE'], DNP3['READ_ANALOGS'], DNP3['DIRECT_OPERATE'], DNP3['SELECT'],
                     DNP3['OPERATE']])
    check('READ pasa', dnp3_user(r[0]) and dnp3_user(r[0])[3] == DNP3_CLASS_0 and restarted(r[0]), r[0])
    check('WRITE se corta en la frontera: contesta el gate, con una respuesta vacia y IIN2.0',
          r[1] == DNP3['REFUSED_WRITE'], r[1])
    check('y NO llego al legado: su bit de reinicio sigue encendido', restarted(r[2]), r[2])
    check('DIRECT_OPERATE se corta', r[3] == DNP3['REFUSED_DIRECT_OPERATE'], r[3])
    cut = [dnp3_user(x) for x in r[4:6]]
    check('SELECT y OPERATE se cortan, cada uno por su cuenta',
          all(u and u[0] == dnp3_frames.RESPONSE and u[2] == 0x01 and u[3] == b'' for u in cut), r[4:6])
    r0 = exchange(q, [WRITE_100, READ_100])
    check('la atenuacion es del slot 2: una escritura Modbus al slot 0 sigue pasando', r0[1] == '0003000000050103020abc', r0)
    q.type('mercury attenuate slot2 rw\n')
    time.sleep(1.5)
    r = dnp3_ask(q, [DNP3['WRITE'], DNP3['READ_ANALOGS']])
    check('control: con rw el mismo WRITE si llega, y apaga el bit de reinicio del legado',
          dnp3_user(r[0]) and dnp3_user(r[0])[2] == 0 and dnp3_user(r[1]) and not restarted(r[1]), r)

    print('DNP3: perfil deception')
    q.type('mercury profile deception\n')
    time.sleep(1.5)
    q.type('mercury attenuate slot2 none\n')
    time.sleep(1.5)
    r = dnp3_ask(q, [DNP3['READ_CLASS0'], DNP3['DIRECT_OPERATE'], DNP3['FUNCTION_15'], DNP3['BAD_BLOCK_CRC'],
                     DNP3['READ_ANALOGS']], wait=2.0)
    check('una lectura no permitida recibe la telemetria de la tabla de señuelos del slot, con sus CRC',
          r[0] == DNP3['DECOY_READ_CLASS0'], r[0])
    check('un control no permitido recibe el eco de un dispositivo que lo hizo', r[1] == DNP3['DECOY_DIRECT_OPERATE'], r[1])
    check('una funcion fuera de contrato recibe la negativa de una estacion que no la soporta (IIN2.0)',
          r[2] == DNP3['DECOY_FUNCTION_15'], r[2])
    check('a una trama con un CRC malo no se le contesta, como haria una estacion, y la conexion sigue',
          r[3] is None and r[4] == DNP3['DECOY_READ_ANALOGS'], r[3:5])
    check('el marco de la ventana del slot 2 muestra el perfil', near(pixel(q, *SLOT2_FRAME, tmp), PURPLE), str(pixel(q, *SLOT2_FRAME, tmp)))
    q.type('mercury attenuate slot2 rw\n')
    time.sleep(1.5)
    q.type('mercury profile hardening\n')
    time.sleep(1.5)

    print('DNP3: Shadow Twin audita el slot 2 con su propio gemelo y su propio contrato')
    alerts = q.serial().count('alerta TIPO-I')
    check('un READ sin encabezados de objeto se corta en la frontera', dnp3_ask(q, [DNP3['READ_NO_OBJECTS']]) == [b''])
    check('y Shadow Twin encuentra que el legado lo habria atendido sin marcar error: Tipo I en el slot 2',
          serial_grows('alerta TIPO-I', alerts + 1) == alerts + 1
          and 'alerta TIPO-I (fc=1, %d bytes) slot2' % len(DNP3['READ_NO_OBJECTS']) in q.serial(), q.serial()[-300:])
    check('una trama con FCB en 1 se corta', dnp3_ask(q, [DNP3['FCB_SET']]) == [b''])
    check('y el legado tambien la habria atendido: otro Tipo I', serial_grows('alerta TIPO-I', alerts + 2) == alerts + 2)
    # El otro sentido: algo que el contrato admite y este legado no hace. opendnp3, con la aplicación
    # de este invitado, no soporta el reinicio en frío y lo dice en IIN2.0.
    type_two = q.serial().count('alerta TIPO-II')
    restart = dnp3_user(dnp3_ask(q, [DNP3['COLD_RESTART']])[0])
    check('COLD_RESTART pertenece al contrato y pasa; el legado contesta que no lo soporta (IIN2.0)',
          restart and restart[0] == dnp3_frames.RESPONSE and restart[2] & 0x01, restart)
    check('y Shadow Twin lo marca Tipo II: el contrato acepta y el legado rechaza',
          serial_grows('alerta TIPO-II', type_two + 1) == type_two + 1
          and 'alerta TIPO-II (fc=13, %d bytes) slot2' % len(DNP3['COLD_RESTART']) in q.serial(), q.serial()[-300:])
    found = q.serial().count('mercury_shadow: alerta')
    r = dnp3_ask(q, [DNP3['READ_CLASS0'], DNP3['DIRECT_OPERATE'], DNP3['READ_ANALOGS'], DNP3['SELECT'], DNP3['OPERATE'],
                     DNP3['LINK_STATUS_REQUEST']])
    check('el sondeo del enlace (REQUEST_LINK_STATUS) pasa en hardening y la estacion lo contesta', r.pop() == DNP3['LINK_STATUS_REPLY'])
    check('un OPERATE sin su SELECT se corta en la frontera', dnp3_ask(q, [DNP3['OPERATE']]) == [b''])
    check('y uno sobre otro punto que el seleccionado, tambien', dnp3_ask(q, [DNP3['SELECT'], DNP3['OPERATE_OTHER_OBJECT']])[1] == b'')
    time.sleep(5.0)
    serial = q.serial()
    check('el trafico valido que el legado atiende no genera ningun hallazgo, ni desacuerdo del oraculo comic-vm',
          all(dnp3_user(x) and dnp3_user(x)[2] == 0 for x in r) and serial.count('mercury_shadow: alerta') == found
          and 'alerta ORACULO' not in serial, [l for l in serial.splitlines() if 'alerta' in l][-4:])


def resp_ask(q, messages, wait=3.0):
    """Una conexión nueva a :6379 (slot 3): manda cada mensaje y devuelve lo que volvió por cada uno, en
    bytes. b'' = cerraron la conexión; None = sigue abierta y nadie contestó."""
    out = []
    s = socket.create_connection(('127.0.0.1', host_port(q, 3)), timeout=5)
    s.settimeout(wait)
    try:
        for m in messages:
            try:
                s.sendall(m)
                out.append(s.recv(600))
            except socket.timeout:
                out.append(None)
            except OSError:
                out.append(b'')
    finally:
        s.close()
    return out


def resp_slot(q):
    """El slot 3 habla RESP: la misma frontera, un protocolo que no es industrial."""
    def alerts_reach(count, timeout=20):
        deadline = time.time() + timeout
        while q.serial().count('alerta TIPO-I') < count and time.time() < deadline:
            time.sleep(0.5)
        return q.serial().count('alerta TIPO-I') == count

    print('tercer protocolo: red -> Mercury -> slot 3 (LucAs, hiredis sin modificar), RESP por :6379')
    r = resp_ask(q, [resp.request('PING'), resp.request('SET', 'color', 'azul'), resp.request('GET', 'color'), resp.request('INCR', 'n'),
                     resp.request('INCR', 'n'), resp.request('EXISTS', 'color'), resp.request('STRLEN', 'color')])
    check('siete comandos validos llegan al legado y vuelven, cada uno con una respuesta de su clase',
          r == [resp.PONG, resp.OK, resp.bulk('azul'), resp.integer(1), resp.integer(2), resp.integer(1), resp.integer(4)], r)
    check('CONFIG, por donde se toma un Redis, no pertenece al contrato: se corta', resp_ask(q, [resp.request('CONFIG', 'GET', 'dir')]) == [b''])
    check('un comando en linea tampoco', resp_ask(q, [b'PING\r\n']) == [b''])
    check('dos pedidos encadenados sin esperar la respuesta: sale la del primero o ninguna, y se corta',
          resp_ask(q, [resp.request('PING') * 2, resp.request('PING')])[1] == b'')

    print('RESP: solo lectura y deception')
    q.type('mercury attenuate slot3 ro\n')
    time.sleep(1.5)
    r = resp_ask(q, [resp.request('GET', 'color'), resp.request('SET', 'color', 'rojo'), resp.request('GET', 'color')])
    check('GET pasa; SET lo contesta el gate con un error, y NO llego al legado: el valor es el de antes',
          r == [resp.bulk('azul'), resp.error("NOPERM this user has no permissions to run the 'set' command"), resp.bulk('azul')], r)
    q.type('mercury profile deception\n')
    time.sleep(1.5)
    r = resp_ask(q, [resp.request('SET', 'color', 'rojo'), resp.request('GET', 'color'), resp.request('FLUSHALL')])
    check('en deception el SET recibe un OK señuelo, el valor sigue siendo el de antes, y FLUSHALL un error de servidor',
          r == [resp.OK, resp.bulk('azul'), resp.error('ERR unknown command')], r)
    q.type('mercury profile hardening\n')
    time.sleep(1.5)
    q.type('mercury attenuate slot3 rw\n')
    time.sleep(1.5)
    r = resp_ask(q, [resp.request('SET', 'color', 'rojo'), resp.request('GET', 'color')])
    check('control: con rw el mismo SET si llega', r == [resp.OK, resp.bulk('rojo')], r)

    print('RESP: Shadow Twin audita el slot 3')
    time.sleep(4)                               # que termine con las muestras de más arriba
    alerts = q.serial().count('alerta TIPO-I')
    check('un comando escrito con cadenas simples se corta en la frontera', resp_ask(q, [RESP_LOOSE]) == [b''])
    check('y Shadow Twin encuentra que el legado lo habria atendido: Tipo I en el slot 3',
          alerts_reach(alerts + 1) and 'bytes) slot3' in q.serial(), q.serial()[-300:])
    found = q.serial().count('mercury_shadow: alerta')
    r = resp_ask(q, [resp.request('PING'), resp.request('SET', 'a', 'b'), resp.request('GET', 'a'), resp.request('DEL', 'a')])
    time.sleep(4)
    check('el trafico valido no genera ningun hallazgo, ni desacuerdo del oraculo comic-vm',
          r == [resp.PONG, resp.OK, resp.bulk('b'), resp.integer(1)] and q.serial().count('mercury_shadow: alerta') == found, r)


GAUGE_READ_OK = '00010000000701030403e803e9'     # lo que contesta gauge.exe a READ_0_2: sus registros arrancan en 1000


def dave_slot(q):
    """El slot 4: un programa de Windows (PE32+ ARM64) sobre dAVE, detrás de la misma frontera."""
    print('un programa de Windows: red -> Mercury -> slot 4 (dAVE), Modbus/TCP por :5030')
    r = exchange(q, [READ_0_2, WRITE_200, READ_200], slot=4)
    check('el ejecutable arranca, escucha por ws2_32 y contesta: una lectura, una escritura y su relectura',
          r == [GAUGE_READ_OK, WRITE_200, '0008000000050103021234'], r)
    check('un pedido fuera de contrato se corta en la frontera, aunque este programa lo habria contestado',
          exchange(q, [BAD_PROTO], slot=4)[0] == '')
    before = exchange(q, [READ_201])[0]
    wrote = exchange(q, [WRITE_201, READ_201], slot=4)
    after = exchange(q, [READ_201])[0]
    check('lo que se escribe en el slot 4 queda en el slot 4, y el mismo registro del slot 0 no cambia: son dos programas',
          wrote == [WRITE_201, '00080000000501030204d4'] and before == after and before.startswith('000800000005') and before != wrote[1],
          (before, wrote, after))
    q.type('mercury attenuate slot4 ro\n')
    time.sleep(1.5)
    r = exchange(q, [WRITE_300, READ_0_2], slot=4)
    check('en solo lectura la escritura no llega: contesta el gate, y la lectura si pasa',
          r == ['0009' + '00000003018601', GAUGE_READ_OK], r)
    q.type('mercury attenuate slot4 rw\n')
    time.sleep(1.5)
    q.type('slot 4 stop\n')
    time.sleep(1.0)
    check('detenido por el operador, no hay quien conteste', exchange(q, [READ_0_2], slot=4, wait=1.5)[0] in ('', 'timeout'))
    q.type('slot 4 start\n')
    time.sleep(1.5)
    r = exchange(q, [READ_200, READ_0_2], slot=4)
    check('al reiniciarlo arranca de cero, desde la imagen', r[0] == '000800000005010302' + '%04x' % 1200 and r[1] == GAUGE_READ_OK, r)


def absent_slot4(q):
    """En una placa sin dAVE el slot 4 no existe: su puerto no lleva a ningún lado."""
    print('slot 4 ausente: no hay Windows para esta arquitectura')
    check('mercury_gate lo dijo al arrancar', 'mercury_gate: slot4 ausente en este sistema' in q.serial())
    check('un pedido valido por :5030 se corta sin respuesta', exchange(q, [READ_0_2], slot=4)[0] == '')


def held_connection(q, slot):
    s = socket.create_connection(('127.0.0.1', host_port(q, slot)), timeout=5)
    s.settimeout(3.0)
    return s


def ask(s, request):
    """Un pedido por una conexión ya abierta: la respuesta, '' si la cerraron, 'timeout' si sigue abierta y muda."""
    try:
        s.sendall(bytes.fromhex(request))
        return s.recv(300).hex()
    except socket.timeout:
        return 'timeout'
    except OSError:
        return ''


MODBUS_READ_OK = '00010000000701030400000001'
RESP_LOOSE = b'*1\r\n+PING\r\n'               # un comando que es una cadena simple, sin largo: Redis lo rechaza, hiredis no


probes = [0]            # cuántas lecturas DNP3 de prueba se mandaron


def read_probe(slot):
    """Un pedido de lectura válido para el protocolo de ese slot, en hexadecimal. Los de DNP3
    llevan cada vez otra secuencia, como los de un maestro de verdad: una estación no contesta
    un pedido idéntico al anterior (lo toma por una retransmisión)."""
    if slot == 3:
        return resp.request('PING').hex()
    if slot != 2:
        return READ_0_2
    probes[0] += 1
    return dnp3_frames.request(dnp3_frames.READ, dnp3_frames.CLASS_0, seq=probes[0] % 16).hex()


def read_answered(slot, reply):
    """¿`reply` (hexadecimal) es una respuesta del legado de ese slot a read_probe?"""
    if slot == 3:
        return reply == resp.PONG.hex()
    if slot == 4:
        return reply == GAUGE_READ_OK
    if slot != 2:
        return reply == MODBUS_READ_OK
    try:
        user = dnp3_user(bytes.fromhex(reply))
    except ValueError:
        return False
    return bool(user and user[0] == dnp3_frames.RESPONSE and user[2] == 0 and len(user[3]) > 0)


def quota_isolation(q):
    """Cada puerto tiene su cupo de conexiones: llenar uno no deja sin lugar a otro."""
    quota = 4                                    # L_SLOT_CONNS de system/include/layout.h
    # (el que se satura, el que tiene que seguir atendiendo, su puerto), entre los slots que hay.
    slots = [0] + ([1] if board.has_sothyper() else []) + [2, 3] + ([4] if board.has_dave() else [])
    port_of = {0: 502, 1: 5020, 2: 20000, 3: 6379, 4: 5030}
    rounds = [(slot, slots[(i + 1) % len(slots)], port_of[slot]) for i, slot in enumerate(slots)]
    for full, other, port in rounds:
        print('cupos de conexion: se satura :%d' % port)
        refusals = q.serial().count('net_stack: cupo de :%d lleno' % port)
        held = [held_connection(q, full) for _ in range(quota)]
        try:
            first = ask(held[0], read_probe(full))
            check('las %d conexiones del cupo de :%d se abren y la primera se atiende' % (quota, port),
                  read_answered(full, first), first)
            extra = held_connection(q, full)
            answer = ask(extra, read_probe(full))
            extra.close()
            time.sleep(0.5)
            check('una conexion de mas a :%d se corta sin respuesta, y net_stack la cuenta' % port,
                  answer == '' and q.serial().count('net_stack: cupo de :%d lleno' % port) == refusals + 1,
                  '%r %d' % (answer, q.serial().count('net_stack: cupo de :%d lleno' % port)))
            r = [exchange(q, [read_probe(other)], slot=other)[0] for _ in range(quota + 2)]
            check('con :%d saturado, otro puerto abre y atiende conexiones nuevas, mas que un cupo entero' % port,
                  all(read_answered(other, x) for x in r), str(r))
            check('y las conexiones que saturan siguen abiertas: la primera todavia contesta',
                  read_answered(full, ask(held[0], read_probe(full))))
        finally:
            for s in held:
                s.close()
        time.sleep(1.5)
        r = exchange(q, [read_probe(full)], slot=full)
        check('al cerrarlas, :%d vuelve a tener lugar' % port, read_answered(full, r[0]), r[0])


def pixel(q, x, y, tmp):
    """Color de un píxel de la pantalla (screendump en PPM)."""
    q.cmd('screendump', filename=tmp)
    with open(tmp, 'rb') as f:
        data = f.read()
    parts = data.split(b'\n', 3)
    w, _h = map(int, parts[1].split())
    off = (y * w + x) * 3
    return tuple(parts[3][off:off + 3])


def near(a, b, tol=40):
    """El marco sin foco se dibuja atenuado: se compara el tono, no el valor exacto."""
    return all(abs(x - y) <= tol for x, y in zip(a, b)) or all(abs(x * 2 - y) <= tol for x, y in zip(a, b))


def wait_pixel(q, point, color, tmp, timeout=20.0):
    """Espera a que un píxel tome un color. Devuelve el último color visto."""
    deadline = time.time() + timeout
    seen = pixel(q, point[0], point[1], tmp)
    while seen != color and time.time() < deadline:
        time.sleep(0.5)
        seen = pixel(q, point[0], point[1], tmp)
    return seen


def absent_slot1(q):
    """En una placa sin sotHyper el slot 1 no existe: su puerto no lleva a ningún lado."""
    print('slot 1 ausente: la fila de la tabla del gate esta, sus anillos y su canal no')
    check('mercury_gate lo dijo al arrancar', 'mercury_gate: slot1 ausente en este sistema' in q.serial())
    r = exchange(q, [READ_0_2], slot=1)
    check('un pedido valido por :5020 no tiene a donde ir: se corta sin respuesta', r[0] == '', r[0])
    r = exchange(q, [READ_0_2])
    check('y el slot 0 sigue atendiendo por su puerto', r[0] == MODBUS_READ_OK, r[0])
    q.type('mercury profile hardening\n')      # el estado en que deja al gate la parte que acá no corre
    time.sleep(1.5)


def desktop_without_nanovm(q, tmp, keep):
    """Puntero, foco por clic y tecla de atención, con las ventanas que hay sin la nanoVM."""
    def px(point):
        return pixel(q, point[0], point[1], tmp)

    print('puntero real (virtio-tablet) -> compositor')
    q.pointer(300, 300)
    drawn = (px((300, 300)), px((301, 303)))
    q.pointer(*PARK)
    check('el cursor se dibuja donde esta el puntero', drawn == ((0, 0, 0), (255, 255, 255)), str(drawn))
    check('y al moverlo se restaura lo que tapaba', px((301, 303)) not in ((0, 0, 0), (255, 255, 255)), str(px((301, 303))))

    print('foco por clic')
    before = (px(OPERATOR_FRAME), px(SLOT0_FRAME))
    q.click(*SLOT0_INSIDE)
    q.pointer(*PARK)
    time.sleep(0.6)
    check('un clic en la ventana del slot 0 le da el foco: su marco pasa a color pleno y el del operador se atenua',
          bright(before[0], TEAL) and dimmed(before[1], AMBER) and bright(px(SLOT0_FRAME), AMBER)
          and dimmed(px(OPERATOR_FRAME), TEAL), '%s -> %s %s' % (before, px(OPERATOR_FRAME), px(SLOT0_FRAME)))
    if keep:
        os.makedirs(keep, exist_ok=True)
        q.screenshot(os.path.join(keep, 'v05_desktop_%s.png' % board.ARCH))

    print('la tecla de atencion segura sigue mandando')
    q.key('meta_l', 'esc')
    time.sleep(0.6)
    check('Super+Esc devuelve el foco al operador',
          bright(px(OPERATOR_FRAME), TEAL) and dimmed(px(SLOT0_FRAME), AMBER),
          '%s %s' % (px(OPERATOR_FRAME), px(SLOT0_FRAME)))


def interactive_desktop(q, tmp, keep):
    """Puntero, foco por clic, apilado, arrastre y un cliente Wayland real dentro de la nanoVM."""
    def px(x, y):
        return pixel(q, x, y, tmp)

    def moved(point, by=FLOAT_MOVE):
        return (point[0] + by[0], point[1] + by[1])

    print('cliente Wayland dentro de la nanoVM: wl_demo -> wl_proxy -> tunel -> wayland_bridge en el VMM -> compositor')
    # El invitado no tiene serie: la evidencia de que su cliente llego al compositor son los
    # pixeles. El cuadro de clics arranca rojo (cero clics) y el de teclas, gris.
    check('su ventana se ve: pixeles que salieron del invitado por el tunel y copio el puente',
          px(*DEMO_CLICK_BOX) == RED, str(px(*DEMO_CLICK_BOX)))
    check('con marco de sotBox puesto por el compositor (sin foco: atenuado)',
          dimmed(px(*DEMO_FRAME), AMBER), str(px(*DEMO_FRAME)))
    # La segunda ventana quedo detras de la terminal cuando Super+Esc trajo al operador al
    # frente. Super+Tab recorre las ventanas (slot0, mercury-ui, wl_demo, su segunda ventana).
    hidden = px(290, 500)
    for _ in range(4):
        q.key('meta_l', 'tab')
        time.sleep(0.3)
    check('abrio una segunda ventana sobre el mismo pool; Super+Tab la trae al frente con el foco',
          hidden != RED and px(290, 500) == RED and bright(px(*FLOAT_BORDER), AMBER),
          '%s %s %s' % (hidden, px(290, 500), px(*FLOAT_BORDER)))

    print('puntero real (virtio-tablet) -> compositor')
    q.pointer(300, 300)
    drawn = (px(300, 300), px(301, 303))
    q.pointer(*PARK)
    check('el cursor se dibuja donde esta el puntero', drawn == ((0, 0, 0), (255, 255, 255)), str(drawn))
    check('y al moverlo se restaura lo que tapaba', px(301, 303) not in ((0, 0, 0), (255, 255, 255)), str(px(301, 303)))

    print('foco por clic')
    q.click(*DEMO_NEUTRAL)
    q.pointer(*PARK)
    check('un clic en la ventana le da el foco: su marco pasa a color pleno y el de la otra se atenua',
          bright(px(*DEMO_FRAME), AMBER) and dimmed(px(*FLOAT_BORDER), AMBER),
          '%s %s' % (px(*DEMO_FRAME), px(*FLOAT_BORDER)))
    time.sleep(1.5)
    untouched = px(*DEMO_CLICK_BOX)
    q.click(*DEMO_CLICK_BOX)
    q.pointer(*PARK)
    after = wait_pixel(q, DEMO_CLICK_BOX, GREEN, tmp)
    # El cuadro cambia de color con CADA clic que recibe el cliente (rojo, verde, azul...):
    # verde es exactamente uno. Si el clic que dio el foco le hubiera llegado, seria azul.
    check('el clic que dio el foco NO llego al cliente del invitado; el siguiente si, y es el unico',
          untouched == RED and after == GREEN, '%s %s' % (untouched, after))
    q.key('a')
    check('una tecla llega por wl_keyboard hasta el cliente dentro de la nanoVM, que redibuja',
          wait_pixel(q, DEMO_KEY_BOX, WHITE_BOX, tmp) == WHITE_BOX, str(px(*DEMO_KEY_BOX)))
    if keep:
        os.makedirs(keep, exist_ok=True)
        q.pointer(DEMO_ORIGIN[0] + 60, DEMO_ORIGIN[1] + 96)
        time.sleep(1.5)
        q.screenshot(os.path.join(keep, 'v04_desktop.png'))
        q.pointer(*PARK)

    print('arrastre y orden de apilado')
    q.drag(FLOAT_TITLE[0], FLOAT_TITLE[1], *moved(FLOAT_TITLE))
    q.pointer(*PARK)
    check('arrastrar la barra de titulo mueve la ventana',
          bright(px(*moved(FLOAT_BORDER)), AMBER) and not near(px(*FLOAT_BORDER), AMBER),
          '%s %s' % (px(*moved(FLOAT_BORDER)), px(*FLOAT_BORDER)))
    stripe = moved((290, 500))                   # franja roja de la flotante, ahora sobre la terminal
    q.click(100, 700)                            # clic en la terminal, que queda arriba
    q.pointer(*PARK)
    behind = px(*stripe)
    q.click(750, 500)                            # clic en lo que se ve de la flotante
    q.pointer(*PARK)
    check('un clic trae una ventana al frente', behind != RED and px(*stripe) == RED, '%s %s' % (behind, px(*stripe)))
    q.drag(moved(FLOAT_TITLE)[0], moved(FLOAT_TITLE)[1], moved(FLOAT_TITLE)[0], 2)
    q.pointer(*PARK)
    check('una ventana no se puede arrastrar sobre la barra superior',
          px(600, 3) == BAR and bright(px(moved(FLOAT_BORDER)[0], 30), AMBER),
          '%s %s' % (px(600, 3), px(moved(FLOAT_BORDER)[0], 30)))

    print('la tecla de atencion segura sigue mandando')
    q.key('meta_l', 'esc')
    time.sleep(0.6)
    check('Super+Esc devuelve el foco al operador y trae su ventana al frente',
          bright(px(2, 400), TEAL) and px(stripe[0], 300) != RED and dimmed(px(*DEMO_FRAME), AMBER),
          '%s %s %s' % (px(2, 400), px(stripe[0], 300), px(*DEMO_FRAME)))


def slot1_lifecycle(q, tmp):
    """El operador detiene y reinicia la nanoVM: se van sus ventanas y su red, y vuelven de cero."""
    def px(x, y):
        return pixel(q, x, y, tmp)

    print('ciclo de vida del slot 1 (la nanoVM), con sus ventanas y su red')
    r = exchange(q, [WRITE_SLOT1, READ_100], slot=1)
    check('antes: el invitado guarda lo que se le escribe', r[1] == '0003000000050103020bcd', r)
    q.type('slot 1 stop\n')
    time.sleep(2.0)
    check('detener el slot cierra sus ventanas en el compositor',
          not near(px(*DEMO_FRAME), AMBER) and px(*DEMO_CLICK_BOX) != GREEN, '%s %s' % (px(*DEMO_FRAME), px(*DEMO_CLICK_BOX)))
    r = exchange(q, [READ_100], slot=1)
    check('y corta su red: un pedido valido por :5020 no tiene quien lo conteste', r[0] == '', r[0])
    r = exchange(q, [READ_0_2])
    check('el slot 0 sigue atendiendo mientras tanto', r[0] == '00010000000701030400000001', r[0])
    q.type('slot 1 start\n')
    check('al reiniciarlo, el invitado arranca de nuevo y su cliente vuelve a dibujar desde cero',
          wait_pixel(q, DEMO_CLICK_BOX, RED, tmp, timeout=120) == RED and near(px(*DEMO_FRAME), AMBER),
          '%s %s' % (px(*DEMO_CLICK_BOX), px(*DEMO_FRAME)))
    check('y su servidor tambien: el registro escrito antes volvio al valor inicial',
          wait_slot1(q, 60) and exchange(q, [READ_100], slot=1)[0] == '0003000000050103020064')


def bright(a, b, tol=12):
    """Color pleno: el marco de la ventana con foco (near() también acepta el atenuado)."""
    return all(abs(x - y) <= tol for x, y in zip(a, b))


def dimmed(a, b, tol=12):
    """El mismo tono a media intensidad: el marco de una ventana sin foco."""
    return all(abs(x * 2 - y) <= tol for x, y in zip(a, b))


def main():
    keep = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == '--keep-screenshots' else None
    q = Qemu()
    tmp = os.path.join(q.dir, 'screen.ppm')
    try:
        print('arranque')
        q.wait_serial('z_core: scanout', 30, split_ok=True)
        q.wait_serial('mercury_gate: listo', 30, split_ok=True)
        q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
        check('seL4 + Microkit arrancan hasta el compositor', True)
        time.sleep(3)

        print('escritorio')
        check('ventana del operador con marco de operador', near(pixel(q, 2, 400, tmp), TEAL), str(pixel(q, 2, 400, tmp)))
        check('ventana del sotBox con marco de sotBox (hardening)', near(pixel(q, 1277, 200, tmp), AMBER), str(pixel(q, 1277, 200, tmp)))

        print('perfil hardening')
        r = exchange(q, [READ_0_2, WRITE_100, READ_100])
        check('lectura valida llega al legado y vuelve', r[0] == '00010000000701030400000001', r[0])
        check('escritura valida se ejecuta', r[1] == WRITE_100, r[1])
        check('la escritura quedo en el legado', r[2] == '0003000000050103020abc', r[2])
        r = exchange(q, [BAD_PROTO])
        check('pedido fuera de contrato: sin respuesta y conexion cortada', r[0] == '', r[0])
        q.wait_serial('alerta TIPO-I', 20, split_ok=True)
        check('Shadow Twin detecta que el legado lo habria aceptado (Tipo I)', True)

        print('teclado real -> sotsh -> Mercury: perfil deception')
        q.type('mercury profile deception\n')
        time.sleep(1.5)
        r = exchange(q, [BAD_PROTO])
        check('el mismo pedido ahora recibe un senuelo', r[0] == '000400000003018304', r[0])
        check('el marco del sotBox cambio de color con el perfil', near(pixel(q, 1277, 200, tmp), PURPLE), str(pixel(q, 1277, 200, tmp)))

        print('atenuacion semantica: solo lectura')
        q.type('mercury attenuate ro\n')
        time.sleep(1.5)
        r = exchange(q, [WRITE_200, READ_200])
        check('en deception, la escritura que la atenuacion no deja pasar recibe un señuelo: su eco', r[0] == WRITE_200, r[0])
        check('la escritura atenuada NO llego al legado', r[1] == '00080000000501030200c8', r[1])
        q.type('mercury attenuate none\n')
        time.sleep(1.5)
        r = exchange(q, [READ_0_3, READ_0_3])
        check('y una lectura no permitida recibe los valores de la tabla de señuelos del slot, iguales cada vez',
              r == [DECOY_0_3, DECOY_0_3], str(r))
        q.type('mercury attenuate rw\n')
        time.sleep(1.5)
        r = exchange(q, [WRITE_200, READ_200])
        check('control: con rw la misma escritura si llega', r[1] == '0008000000050103021234', r[1])

        print('ciclo de vida del slot')
        q.type('slot 0 start\n')
        time.sleep(2.5)
        r = exchange(q, [READ_100])
        check('tras reiniciar el sotBox el estado del legado es el inicial', r[0] == '0003000000050103020064', r[0])

        if board.has_sothyper():
            two_slots(q, tmp)
        else:
            absent_slot1(q)
            board.omitted('dos slots en un mismo arranque: red -> Mercury -> slot 1 (nanoVM), su atenuacion y el lanzador',
                          'la placa no tiene sotHyper')
        dnp3_slot(q, tmp)
        resp_slot(q)
        if board.has_dave():
            dave_slot(q)
        else:
            absent_slot4(q)
            board.omitted('un programa de Windows en el slot 4 (dAVE)', 'no hay Windows para esta arquitectura')
        quota_isolation(q)

        print('tecla de atencion segura')
        q.key('meta_l', 'tab')
        time.sleep(0.6)
        q.key('meta_l', 'esc')
        time.sleep(0.8)
        q.type('pd\n')
        time.sleep(1.5)
        check('Super+Esc devuelve el foco al operador', near(pixel(q, 2, 400, tmp), TEAL, tol=12), str(pixel(q, 2, 400, tmp)))

        print('sotFS: lo que este arranque dejo en el disco')
        q.type('clear\n')
        start = len(q.serial())
        q.type('fs mrepro\n')
        try:
            q.wait_serial('sotfs: mrepro', 15, start=start)
        except TimeoutError:
            pass
        time.sleep(1.0)
        shown = q.serial()[start:]
        check('sotsh lee de sotDB los .mrepro de los Tipo I de este arranque, con su entrada, verificados desde la raiz',
              'TIPO-I contrato=E_CONST@2 gemelo=acepta merkle=ok entrada=' + BAD_PROTO in shown, shown[-300:])
        check('tambien los del slot 2, con el veredicto del contrato DNP3: READ sin objetos y FCB en 1',
              'slot=2' in shown
              and 'TIPO-I contrato=E_WHERE@11 gemelo=acepta merkle=ok entrada=' + DNP3['READ_NO_OBJECTS'].hex() in shown
              and 'TIPO-I contrato=E_WHERE@4 gemelo=acepta merkle=ok entrada=' + DNP3['FCB_SET'].hex() in shown, shown[-600:])
        check('y el del slot 3, RESP: la etapa escrita a mano lo rechazo y hiredis lo atiende',
              'slot=3' in shown and 'gemelo=acepta merkle=ok entrada=' + RESP_LOOSE.hex() in shown, shown[-600:])
        check('y el Tipo II: el reinicio en frio que el contrato acepta y el legado rechaza',
              'TIPO-II contrato=E_OK@0 gemelo=rechaza merkle=ok entrada=' + DNP3['COLD_RESTART'].hex() in shown, shown[-600:])
        start = len(q.serial())
        q.type('fs verify\n')
        try:
            q.wait_serial('sotfs: verify confirmada', 20, start=start)
        except TimeoutError:
            pass
        time.sleep(0.5)
        verified = re.search(r'sotfs: verify confirmada generacion=(\d+) claves=(\d+) raiz=([0-9a-f]{64}) OK', q.serial()[start:])
        check('`fs verify` recorre el arbol entero de sotDB y muestra la generacion confirmada y su raiz Merkle',
              verified and int(verified.group(1)) >= 4 and int(verified.group(2)) >= 5, q.serial()[start:][-300:])

        if board.has_sothyper():
            interactive_desktop(q, tmp, keep)
            slot1_lifecycle(q, tmp)
        else:
            desktop_without_nanovm(q, tmp, keep)
            board.omitted('cliente Wayland dentro de la nanoVM: tunel, segunda ventana, arrastre y apilado',
                          'la placa no tiene sotHyper')
            board.omitted('ciclo de vida del slot 1 (la nanoVM), con sus ventanas y su red', 'la placa no tiene sotHyper')
        serial = q.serial()
        check('ningun PD falto durante la prueba', 'MON|ERROR' not in serial and 'Failed assertion' not in serial)
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
        print(q.serial()[-2000:])
    finally:
        q.close()
    failed = [n for n, ok in results if not ok]
    print('smoke_qemu: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
