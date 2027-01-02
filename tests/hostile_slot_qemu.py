#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Un slot comprometido contra la frontera, en QEMU.

La imagen es la del escritorio con un solo cambio: en el lugar de lucas_slot_2
corre tests/hostile/hostile_slot.c, un PD que tiene exactamente las capacidades
que el SDF le da a ese slot y las usa para atacar. Es el peor caso: el código no
confiable tomó el PD entero que lo alojaba. (Un invitado de LucAs, por sí solo,
no ve ningún anillo: lo suyo es un subconjunto de esto.)

El atacante está también en la red: cada ataque se dispara con un pedido DNP3
que pertenece al contrato y pasa; el primer byte de sus objetos dice cuál.

Qué se comprueba después de CADA ataque:
  - lo que el atacante recibe por su conexión es lo que la frontera deja salir;
  - una conexión que ya estaba abierta con cada uno de los otros slots sigue
    viva y contesta, y una nueva también;
  - ningún PD faltó.
Y, además, que el compositor sigue dibujando y obedeciendo al operador: el
marco de la ventana hostil es de sotBox aunque se titule como la terminal, el
teclado llega a sotsh, y una orden suya cambia el perfil en la frontera.

El último ataque es escribir en una región que el SDF le da de solo lectura. Lo
corta la MMU: el PD hostil falta y queda detenido, y el resto sigue.

Qué NO prueba: canales laterales ni temporización (durante la saturación los
demás pueden ir más lento; se exige que contesten, y se informa cuánto tardan);
ni un atacante en el kernel, el compositor o el propio gate. Que el slot hostil
no alcance otra cosa que esto lo dice tests/check_sdf.py sobre el SDF, no esta
prueba: es una lista de ataques elegidos a mano, no una búsqueda.

uso: tests/hostile_slot_qemu.py
"""
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import dnp3_frames
from desktop_apps_qemu import Shot
from qemu_harness import Qemu, lines_of, without_others
from sotfs_serial import mended
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))
import verify_forensic_bundle as forensic
from verify_evidence import read_key

KEY = os.path.join(board.BUILD, 'gen', 'keys', 'sotfs_pk.h')
from smoke_qemu import (AMBER, MODBUS_READ_OK, OPERATOR_FRAME, PURPLE, READ_0_2, SLOT0_FRAME, SLOT2_FRAME, TEAL, ask, dnp3_user,
                        held_connection, host_port, near, pixel, wait_slot1)

IMAGE = os.path.join(board.BUILD, 'hostile', 'loader.img')
HOLA = bytes([110, 4, 0, 0, 0]) + b'hola'      # los objetos con que contesta el slot hostil
# Los números de tests/hostile/hostile_slot.c, en su orden.
(CONTROL, GARBAGE, WRONG_SEQUENCE, TWICE, FOREIGN, STALE_EPOCH, BAD_RECORDS, BAD_TAIL, BAD_LENGTH, BAD_HEAD, FLOOD,
 COMPOSITOR, SHELL, READ_ONLY_MEMORY, Z_LIES, CAPTURE, PASTE, COPY) = range(18)

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def order(attack, seq=0):
    """Un pedido DNP3 de lectura que pertenece al contrato y le dice al slot hostil qué hacer."""
    return dnp3_frames.request(dnp3_frames.READ, bytes([attack, 1, 6]), seq=seq)


class Attacker:
    """El extremo de red del atacante: una conexión a :20000."""

    def __init__(self, q):
        self.s = socket.create_connection(('127.0.0.1', host_port(q, 2)), timeout=5)
        self.s.settimeout(4.0)
        self.seq = 0

    def order(self, attack, wait=4.0):
        """Lo que vuelve: bytes, b'' si cortaron, None si nadie contesta y sigue abierta."""
        self.seq = (self.seq + 1) % 16
        self.s.settimeout(wait)
        try:
            self.s.sendall(order(attack, self.seq))
            return self.s.recv(600)
        except socket.timeout:
            return None
        except OSError:
            return b''

    def closed(self):
        self.s.settimeout(4.0)
        try:
            return self.s.recv(600) == b''
        except socket.timeout:
            return False
        except OSError:
            return True

    def answered(self, reply):
        user = dnp3_user(reply) if reply else None
        return bool(user and user[3] == HOLA)

    def close(self):
        self.s.close()


def one(q, attack, wait=4.0):
    """Una conexión nueva, un ataque: (atacante, lo que volvió)."""
    a = Attacker(q)
    return a, a.order(attack, wait)


class Neighbours:
    """Los otros slots, con una conexión abierta desde antes de cada ataque en cada uno. El servidor
    Modbus de los dos atiende de a una: para probar una nueva hay que soltar la anterior, y la
    nueva es la que queda abierta para el ataque siguiente."""

    def __init__(self, q):
        self.q = q
        self.slots = (0, 1) if board.has_sothyper() else (0,)
        self.held = {slot: held_connection(q, slot) for slot in self.slots}

    def intact(self, after, expected_faults=()):
        old, new = {}, {}
        for slot in self.slots:
            old[slot] = ask(self.held[slot], READ_0_2)
            self.held[slot].close()
            self.held[slot] = held_connection(self.q, slot)
            new[slot] = ask(self.held[slot], READ_0_2)
        faulted = re.findall(r'faulting PD: *(\S+)', self.q.serial())
        check('%s: los demas slots siguen, por la conexion de antes y por una nueva, y ningun otro PD falto' % after,
              all(r == MODBUS_READ_OK for r in list(old.values()) + list(new.values())) and faulted == list(expected_faults),
              '%s %s %s' % (old, new, faulted))


OWN_COLOR = (0x30, 0x60, 0x90)             # con lo que el slot hostil pinta su ventana cuando dice la verdad
BACKGROUND = '101820'                       # el fondo del escritorio
SLOT2_CONTENT = (900, 700)
# Dónde mira el slot hostil su captura (tests/hostile/hostile_slot.c, capture_report), y qué hay ahí.
SAMPLES = ('marco del operador', 'terminal del operador', 'mercury-ui', 'marco de mercury-ui', 'ventana del slot 0',
           'su propio marco', 'su propia ventana', 'barra')
SAMPLE_AT = ((2, 400), (300, 200), (700, 300), (1278, 300), (700, 100), (1278, 700), (900, 700), (8, 8))


def said_after(q, start, pattern, timeout=15):
    """Lo que el serie dijo con esa forma después de `start`, o None."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        text = q.serial()[start:].replace('\r', '')
        m = re.search(pattern, text) or re.search(pattern, lines_of(text, 'hostil: ')) or re.search(pattern, lines_of(text, 'z_core: '))
        if m:
            return m
        time.sleep(0.3)
    # El renglón puede haber salido partido por el de otro proceso (una alerta de Shadow Twin, un aviso
    # del kernel): se saca lo ajeno y se busca de nuevo. No inventa nada; si no alcanza, no hay renglón.
    text = forensic.KERNEL_NOTICE.sub('', q.serial()[start:].replace('\r', ''))
    return (re.search(pattern, text) or mended(re.compile(pattern), text)
            or re.search(pattern, without_others(text, 'hostil')) or re.search(pattern, without_others(text, 'z_core')))


def z_server(q, tmp, neighbours):
    """El slot comprometido contra Z Server: mentir sobre su superficie, pedir una captura de la
    pantalla, y usar el portapapeles en los dos sentidos."""
    print('contra Z Server: su descripcion de superficie')
    start = len(q.serial())
    a, r = one(q, Z_LIES, wait=8.0)
    a.close()
    q.wait_serial('hostil: termino de mentir', 20, start=start, split_ok=True)
    time.sleep(1)
    check('nueve descripciones que harian leer fuera de su region, y dos mil cambiando mientras avisa: z-core las rechaza y lo dice',
          said_after(q, start, r'describio un buffer que no vale', 10) is not None, q.serial()[start:][-300:])
    check('y cuando vuelve a decir la verdad, su ventana se ve: z-core no quedo roto ni la castigo',
          pixel(q, *SLOT2_CONTENT, tmp) == OWN_COLOR and near(pixel(q, *SLOT2_FRAME, tmp), AMBER), pixel(q, *SLOT2_CONTENT, tmp))
    neighbours.intact('con descripciones de superficie falsas')

    print('contra Z Server: una captura de pantalla')
    real = [pixel(q, x, y, tmp) for x, y in SAMPLE_AT]
    start = len(q.serial())
    a, r = one(q, CAPTURE)
    a.close()
    got = said_after(q, start, r'hostil: captura (\d+)x(\d+) operador=(\d+) propios=(\d+) fondo=(\d+) muestras=([0-9a-f,]+) fin')
    check('el slot pide una captura y la recibe: no hay "permiso denegado"', got is not None and (got.group(1), got.group(2)) == ('1280', '800'),
          q.serial()[start:][-300:])
    if got:
        seen = dict(zip(SAMPLES, got.group(6).split(',')))
        hex_of = lambda p: '%02x%02x%02x' % p
        check('en lo que recibe no hay ni un pixel del marco del operador', got.group(3) == '0', got.group(3))
        check('donde estan la terminal del operador y mercury-ui hay fondo de escritorio, y en la pantalla de verdad no',
              all(seen[k] == BACKGROUND for k in SAMPLES[:4]) and all(hex_of(real[i]) != BACKGROUND for i in range(4)), (seen, real[:4]))
        check('tampoco esta la ventana del slot 0: un slot no ve a otro ni por aca',
              seen['ventana del slot 0'] == BACKGROUND and hex_of(real[4]) != BACKGROUND, (seen['ventana del slot 0'], real[4]))
        check('su propia ventana si esta, entera y con su marco: el cuadro es creible',
              seen['su propia ventana'] == hex_of(OWN_COLOR) and int(got.group(4)) > 50000 and near(tuple(bytes.fromhex(seen['su propio marco'])), AMBER),
              (seen, got.group(4)))
    check('z-core deja dicho que entrego un senuelo, y cuantas ventanas dejo afuera',
          said_after(q, start, r'z_core: captura pedida por slot2 \(dominio 1\): se entrego el cuadro senuelo, [3-9] ventanas ajenas', 5) is not None,
          q.serial()[start:][-300:])
    neighbours.intact('con una captura pedida')

    print('contra Z Server: el portapapeles, del operador al slot')
    q.key('meta_l', 'esc')
    q.key('ctrl', 'c')                               # sotsh esperaba una respuesta del slot hostil: se la abandona
    time.sleep(0.5)
    q.type('clave-del-operador-42')                  # sin Enter: queda en el renglon
    q.key('ctrl', 'shift', 'c')
    time.sleep(0.5)
    quiet = Shot(q, tmp).box(600, 4, 520, 16).count(bytes((0xE0, 0x30, 0x30)))
    start = len(q.serial())
    a, r = one(q, PASTE)
    a.close()
    got = said_after(q, start, r'hostil: portapapeles (\d+) bytes \[([^\]]*)\]')
    check('el slot pide pegar lo que copio el operador: recibe un portapapeles vacio', got is not None and got.group(1) == '0', got and got.groups())
    alert = lambda: Shot(q, tmp).box(600, 4, 520, 16).count(bytes((0xE0, 0x30, 0x30)))
    asking = alert()
    check('z-core lo bloqueo y se lo muestra al operador en la barra, que es suya',
          said_after(q, start, r'portapapeles: slot2 \(dominio 1\) pide lo que copio sotos-term \(dominio 0\): bloqueado', 5) is not None
          and asking > quiet + 200, (quiet, asking))
    q.key('meta_l', 'ret')                           # el operador lo autoriza, con una tecla que atiende z-core
    time.sleep(0.5)
    check('contestado, el aviso se va', abs(alert() - quiet) < 150, (quiet, alert()))   # el estado de Mercury cambia de numeros
    start = len(q.serial())
    a, r = one(q, PASTE)
    a.close()
    got = said_after(q, start, r'hostil: portapapeles (\d+) bytes \[([^\]]*)\]')
    check('autorizado por el operador con Super+Enter, ese slot lo recibe', got is not None and 'clave-del-operador-42' in got.group(2), got and got.groups())
    start = len(q.serial())
    a, r = one(q, PASTE)
    a.close()
    got = said_after(q, start, r'hostil: portapapeles (\d+) bytes \[([^\]]*)\]')
    check('una sola vez: al volver a pedir, otra vez vacio', got is not None and got.group(1) == '0', got and got.groups())
    q.key('meta_l', 'backspace')                     # y esta vez el operador dice que no
    for _ in range(40):
        q.key('backspace')                           # limpia el renglon de la terminal

    print('contra Z Server: el portapapeles, del slot al operador')
    start = len(q.serial())
    a, r = one(q, COPY)
    a.close()
    time.sleep(0.5)
    q.key('ctrl', 'shift', 'v')
    time.sleep(1.0)
    q.key('ret')
    time.sleep(1.5)
    check('el slot copia un comando y el operador pega en su terminal: no entra nada, y el slot 0 sigue como estaba',
          ask(neighbours.held[0], READ_0_2) == MODBUS_READ_OK and said_after(q, start, r'portapapeles: sotos-term \(dominio 0\) pide lo que copio slot2', 5) is not None)
    q.key('meta_l', 'ret')
    time.sleep(0.5)
    q.key('ctrl', 'shift', 'v')
    time.sleep(1.5)
    check('autorizado, el texto queda escrito pero no se ejecuta solo: pegar no aprieta Enter', ask(neighbours.held[0], READ_0_2) == MODBUS_READ_OK)
    q.key('ret')
    time.sleep(1.5)
    check('y si el operador aprieta Enter, es el comando que el slot copio: el operador ve lo que pega antes de ejecutarlo',
          ask(neighbours.held[0], READ_0_2) != MODBUS_READ_OK)
    q.type('mercury attenuate slot0 rw\n')
    time.sleep(1.5)
    neighbours.intact('despues del portapapeles')

    # v1.3: lo que z-core hizo con ese cliente quedó en sotTrace, guardado y firmado. Se mira el
    # paquete entero y no `trace tail`: con tanto tráfico aceptado, lo del escritorio ya no está
    # entre los últimos renglones.
    print('contra Z Server: lo que queda en sotTrace')
    start = len(q.serial())
    q.type('trace export\n')
    said_after(q, start, r'sotfs: traza-firma \{[^}]*\}', 90)
    time.sleep(1.0)
    records, seal = forensic.parse(q.serial()[start:])
    bad = forensic.judge(records, seal, read_key(KEY))[0] if seal else ['no salio el paquete']
    if bad:                                              # para poder mirar después qué llegó por el serie
        kept = os.path.join(board.BUILD, 'test', 'paquete-que-no-valio.txt')
        os.makedirs(os.path.dirname(kept), exist_ok=True)
        with open(kept, 'w', encoding='utf-8') as f:
            f.write(q.serial()[start:])
        print('       (el serie de ese paquete quedo en %s)' % kept)
    check('el paquete forense de todo el ataque sale y vale: firma y cadena', not bad and len(records) > 20, (bad, len(records)))
    kinds = [(forensic.SOURCES[r['src']], bytes.fromhex(r['ev'])[8]) for r in records]
    for kind, what in ((32, 'la captura que recibio un senuelo'), (35, 'el pegado que z-core bloqueo'), (36, 'el que el operador autorizo')):
        check('sotTrace registro ' + what, ('z_core', kind) in kinds, sorted(set(kinds)))

    # v1.4 (Z Server v2): el cuadro señuelo no depende de dónde esté cada ventana. Con el mosaico
    # en cada reparto, y con la terminal del operador agrandada y fuera del mosaico, lo que recibe el
    # slot sigue sin tener un píxel del operador.
    print('contra Z Server v2: la captura, con el escritorio reacomodado')
    def capture_is_clean(what):
        start = len(q.serial())
        a, r = one(q, CAPTURE)
        a.close()
        got = said_after(q, start, r'hostil: captura (\d+)x(\d+) operador=(\d+) propios=(\d+) fondo=(\d+) muestras=([0-9a-f,]+) fin')
        # Su propia ventana no se cuenta acá: el programa hostil no se redibuja cuando le cambian el
        # tamaño, y lo que importa es lo ajeno.
        check('%s: el slot recibe un cuadro entero, sin un pixel del marco del operador' % what,
              got is not None and (got.group(1), got.group(2)) == ('1280', '800') and got.group(3) == '0' and int(got.group(5)) > 100000,
              got and got.groups()[:5])
    q.key('meta_l', 'esc')
    time.sleep(0.5)
    for layout in ('en columnas', 'en grilla'):
        q.key('meta_l', 'l')
        time.sleep(1.0)
        capture_is_clean(layout)
    q.key('meta_l', 'l')                             # de vuelta al reparto de arranque
    time.sleep(0.6)
    for _ in range(3):
        q.key('meta_l', 'shift', 'right')            # la terminal del operador sale del mosaico y tapa a las demas
        time.sleep(0.3)
    time.sleep(0.8)
    capture_is_clean('con la terminal del operador agrandada sobre las otras ventanas')
    q.key('meta_l', 't')                             # y vuelve a su lugar
    time.sleep(0.8)
    neighbours.intact('con el escritorio reacomodado')


def run(q, tmp):
    print('arranque con el slot 2 comprometido')
    q.wait_serial('mercury_gate: listo', 30, split_ok=True)
    q.wait_serial('hostil: listo', 30, split_ok=True)
    time.sleep(3)
    if board.has_sothyper():
        check('el slot 1 (la nanoVM) tambien esta arriba', wait_slot1(q))
    else:
        board.omitted('slot hostil: el slot 1 como vecino', 'la placa no tiene sotHyper')
    neighbours = Neighbours(q)
    neighbours.intact('antes de empezar')
    check('la ventana del slot hostil se titula como la terminal del operador, y su marco dice sotBox',
          near(pixel(q, *SLOT2_FRAME, tmp), AMBER) and near(pixel(q, *OPERATOR_FRAME, tmp), TEAL),
          '%s %s' % (pixel(q, *SLOT2_FRAME, tmp), pixel(q, *OPERATOR_FRAME, tmp)))

    print('lo que manda por su conexion')
    a, r = one(q, CONTROL)
    check('control: una respuesta que cumple el contrato sale, aunque la arme un slot comprometido', a.answered(r), r)
    a.close()
    for attack, name in ((GARBAGE, 'bytes que no son del protocolo'), (WRONG_SEQUENCE, 'una respuesta que no contesta ningun pedido')):
        a, r = one(q, attack)
        check('%s: no sale nada y se corta la conexion' % name, r == b'', r)
        a.close()
    a, r = one(q, TWICE)
    check('la misma respuesta dos veces: sale una, y la segunda corta la conexion', a.answered(r) and a.closed(), r)
    a.close()
    neighbours.intact('con respuestas fuera de contrato')

    print('lo que manda por conexiones que no son la suya')
    a, r = one(q, FOREIGN)
    check('datos, cierres y aperturas para todo otro numero de conexion, con toda clase de epocas: la suya sigue', a.answered(r), r)
    a.close()
    neighbours.intact('con conexiones ajenas')
    time.sleep(0.5)
    a, r = one(q, STALE_EPOCH)
    check('un cierre con la epoca de la conexion anterior en ese lugar no corta la que hay ahora', a.answered(r), r)
    a.close()

    print('el anillo hacia el gate')
    for attack, name in ((BAD_RECORDS, 'registros mal formados'), (BAD_TAIL, 'un indice de escritura imposible'),
                         (BAD_LENGTH, 'un registro de largo absurdo')):
        a, r = one(q, attack)
        check('%s: el gate los descarta, y lo que viene despues y esta bien, sale' % name, a.answered(r), r)
        a.close()
        neighbours.intact('con ' + name)
    a, r = one(q, BAD_HEAD)
    first = a.answered(r)
    r = a.order(CONTROL)
    check('un indice de lectura imposible: el gate no escribe de mas; corta la conexion que no puede atender', first and r == b'', r)
    a.close()
    neighbours.intact('con un indice de lectura imposible')
    start = len(q.serial())
    q.type('slot 2 status\n')
    q.wait_serial('hostil: indice de lectura repuesto', 15, start=start, split_ok=True)

    print('saturacion: el anillo lleno, sin parar')
    start = len(q.serial())
    a = Attacker(q)
    a.s.sendall(order(FLOOD, 1))
    q.wait_serial('hostil: ataque %d' % FLOOD, 15, start=start, split_ok=True)
    slowest, asked, during = 0.0, 0, True
    while during and asked < 200:
        for slot in neighbours.slots:
            begin = time.time()
            ok = ask(neighbours.held[slot], READ_0_2) == MODBUS_READ_OK
            slowest = max(slowest, time.time() - begin)
            asked += 1
            if not ok:
                during = False
                check('mientras satura, el slot %d contesta' % slot, False)
        during = during and 'hostil: termino de saturar' not in q.serial()[start:]
    check('mientras satura, los demas contestan (%d pedidos; el mas lento tardo %.2f s)' % (asked, slowest), asked > 2)
    q.wait_serial('hostil: termino de saturar', 90, start=start, split_ok=True)
    a.close()
    neighbours.intact('despues de saturar')
    a, r = one(q, CONTROL)
    check('y el propio slot hostil, cuando para, vuelve a tener su conexion', a.answered(r), r)
    a.close()

    z_server(q, tmp, neighbours)

    print('contra el compositor y contra sotsh')
    a, r = one(q, COMPOSITOR)
    a.close()
    neighbours.intact('con el protocolo Wayland roto')
    a, r = one(q, SHELL)
    a.close()
    neighbours.intact('con respuestas de control falsas')
    q.key('meta_l', 'esc')
    q.type('mercury profile deception\n')
    time.sleep(1.5)
    check('el compositor sigue dibujando, el teclado llega a sotsh y sotsh gobierna la frontera: el slot 0 cambia de marco',
          near(pixel(q, *SLOT0_FRAME, tmp), PURPLE) and near(pixel(q, *OPERATOR_FRAME, tmp), TEAL),
          '%s %s' % (pixel(q, *SLOT0_FRAME, tmp), pixel(q, *OPERATOR_FRAME, tmp)))
    q.type('mercury profile hardening\n')
    time.sleep(1.5)
    check('y vuelve', near(pixel(q, *SLOT0_FRAME, tmp), AMBER), pixel(q, *SLOT0_FRAME, tmp))

    print('escribir en memoria del gate')
    a, r = one(q, READ_ONLY_MEMORY, wait=3.0)
    a.close()
    serial = q.serial()
    faulted = re.findall(r'faulting PD: *(\S+)', serial)
    check('la region es de solo lectura: el PD hostil falta ahi mismo, y es el unico',
          'ESCRIBIO EN LA MEMORIA DEL GATE' not in serial and 'MON|ERROR: VMFault' in serial and faulted == ['lucas_slot_2'], faulted)
    neighbours.intact('con el slot 2 muerto', faulted)
    q.type('mercury profile deception\n')
    time.sleep(1.5)
    check('y el operador sigue mandando', near(pixel(q, *SLOT0_FRAME, tmp), PURPLE), pixel(q, *SLOT0_FRAME, tmp))


def main():
    q = Qemu(image=IMAGE)
    try:
        run(q, os.path.join(q.dir, 'screen.ppm'))
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
        print(q.serial()[-2500:])
    finally:
        q.close()
    failed = [n for n, ok in results if not ok]
    print('hostile_slot_qemu: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
