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
from qemu_harness import Qemu
from smoke_qemu import (AMBER, MODBUS_READ_OK, OPERATOR_FRAME, PURPLE, READ_0_2, SLOT0_FRAME, SLOT2_FRAME, TEAL, ask, dnp3_user,
                        held_connection, host_port, near, pixel, wait_slot1)

IMAGE = os.path.join(board.BUILD, 'hostile', 'loader.img')
HOLA = bytes([110, 4, 0, 0, 0]) + b'hola'      # los objetos con que contesta el slot hostil
# Los números de tests/hostile/hostile_slot.c, en su orden.
(CONTROL, GARBAGE, WRONG_SEQUENCE, TWICE, FOREIGN, STALE_EPOCH, BAD_RECORDS, BAD_TAIL, BAD_LENGTH, BAD_HEAD, FLOOD,
 COMPOSITOR, SHELL, READ_ONLY_MEMORY) = range(14)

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
