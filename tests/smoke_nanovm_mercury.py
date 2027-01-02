#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prueba de punta a punta del perfil nanoVM: un slot sotHyper detrás de Mercury.

Usa build/nanovm/loader.img (system/clementina_nanovm.system) en QEMU. No hay
dobles: el cliente Modbus corre en el host y habla por TCP con la NIC virtio
de la placa; el servidor es libmodbus sin modificar sobre un kernel Linux sin
modificar dentro de la VM; el operador es sotsh, manejado por el puerto serie
(el mismo camino que usa una persona con `make run-nanovm`).

Qué se mira, y con qué evidencia:
  - que un pedido válido llega al invitado y vuelve su respuesta: la respuesta
    por la red, la línea que el servidor imprime en la consola del invitado y
    los contadores del VMM;
  - que un pedido fuera de contrato NO llega al invitado, ni en `hardening`
    (corte) ni en `deception` (señuelo): la consola del invitado y los
    contadores del VMM no se mueven, y un pedido válido posterior sí los mueve;
  - que el invitado no tiene otra salida: lo que intenta mandar por su NIC
    fuera del túnel se descarta y queda contado;
  - que el operador detiene y reinicia el slot, y el invitado vuelve a su
    estado inicial; y que reiniciarlo varias veces seguidas, con el invitado
    corriendo, da cada vez un invitado nuevo sin desfasar las cápsulas.

uso: tests/smoke_nanovm_mercury.py
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
from qemu_harness import SLOW, free_port, split_pattern

ROOT = board.ROOT

READ_0_2 = '000100000006010300000002'        # leer 2 registros desde 0
WRITE_100 = '000200000006010600640abc'       # escribir 0x0abc en el registro 100
READ_100 = '000300000006010300640001'
BAD_PROTO = '000400010006010300000002'       # Protocol ID = 1: fuera de contrato
READ_100_AGAIN = '000500000006010300640001'

ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


class NanoQemu:
    """QEMU con el serie en un socket Unix (para escribirle a sotsh) y copiado a un archivo."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix='clementina-nanovm-')
        self.serial_path = os.path.join(self.dir, 'serial.log')
        sock_path = os.path.join(self.dir, 'serial.sock')
        # host_port llega a :5020, el puerto del slot 1 (la nanoVM); slot0_port a :502,
        # que en este perfil no tiene slot.
        self.host_port, self.slot0_port = free_port(), free_port()
        image = os.path.join(board.BUILD, 'nanovm', 'loader.img')
        self.proc = subprocess.Popen(
            board.qemu_system(image) + [
             '-display', 'none',
             '-chardev', 'socket,id=ser,path=%s,server=on,wait=off,logfile=%s' % (sock_path, self.serial_path),
             '-serial', 'chardev:ser',
             '-netdev', 'user,id=n0,hostfwd=tcp:127.0.0.1:%d-:5020,hostfwd=tcp:127.0.0.1:%d-:502'
             % (self.host_port, self.slot0_port),
             '-device', 'virtio-net-device,netdev=n0,bus=' + board.bus('NET')],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 10
        while not os.path.exists(sock_path):
            if self.proc.poll() is not None:
                raise RuntimeError('qemu murió: ' + self.proc.stderr.read().decode())
            if time.time() > deadline:
                raise RuntimeError('qemu no abrió el serie')
            time.sleep(0.05)
        self.tty = socket.socket(socket.AF_UNIX)
        self.tty.connect(sock_path)
        # Lo que QEMU escribe en el socket ya queda en el archivo; se lee y se tira
        # para que el emisor nunca se frene.
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self):
        try:
            while self.tty.recv(4096):
                pass
        except OSError:
            pass

    def serial(self):
        try:
            with open(self.serial_path, 'rb') as f:
                return f.read().decode('utf-8', 'replace')
        except FileNotFoundError:
            return ''

    def wait_serial(self, text, timeout=30, split_ok=False):
        """Espera `text` en el serie. Con `split_ok` lo acepta partido por el renglón de otro proceso
        (qemu_harness.split_pattern): es para saber que alguien arrancó, no para afirmar qué dijo."""
        pattern = split_pattern(text) if split_ok else None
        deadline = time.time() + timeout * SLOW
        while time.time() < deadline:
            s = self.serial()
            if text in s or (pattern and pattern.search(s)):
                return
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        raise TimeoutError('no apareció %r en el serie; cola:\n%s' % (text, self.serial()[-1200:]))

    def sotsh(self, line, timeout=15):
        """Escribe una línea en sotsh y devuelve lo que contestó, sin colores, hasta el próximo prompt."""
        start = len(self.serial())
        self.tty.sendall(line.encode() + b'\r')
        echo = 'sotsh> ' + line
        deadline = time.time() + timeout
        while time.time() < deadline:
            out = ANSI.sub('', self.serial()[start:])
            at = out.rfind(echo)
            if at >= 0:
                done = out.find('\rsotsh> ', at + len(echo))
                if done >= 0:
                    return out[at + len(echo):done].replace('\r', '')
            time.sleep(0.1)
        raise TimeoutError('sotsh no contestó a %r' % line)

    def close(self):
        self.proc.kill()
        self.proc.wait()


def exchange(q, requests, wait=4.0):
    """Abre una conexión, manda cada pedido y devuelve lo que volvió por cada uno ('' = cerraron)."""
    out = []
    s = socket.create_connection(('127.0.0.1', q.host_port), timeout=5)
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


def status(q):
    """Contadores de `slot 1 status` como diccionario, más el texto.

    Cada línea es `[grupo:] etiqueta N | etiqueta N (etiqueta N, ...)`. La clave es
    'grupo: etiqueta' ('bytes: al invitado', 'tunel: proto') o solo la etiqueta en
    las líneas sin grupo ('capsulas verificadas').
    """
    text = q.sotsh('slot 1 status')
    fields = {}
    for line in text.splitlines():
        group, colon, rest = line.partition(': ')
        if not colon or '[' in group:
            group, rest = '', line
        for label, value in re.findall(r'([a-z][a-z ]*?) (\d+)', rest):
            fields.setdefault((group + ': ' if group else '') + label.strip(), int(value))
    return fields, text


def guest_console(q):
    return q.sotsh('slot 1 console')


def wait_guest_ready(q, logins_before, timeout=180):
    """Espera a que el invitado llegue (otra vez) a su login con el servidor escuchando."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        console = guest_console(q)
        if console.count('buildroot login:') > logins_before and 'escuchando en :502' in console:
            return console
        time.sleep(1)
    raise TimeoutError('el invitado no llegó al login; consola:\n' + guest_console(q)[-1500:])


def test_boot(q):
    print('arranque')
    q.wait_serial('mercury_gate: listo', 60, split_ok=True)
    q.wait_serial('sotHyper: arrancando la nanoVM', 60, split_ok=True)
    q.wait_serial('Consola de operador', 60, split_ok=True)
    check('seL4 + Microkit arrancan hasta sotsh por el puerto serie', True)
    caps = q.sotsh('caps')
    check('sotsh tiene canal de control hacia el slot sotHyper', 'sothyper_vmm_0' in caps and 'status start stop' in caps, caps)

    # La consola del invitado ya no es el UART: sus bytes llegan a sotsh, que no los muestra
    # hasta que se le pide. Antes de pedirlos, no pueden estar en el serie.
    deadline = time.time() + 180
    seen = 0
    while time.time() < deadline and seen < 300:
        seen = status(q)[0].get('consola: del invitado', 0)
        time.sleep(1)
    check('el invitado escribe en su consola virtio', seen >= 300, seen)
    check('la consola del invitado no sale por el UART de depuracion', 'Starting syslogd' not in q.serial())
    console = wait_guest_ready(q, 0)
    check('Linux arranca en la nanoVM hasta su login', 'Welcome to Buildroot' in console)
    check('el servidor Modbus corre dentro del invitado', 'modbus_server: libmodbus 3.1.10 escuchando en :502' in console)


def test_hardening(q):
    print('perfil hardening')
    r = exchange(q, [READ_0_2, WRITE_100, READ_100])
    check('lectura valida llega al invitado y vuelve', r[0] == '00010000000701030400000001', r[0])
    check('escritura valida se ejecuta', r[1] == WRITE_100, r[1])
    check('la escritura quedo en el invitado', r[2] == '0003000000050103020abc', r[2])
    console = guest_console(q)
    check('el servidor del invitado registro los tres pedidos',
          '#2 fc=06 ESCRIBE dir=100' in console and '#3 fc=03 lee dir=100' in console, console[-400:])
    s, text = status(q)
    check('sotsh informa los contadores del slot: 3 capsulas verificadas, 36 bytes al invitado',
          s.get('capsulas verificadas') == 3 and s.get('bytes: al invitado') == 36 and s.get('tcp local: establecidas', 0) >= 1, text)
    check('sotsh informa las faltas de VCPU y MMIO atendidas', s.get('faltas atendidas: mmio', 0) > 0 and s.get('faltas atendidas: vcpu', 0) > 0, text)

    r = exchange(q, [BAD_PROTO])
    check('pedido fuera de contrato: sin respuesta y conexion cortada', r[0] == '', r[0])
    time.sleep(1)
    s, text = status(q)
    check('hardening: el pedido invalido no produjo capsula ni bytes hacia el invitado',
          s.get('capsulas verificadas') == 3 and s.get('bytes: al invitado') == 36, text)
    check('hardening: el servidor del invitado no vio un cuarto pedido', '#4 ' not in guest_console(q))


def test_deception(q):
    print('sotsh -> Mercury: perfil deception')
    answer = q.sotsh('mercury profile deception')
    check('sotsh cambia el perfil de Mercury', 'perfil activo: deception' in answer, answer)
    r = exchange(q, [BAD_PROTO])
    check('el mismo pedido ahora recibe un senuelo', r[0] == '000400000003018304', r[0])
    time.sleep(1)
    s, text = status(q)
    check('deception: el senuelo lo contesto el gate, nada llego al invitado',
          s.get('capsulas verificadas') == 3 and s.get('bytes: al invitado') == 36 and '#4 ' not in guest_console(q), text)
    r = exchange(q, [READ_100_AGAIN])
    check('control: un pedido valido si llega', r[0] == '0005000000050103020abc', r[0])
    s, text = status(q)
    check('control: y mueve los contadores del slot',
          s.get('capsulas verificadas') == 4 and s.get('bytes: al invitado') == 48 and '#4 ' in guest_console(q), text)
    merc = q.sotsh('mercury status')
    check('Mercury cuenta el rechazo y el senuelo', 'rechazados 2' in merc and 'senuelos 1' in merc, merc)


def test_absent_slot(q):
    print('los slots 0 y 2 no existen en este perfil')
    merc = q.sotsh('mercury status')
    check('el gate es el del escritorio: su tabla tiene los tres slots y el 0 y el 2 (DNP3) figuran ausentes',
          'slot0 [LucAs] puerto 502 | ausente' in merc and 'slot1 [sotHyper] puerto 5020 | atenuacion rw' in merc
          and 'slot2 [LucAs] puerto 20000 | ausente' in merc, merc)
    s = socket.create_connection(('127.0.0.1', q.slot0_port), timeout=5)
    s.settimeout(4)
    try:
        s.sendall(bytes.fromhex(READ_0_2))
        try:
            answer = s.recv(300).hex()
        except socket.timeout:
            answer = 'timeout'
        except ConnectionError:
            answer = ''
    finally:
        s.close()
    merc = q.sotsh('mercury status')
    check('una conexion al puerto del slot ausente se corta sin respuesta y queda contada',
          answer == '' and 'sin slot 1' in merc, (answer, merc))
    answer = q.sotsh('mercury attenuate slot0 ro')
    check('y su atenuacion no se puede cambiar', 'rechazado' in answer and 'invalidos' in answer, answer)
    q.sotsh('mercury profile hardening')


def test_no_screen(q):
    print('sin pantalla: el tunel Wayland no tiene a donde ir')
    deadline = time.time() + 60
    console = guest_console(q)
    while 'wl_proxy: el VMM corto la conexion' not in console and time.time() < deadline:
        time.sleep(1)
        console = guest_console(q)
    s, text = status(q)
    check('el invitado trae su proxy y su cliente Wayland, y el dispositivo del tunel existe (/dev/hvc1)',
          'wl_proxy: escuchando en /run/sot/wayland-0, tunel por /dev/hvc1' in console
          and 'wl_proxy: cliente conectado' in console, console[-600:])
    check('en este perfil no hay compositor: el VMM corta la conexion del cliente y lo informa',
          'wayland: sin compositor' in text and s.get('tunel wayland: cortes', 0) >= 1
          and 'wl_proxy: el VMM corto la conexion' in console, text)
    check('y nada de lo que mando el cliente salio del VMM', s.get('wayland: commits') == 0, text)


def test_no_direct_egress(q):
    print('sin egreso directo')
    before, _ = status(q)
    q.sotsh('slot 1 send root')
    time.sleep(2)
    q.sotsh('slot 1 send ping -c 1 -W 1 10.77.0.1 ; ping -c 1 -W 1 192.0.2.1')
    time.sleep(5)
    console = guest_console(q)
    after, text = status(q)
    check('el operador escribe en la consola del invitado (virtio-console, ida y vuelta)',
          'PING 10.77.0.1' in console and after.get('consola: al invitado', 0) > before.get('consola: al invitado', 0), console[-500:])
    check('ICMP del invitado al VMM: descartado por el filtro del tunel y contado',
          after.get('tunel: proto', 0) > before.get('tunel: proto', 0) and '100% packet loss' in console, text)
    check('el invitado no tiene ruta hacia afuera de la subred del tunel', 'Network is unreachable' in console, console[-500:])
    check('lo que el invitado emite fuera del tunel (IPv6) se descarta y se cuenta', after.get('tunel: ethertype', 0) > 0, text)


def test_lifecycle(q):
    print('ciclo de vida del slot')
    logins = guest_console(q).count('buildroot login:')
    answer = q.sotsh('slot 1 stop')
    s, text = status(q)
    check('sotsh detiene la nanoVM', 'slot1 detenido' in answer and '[sotHyper] detenido' in text, answer + text)
    r = exchange(q, [READ_100])
    s, text = status(q)
    check('con el slot detenido el pedido no tiene respuesta y la conexion se corta',
          r[0] == '' and s.get('tcp local: sin invitado') == 1, (r[0], text))
    answer = q.sotsh('slot 1 start', timeout=60)
    check('sotsh reinicia la nanoVM', 'slot1 iniciado' in answer, answer)
    wait_guest_ready(q, logins)
    r = exchange(q, [READ_100])
    check('tras reiniciar, el estado del invitado es el inicial', r[0] == '0003000000050103020064', r[0])
    s, text = status(q)
    check('la secuencia de capsulas sigue en fase despues de detener y reiniciar',
          s.get('rechazadas') == 0 and s.get('arranques') == 2, text)
    print('  info ' + next(line for line in text.splitlines() if line.startswith('faltas atendidas')))


def wait_guest_up(q, before, timeout=240):
    """Espera, SIN tocar la red, a que el invitado recién reiniciado llegue a su login con el servidor
    escuchando. `before` es lo que mostraba su consola justo antes de reiniciarlo: sotsh guarda la
    cola de la consola sin distinguir arranques, y lo de este es lo que sigue a eso.

    Se mira qué dijo, y no si calló: con la máquina ocupada un arranque pasa muchos segundos en
    silencio, y las conexiones que entran ahí se pierden (execution/sothyper/README.md)."""
    mark = before.rstrip()[-120:]
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(1)
        console = guest_console(q)
        this_boot = console[console.rfind(mark) + len(mark):] if mark in console else ''
        if 'buildroot login:' in this_boot and 'escuchando en :502' in this_boot:
            return True
    return False


def test_repeated_restarts(q, times=3):
    """Reinicios seguidos con el invitado corriendo: cada uno arranca de cero y el enlace sigue en fase.

    Mientras el invitado arranca la prueba NO le manda conexiones: espera mirando su consola.
    Con conexiones entrando durante el arranque el reinicio no es confiable; está escrito como
    límite en execution/sothyper/README.md y no se prueba acá."""
    print('reinicios repetidos del slot')
    s, _ = status(q)
    starts = s.get('arranques', 0)
    fresh, written, came_up = [], [], []
    for _ in range(times):
        r = exchange(q, [WRITE_100, READ_100])
        written.append(r[1] == '0003000000050103020abc')
        time.sleep(3)                            # que el invitado termine con esa conexión antes de reiniciarlo
        before = guest_console(q)
        q.sotsh('slot 1 start', timeout=60)
        came_up.append(wait_guest_up(q, before))
        fresh.append(exchange(q, [READ_100])[0] == '0003000000050103020064')
    s, text = status(q)
    check('antes de cada reinicio el invitado guardaba lo escrito', written == [True] * times, written)
    check('%d reinicios seguidos: cada vez el invitado arranca de nuevo' % times, came_up == [True] * times, came_up)
    check('y vuelve a su estado inicial y atiende por la red', fresh == [True] * times, (fresh, text))
    check('el VMM conto cada arranque y ninguna capsula quedo fuera de secuencia',
          s.get('arranques') == starts + times and s.get('rechazadas') == 0, text)
    merc = q.sotsh('mercury status')
    check('y el gate no quedo con lugares del cupo ocupados por conexiones de invitados anteriores',
          'cupo 0/4' in merc.split('slot1 [sotHyper]')[1], merc)


def main():
    if not board.has_sothyper():
        print('smoke_nanovm_mercury: %s no tiene sotHyper: el perfil del slot 1 solo no existe en esta placa' % board.BOARD)
        return 77
    q = NanoQemu()
    try:
        test_boot(q)
        test_hardening(q)
        test_deception(q)
        test_absent_slot(q)
        test_no_screen(q)
        test_no_direct_egress(q)
        test_lifecycle(q)
        test_repeated_restarts(q)
        serial = q.serial()
        bad = [w for w in ('MON|ERROR', 'Failed assertion', 'Kernel panic', 'invalid channel', '|ERROR') if w in serial]
        check('ningun PD falto ni registro errores durante la prueba', not bad, bad)
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
        print(q.serial()[-2500:])
    finally:
        q.close()
    failed = [n for n, ok in results if not ok]
    print('smoke_nanovm_mercury: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
