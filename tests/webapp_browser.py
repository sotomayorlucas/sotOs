#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""La página de sotWeb en un navegador de verdad (v1.5).

tests/webapp_qemu.py habla HTTP a mano: comprueba a `sot_web`, no lo que ve el operador. Esta abre
la página en un Chrome sin cabeza (tests/cdp.py) contra el sistema corriendo en QEMU y hace lo que
haría una persona: pega el token, mira los slots, hace clic en los botones, filtra la traza, mira
las capacidades y baja el paquete forense. Después de cada cosa mira el sistema por afuera.

Lo que más importa acá es lo que la otra prueba no puede ver:
 - que la página no le pide nada a ningún otro servidor, y que el navegador no bloquea nada de ella
   (la política de contenido que manda `sot_web` y la página coinciden);
 - que bytes elegidos por un atacante (un mensaje con HTML adentro, mandado a un slot) llegan a la
   pantalla como texto y no se ejecutan.

Necesita Chrome o Chromium. Donde no hay, se informa OMITIDA: no cuenta como aprobada.

Uso: webapp_browser.py [carpeta donde dejar capturas]
"""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))
import board
import cdp
import verify_forensic_bundle as bundle
import webapp_qemu as web
from qemu_harness import blank_disk
from smoke_qemu import BAD_PROTO, READ_0_2, READ_100, WRITE_100, exchange
from sotfs_serial import no_pd_faulted
from verify_evidence import read_key

check, until = web.check, web.until
HOSTILE = b'GET /<img src=x onerror=window.pwned=1> HTTP/1.1\r\nHost: x\r\n\r\n'


def count(c, selector):
    return c.eval('document.querySelectorAll(%r).length' % selector)


def text(c, selector):
    return c.eval('(document.querySelector(%r) || {textContent: ""}).textContent' % selector)


def slot_card(n):
    """El selector de la tarjeta del slot n: las tarjetas están en el orden de los slots de esta placa."""
    present = [0] + ([1] if board.has_sothyper() else []) + [2, 3] + ([4] if board.has_dave() else []) + [5] + ([6] if board.has_dave() else [])
    return '#slots .card:nth-child(%d)' % (present.index(n) + 1)


def run(q, c, shots):
    def shot(name):
        if shots:
            c.screenshot(os.path.join(shots, name + '.png'))

    url = 'http://127.0.0.1:%d/' % q.host_port_web
    token = web.token_for(web.mounts_of(q))

    print('1. la pagina, sin token')
    c.goto(url)
    check('carga, con su titulo', 'sotOs' in (c.eval('document.title') or ''), c.eval('document.title'))
    check('muestra el aviso y no el panel', c.eval("!document.getElementById('notice').hidden && document.getElementById('panel').hidden"))
    asked = c.requests()
    check('no le pidio nada a ningun otro servidor', asked and all(u.startswith(url) or u == 'about:blank' for u in asked), asked)
    check('el navegador no bloqueo ni rechazo nada de la pagina', not c.problems(), c.problems()[:3])
    shot('01-cerrado')
    c.type('#token', 'f' * 24)
    c.click('#login button')
    check('con el panel cerrado, un token cualquiera no entra y la pagina lo dice',
          c.wait("document.getElementById('notice').className.includes('bad')", 10) and c.eval("document.getElementById('panel').hidden"))

    print('2. el operador abre el panel y pega el token')
    q.type('web token\n')
    until(lambda: web.call(q, 'GET', '/api/state', token)[0] == 200, 15)
    c.type('#token', 'f' * 24)
    c.click('#login button')
    check('un token equivocado no entra', c.wait("document.getElementById('notice').textContent.includes('no es el de este arranque')", 10),
          text(c, '#notice'))
    c.type('#token', token)
    c.click('#login button')
    check('el correcto, si: aparece el panel', c.wait("!document.getElementById('panel').hidden", 15), text(c, '#notice'))
    check('el campo del token queda vacio', c.eval("document.getElementById('token').value") == '')
    want = 4 + (1 if board.has_sothyper() else 0) + (2 if board.has_dave() else 0)
    check('una tarjeta por slot de esta placa', c.wait('document.querySelectorAll("#slots .card").length === %d' % want, 10), count(c, '#slots .card'))
    check('el slot 0 figura en rw, y el 3 como señuelo con su direccion', c.eval('document.querySelector(%r).className' % (slot_card(0) + ' .seg button:nth-child(1)')) == 'on'
          and 'señuelo' in text(c, slot_card(3)) and '10.0.2.16:6379' in text(c, slot_card(3)), text(c, slot_card(3)))
    check('la traza tiene renglones', c.wait('document.querySelectorAll("#feed tbody tr").length > 0', 10))
    shot('02-panel')

    print('3. un clic, y lo que pasa en el sistema')
    c.click(slot_card(0) + ' .seg button:nth-child(2)')                 # ro
    check('clic en `ro` del slot 0: la tarjeta pasa a ro', c.wait('document.querySelector(%r).className === "on"' % (slot_card(0) + ' .seg button:nth-child(2)'), 15))
    answers = exchange(q, [READ_0_2, WRITE_100])
    check('y por la red, escribirle al slot 0 ya no pasa', answers[0].startswith('0001000000') and not answers[1].startswith('00020000000601060064'), answers)
    check('la pagina avisa que la consola lo hizo', c.wait("document.getElementById('toast').textContent.includes('hecho')", 10), text(c, '#toast'))
    shot('03-slot0-ro')
    c.click(slot_card(0) + ' .seg button:nth-child(1)')                 # rw
    check('clic en `rw`: vuelve, y la escritura pasa', c.wait('document.querySelector(%r).className === "on"' % (slot_card(0) + ' .seg button:nth-child(1)'), 15)
          and until(lambda: exchange(q, [WRITE_100, READ_100])[1].endswith('0abc'), 10))
    c.click('#profile button[data-arg=deception]')
    check('clic en DECEPTION: el boton queda marcado', c.wait("document.querySelector('#profile button[data-arg=deception]').className === 'on'", 15))
    check('y lo que se cortaba recibe un señuelo', exchange(q, [BAD_PROTO])[0] not in ('', 'timeout'))
    shot('04-deception')
    c.click('#profile button[data-arg=hardening]')
    check('clic en HARDENING: vuelve', c.wait("document.querySelector('#profile button[data-arg=hardening]').className === 'on'", 15)
          and until(lambda: exchange(q, [BAD_PROTO])[0] == '', 10))
    before = web.state(q, token)['zserver']['reinicios_wm']
    c.click('#zwm')
    check('clic en reiniciar z-wm: el contador de la pagina sube', c.wait("document.getElementById('zserver').textContent.includes('%d')" % (before + 1), 15)
          and web.state(q, token)['zserver']['reinicios_wm'] == before + 1, text(c, '#zserver'))

    print('4. la traza: filtros, y bytes de un desconocido')
    web.raw(q, HOSTILE, q.host_port5, 3)
    hexed = HOSTILE[:32].hex()
    check('un mensaje con HTML adentro, mandado al slot HTTP, aparece en la traza en hexadecimal',
          c.wait("document.getElementById('feed').textContent.includes(%r)" % hexed, 15))
    time.sleep(2)
    check('y NO se ejecuto: ni corrio su codigo ni agrego un elemento a la pagina',
          c.eval('typeof window.pwned') == 'undefined' and count(c, '#feed img') == 0 and count(c, 'script') == 1, c.eval('typeof window.pwned'))
    check('se lee como texto, al lado', c.eval("[...document.querySelectorAll('#feed td.bytes i')].some(i => i.textContent.includes('<img src=x'))"))
    rows = count(c, '#feed tbody tr')
    c.select('#f-slot', '5')
    only5 = c.eval("[...document.querySelectorAll('#feed tbody tr')].map(r => r.children[3].textContent)")
    check('el filtro por slot deja solo los del 5', only5 and set(only5) == {'5'} and len(only5) < rows, (len(only5), rows))
    shot('05-traza-slot5')
    c.select('#f-slot', '')
    c.select('#f-source', 'orch')
    sources = c.eval("[...document.querySelectorAll('#feed tbody tr')].map(r => r.children[1].textContent)")
    kinds = c.eval("[...document.querySelectorAll('#feed tbody tr')].map(r => r.children[2].textContent)")
    check('el filtro por fuente deja lo de la consola, y ahi estan las acciones del panel', sources and set(sources) == {'orch'} and 'WEB-ACCION' in kinds, kinds[:6])
    c.select('#f-source', '')

    print('5. capacidades')
    check('el inspector abre en sot_web', c.eval("document.getElementById('pd').value") == 'sot_web')
    maps = c.eval("[...document.querySelectorAll('#maps tbody tr')].map(r => [r.children[0].textContent, r.children[1].textContent])")
    check('y muestra lo que mapea: sus pedidos en rw, el estado de la frontera en r', ['mr_web_req', 'rw'] in maps and ['mr_merc_status', 'r'] in maps
          and len(maps) == 11, maps)
    check('con quien mas comparte cada region, y quien la escribe',
          'mercury_gate rw' in c.eval("[...document.querySelectorAll('#maps tbody tr')].find(r => r.children[0].textContent === 'mr_merc_status').children[3].textContent"))
    c.select('#pd', 'sotbox_0')
    check('un sotBox: una sola region, y ningun canal', count(c, '#maps tbody tr') == 1 and count(c, '#chans tbody tr') == 0,
          (count(c, '#maps tbody tr'), count(c, '#chans tbody tr')))
    shot('06-capacidades')

    print('6. el paquete forense, con el boton')
    c.click('#bundle')
    target = os.path.join(c.downloads, 'sotos-paquete-forense.txt')
    check('el archivo se baja', until(lambda: os.path.exists(target) and os.path.getsize(target) > 2000, 60), os.listdir(c.downloads))
    time.sleep(1)
    body = open(target, encoding='utf-8', errors='replace').read() if os.path.exists(target) else ''
    records, seal = bundle.parse(body)
    bad, _ = bundle.judge(records, seal, read_key(web.KEY)) if seal else (['sin firma'], {})
    check('y vale: firma de sotfs y cadena entera', seal is not None and not bad, bad[:2])
    shot('07-paquete')

    print('7. recargar, y cerrar')
    c.goto(url)
    check('al recargar en la misma pestaña sigue adentro', c.wait("!document.getElementById('panel').hidden", 15))
    q.type('web off\n')
    check('con `web off` la pagina vuelve al aviso', c.wait("document.getElementById('panel').hidden && !document.getElementById('notice').hidden", 20), text(c, '#notice'))
    check('en toda la sesion el navegador no informo ningun error de la pagina', not [p for p in c.problems() if ' 401 ' not in p and ' 503 ' not in p
                                                                                    and '(Unauthorized)' not in p and '(Service Unavailable)' not in p], c.problems()[:4])
    check('ni le pidio nada a otro servidor', all(u.startswith(url) or u.startswith(('about:', 'blob:')) for u in c.requests()),
          [u for u in c.requests() if not u.startswith(url)][:3])
    check('ningun PD falto', no_pd_faulted(q), q.serial()[-300:])


def main():
    if not cdp.find():
        board.omitted('la pagina de sotWeb en un navegador', 'no hay Chrome ni Chromium en esta maquina')
        print('webapp_browser: OMITIDA')
        return 77
    shots = sys.argv[1] if len(sys.argv) > 1 else None
    if shots:
        os.makedirs(shots, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix='clementina-browser-')
    q = None
    try:
        q = web.boot(blank_disk(os.path.join(tmp, 'sotfs.img')))
        with cdp.Chrome(downloads=tmp) as c:
            run(q, c, shots)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        if q:
            q.close()
        shutil.rmtree(tmp, ignore_errors=True)
    good = sum(ok for _, ok in web.results)
    print('webapp_browser: %d de %d ok' % (good, len(web.results)))
    return 0 if good == len(web.results) else 1


if __name__ == '__main__':
    sys.exit(main())
