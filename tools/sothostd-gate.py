#!/usr/bin/env python3
"""sothostd · el daemon del plano de gestion contra la VM REAL (sotOs sobre sotKernel, KVM).

Lo que prueba y que `cargo test` no puede: que la linea de QEMU que arma el daemon arranca de verdad esta imagen, que el
snapshot restaura de verdad al invitado, que la VM SOBREVIVE al daemon y se readopta, y que la consola que llega al
navegador esta filtrada.  Es la prueba del criterio de salida de la Fase 1 sin abrir una terminal.

El estado del invitado que se observa: el campo de contraseña del login del operador muestra UN asterisco por tecla.
Se guarda con N, se teclean M mas, se restaura, se teclea 1 y se cuenta: N+1 = restaurado de verdad; N+M+1 = el comando
dijo OK y mintio.  (Mismo experimento que se hizo a mano antes de escribir el daemon.)

Usage: tools/sothostd-gate.py --bin target/release/sothostd --profile host/profiles/lab.toml
Stdlib solamente.
"""
import argparse, base64, hashlib, http.client, json, os, re, signal, socket, ssl, struct, subprocess, sys, threading, time

FAILS = []

def check(name, cond, detail=""):
    print(("PASS · " if cond else "FAIL · ") + name + ((" · " + str(detail)) if detail and not cond else ""), flush=True)
    if not cond:
        FAILS.append(name)
    return cond

# ───────────────────────────── PKI de prueba (Fase 7) ─────────────────────────────
# Desde la Fase 7 el panel es HTTPS con certificado de cliente OBLIGATORIO (mTLS): ningun gate puede hablarle en HTTP plano.  `Daemon.start()` crea una PKI propia en
# `<estado>/auth` (la misma herramienta que usa un operador: tools/sothostd-pki.py) y deja el contexto TLS del admin como el de omision de `Api`, `WS`, `Console` y `Events`.

PKI_TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sothostd-pki.py")
_CTX = {"default": None}


def pki(*args):
    r = subprocess.run([sys.executable, PKI_TOOL, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"sothostd-pki.py {' '.join(args[:3])}: {r.stderr.strip()[:300]}")
    return r.stdout


def make_ctx(auth_dir, who=None):
    ctx = ssl.create_default_context(cafile=os.path.join(auth_dir, "ca.crt"))
    if who:
        d = os.path.join(auth_dir, "issued", who)
        ctx.load_cert_chain(os.path.join(d, "client.crt"), os.path.join(d, "client.key"))
    return ctx


def setup_pki(state, extra_hosts=()):
    """Crea (si falta) la CA, el certificado del servidor y la identidad `gate-admin`; devuelve el directorio `auth/`."""
    auth = os.path.join(state, "auth")
    if not os.path.exists(os.path.join(auth, "ca.crt")):
        pki("init", "--dir", auth, *[x for h in extra_hosts for x in ("--host", h)])
        pki("issue", "--dir", auth, "--name", "gate-admin", "--role", "admin")
    return auth


# ───────────────────────────── cliente HTTP / WebSocket minimo ─────────────────────────────

class Api:
    def __init__(self, port, ctx=None):
        self.port, self.csrf, self.ctx = port, None, ctx

    def raw(self, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=60, context=self.ctx or _CTX["default"])
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        h.update(headers or {})
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            c.putheader(k, v)
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            c.putheader("Content-Type", "application/json")
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            j = json.loads(raw)
        except ValueError:
            j = None
        return r.status, dict(r.getheaders()), raw, j

    def load_token(self):
        st, _, raw, _ = self.raw("GET", "/")
        m = re.search(rb'name="csrf-token" content="([0-9a-f]+)"', raw)
        self.csrf = m.group(1).decode() if m else None
        return st

    def call(self, method, path, body=None):
        if self.csrf is None:
            self.load_token()                       # un cliente recien creado con otra identidad: pide el token con SU certificado
        st, _, _, j = self.raw(method, path, body, {"X-CSRF-Token": self.csrf or ""})
        return st, j

    def status(self):
        return self.call("GET", "/api/v1/vm")[1]

    def wait_state(self, want, timeout=60):
        end = time.time() + timeout
        s = None
        while time.time() < end:
            s = self.status()
            if s and s.get("state") == want:
                return s
            time.sleep(0.3)
        return s


class WS:
    def __init__(self, port, path, origin="default", ctx=None, tls=True):
        raw = socket.create_connection(("127.0.0.1", port), timeout=15)
        # tls=False: un WebSocket en claro (solo el DevTools de Chrome, que no es el panel)
        self.s = (ctx or _CTX["default"]).wrap_socket(raw, server_hostname="127.0.0.1") if tls else raw
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n")
        if origin == "default":
            origin = f"https://127.0.0.1:{port}"
        if origin:
            req += f"Origin: {origin}\r\n"
        self.s.sendall((req + "\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            d = self.s.recv(4096)
            if not d:
                break
            resp += d
        head, _, self.buf = resp.partition(b"\r\n\r\n")
        self.status = int(head.split()[1]) if head else 0

    def _need(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        b0, b1 = self._need(2)
        ln = b1 & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", self._need(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", self._need(8))[0]
        return b0 & 0x0F, self._need(ln)

    def send(self, data, opcode=0x2):
        mask = os.urandom(4)
        n = len(data)
        if n < 126:
            hdr = bytes([0x80 | opcode, 0x80 | n])
        elif n < 65536:
            hdr = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack(">Q", n)
        self.s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def send_binary(self, data):
        self.send(data, 0x2)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class Console:
    """Lee la consola del navegador en un hilo y acumula los bytes."""
    def __init__(self, port, ctx=None):
        self.ws = WS(port, "/api/v1/console/ws", ctx=ctx)
        self.buf, self.hello, self.lock = bytearray(), None, threading.Lock()
        self.alive = self.ws.status == 101
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            while True:
                op, p = self.ws.recv()
                if op == 1:
                    self.hello = json.loads(p)
                elif op == 2:
                    with self.lock:
                        self.buf.extend(p)
                elif op == 8:
                    break
        except (EOFError, OSError, ValueError):
            pass
        self.alive = False

    def text(self):
        with self.lock:
            return bytes(self.buf).decode("utf-8", "replace")

    def raw(self):
        with self.lock:
            return bytes(self.buf)

    def wait_for(self, needle, timeout):
        end = time.time() + timeout
        while time.time() < end:
            if needle in self.text():
                return True
            time.sleep(0.2)
        return False

    def stars(self, settle=3.0):
        time.sleep(settle)
        m = re.findall(r"Contrasena: (\**)", self.text())
        return len(m[-1]) if m else -1

    def send(self, data):
        self.ws.send_binary(data)

    def close(self):
        self.ws.close()


class Events:
    def __init__(self, port, ctx=None):
        self.ws = WS(port, "/api/v1/events/ws", ctx=ctx)
        self.items, self.lock = [], threading.Lock()
        self.alive = self.ws.status == 101
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            while True:
                op, p = self.ws.recv()
                if op == 1:
                    with self.lock:
                        self.items.append(json.loads(p))
                elif op == 8:
                    break
        except (EOFError, OSError, ValueError):
            pass
        self.alive = False

    def has(self, **kv):
        with self.lock:
            return any(all(e.get(k) == v for k, v in kv.items()) for e in self.items)

    def wait(self, timeout, **kv):
        end = time.time() + timeout
        while time.time() < end:
            if self.has(**kv):
                return True
            time.sleep(0.2)
        return False


# ───────────────────────────── el daemon como proceso ─────────────────────────────

def relax_memory_guard(profile):
    """Fase 8: el daemon se niega a arrancar una VM que no cabe en la RAM LIBRE del host (por omision: el invitado entero + 1 GiB).  Un barrido de gates corre varias VM a la vez en una maquina de 15 GiB
    y la guarda -que es del DESPLIEGUE, no de lo que un gate mide- las rechazaba (`sothostd-gate`: «no hay memoria para otra VM … 3533 MiB disponibles»).  Los gates sueltan la guarda en su COPIA del
    perfil (25 % del invitado, sin margen); el gate de la flota (`strict_memory=True`) y el daemon real la dejan como esta."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.abspath(profile)
    assert not path.startswith(root + os.sep), f"{path}: es del repositorio; los gates trabajan sobre una copia"
    t = open(path).read()
    t = re.sub(r"(?m)^(min_free_mb|reserve_pct)\s*=.*\n", "", t)
    if re.search(r"(?m)^\[fleet\]\s*$", t):
        t = re.sub(r"(?m)^\[fleet\]\s*\n", "[fleet]\nreserve_pct = 25\nmin_free_mb = 0\n", t, count=1)
    else:
        t += "\n[fleet]\nreserve_pct = 25\nmin_free_mb = 0\n"
    open(path, "w").write(t)


class Daemon:
    def __init__(self, binary, profile, state, port, log, strict_memory=False):
        self.binary, self.profile, self.state, self.port, self.log = binary, profile, state, port, log
        self.strict_memory = strict_memory
        self.p = None

    def start(self):
        if not self.strict_memory:
            relax_memory_guard(self.profile)
        self.auth = setup_pki(self.state)
        _CTX["default"] = make_ctx(self.auth, "gate-admin")
        self.p = subprocess.Popen([self.binary, "serve", "--profile", self.profile, "--state-dir", self.state,
                                   "--listen", f"127.0.0.1:{self.port}"], stdout=open(self.log, "ab"), stderr=subprocess.STDOUT,
                                  start_new_session=True)
        api = Api(self.port)
        for _ in range(100):
            try:
                if api.load_token() == 200:
                    return api
            except OSError:
                time.sleep(0.1)
        raise SystemExit("el daemon no contesta")

    def api_as(self, name, role=None):
        """Un cliente con OTRA identidad (se emite el certificado si falta).  `role=None` = ya existe."""
        if role and not os.path.exists(os.path.join(self.auth, "issued", name, "client.crt")):
            pki("issue", "--dir", self.auth, "--name", name, "--role", role)
        return Api(self.port, make_ctx(self.auth, name))

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.p.kill()


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def wait_guest(api, secs):
    """Espera a que mgmtd conteste por el canal de control; devuelve (status, json) de la ultima lectura de salud."""
    end = time.time() + secs
    st, j = None, None
    while time.time() < end:
        st, j = api.call("GET", "/api/v1/guest/health")
        if st == 200:
            break
        time.sleep(2)
    return st, j


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18480)
    ap.add_argument("--keep", action="store_true", help="no borrar el estado al terminar")
    a = ap.parse_args()

    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    state = f"/tmp/shd-gate-{os.getpid()}"
    os.makedirs(state, exist_ok=True)
    log = f"{state}.daemon.log"
    golden = os.path.join(repo, "build/images/sotfs.img")
    st0 = os.stat(golden)

    # perfil de la segunda mitad: la entrada de consola HABILITADA y rutas absolutas (el perfil se mueve de directorio)
    text = open(a.profile).read()
    p2 = f"{state}.input.toml"
    open(p2, "w").write(text.replace("input = false", "input = true").replace("../../build/images", os.path.join(repo, "build/images")))
    open(f"{state}.ro.toml", "w").write(text.replace("../../build/images", os.path.join(repo, "build/images")))

    d1 = Daemon(a.bin, f"{state}.ro.toml", state, a.port, log)
    api = d1.start()
    print(f"== daemon 1 (consola de SOLO LECTURA) en 127.0.0.1:{a.port}", flush=True)

    # ── A · seguridad HTTP ────────────────────────────────────────────────────────────────────────────────────
    st, h, _, _ = api.raw("GET", "/api/v1/vm", host="evil.com")
    check("DNS rebinding: un Host ajeno se rechaza", st == 403, st)
    st, *_ = api.raw("POST", "/api/v1/vm/pause")
    check("CSRF: una escritura sin token se rechaza", st == 403, st)
    st, *_ = api.raw("GET", "/api/v1/vm", headers={"Origin": "http://evil.com"})
    check("un Origin ajeno se rechaza", st == 403, st)
    w = WS(a.port, "/api/v1/console/ws", origin=None)
    check("un WebSocket sin Origin se rechaza", w.status == 403, w.status)
    w.close()
    w = WS(a.port, "/api/v1/console/ws", origin="http://evil.com")
    check("un WebSocket con Origin ajeno se rechaza", w.status == 403, w.status)
    w.close()
    st, h, _, _ = api.raw("GET", "/", headers={})
    csp = h.get("content-security-policy", "")
    check("la CSP prohibe scripts que no sean del propio origen", "script-src 'self'" in csp and "default-src 'none'" in csp, csp)

    # ── A2 · Fase 7: el BINARIO real exige mTLS (lo que las pruebas del crate no ven: el cableado de main.rs) ────────────────────────────────────────
    import ssl as _ssl
    anon = _ssl.create_default_context(cafile=os.path.join(d1.auth, "ca.crt"))          # confia en la CA pero NO presenta certificado de cliente
    try:
        with anon.wrap_socket(socket.create_connection(("127.0.0.1", a.port), timeout=10), server_hostname="127.0.0.1") as sk:
            sk.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % a.port)
            got = sk.recv(4096)
        check("A2 · sin certificado de cliente el panel no devuelve una respuesta HTTP", not got.startswith(b"HTTP/"), got[:80])
    except (OSError, _ssl.SSLError) as e:
        check("A2 · sin certificado de cliente el panel no devuelve una respuesta HTTP (el apreton termina mal)", True, e)
    raw = socket.create_connection(("127.0.0.1", a.port), timeout=10)
    raw.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % a.port)
    raw.settimeout(5)
    try:
        got = raw.recv(4096)
    except OSError:
        got = b""
    raw.close()
    check("A2 · HTTP en CLARO contra el puerto del panel no devuelve HTTP (solo habla TLS)", not got.startswith(b"HTTP/"), got[:80])
    empty = f"{state}.sin-pki"
    os.makedirs(empty, exist_ok=True)
    r = subprocess.run([a.bin, "serve", "--profile", f"{state}.ro.toml", "--state-dir", empty, "--listen", "127.0.0.1:0"], capture_output=True, text=True, timeout=20)
    check("A2 · sin PKI el daemon se NIEGA a arrancar (no hay un modo sin autenticacion) y dice como crearla", r.returncode != 0 and "sothostd-pki.py init" in (r.stderr + r.stdout), (r.returncode, (r.stderr + r.stdout)[-200:]))
    r = subprocess.run([a.bin, "serve", "--profile", f"{state}.ro.toml", "--state-dir", state, "--listen", "0.0.0.0:0"], capture_output=True, text=True, timeout=20)
    check("A2 · escuchar fuera de loopback sigue prohibido, tambien con mTLS (acceso remoto = tunel o VPN)", r.returncode != 0 and "loopback" in (r.stderr + r.stdout), (r.returncode, (r.stderr + r.stdout)[-200:]))
    os.chmod(os.path.join(d1.auth, "server.key"), 0o644)
    r = subprocess.run([a.bin, "serve", "--profile", f"{state}.ro.toml", "--state-dir", state, "--listen", "127.0.0.1:0"], capture_output=True, text=True, timeout=20)
    os.chmod(os.path.join(d1.auth, "server.key"), 0o600)
    check("A2 · con la clave privada legible por otros el daemon no arranca", r.returncode != 0 and "0600" in (r.stderr + r.stdout), (r.returncode, (r.stderr + r.stdout)[-200:]))

    # ── B · arranque real ─────────────────────────────────────────────────────────────────────────────────────
    s = api.status()
    check("antes de arrancar, la VM esta detenida", s["state"] == "stopped", s["state"])
    st, j = api.call("POST", "/api/v1/vm/start", {})
    check("POST /vm/start arranca la VM (QEMU real, KVM)", st == 200 and j and j.get("state") == "running", (st, j))
    pid1 = (j or {}).get("pid")
    if not pid1:
        print("sin pid: no se puede seguir")
        sys.exit(1)

    con = Console(a.port)
    check("la consola WebSocket conecta", con.alive and con.ws.status == 101, con.ws.status)
    check("el login del operador llega al navegador (COM2 presente => imode=2)", con.wait_for("Contrasena", 120),
          con.text()[-300:])
    raw = con.raw()
    check("la consola real trae la TUI en color (secuencias CSI conservadas)", b"\x1b[" in raw, len(raw))
    bad = [m for m in (b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX") if m in raw]
    check("la consola NO trae OSC/DCS/APC/PM/SOS (filtradas por el servidor)", not bad, bad)
    # ── B2 · el canal de control (Fase 2): COM4, mgmtd, solo lectura ─────────────────────────────────────────────
    st, h = wait_guest(api, 90)
    check("el canal de control: mgmtd contesta HEALTH por la UART nueva (COM4)", st == 200 and h and h["data"]["ram_total"] > 0, (st, h))
    st, g = api.call("GET", "/api/v1/guest")
    boot_id1 = (g or {}).get("boot_id")
    check("el enlace anuncia solo lectura y la autoridad medida del agente (todos los puertos ajenos negados)",
          st == 200 and g["caps"] == ["ro"] and g["authority"] and g["authority"]["probes"] >= 8 and g["authority"]["probes"] == g["authority"]["denied"], g)
    for what in ("sessions", "processes", "chain", "stos"):
        st, j = api.call("GET", "/api/v1/guest/" + what)
        check(f"GET /guest/{what} devuelve datos con nombres", st == 200 and j and j["op"] == what, (st, str(j)[:200]))
    st, j = api.call("POST", "/api/v1/guest/health")
    check("no hay escritura hacia el guest: un POST a una lectura no existe (404: la tabla de operaciones no lo lista)", st == 404, st)
    st, j = api.call("GET", "/api/v1/guest/reap")
    check("ni una «lectura» con el nombre de una operacion CONTROL de sotabi", st == 404, st)

    # console.view = la sotShell (decision del 2026-10-03), tambien como TEXTO para un agente: el login de la consola real, rotulado como no confiable
    st, ct = api.call("GET", "/api/v1/console/text?lines=60")
    check("console.view como texto plano: la sotShell real (se lee el login del operador), rotulada como NO confiable",
          st == 200 and ct and ct.get("untrusted") is True and any("Contrasena" in l for l in ct.get("lines", [])), (st, str((ct or {}).get("lines"))[:160]))
    check("...sin ningun caracter de control ni escape en el texto", all(not any(ord(c) < 32 or ord(c) == 127 for c in l) for l in (ct or {}).get("lines", [])))
    check("el servidor avisa que la entrada esta apagada", con.hello and con.hello.get("input_enabled") is False, con.hello)

    # El login TERMINA de dibujarse despues de que aparece «Contrasena»: medir en ese instante mide el dibujo, no la
    # entrada (asi fallo la primera version de esta prueba, con 657 bytes que eran el propio login).  Se espera a que
    # la consola este QUIETA -- y que lo este es, de paso, el control: sin enviar nada no crece.
    quiet, last = 0, -1
    for _ in range(90):
        b = api.status()["console"]["bytes"]
        quiet = quiet + 1 if b == last else 0
        last = b
        if quiet >= 4:
            break
        time.sleep(1)
    check("la consola se asienta: sin enviar nada, deja de crecer", quiet >= 4, last)
    n0 = api.status()["console"]["bytes"]
    con.send(b"xxxxx")
    time.sleep(3)
    n1 = api.status()["console"]["bytes"]
    check("con la entrada apagada, lo que manda el navegador se DESCARTA en el servidor (el invitado no reacciona)", n1 == n0, (n0, n1))

    s = api.status()
    check("el audit log registra el arranque", s["audit"]["seq"] >= 2, s["audit"])

    # ── C · el daemon muere y vuelve: R7 ──────────────────────────────────────────────────────────────────────
    con.close()
    d1.stop()
    time.sleep(1.0)
    check("R7: la VM SIGUE VIVA tras la muerte del daemon", alive(pid1), pid1)

    d2 = Daemon(a.bin, p2, state, a.port + 1, log)
    api = d2.start()
    print(f"== daemon 2 (consola con ENTRADA habilitada), puerto {a.port + 1}", flush=True)
    s = api.status()
    check("el daemon nuevo READOPTA la VM (mismo pid, adopted)", s["state"] == "running" and s["adopted"] is True and s["pid"] == pid1, (s["state"], s.get("adopted"), s.get("pid"), pid1))

    st, h = wait_guest(api, 30)
    st2, g = api.call("GET", "/api/v1/guest")
    check("tras readoptar la VM el daemon nuevo restablece el canal de control (mismo guest: mismo boot_id)",
          st == 200 and st2 == 200 and g["boot_id"] == boot_id1 and g["boots_seen"] == 1, (st, g and g.get("boot_id"), boot_id1))

    con = Console(a.port + 1)
    ev = Events(a.port + 1)
    check("la consola readoptada reconecta", con.alive, con.ws.status)
    check("el servidor avisa que ahora la entrada esta habilitada", (time.sleep(1) or True) and con.hello and con.hello.get("input_enabled") is True, con.hello)

    # ── D · el invitado REAL responde y el snapshot lo restaura de verdad ─────────────────────────────────────
    con.send(b"abc")
    N = con.stars()
    check("teclear en el navegador llega al invitado (3 teclas => 3 asteriscos)", N == 3, N)

    st, j = api.call("POST", "/api/v1/snapshots", {"tag": "t1"})
    check("snapshot-save de la VM real", st == 200, (st, j))
    st, j = api.call("GET", "/api/v1/snapshots")
    check("el snapshot aparece en la lista, con tamaño de estado", st == 200 and any(x["tag"] == "t1" and (x["vm_state_bytes"] or 0) > 0 for x in j), j)
    st, j = api.call("POST", "/api/v1/snapshots", {"tag": "t1"})
    check("un tag repetido se rechaza (409)", st == 409, (st, j))

    con.send(b"defgh")
    M = con.stars()
    check("el estado del invitado cambio despues del snapshot (8 asteriscos)", M == 8, M)

    st, j = api.call("POST", "/api/v1/snapshots/t1/load")
    check("snapshot-load de la VM real", st == 200, (st, j))
    con.send(b"z")
    R = con.stars()
    check(f"RESTAURADO DE VERDAD: tras restaurar y teclear 1 hay {N + 1} asteriscos, no {M + 1}", R == N + 1, (N, M, R))
    check("la consola avisa del snapshot restaurado", "restaurado" in con.text())
    st, h = wait_guest(api, 30)
    st2, g = api.call("GET", "/api/v1/guest")
    check("tras restaurar el snapshot el canal de control vuelve a saludar y mgmtd es el MISMO (estaba en el snapshot)",
          st == 200 and st2 == 200 and g["boot_id"] == boot_id1, (st, g and g.get("boot_id"), boot_id1))

    # ── E · pausa, reanudacion, reset, eventos ────────────────────────────────────────────────────────────────
    st, j = api.call("POST", "/api/v1/vm/pause")
    check("pausa", st == 200 and j["state"] == "paused", (st, j and j.get("state")))
    st, j = api.call("POST", "/api/v1/vm/resume")
    check("reanudacion", st == 200 and j["state"] == "running", (st, j and j.get("state")))
    st, j = api.call("POST", "/api/v1/vm/reset")
    check("reset", st == 200, (st, j))
    check("el reset llega por el WebSocket de eventos (op)", ev.wait(10, type="op", op="vm.reset", ok=True))
    check("y el evento QMP RESET tambien", ev.wait(10, type="qmp", event="RESET"))
    st, h = wait_guest(api, 120)
    st2, g = api.call("GET", "/api/v1/guest")
    check("tras el reset el guest arranca de nuevo: mgmtd vuelve, con OTRO boot_id, y el daemon lo nota (boots_seen=2)",
          st == 200 and st2 == 200 and g["boot_id"] != boot_id1 and g["boots_seen"] == 2, (st, g and (g.get("boot_id"), g.get("boots_seen")), boot_id1))

    st, j = api.call("DELETE", "/api/v1/snapshots/t1")
    check("borrar el snapshot", st == 200, (st, j))
    st, j = api.call("GET", "/api/v1/snapshots")
    check("la lista queda vacia", st == 200 and j == [], j)

    # ── F · apagado ───────────────────────────────────────────────────────────────────────────────────────────
    st, j = api.call("POST", "/api/v1/vm/poweroff", {"wait_s": 20})
    ok_shape = st == 200 and j is not None and "stopped" in j and (j["stopped"] or "kill" in j.get("note", ""))
    check("poweroff ACPI responde con una forma honesta (apago, o dice que no y sugiere kill)", ok_shape, (st, j))
    print(f"INFO · el invitado {'ATENDIO' if j and j.get('stopped') else 'NO atendio'} el apagado ACPI", flush=True)
    if not (j and j.get("stopped")):
        st, j = api.call("POST", "/api/v1/vm/kill")
        check("kill detiene la VM", st == 200 and j["stopped"] is True, (st, j))
    s = api.wait_state("stopped", 15)
    check("la VM queda detenida y se sabe que lo pidio el operador", s["state"] == "stopped" and s["last_exit"]["requested"] is True, s["last_exit"])
    # `kill` devuelve cuando QEMU recibio SIGKILL, no cuando el daemon (su padre) lo COSECHO: mientras es un zombie, kill(pid, 0) todavia contesta.  Bajo
    # carga (el barrido corre tres QEMU a la vez) esa ventana se vio una vez en el barrido; se espera hasta 5 s a que desaparezca.
    t_gone = time.time() + 5
    while alive(pid1) and time.time() < t_gone:
        time.sleep(0.1)
    check("QEMU ya no existe", not alive(pid1))
    con.close()
    d2.stop()

    # ── G · lo que queda escrito ──────────────────────────────────────────────────────────────────────────────
    v = subprocess.run([a.bin, "audit-verify", os.path.join(state, "audit.log")], capture_output=True, text=True)
    check("el log de auditoria tiene la cadena de hashes VALIDA", v.returncode == 0, v.stderr or v.stdout)
    t = open(os.path.join(state, "audit.log")).read()
    for op in ("daemon.start", "vm.start", "vm.adopt", "snapshot.save", "snapshot.load", "snapshot.delete", "vm.pause", "vm.resume", "vm.reset", "daemon.stop"):
        check(f"la auditoria registra {op}", f'"op":"{op}"' in t)
    st1 = os.stat(golden)
    check("la imagen dorada NO se toco: la VM trabajo sobre su overlay", (st1.st_size, st1.st_mtime_ns) == (st0.st_size, st0.st_mtime_ns))
    ov = os.path.join(state, "lab-01", "overlay.qcow2")
    check("el overlay qcow2 existe y es de la instancia", os.path.exists(ov))
    import glob
    audit_files = sorted(glob.glob(os.path.join(state, "lab-01", "audit-*.ndjson")))
    print(f"INFO · canal de auditoria COM2: {sum(os.path.getsize(f) for f in audit_files)} bytes en {len(audit_files)} archivo(s) (uno por arranque)", flush=True)

    if not a.keep:
        subprocess.run(["rm", "-rf", state, f"{state}.input.toml", f"{state}.ro.toml", log])
    print("=== SOTHOSTD: " + ("PASS" if not FAILS else f"FAIL ({len(FAILS)}): " + "; ".join(FAILS)) + " ===")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
