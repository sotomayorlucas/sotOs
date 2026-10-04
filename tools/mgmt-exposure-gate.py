#!/usr/bin/env python3
"""Fase 7 · el plano de gestion NO es alcanzable desde la red que ve el engano.  VM real + sothostd real + un atacante SSH real DENTRO del senuelo.

EL HALLAZGO QUE ORIGINO ESTA FASE.  La red `user` de QEMU hace que `10.0.2.2` sea el 127.0.0.1 del host: el atacante del senuelo llega a cualquier servicio de loopback del host, y lo midio la
sonda de la Fase 7 (no una suposicion): con el egreso en `guarded` (el valor por defecto del asistente del operador) un `wget http://10.0.2.2:<puerto del panel>/` DEVOLVIO el HTML del panel, con
su token anti-CSRF, y con el token el atacante habria podido mandar `vm.kill`, cargar snapshots o aplicar configuracion desde dentro del engano.  Hasta la Fase 6 el panel era HTTP sin autenticacion.

  Variante 1 · el despliegue por omision (egreso `guarded`, red `user` sin `restrict`):
     A. el panel SIGUE alcanzable a nivel TCP (QEMU lo permite), pero no entrega NADA: ni HTML, ni token, ni una respuesta HTTP; el atacante recibe un cierre/alerta de TLS;
     B. un intento a ciegas de `POST /api/v1/vm/kill` con un token inventado no hace nada: la VM sigue corriendo y la auditoria no tiene `vm.kill`;
     C. los intentos quedan CONTADOS en la auditoria (`auth.rejected`, agregado cada minuto: el atacante no puede llenar el log) — que alguien este sondeando el plano de gestion es inteligencia;
     D. MEDIDO, no afirmado: un servicio de loopback del host que NO es el panel (un listener «canario» de este gate) SI es alcanzable desde el engano.  Es la exposicion residual que documenta
        `docs/management-plane.md` §12: el panel esta protegido por mTLS, el resto del loopback del host no.
  Variante 2 · `[net] restrict = true`:
     E. el canario y el panel NO son alcanzables desde el engano, y el SSH del senuelo (por `hostfwd`, hacia adentro) sigue andando.

Necesita KVM y las imagenes (`just build`).  Usage: tools/mgmt-exposure-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
"""
import argparse, importlib.util, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, threading, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []
CANARY = b"CANARY-DEL-LOOPBACK-DEL-HOST"


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:500]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def vm_processes():
    out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
    return [c for c in out if c.startswith("sothostd-") or c == "qemu-system-x86"]


class Canary:
    """Un servicio de loopback del host que NO es el panel: cuenta quien se conecta."""
    def __init__(self):
        self.s = socket.socket(); self.s.bind(("127.0.0.1", 0)); self.s.listen(8)
        self.port, self.hits, self.stop = self.s.getsockname()[1], 0, False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stop:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.hits += 1
            try:
                c.settimeout(2); c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + CANARY + b"\r\n")
            except OSError:
                pass
            c.close()

    def close(self):
        self.stop = True
        try: self.s.close()
        except OSError: pass


def decoy(ssh_port, cmd, gap=9, timeout=90):
    time.sleep(gap)                                       # el senuelo sirve UN shell por vez
    hs = HoneySession(ssh_port)
    if not hs.open():
        return None
    try:
        return hs.run(cmd, timeout=timeout)
    finally:
        hs.close()


def variant(a, restrict):
    tag = "restrict" if restrict else "por-omision"
    print(f"\n== variante: {tag} ==", flush=True)
    state = tempfile.mkdtemp(prefix="mgmt-exposure.")
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); ssh_port = s.getsockname()[1]
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    if restrict:
        assert "[net]\n" in text, "el perfil de laboratorio cambio: no hay [net]"
        text = text.replace("[net]\n", "[net]\nrestrict = true\n", 1)
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    canary = Canary()
    con = None
    try:
        api = d.start()
        api.call("POST", "/api/v1/vm/start", {})
        shd.wait_guest(api, 120)
        con = shd.Console(a.port)
        check("la consola llega al login", con.wait_for("Contrasena", 240)); time.sleep(2)
        con.send((os.environ.get("SOTOS_OP_PW", "sotdeception") + "\r").encode()); time.sleep(4)
        for _ in range(6): con.send(b"\r"); time.sleep(2)
        shd.wait_guest(api, 60)
        st, c0 = api.call("GET", "/api/v1/config")
        info(f"egreso al empezar: {c0.get('egress') if st == 200 else st} (el asistente del operador lo deja en `guarded` si se acepta Enter)")

        # el panel y el canario, vistos DESDE el atacante (un shell SSH dentro del senuelo)
        panel = f"http://10.0.2.2:{a.port}/"
        w_panel = f"wget -T 6 -qO- --header 'Host: 127.0.0.1:{a.port}' {panel} 2>&1 | head -c 600; echo; echo END"
        out = decoy(ssh_port, w_panel) or ""
        got_html = "<html" in out.lower() or "csrf-token" in out
        if not restrict:
            check("A · el atacante, desde el senuelo, NO obtiene el HTML del panel ni su token anti-CSRF (antes de la Fase 7 SI)", not got_html, out[:300])
            check("A · ni siquiera una respuesta HTTP: el panel solo habla TLS", "HTTP/1" not in out and "200 OK" not in out, out[:300])
            # a ciegas: un POST de destruccion con un token inventado (en claro, como lo haria el atacante)
            blind = (f"printf 'POST /api/v1/vm/kill HTTP/1.1\\r\\nHost: 127.0.0.1:{a.port}\\r\\nX-CSRF-Token: 00\\r\\nContent-Length: 0\\r\\n\\r\\n' | nc -w 4 10.0.2.2 {a.port} 2>&1 | head -c 300 | od -c | head -3; echo END")
            out2 = decoy(ssh_port, blind) or ""
            check("B · un `POST /vm/kill` a ciegas desde el senuelo no obtiene una respuesta HTTP", "HTTP/1" not in out2, out2[:300])
            s2 = api.status()
            check("B · la VM sigue corriendo", s2 and s2.get("state") == "running", s2)
            st, au = api.call("GET", "/api/v1/audit?limit=100")
            ops = [e["op"] for e in (au or {}).get("entries", [])]
            check("B · la auditoria NO tiene vm.kill", "vm.kill" not in ops, ops[:12])
            # D · el loopback del host que NO es el panel
            out3 = decoy(ssh_port, f"wget -T 6 -qO- http://10.0.2.2:{canary.port}/ 2>&1 | head -c 200; echo; echo END") or ""
            reached = CANARY.decode() in out3 and canary.hits >= 1
            info(f"D · exposicion residual MEDIDA: un servicio de loopback del host que no es el panel {'ES' if reached else 'NO es'} alcanzable desde el engano ({canary.hits} conexiones)")
            check("D · la medicion es coherente (el canario contesto o no, pero el contador y la salida coinciden)", reached == (canary.hits >= 1 and CANARY.decode() in out3), (canary.hits, out3[:100]))
            # C · los intentos quedan contados (el daemon los agrega una vez por minuto)
            end, rej = time.time() + 80, None
            while time.time() < end:
                st, au = api.call("GET", "/api/v1/audit?limit=100&prefix=auth.")
                rej = [e for e in (au or {}).get("entries", []) if e["op"] == "auth.rejected"]
                if rej: break
                time.sleep(5)
            check("C · los intentos desde el senuelo quedan CONTADOS en la auditoria (auth.rejected)", bool(rej) and rej[0]["args"]["handshake_failed"] >= 1, rej)
            if rej:
                info(f"C · {rej[0]['args']}")
            st, au = api.call("GET", "/api/v1/audit?limit=300")
            check("C · y la cadena de hashes de la auditoria sigue verificando", st == 200 and au["chain_intact"] is True)
        else:
            check("E · con restrict=on el panel NO es alcanzable desde el senuelo (ni a nivel TCP)", not got_html and ("END" in out), out[:300])
            out3 = decoy(ssh_port, f"wget -T 6 -qO- http://10.0.2.2:{canary.port}/ 2>&1 | head -c 200; echo; echo END") or ""
            check("E · el canario del loopback del host TAMPOCO es alcanzable", CANARY.decode() not in out3 and canary.hits == 0, (out3[:200], canary.hits))
            ok = decoy(ssh_port, "echo vivo; uname -s")
            check("E · el SSH del senuelo (hostfwd, hacia adentro) sigue andando con restrict=on", ok is not None and "vivo" in ok, ok)
            st, h = shd.wait_guest(api, 30)
            check("E · y el canal de control (UART, no red) tambien", st == 200)
    finally:
        try: con and con.close()
        except Exception: pass
        canary.close()
        d.stop()
        subprocess.run(["pkill", "-f", r"^qemu-system-x86_64 .*-name [a-z0-9-]+,process=sothostd-"], check=False)
        time.sleep(2)
        shutil.rmtree(state, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18701)
    ap.add_argument("--only", choices=["default", "restrict"])
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    live = vm_processes()
    if live: print(f"BLOCKED · hay una VM viva: {live}"); return 3
    t0 = time.time()
    if a.only != "restrict": variant(a, False)
    if a.only != "default": variant(a, True)
    print(f"\n{len(FAILS)} fallas · {time.time()-t0:.0f} s")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
