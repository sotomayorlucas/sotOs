#!/usr/bin/env python3
"""Fase 3 · el techo de COM2 y la contabilidad de lo perdido, medidos contra la VM real.

Dos preguntas que el contrato dejaba abiertas (docs/management-plane.md §2.4 T4/T5, «no esta medido»):

  1. ¿CUANTOS eventos por segundo aguanta el canal de auditoria (sottrace -> COM2 -> archivo -> base) antes de perder, y que le cuesta al atacante
     que el drenaje este encendido?  Misma carga con `sottrace off` (sin drenaje) y con `sottrace on`.
  2. ¿La CUENTA cierra?  El drenaje en vivo exporta SOLO eventos forenses (descarta SYSCALL_ENTER/EXIT a proposito), asi que `trace_emitted` de mgmtd,
     que cuenta tambien las syscalls, no sirve de verdad de referencia: la primera version de este experimento lo uso y fallo por eso, no por una perdida.
     La verdad independiente es la carga misma: se CALIBRA cuantos eventos exportables produce una iteracion (pendiente entre dos corridas chicas, sin
     perdida posible) y se exige que, en la inundacion, guardado + perdido avisado = pendiente x iteraciones + constante.  Si no cierra, hay una
     perdida en silencio, que es lo que R6 prohibe.

Es un experimento y a la vez un gate: la identidad de contabilidad se exige; los numeros de rendimiento se informan.
Usage: tools/telemetry-flood.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml [--n 20000]
"""
import argparse, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from honey_ssh import HoneySession  # noqa: E402
_spec = importlib.util.spec_from_file_location("shdgate", os.path.join(HERE, "sothostd-gate.py"))
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def snap(api):
    st, s = api.call("GET", "/api/v1/telemetry/stats")
    kind0 = sum(x["n"] for x in s["store"]["by_kind"] if x["sot_kind"] == 0)
    return dict(accepted=s["store"]["events"], kind0=kind0, lost=s["loss"]["guest_lost_events"], rejected=s["loss"]["rejected_lines"],
                lag=s["ingest"]["lag_bytes"], t=time.time())


def settle(api, quiet=6, timeout=180):
    last, since, end = None, time.time(), time.time() + timeout
    while time.time() < end:
        st, s = api.call("GET", "/api/v1/telemetry/stats")
        n = (s["store"]["events"], s["ingest"]["lag_bytes"]) if st == 200 else None
        if n != last: last, since = n, time.time()
        elif time.time() - since >= quiet: return time.time() - quiet
        time.sleep(0.5)
    return time.time()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18680); ap.add_argument("--n", type=int, default=400)
    ap.add_argument("--sessions", type=int, default=1, help="sesiones de atacante en paralelo durante la inundacion (la calibracion usa una)")
    ap.add_argument("--cmd", default="cat /etc/shadow > /dev/null", help="lo que hace UNA iteracion; tiene que generar eventos forenses")
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    state = tempfile.mkdtemp(prefix="tel-flood.")
    import socket
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); ssh_port = s.getsockname()[1]
    text = open(a.profile).read().replace("../../build/images", os.path.join(ROOT, "build/images")).replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    inst = re.search(r'name = "([a-z0-9-]+)"', text).group(1)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    con = hs = None

    def loop(n): return f"i=0; while [ $i -lt {n} ]; do {a.cmd}; i=$((i+1)); done; echo FLOODOK"

    def run(n, tmo=900):
        t0 = time.time(); r = hs.run(loop(n), timeout=tmo); return time.time() - t0, "FLOODOK" in r

    def exported(before, after): return (after["accepted"] - after["kind0"]) - (before["accepted"] - before["kind0"])

    try:
        api = d.start()
        api.call("POST", "/api/v1/vm/start", {})
        shd.wait_guest(api, 120)
        con = shd.Console(a.port)
        check("la consola llega al login", con.wait_for("Contrasena", 240)); time.sleep(2)
        con.send((os.environ.get("SOTOS_OP_PW", "sotdeception") + "\r").encode()); time.sleep(4)
        for _ in range(6): con.send(b"\r"); time.sleep(2)
        hs = HoneySession(ssh_port); check("sesion de atacante", hs.open())
        import threading
        extra = []
        for _ in range(a.sessions - 1):
            h = HoneySession(ssh_port)
            try:
                if h.open(tries=2, per_try=20): extra.append(h)
            except OSError: pass                      # el senuelo tiene BYTEPIPE_SHELL_SLOTS = 4 shells SSH: de la quinta en adelante la corta
        k = len(extra) + 1
        if k < a.sessions: info(f"solo {k} de {a.sessions} sesiones SSH abrieron (el senuelo admite 4 shells simultaneos)")

        def par_run(n):
            res = []
            def one(h):
                t0 = time.time(); r = h.run(loop(n), timeout=900); res.append((time.time() - t0, "FLOODOK" in r))
            th = [threading.Thread(target=one, args=(h,)) for h in [hs] + extra]
            [t.start() for t in th]; [t.join() for t in th]
            assert all(ok for _, ok in res), res
            return max(dt for dt, _ in res)

        run(20); settle(api)                                              # calentar

        # ── 1. el costo para el atacante: la MISMA carga sin drenaje y con drenaje ──
        con.send(b"sottrace off\r"); time.sleep(3)
        off = []
        for _ in range(3):
            off.append(par_run(a.n))
        info(f"{k} sesion(es) x {a.n} iteraciones con el drenaje APAGADO: {[round(x, 2) for x in off]} s")
        con.send(b"sottrace on\r"); time.sleep(3); settle(api)

        # ── 2. calibracion: eventos exportables por iteracion (dos corridas chicas, sin perdida posible) ──
        pts = []
        for n in (40, 120):
            b = snap(api); dt, ok = run(n); settle(api); e = snap(api)
            pts.append((n, exported(b, e), e["lost"] - b["lost"]))
        (n1, e1, l1), (n2, e2, l2) = pts
        slope = (e2 + l2 - e1 - l1) / (n2 - n1); const = (e1 + l1) - slope * n1
        info(f"calibracion: {pts} -> {slope:.2f} eventos exportables por iteracion (+{const:.0f} constantes)")
        check("la carga genera eventos forenses (>= 0,5 por iteracion)", slope >= 0.5, f"pendiente {slope:.3f}")

        # ── 3. la inundacion ──
        before = snap(api)
        on = [par_run(a.n) for _ in range(3)]
        at_end = snap(api)                                                  # lo que ya estaba guardado cuando TERMINO la carga
        t_end = settle(api, quiet=8, timeout=400); after = snap(api)
        total_it = 3 * a.n * k
        got, lost, rej = exported(before, after), after["lost"] - before["lost"], after["rejected"] - before["rejected"]
        expect = slope * total_it + 3 * k * const
        info(f"{k} sesion(es) x {a.n} iteraciones con el drenaje ENCENDIDO: {[round(x, 2) for x in on]} s -> x{(sum(on) / len(on)) / (sum(off) / len(off)):.2f} sobre el apagado")
        info(f"{total_it} iteraciones: esperados ~{expect:.0f} · guardados {got} · perdidos AVISADOS {lost} · rechazadas {rej} · sin leer {after['lag']} B · al terminar la carga ya estaban {exported(before, at_end)} guardados: quedaban {got - exported(before, at_end)} en el tubo")
        info(f"ritmo: {got / max(1e-9, sum(on)):.0f} eventos/s guardados durante la carga · {got / max(1e-9, t_end - before['t']):.0f} eventos/s de punta a punta")
        gap = expect - (got + lost)
        check("LA CUENTA CIERRA: guardado + perdido avisado = lo que la carga produce (2 %)", abs(gap) <= max(10, 0.02 * expect),
              f"esperado {expect:.0f} · guardado {got} · perdido {lost} · diferencia {gap:.0f}")
        check("ninguna linea rechazada durante la inundacion", rej == 0, f"{rej} rechazadas")
        check("el exportador alcanzo a la base (nada pendiente tras vaciar)", after["lag"] == 0, f"{after['lag']} B sin leer")
        st, s = api.call("GET", "/api/v1/telemetry/stats")
        info("by_kind: " + ", ".join(f"{x['sot_kind']}:{x['n']}" for x in s["store"]["by_kind"]))
        info("exportados: " + str(s.get("export")))
    finally:
        for c in [hs, con] + list(locals().get('extra', [])):
            try:
                if c: c.close()
            except Exception: pass
        d.stop()
        try: os.kill(int(open(os.path.join(state, inst, "qemu.pid")).read()), 9)
        except Exception: pass
        time.sleep(1); shutil.rmtree(state, ignore_errors=True)
    print(f"\n=== FLOOD: {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
