#!/usr/bin/env python3
"""Fase 8 · el criterio de salida, EN VIVO: levantar VARIAS instancias desde UNA plantilla en UNA sola accion y verlas en un panel comun.  VM real (KVM) + sothostd real (mTLS) + atacantes SSH reales.

  A. las plantillas que se entregan son validas;
  B. EL CRITERIO DE SALIDA: un solo `POST /fleet/launch` crea y arranca tres instancias de `decoy-debian`; cada una tiene su QEMU, su canal de control, su MAC y sus puertos, y la PERSONA de la plantilla
     (Debian) llega sola al invitado por el gestor de configuracion; el inventario (el panel comun) las muestra con su salud;
  C. AISLAMIENTO: un atacante SSH en CADA señuelo; lo que hace en uno aparece en la telemetria de ESE y no en la de los otros;
  D. ROLES: el lector ve el inventario y no crea; el operador crea y clona; solo el admin destruye;
  E. el daemon se REINICIA y la flota se recuerda: las mismas tres instancias, las mismas VM readoptadas (mismos pids);
  F. CLONAR DESDE UN SNAPSHOT: se guarda uno en una instancia, se la detiene y se clona (otra MAC, otros puertos, otro directorio); el clon restaura el snapshot en su primer arranque (sigue siendo Debian, con el
     MISMO hostname que el original), y se puede entrar por SSH;
  G. los TOPES: el limite de instancias, y la memoria del host (una VM que no cabe no arranca, y el motivo es explicito);
  H. DESTRUIR: pide el nombre, exige que este detenida, borra solo lo suyo y libera sus puertos.

Necesita KVM, las imagenes (`just build`) y ~9 GiB de RAM libre (tres VM de 4 GiB: ~2,2 GiB reales cada una).
Usage: tools/fleet-live-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
"""
import argparse, importlib.util, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:500]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def vm_processes():
    out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
    return [c for c in out if c.startswith("sothostd-") or c == "qemu-system-x86"]


def available_mb():
    return int([l for l in open("/proc/meminfo") if l.startswith("MemAvailable")][0].split()[1]) // 1024


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18703)
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    live = vm_processes()
    if live: print(f"BLOCKED · hay una VM viva: {live}"); return 3
    if available_mb() < 8500:
        print(f"SKIP · hacen falta ~8500 MiB libres para tres VM (~2,2 GiB reales cada una) y hay {available_mb()}"); return 0

    state = tempfile.mkdtemp(prefix="fleet-live.")
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace('templates = "../templates"', f'templates = "{ROOT / "host/templates"}"')
    text = re.sub(r"max_instances = \d+", "max_instances = 5", text)
    # La guarda de memoria reserva por omision el 100 % de la RAM del invitado (pesimista) y tres VM de 4 GiB no caben asi en una maquina de 15 GiB; el invitado ocupa ~55 %: se reserva el 60 %.
    if "reserve_pct" not in text:                      # el perfil de laboratorio ya trae 60; si alguien lo cambia, el gate fija el suyo
        text = text.replace("min_free_mb = 1024", "min_free_mb = 1024\nreserve_pct = 60")
    text = re.sub(r"(?m)^reserve_pct\s*=.*$", "reserve_pct = 60", text)
    assert "reserve_pct = 60" in text, "el perfil de laboratorio cambio: no se encuentra [fleet]"
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"), strict_memory=True)
    t0 = time.time()
    hs = []
    try:
        api = d.start()
        shd.pki("issue", "--dir", d.auth, "--name", "vera", "--role", "viewer")
        shd.pki("issue", "--dir", d.auth, "--name", "oscar", "--role", "operator")
        vera, oscar = d.api_as("vera"), d.api_as("oscar")

        def I(n, p): return f"/api/v1/instances/{n}{p}"
        def inv(): return api.call("GET", "/api/v1/fleet")[1]
        def row(n): return next((i for i in inv()["instances"] if i["name"] == n), None)
        def wait(fn, secs, step=2):
            end = time.time() + secs; v = None
            while time.time() < end:
                v = fn()
                if v: return v
                time.sleep(step)
            return v
        def link(n): return api.call("GET", I(n, "/guest/health"))[0] == 200
        def stopped(n): return (row(n) or {}).get("state") in ("stopped", "crashed")

        # ── A · plantillas ──
        st, t = api.call("GET", "/api/v1/fleet/templates")
        nombres = {x["name"]: x for x in t["templates"]} if st == 200 else {}
        check("A · las cuatro plantillas que se entregan son validas", st == 200 and set(nombres) >= {"decoy-alpine", "decoy-debian", "decoy-fedora", "sensor-aislado"} and all(x["error"] is None for x in nombres.values()), t)
        check("A · el sensor aislado no ve el host (restrict) y no se puede reconfigurar; los señuelos no dejan salir trafico real",
              nombres["sensor-aislado"]["restrict"] is True and nombres["sensor-aislado"]["write"] is False and all(x["egress"] == "off" for x in nombres.values()), t)

        # ── D (parte) · el lector no crea ──
        st, j = vera.call("POST", "/api/v1/fleet/launch", {"template": "decoy-debian", "count": 3, "prefix": "deb"})
        check("D · un lector NO lanza instancias (403)", st == 403 and j["error"] == "forbidden_role", (st, j))
        st, j = oscar.call("POST", "/api/v1/fleet/launch", {"template": "decoy-debian", "count": 2, "prefix": "x", "egress": "on"})
        check("D · ni un operador puede pedir el egreso: eso es de la plantilla (400)", st == 400, (st, j))
        check("D · y no se creo nada", [i["name"] for i in inv()["instances"]] == ["lab-01"], inv())

        # ── B · EL CRITERIO DE SALIDA: UNA accion, tres instancias ──
        mem0 = available_mb()
        t1 = time.time()
        st, r = oscar.call("POST", "/api/v1/fleet/launch", {"template": "decoy-debian", "count": 3, "prefix": "deb"})
        check("B · UN solo `launch` de un operador crea y arranca tres instancias de decoy-debian", st == 200 and [x["name"] for x in r["instances"]] == ["deb-01", "deb-02", "deb-03"] and all(x["started"]["ok"] for x in r["instances"]), (st, r))
        info(f"B · tres instancias lanzadas en {time.time() - t1:.1f} s")
        names = ["deb-01", "deb-02", "deb-03"]
        check("B · el canal de control de las tres contesta (cada una con SU UART)", all(wait(lambda n=n: link(n), 120) for n in names))
        i = inv()
        rows = {x["name"]: x for x in i["instances"]}
        check("B · el inventario (el panel comun) muestra las cuatro y TRES corriendo, con su RAM reservada", len(rows) == 4 and i["totals"]["running"] == 3 and i["totals"]["memory_reserved_mb"] == 3 * 4096, i["totals"])
        check("B · tres QEMU distintos, tres MAC distintas, tres puertos del pool distintos", len({rows[n]["pid"] for n in names}) == 3 and len({rows[n]["mac"] for n in names}) == 3
              and len({rows[n]["forwards"][0]["host"] for n in names}) == 3 and all(18100 <= rows[n]["forwards"][0]["host"] < 18500 for n in names), [rows[n] for n in names])
        procs = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
        check("B · y los procesos del host llevan el nombre de CADA instancia (sothostd-deb-01…)", all(f"sothostd-{n}"[:15] in procs for n in names), [p for p in procs if p.startswith("sothostd-")])
        # la persona de la plantilla llega sola
        ok = all(wait(lambda n=n: api.call("GET", I(n, "/config"))[1].get("persona") == 1, 90) for n in names)
        check("B · la PERSONA de la plantilla (Debian) llega sola al invitado de cada una, por el gestor de configuracion", ok, [api.call("GET", I(n, "/config"))[1].get("persona") for n in names])
        st, au = api.call("GET", "/api/v1/audit?limit=200")
        ents = au["entries"]
        check("B · la auditoria dice QUIEN las lanzo (oscar) y a CUAL se refiere cada operacion", sum(1 for e in ents if e["op"] == "fleet.create" and e["actor"] == "oscar") == 3
              and {e["args"].get("instance") for e in ents if e["op"] == "vm.start"} >= set(names) and any(e["op"] == "fleet.launch" and e["actor"] == "oscar" for e in ents), [e["op"] for e in ents][:12])
        info(f"B · RAM del host: {mem0} MiB libres antes, {available_mb()} MiB con tres instancias corriendo")

        # ── C · aislamiento ──
        marks = {}
        # el cursor de cada telemetria ANTES de que entre el atacante (el arranque ya trae cientos de eventos: sin cursor se leerian solo los primeros)
        before = {n: api.call("GET", I(n, "/telemetry/events?limit=1"))[1]["head_seq"] for n in names}
        for n in names:
            port = rows[n]["forwards"][0]["host"]
            s = HoneySession(port)
            hs.append(s)
            check(f"C · un atacante SSH entra al señuelo de {n} (puerto {port}) sin que nadie toque su consola", s.open())
            # un archivo con el NOMBRE de la instancia: el sensor emite la ruta que se escribe (FILE_WRITE), y asi se sabe de QUE señuelo es cada evento
            marks[n] = f"/var/tmp/marca-{n}"
            s.run(f"touch {marks[n]}", timeout=60)
            out = s.run("cat /etc/os-release | head -1; hostname", timeout=60)
            if n == "deb-01": check("C · el señuelo es Debian (la persona de la plantilla)", "Debian" in out, out[:120])
        time.sleep(4)
        evs = {}
        for n in names:
            st, j = api.call("GET", I(n, f"/telemetry/events?since={before[n]}&limit=2000"))
            evs[n] = json.dumps(j) if st == 200 else ""
        for n in names:
            propia = marks[n] in evs[n]
            ajenas = [m for k, m in marks.items() if k != n and m in evs[n]]
            check(f"C · la telemetria de {n} tiene lo que hizo SU atacante y NADA de lo de las otras dos", propia and not ajenas, (propia, ajenas, len(evs[n])))
        check("C · cada telemetria dice de que instancia es", all(f'"instance": "{n}"' in evs[n].replace('":"', '": "') for n in names))
        for s in hs: s.close()
        hs = []

        # ── D · roles ──
        check("D · el lector ve el inventario completo", vera.call("GET", "/api/v1/fleet")[1]["totals"]["instances"] == 4)
        st, j = vera.call("POST", I("deb-01", "/vm/kill"))
        check("D · el lector no mata una instancia, tampoco por su ruta de instancia (403)", st == 403, (st, j))
        st, j = oscar.call("DELETE", "/api/v1/instances/deb-01", {"confirm": "deb-01"})
        check("D · el operador no destruye (admin) (403)", st == 403, (st, j))

        # ── E · el daemon se reinicia y la flota se recuerda ──
        antes = {n: (rows[n]["pid"], rows[n]["forwards"][0]["host"], rows[n]["mac"]) for n in names}
        d.stop()
        time.sleep(2)
        check("E · matar al daemon NO mata a las VM (siguen vivas)", all(f"sothostd-{n}"[:15] in subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split() for n in names))
        api = d.start()
        vera, oscar = d.api_as("vera"), d.api_as("oscar")
        rows2 = {x["name"]: x for x in inv()["instances"]}
        check("E · el daemon nuevo recuerda las tres instancias, con las mismas VM readoptadas (mismo pid, puerto y MAC)",
              all(n in rows2 and (rows2[n]["pid"], rows2[n]["forwards"][0]["host"], rows2[n]["mac"]) == antes[n] and rows2[n]["adopted"] and rows2[n]["state"] == "running" for n in names), {n: rows2.get(n) for n in names})
        check("E · y el canal de control de las readoptadas vuelve a contestar", all(wait(lambda n=n: link(n), 60) for n in names))

        # ── F · clonar desde un snapshot ──
        st, j = api.call("POST", I("deb-03", "/snapshots"), {"tag": "estable"})
        check("F · se guarda un snapshot de deb-03", st == 200, (st, j))
        s3 = HoneySession(rows2["deb-03"]["forwards"][0]["host"]); hs.append(s3)
        host3 = s3.open() and s3.run("hostname", timeout=40).strip().splitlines()[-1]
        s3.close(); hs = []
        st, j = oscar.call("POST", "/api/v1/instances/deb-03/clone", {"name": "deb-clon", "snapshot": "estable"})
        check("F · una instancia VIVA no se clona (409): el overlay tiene que estar quieto", st == 409 and "DETENIDA" in j.get("message", ""), (st, j))
        api.call("POST", I("deb-03", "/vm/kill"))
        check("F · deb-03 se detiene", wait(lambda: stopped("deb-03"), 30, 1))
        st, j = oscar.call("POST", "/api/v1/instances/deb-03/clone", {"name": "deb-clon", "snapshot": "estable", "start": True})
        check("F · un operador clona deb-03 desde su snapshot y arranca el clon", st == 200 and j["started"]["ok"], (st, j))
        check("F · el clon tiene otra MAC, otros puertos y su propio directorio",
              st == 200 and j["instance"]["mac"] != rows2["deb-03"]["mac"] and j["instance"]["forwards"][0]["host"] != rows2["deb-03"]["forwards"][0]["host"]
              and j["instance"]["cloned_from"] == "deb-03" and os.path.isdir(os.path.join(state, "deb-clon")) and os.path.join(state, "deb-clon") != os.path.join(state, "deb-03"), j)
        check("F · el clon responde por el canal de control", wait(lambda: link("deb-clon"), 120))
        time.sleep(6)
        st, c = api.call("GET", I("deb-clon", "/config"))
        check("F · y sigue siendo Debian: el snapshot se restauro en su primer arranque", st == 200 and c.get("persona") == 1, (st, c))
        st, au = api.call("GET", "/api/v1/audit?limit=200&prefix=snapshot.")
        check("F · la auditoria registra la restauracion del clon", any(e["op"] == "snapshot.restore_on_clone" and e["ok"] and e["args"].get("instance") == "deb-clon" for e in au["entries"]), [e["op"] for e in au["entries"]])
        sc = HoneySession(j["instance"]["forwards"][0]["host"]); hs.append(sc)
        okc = sc.open()
        hostc = sc.run("hostname", timeout=40).strip().splitlines()[-1] if okc else None
        sc.close(); hs = []
        check("F · se entra por SSH al clon y tiene el MISMO hostname que el original (es su estado, restaurado)", okc and hostc == host3 and host3, (host3, hostc))

        # ── G · topes ──
        st, j = oscar.call("POST", "/api/v1/fleet/instances", {"name": "sobra", "template": "decoy-alpine"})
        check("G · el tope de instancias (5 con la por defecto): la sexta se rechaza (409 no_capacity)", st == 200 or (st == 409 and j["error"] == "no_capacity"), (st, j))
        if st == 200:
            # el tope real es 5 y hay lab-01 + 3 + clon = 5: si dejo crear una era que alguna no existe
            check("G · (el tope se respeto: no deberia haber dejado crear la sexta)", False, inv()["totals"])
        tot = inv()["totals"]
        av, pend = tot["host_available_mb"], tot.get("memory_pending_mb", 0)
        st, j = oscar.call("POST", I("deb-03", "/vm/start"), {})
        necesita = 4096 * 60 // 100 + 1024 + pend            # lo que pide una VM + el margen + lo que las ya arrancadas todavia pueden tomar
        if av is not None and av < necesita:
            check(f"G · con {av} MiB libres en el host (menos de los {necesita} que pide otra VM, contando {pend} MiB que las ya arrancadas aun pueden tomar) NO arranca otra, y el motivo es explicito", st == 400 and "no hay memoria" in (j or {}).get("message", ""), (st, j))
        else:
            info(f"G · el host tiene {av} MiB libres (>= {necesita}): la guarda de memoria no se ejerce en esta maquina (la prueba esta en las pruebas de integracion)")
            api.call("POST", I("deb-03", "/vm/kill")); wait(lambda: stopped("deb-03"), 30, 1)

        # ── H · destruir ──
        api.call("POST", I("deb-clon", "/vm/kill"))
        check("H · deb-clon se detiene", wait(lambda: stopped("deb-clon"), 30, 1))
        puerto = row("deb-clon")["forwards"][0]["host"]
        st, j = api.call("DELETE", "/api/v1/instances/deb-clon", {})
        check("H · destruir pide repetir el nombre (400)", st == 400, (st, j))
        st, j = api.call("DELETE", "/api/v1/instances/deb-01", {"confirm": "deb-01"})
        check("H · y no destruye una VIVA (409)", st == 409, (st, j))
        st, j = api.call("DELETE", "/api/v1/instances/deb-clon", {"confirm": "deb-clon"})
        check("H · el admin destruye el clon detenido", st == 200, (st, j))
        check("H · su directorio desaparecio y las demas siguen intactas", not os.path.exists(os.path.join(state, "deb-clon")) and all(os.path.isdir(os.path.join(state, n)) for n in ["deb-01", "deb-02", "deb-03", "lab-01"]))
        st, j = api.call("POST", "/api/v1/fleet/instances", {"name": "reuso", "template": "decoy-alpine"})
        check("H · el puerto liberado vuelve al pool (la siguiente instancia lo reutiliza)", st == 200 and j["instance"]["forwards"][0]["host"] == puerto, (puerto, j.get("instance", {}).get("forwards")))
        st, au = api.call("GET", "/api/v1/audit?limit=300")
        check("H · la cadena de hashes de la auditoria de toda la flota verifica", st == 200 and au["chain_intact"] is True)
    finally:
        for s in hs:
            try: s.close()
            except Exception: pass
        try:
            for n in ["deb-01", "deb-02", "deb-03", "deb-clon", "lab-01", "reuso"]:
                api.call("POST", f"/api/v1/instances/{n}/vm/kill")
        except Exception:
            pass
        d.stop()
        time.sleep(2)
        subprocess.run(["pkill", "-f", r"^qemu-system-x86_64 .*-name [a-z0-9-]+,process=sothostd-"], check=False)
        time.sleep(1)
        shutil.rmtree(state, ignore_errors=True)
    print(f"\n{len(FAILS)} fallas · {time.time()-t0:.0f} s")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
