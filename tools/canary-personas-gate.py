#!/usr/bin/env python3
"""Fase 8 · los señuelos de CADA persona llegan al flujo de telemetria: leer uno emite `sot_kind` 12 y la regla Sigma «lee credenciales» lo ve.

Hallazgo que lo origina (docs/management-plane.md §13.5): contra una instancia Debian, un atacante leyo el id_rsa de `deploy` y el sensor no emitio el evento de lectura de un señuelo; el codigo lo emitia
solo si la tabla de archivos activa era la del canario Alpine (tier 2), y las personas Debian, Fedora y SUSE sirven la suya sea cual sea el tier.  El arreglo pregunta a la PERSONA de la sesion qué
señuelos declara (persona/*.toml, [[decoys]]).

VM real (KVM) + sothostd real + sesiones de atacante SSH reales.  Por cada persona del catalogo (Alpine, Debian, Fedora, SUSE):
  1. se fija la persona EN CALIENTE por la API de configuracion y se verifica con una sesion SSH nueva (el ID= de /etc/os-release);
  2. el atacante lee CADA señuelo que esa persona declara  → tiene que haber un sot_kind 12 con esa ruta, y el oraculo de la regla Sigma tiene que darlo por hallazgo;
  3. PRECISION: el atacante lee archivos que NO son señuelos (/etc/hostname, /etc/os-release) → ningun sot_kind 12 para ellos (en Alpine tier 2 la tabla canario emite por cada lectura, por diseño anterior:
     alli se exige solo lo de 2);
  4. (Fase 8, hallazgo SUSE) el shell ESPERA a los programas externos: `sleep 2` tarda ~2 s y la salida de `cat` llega antes del comando siguiente.

Necesita KVM, las imagenes (`just build`) y el daemon compilado.  Usage: tools/canary-personas-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
"""
import argparse, importlib.util, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(ROOT / "host" / "siem"))
from honey_ssh import HoneySession    # noqa: E402
import oracle                          # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []

# (indice del catalogo, ID= de os-release, archivo de persona/ que declara sus señuelos)
PERSONAS = [(0, "alpine", "prod-db-01.toml"), (1, "debian", "debian-app-01.toml"), (2, "fedora", "rhel-web-01.toml"), (3, "opensuse-leap", "suse-ci-01.toml")]
NO_SENUELOS = ("/etc/hostname", "/etc/os-release")
# un trozo del contenido de cada señuelo, para comprobar que se SIRVE (un señuelo que da ENOENT no lo toca nadie)
CONTENIDO = {"credentials.txt": "credenciales de despliegue", "id_rsa": "BEGIN OPENSSH PRIVATE KEY", ".pgpass": "hostname:port", ".netrc": "machine "}


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:500]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def vm_processes():
    out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
    return [c for c in out if c.startswith("sothostd-") or c == "qemu-system-x86"]


def declared_decoys(toml):
    t = (ROOT / "persona" / toml).read_text(encoding="utf-8")
    return [re.search(r'path\s*=\s*"([^"]+)"', blk.split("[[")[0]).group(1) for blk in t.split("[[decoys]]")[1:]]


def head_seq(api):
    return api.call("GET", "/api/v1/telemetry/events?limit=1")[1]["head_seq"]


def events_since(api, seq):
    st, j = api.call("GET", f"/api/v1/telemetry/events?since={seq}&limit=2000")
    return j.get("events", []) if st == 200 else []


def session(ssh_port, commands, hostname, gap=9, settle=3.5):
    """Una sesion de atacante: devuelve la TRANSCRIPCION cruda de todo lo que el señuelo escribio (sin escapes ANSI).  No se delimita cada comando con un marcador (`HoneySession.run`) porque en la persona
    SUSE la salida de un programa externo llega con UN COMANDO DE RETRASO (medido, docs/management-plane.md §13.5) y el marcador la descartaria; se espera `settle` s tras cada uno y se agregan dos
    comandos de relleno al final que la empujan."""
    time.sleep(gap)
    hs = HoneySession(ssh_port)
    if not hs.open():
        return None
    chunks = []
    try:
        for c in list(commands) + ["echo fin-1", "echo fin-2"]:
            hs.buf = b""
            hs.p.stdin.write((c + "\r").encode()); hs.p.stdin.flush()
            t_end = time.time() + settle
            while time.time() < t_end:
                hs._pump(0.5)
            chunks.append(hs.buf)
        waits = shell_waits(hs, hostname)
    finally:
        hs.close()
    from honey_ssh import ANSI
    return ANSI.sub(b"", b"".join(chunks)).decode("utf-8", "replace").replace("\r", ""), waits


def hostname_of(toml):
    return re.search(r'(?m)^hostname\s*=\s*"([^"]+)"', (ROOT / "persona" / toml).read_text(encoding="utf-8")).group(1)


def shell_waits(hs, hostname):
    """¿El shell de la persona ESPERA a los programas externos y su salida llega EN ORDEN?  Dos mediciones sobre la sesion ya abierta:
       · `sleep 2` no puede devolver el prompt antes de ~2 s;
       · `cat /etc/hostname; echo FIN""MARK` imprime el hostname ANTES de FINMARK.
    Lo encontro la persona SUSE (docs/management-plane.md §13.5): su bash 4.4 llama wait4(-1) y la libc deja el -1 en 32 bits (0x00000000ffffffff); el guest lo leia como el pid 4294967295, daba ECHILD
    y el shell no esperaba: `sleep 3` volvia al instante y la salida de `cat` llegaba con un comando de retraso.  Se usa la MISMA sesion que la lectura de señuelos: el señuelo admite 4 shells a la
    vez y un cliente SSH que muere no libera el suyo."""
    from honey_ssh import ANSI
    prompt = re.compile(rb"\n[^\n]*[#>$] $")
    hs.buf = b""; t0 = time.time()
    hs.p.stdin.write(b"sleep 2\r"); hs.p.stdin.flush()
    t_prompt = None
    while time.time() - t0 < 8:
        hs._pump(0.1)
        if prompt.search(ANSI.sub(b"", hs.buf)):
            t_prompt = time.time() - t0
            break
    hs.buf = b""
    hs.p.stdin.write(b'cat /etc/hostname; echo FIN""MARK\r'); hs.p.stdin.flush()
    t_end = time.time() + 4
    while time.time() < t_end:
        hs._pump(0.2)
    txt = ANSI.sub(b"", hs.buf).decode("utf-8", "replace").replace("\r", "")
    ih = re.search(r"(?m)^" + re.escape(hostname) + r"$", txt)
    im = re.search(r"(?m)^FINMARK$", txt)
    return {"sleep_s": round(t_prompt, 2) if t_prompt is not None else None, "ordered": bool(ih and im and ih.start() < im.start()), "salida": txt[:200]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18697)
    ap.add_argument("--only", nargs="*", default=os.environ.get("CANARY_PERSONAS", "").split(), help="solo estas personas (ID= de os-release): alpine debian fedora opensuse-leap · o CANARY_PERSONAS=\"opensuse-leap\" (el runner paralelo no pasa argumentos)")
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    live = vm_processes()
    if live: print(f"BLOCKED · hay una VM viva: {live}"); return 3

    state = tempfile.mkdtemp(prefix="canary-personas.")
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); ssh_port = s.getsockname()[1]
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    assert "enabled = true\n\n[telemetry]" in text, "el perfil de laboratorio cambio: no se encuentra [control]"
    text = text.replace("enabled = true\n\n[telemetry]", "enabled = true\nwrite = true\n\n[telemetry]")
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    inst = re.search(r'name = "([a-z0-9-]+)"', text).group(1)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    con = None

    def op(cmd, wait=3): con.send((cmd + "\r").encode()); time.sleep(wait)

    t_all = time.time()
    try:
        api = d.start()
        api.call("POST", "/api/v1/vm/start", {})
        shd.wait_guest(api, 120)
        con = shd.Console(a.port)
        check("la consola llega al login", con.wait_for("Contrasena", 240)); time.sleep(2)
        op(os.environ.get("SOTOS_OP_PW", "sotdeception"), 4)
        for _ in range(6): op("", 2)
        shd.wait_guest(api, 60)
        cfg = lambda: api.call("GET", "/api/v1/config")[1]
        c0 = cfg()
        check("la escritura esta disponible (hace falta para fijar la persona)", c0["write_enabled"] and c0["write_available"], c0)
        if c0["egress"] != "off":
            api.call("POST", "/api/v1/config/apply", {"changes": [{"param": "egress", "value": "off"}]})

        for idx, osid, toml in PERSONAS:
            if a.only and osid not in a.only:
                continue
            decoys = declared_decoys(toml)
            check(f"{osid} · la persona declara al menos un señuelo ({', '.join(decoys)})", len(decoys) >= 1)
            if idx != cfg()["persona"]:
                st, r = api.call("POST", "/api/v1/config/apply", {"changes": [{"param": "persona", "value": idx}], "confirm": True})
                check(f"{osid} · la persona se fija en caliente (indice {idx})", st == 200 and cfg()["persona"] == idx, (st, r))
            mark = head_seq(api)
            cmds = ["cat /etc/os-release"] + [f"cat {p}" for p in decoys] + [f"cat {p}" for p in NO_SENUELOS if p != "/etc/os-release"]
            res = session(ssh_port, cmds, hostname_of(toml))
            if not check(f"{osid} · la sesion de atacante entra y ejecuta", res is not None):
                continue
            tr, w = res
            m = re.search(r'(?m)^ID="?([a-z-]+)', tr)
            check(f"{osid} · la sesion ve esa distro (el cambio de persona llego al engaño)", m and m.group(1) == osid, m.group(1) if m else repr(tr[:300]))
            for p in decoys:
                marca = next(v for k, v in CONTENIDO.items() if p.endswith(k))
                check(f"{osid} · leer el señuelo {p} devuelve contenido (esta servido)", marca in tr and "No such file" not in tr, repr(tr[:300]))
            time.sleep(4)
            ev = events_since(api, mark)
            canary = [e for e in ev if (e.get("unmapped") or {}).get("sot_kind") == 12]
            paths = {(e.get("file") or {}).get("path") for e in canary}
            for p in decoys:
                check(f"{osid} · EL SENSOR EMITE sot_kind 12 para el señuelo {p}", p in paths, sorted(x for x in paths if x))
            rule = oracle.RULES["sotos-honeytoken-credential-read"]["match"]
            hits = {(e.get("file") or {}).get("path") for e in ev if rule(e)}
            for p in decoys:
                check(f"{osid} · y el oraculo de la regla Sigma «lee credenciales» lo da por hallazgo ({p})", p in hits, sorted(x for x in hits if x))
            check(f"{osid} · el shell ESPERA al programa externo: `sleep 2` no devuelve el prompt antes de ~2 s", w["sleep_s"] is not None and w["sleep_s"] >= 1.8, w)
            check(f"{osid} · y la salida de un programa externo llega ANTES del comando siguiente (no con un comando de retraso)", w["ordered"], w)
            if osid != "alpine":
                extra = sorted(x for x in paths if x and x not in decoys)
                check(f"{osid} · PRECISION: leer archivos que no son señuelos ({', '.join(NO_SENUELOS)}) no emite sot_kind 12", not extra, extra)
            else:
                info("alpine · la tabla canario (tier 2) emite por CADA lectura: la precision no se exige aca, solo que el señuelo salga")
    finally:
        try:
            if con: con.close()
        except Exception: pass
        d.stop()
        try: os.kill(int(open(os.path.join(state, inst, "qemu.pid")).read()), 9)
        except Exception: pass
        time.sleep(1); shutil.rmtree(state, ignore_errors=True)
    print(f"\n{len(FAILS)} fallas · {time.time() - t_all:.0f} s")
    print(f"=== SEÑUELOS POR PERSONA: {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
