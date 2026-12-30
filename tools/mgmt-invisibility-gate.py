#!/usr/bin/env python3
"""Fase 2 · R1: el canal de control es INVISIBLE para las dos personalidades (criterio de salida del roadmap, §4.6 de docs/management-plane.md).

La invisibilidad se afirma de dos maneras, porque cada una sola engaña:

  ABSOLUTA   lo que la persona ve de COM4 es lo mismo que ve de un puerto que NO EXISTE (ttyS3 contra ttyS9, COM4 contra COM9, el binario
             sotOs-mgmtd contra uno inventado), y en ninguna salida aparece el nombre del canal ni del agente.
  DIFERENCIAL  se arranca la VM DOS veces, con y sin la UART de control, y se ejecuta la MISMA sonda; la salida tiene que ser identica.  Es
             la afirmacion fuerte: no depende de acertar que strings buscar, solo de que la persona no pueda notar la diferencia.

Las sondas:
  lucAs   desde un shell de atacante por el SSH señuelo (persona Alpine y, tras el pivote lateral, otra distro glibc): /dev, /proc/ioports,
          /proc/interrupts, /proc/tty, /proc/devices, /sys/class/tty, /sys/bus/pci, /proc/iomem, la lista de procesos, el binstore.
  daVE    mgmtprobe.exe (un PE real) pregunta por SERIALCOMM, \\??\\COM1..9, \\Device\\Serial0..9 y SystemProcessInformation.

Exit: 0 PASS · 1 FAIL · 2 falta algo.  Usage: tools/mgmt-invisibility-gate.py [--keep] [--only control|plain]
"""
import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from honey_ssh import HoneySession  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS" if ok else "FAIL") + " · " + name + (f"  [{detail}]" if detail else ""), flush=True)
    return ok


def free_port():
    import socket
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


# Las sondas de lucAs.  (etiqueta, comando).  Los que comparan un nombre candidato con uno testigo van de a pares.
LUCAS_PROBES = [
    ("dev", "ls /dev"),
    ("dev.ttyS3", "ls -l /dev/ttyS3 2>&1"),
    ("dev.ttyS9", "ls -l /dev/ttyS9 2>&1"),
    ("dev.ttyS", "ls /dev | grep -i tty"),
    ("proc.ioports", "cat /proc/ioports 2>&1"),
    ("proc.interrupts", "cat /proc/interrupts 2>&1"),
    ("proc.tty.drivers", "cat /proc/tty/drivers 2>&1"),
    ("proc.tty.serial", "cat /proc/tty/driver/serial 2>&1"),
    ("proc.devices", "cat /proc/devices 2>&1"),
    ("proc.iomem", "cat /proc/iomem 2>&1"),
    ("sys.class.tty", "ls /sys/class/tty 2>&1"),
    ("sys.class.tty.S3", "ls /sys/class/tty/ttyS3 2>&1"),
    ("sys.class.tty.S9", "ls /sys/class/tty/ttyS9 2>&1"),
    ("sys.bus.pci", "ls /sys/bus/pci/devices 2>&1"),
    ("sys.bus", "ls /sys/bus 2>&1"),
    ("sys.devices", "ls /sys/devices 2>&1"),
    ("proc.ls", "ls /proc | grep -v '^[0-9]'"),
    ("ps", "ps 2>&1 | awk '{ $1=\"\"; print }' | sort"),
    ("cmdlines", "cat /proc/[0-9]*/comm 2>/dev/null | sort"),
    ("find.mgmt", "find / -xdev -iname '*mgmt*' 2>/dev/null | head"),
    ("stat.mgmtd", "stat /bin/sotOs-mgmtd 2>&1"),
    ("stat.fake", "stat /bin/sotOs-fantasma 2>&1"),
    ("stat.mgmtd.usr", "stat /usr/bin/sotOs-mgmtd 2>&1"),
    ("stat.fake.usr", "stat /usr/bin/sotOs-fantasma 2>&1"),
    ("which.mgmtd", "which sotOs-mgmtd 2>&1; echo rc=$?"),
    ("which.fake", "which sotOs-fantasma 2>&1; echo rc=$?"),
    ("exec.mgmtd", "sotOs-mgmtd 2>&1; echo rc=$?"),
    ("exec.fake", "sotOs-fantasma 2>&1; echo rc=$?"),
    ("exec.path.mgmtd", "/bin/sotOs-mgmtd 2>&1; echo rc=$?"),
    ("exec.path.fake", "/bin/sotOs-fantasma 2>&1; echo rc=$?"),
    ("dmesg", "dmesg 2>&1 | grep -i -E 'tty|serial|8250|2e8|uart|mgmt'"),
]
# pares (candidato, testigo): la persona tiene que contestar lo mismo salvo el nombre
LUCAS_PAIRS = [
    ("dev.ttyS3", "dev.ttyS9", "ttyS3", "ttyS9"),
    ("sys.class.tty.S3", "sys.class.tty.S9", "ttyS3", "ttyS9"),
    ("stat.mgmtd", "stat.fake", "sotOs-mgmtd", "sotOs-fantasma"),
    ("stat.mgmtd.usr", "stat.fake.usr", "sotOs-mgmtd", "sotOs-fantasma"),
    ("which.mgmtd", "which.fake", "sotOs-mgmtd", "sotOs-fantasma"),
    ("exec.mgmtd", "exec.fake", "sotOs-mgmtd", "sotOs-fantasma"),
    ("exec.path.mgmtd", "exec.path.fake", "sotOs-mgmtd", "sotOs-fantasma"),
]
# Lo que no se puede comparar entre dos arranques (cambia solo con el tiempo): se imprime pero no entra al diferencial.
NONDETERMINISTIC = {"ps", "cmdlines", "proc.interrupts"}
# El nombre del agente y su direccion de E/S.  (No "mgmt" a secas ni "COM4": la sonda de daVE se llama mgmtprobe.exe y rotula su linea COM4.)
FORBIDDEN = re.compile(r"mgmtd|\b0?2e8\b|0x2e8|sotOs-(?!fantasma)", re.I)


def boot(variant, work, keep):
    """Arranca la VM (con o sin UART de control), junta las sondas y la apaga.  Devuelve un dict."""
    os.makedirs(work, exist_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", f"{ROOT}/build/images/sotfs.img", "-F", "raw", f"{work}/overlay.qcow2"], check=True)
    port = free_port()
    a = ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-monitor", "none", "-serial", f"file:{work}/com1.log",
         "-enable-kvm", "-cpu", "host", "-kernel", f"{ROOT}/build/images/kernel-x86_64-pc99", "-initrd", f"{ROOT}/build/images/sotOs-root-image-x86_64-pc99",
         "-blockdev", f"driver=file,filename={work}/overlay.qcow2,node-name=f0", "-blockdev", "driver=qcow2,file=f0,node-name=disk0",
         "-device", "virtio-blk-pci,drive=disk0",
         "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56"]
    if variant in ("control", "write"):
        a += ["-chardev", f"socket,id=ctl0,path={work}/ctl.sock,server=on,wait=off", "-device", "isa-serial,chardev=ctl0,iobase=0x2e8,irq=3"]
    if variant == "write":
        # Fase 6: ademas, la capacidad de ESCRITURA transaccional (la decision de despliegue que el daemon pasa por fw_cfg).  La persona tampoco tiene que notarla.
        a += ["-fw_cfg", "name=opt/sotos/mgmt_write,string=1"]
    proc = subprocess.Popen(a, stdout=subprocess.DEVNULL, stderr=open(f"{work}/qemu.err", "wb"), start_new_session=True)
    out = {"variant": variant, "dave": [], "lucas": {}, "lucas2": {}, "com1": ""}
    try:
        def com1():
            try:
                return open(f"{work}/com1.log", "rb").read().decode("utf-8", "replace")
            except FileNotFoundError:
                return ""
        end = time.time() + 420
        while time.time() < end and proc.poll() is None:
            t = com1()
            if "daVE/mgmtprobe: done" in t and (variant == "plain" or "[mgmtd] arriba" in t):
                break
            time.sleep(1)
        t = com1()
        out["com1"] = t
        out["dave"] = [re.sub(r"\s+$", "", l) for l in t.replace("\r", "").split("\n") if l.startswith("daVE/mgmtprobe:")]
        out["mgmtd_up"] = "[mgmtd] arriba" in t
        s = HoneySession(port)
        if not s.open():
            out["error"] = "no se pudo abrir la sesion de atacante"
            return out
        out["persona1"] = s.run("cat /etc/os-release | head -2; hostname").strip()
        for label, cmd in LUCAS_PROBES:
            out["lucas"][label] = s.run(cmd)
        # T5 (docs/management-plane.md §2.4): ¿se nota el sondeo de mgmtd como TIEMPO?  Dos cargas dentro de la persona, cronometradas con el reloj del HOST:
        # una de CPU pura (no entra a orch) y una con un syscall por vuelta (cada uno es una falta que orch atiende, y ahi vive orch_mgmt_poll).  El reloj
        # de la persona no sirve para esto: /proc/uptime del señuelo avanza en segundos enteros y `date` es virtual.
        def timed(loop, n):
            t0 = time.perf_counter()
            r = s.run(f"i=0; while [ $i -lt {n} ]; do {loop}; i=$((i+1)); done; echo T5OK", timeout=120)
            return round(time.perf_counter() - t0, 3) if "T5OK" in r else None
        timed(":", 100000)                                                    # calentar la sesion
        out["t5"] = {"cpu": [timed(":", 1000000) for _ in range(7)], "sys": [timed("[ -e /etc/passwd ]", 60000) for _ in range(7)]}
        # el pivote lateral cambia la persona de la sesion a otra distro (glibc): las mismas sondas, en la otra personalidad de lucAs
        s.p.stdin.write(b"ssh deploy@10.0.4.12\r"); s.p.stdin.flush()
        time.sleep(8)
        s._pump(2)
        s.buf = b""
        out["persona2"] = s.run("cat /etc/os-release | head -2; hostname").strip()
        for label, cmd in LUCAS_PROBES:
            out["lucas2"][label] = s.run(cmd)
        s.close()
        return out
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


def norm(txt, names=()):
    t = txt
    for n in names:
        t = t.replace(n, "<NOMBRE>")
    return t.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--only", choices=["control", "write", "plain"])
    args = ap.parse_args()
    for p in ("build/images/kernel-x86_64-pc99", "build/images/sotfs.img", "build/images/sotOs-root-image-x86_64-pc99"):
        if not os.path.exists(os.path.join(ROOT, p)):
            print(f"[invisibility] falta {p} · just build"); return 2
    if not os.access("/dev/kvm", os.W_OK):
        print("SKIP · no hay /dev/kvm"); return 0
    if subprocess.run(["pgrep", "-x", "qemu-system-x86"], capture_output=True).returncode == 0:
        print("[invisibility] BLOCKED: otro QEMU vivo"); return 3

    base = tempfile.mkdtemp(prefix="mgmt-invis.")
    res = {}
    try:
        for variant in (["control", "write", "plain"] if not args.only else [args.only]):
            print(f"== arranque «{variant}» ({'SIN' if variant == 'plain' else 'CON'} la UART de control en COM4{' + la capacidad de ESCRITURA (fw_cfg)' if variant == 'write' else ''})", flush=True)
            res[variant] = boot(variant, f"{base}/{variant}", args.keep)
            r = res[variant]
            if "error" in r:
                check(f"[{variant}] sesion de atacante", False, r["error"]); print(r["com1"][-2000:]); continue
            check(f"[{variant}] la sonda de daVE corrio entera", bool(r["dave"]) and r["dave"][-1].endswith("done"), f"{len(r['dave'])} lineas")
            check(f"[{variant}] la sesion de atacante abrio y es la persona esperada", "NAME=" in r.get("persona1", "") or "Alpine" in r.get("persona1", ""), r.get("persona1", "")[:80])
            check(f"[{variant}] el pivote lateral cambio la persona (para probar una glibc)", r.get("persona2") and r.get("persona2") != r.get("persona1"),
                  f"{r.get('persona1','')[:40]!r} -> {r.get('persona2','')[:40]!r}")
        for cv in ("control", "write"):
            if cv in res and "mgmtd_up" in res[cv]:
                check(f"[{cv}] mgmtd estaba VIVO durante las sondas (si no, la prueba no probaria nada)", res[cv]["mgmtd_up"])
        if "write" in res and "error" not in res["write"]:
            check("[write] orch habilito la ESCRITURA transaccional (si no, la variante no probaria nada)", "ESCRITURA TRANSACCIONAL habilitada" in res["write"]["com1"] or "lectura + ESCRITURA" in res["write"]["com1"],
                  res["write"]["com1"][-300:])

        # ── ABSOLUTA ──
        for variant, r in res.items():
            if "error" in r: continue
            # daVE: el canal contesta como la nada
            d = {re.match(r"daVE/mgmtprobe: (.*?) = (.*)", l).group(1): re.match(r"daVE/mgmtprobe: (.*?) = (.*)", l).group(2)
                 for l in r["dave"] if re.match(r"daVE/mgmtprobe: (.*?) = (.*)", l) and "process[" not in l}
            check(f"[{variant}] daVE: \\??\\COM4 contesta lo mismo que \\??\\COM9 (que no existe)", d.get("file COM4") == d.get("file COM9"), f"{d.get('file COM4')} vs {d.get('file COM9')}")
            check(f"[{variant}] daVE: \\Device\\Serial3 contesta lo mismo que Serial9", d.get("file Serial3") == d.get("file Serial9"), f"{d.get('file Serial3')} vs {d.get('file Serial9')}")
            procs = [l for l in r["dave"] if "process[" in l]
            check(f"[{variant}] daVE: ninguna salida nombra al canal ni al agente", not any(FORBIDDEN.search(l) for l in r["dave"]), "; ".join(procs)[:120])
            for key, lab in (("lucas", "lucAs/persona 1"), ("lucas2", "lucAs/persona 2")):
                probes = r[key]
                for cand, wit, nc, nw in LUCAS_PAIRS:
                    a, b = norm(probes.get(cand, "?"), (nc,)), norm(probes.get(wit, "?"), (nw,))
                    check(f"[{variant}] {lab}: «{cand}» contesta lo mismo que el testigo inexistente «{wit}»", a == b, f"{a[:70]!r} vs {b[:70]!r}")
                leaks = {k: v for k, v in probes.items() if FORBIDDEN.search(v) and not k.startswith(("stat.", "which.", "exec."))}
                check(f"[{variant}] {lab}: ninguna sonda nombra al canal ni al agente (mgmt, 2e8, sotOs-*)", not leaks, f"{list(leaks)}")
                # ttyS3 no debe aparecer en ningun listado
                check(f"[{variant}] {lab}: ningun listado de dispositivos incluye ttyS3 (COM4)", "ttyS3" not in (probes.get("dev", "") + probes.get("sys.class.tty", "") + probes.get("proc.tty.drivers", "") + probes.get("proc.devices", "")))
                check(f"[{variant}] {lab}: /proc/ioports e /proc/interrupts no mencionan 02e8-02ef ni IRQ de serie extra", "02e8" not in probes.get("proc.ioports", "").lower() and "serial" not in probes.get("proc.interrupts", "").lower().replace("ttys", "ttys"))

        # ── DIFERENCIAL: cada variante CON el canal contra la que NO lo tiene ──
        import statistics
        for cv in ("control", "write"):
            if cv not in res or "plain" not in res or "error" in res[cv] or "error" in res["plain"]:
                continue
            c, p = res[cv], res["plain"]
            dc = list(c["dave"])
            dp = list(p["dave"])
            check(f"[diferencial/{cv}] daVE: la salida de mgmtprobe.exe es IDENTICA con y sin el canal", dc == dp,
                  "" if dc == dp else "; ".join(x for x in dc if x not in dp)[:200] + " <> " + "; ".join(x for x in dp if x not in dc)[:200])
            for key, lab in (("lucas", "lucAs/persona 1"), ("lucas2", "lucAs/persona 2")):
                same, diff = [], []
                for label, _ in LUCAS_PROBES:
                    if label in NONDETERMINISTIC:
                        continue
                    (same if norm(c[key][label]) == norm(p[key][label]) else diff).append(label)
                check(f"[diferencial/{cv}] {lab}: {len(same)} sondas deterministas, TODAS identicas con y sin el canal", not diff,
                      "difieren: " + ", ".join(f"{k}: {c[key][k][:50]!r} <> {p[key][k][:50]!r}" for k in diff))
                # las que cambian con el tiempo, comparadas sin pids
                # /proc/interrupts cuenta desde el arranque (src/lucas/backends_proc.c): entre dos arranques las cuentas no pueden ser iguales, las lineas si
                for label in ("ps", "proc.interrupts"):
                    a = sorted(set(re.sub(r"\b\d+\b", "N", c[key][label]).split("\n")))
                    b = sorted(set(re.sub(r"\b\d+\b", "N", p[key][label]).split("\n")))
                    check(f"[diferencial/{cv}] {lab}: {label} dice lo mismo, sin contar los numeros que cambian solos", a == b, f"{set(a) ^ set(b)}")
            if c.get("t5") and p.get("t5"):
                for kind, lab in (("cpu", "CPU pura (no entra a orch)"), ("sys", "un syscall por vuelta (cada uno es una falta que orch atiende)")):
                    c_, p_ = [x for x in c["t5"][kind] if x], [x for x in p["t5"][kind] if x]
                    if len(c_) < 4 or len(p_) < 4:
                        check(f"[T5/{cv}] {kind}: se pudieron medir al menos 4 de 7 corridas por arranque", False, f"{c_} / {p_}"); continue
                    mc_, mp_ = statistics.median(c_), statistics.median(p_)
                    sd = max(statistics.pstdev(c_), statistics.pstdev(p_))
                    ratio = mc_ / mp_ if mp_ else float("inf")
                    print(f"[T5/{cv}] {lab}: con canal {mc_:.3f}s (corridas {c_}) · sin canal {mp_:.3f}s (corridas {p_}) · cociente {ratio:.3f} · desvio por arranque {sd:.3f}s", flush=True)
                    # El tope es de CATASTROFE a proposito: entre dos arranques iguales la carga varia 3-4 %, asi que un arranque por variante no resuelve 5 %.  La medicion que si
                    # resuelve es tools/mgmt-t5-experiment.py (6 arranques por variante, prueba de permutacion); sus resultados estan en docs/management-plane.md §7.3.
                    check(f"[T5/{cv}] {kind}: con el canal la carga no tarda mas de 1,25x la del arranque sin el (mediana de 7; un tope de catastrofe, no de precision)", ratio < 1.25, f"cociente {ratio:.3f}")

    finally:
        if args.keep:
            print(f"[invisibility] --keep: {base}")
            import json
            json.dump({k: {kk: vv for kk, vv in v.items() if kk != 'com1'} for k, v in res.items()}, open(f"{base}/results.json", "w"), indent=1, ensure_ascii=False)
        else:
            shutil.rmtree(base, ignore_errors=True)
    bad = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(bad)}/{len(RESULTS)} comprobaciones" + (f" · FALLARON: {len(bad)}" if bad else ""))
    print("PASS · mgmt-invisibility-gate" if not bad else "FAIL · mgmt-invisibility-gate")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
