#!/usr/bin/env python3
"""lucAs · sonda diferencial de la ABI: señales entre procesos, esperas de señal, timers POSIX, timerfd, pidfd/waitid, inotify,
signalfd, timeouts de poll/epoll/select, parada/continuacion (SIGSTOP/SIGCONT · wait4 WUNTRACED/WCONTINUED · waitid · SIGCHLD
CLD_STOPPED/CONTINUED), una señal a un bucle sin syscalls, timerfd compartido por fork, pidfd_getfd y CPU consumida (times,
getrusage, clock_gettime(CPUTIME), timer_create sobre reloj de CPU, ITIMER_VIRTUAL); y la tercera tanda: un nanosleep o un
poll parados con SIGSTOP RETOMAN su plazo al continuar, epoll_wait vuelve con EINTR, poll con handler es EINTR (con y sin
SA_RESTART), read de un pipe y FUTEX_WAIT cortados por un handler (EINTR, o reiniciados con SA_RESTART), pidfd_getfd sobre
eventfd, inotify, signalfd y socket, y un read() bloqueante sobre un eventfd.  El MISMO binario
(src/test/lucas_abi_probe/abi_probe.c, sin libc, syscalls crudas) corre en este Linux y dentro del señuelo por una sesion
SSH real; cada linea `CHECK <nombre> <valor>` tiene que ser IDENTICA.  Una diferencia es un hecho medible que un programa
del atacante tambien veria.

Ademas, comprobaciones con las herramientas del propio señuelo (busybox ash):
  · `trap … USR1; kill -USR1 $$` → el trap corre (kill entrega una señal con handler);
  · `sleep 1 & wait`             → el builtin wait (sigsuspend + SIGCHLD) vuelve;
  · `timeout 1 sleep 5`          → termina en ~1 s con 143/124, no se cuelga;
  · `kill -STOP`/`-CONT` sobre un `sleep` de fondo → /proc lo muestra en T, continua y muere con 143.

Usage: tools/lucas-abi-probe-gate.py   (necesita /dev/kvm, cc, `just build` y ~4,5 GiB libres; una VM a la vez)
"""
import base64, os, pathlib, re, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

PORT = 18123
SLOG = "/tmp/sotos-lucas-abi-serial.log"
OUT = pathlib.Path("/tmp/sotos-lucas-abi")
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:600]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def parse(txt):
    d = {}
    for l in txt.splitlines():
        m = re.match(r"CHECK (\S+) (.*)$", l.strip())
        if m: d[m.group(1)] = m.group(2).strip()
    return d, ("DONE" in txt)


def main():
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    if subprocess.run(["pgrep", "-x", "qemu-system-x86"], capture_output=True).returncode == 0:
        print("BLOCKED · hay una VM viva"); return 3
    img = ROOT / "build/images"
    for f in ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img"):
        if not (img / f).exists(): print(f"SKIP · falta {f} (just build)"); return 0
    OUT.mkdir(exist_ok=True)
    src = ROOT / "src/test/lucas_abi_probe/abi_probe.c"
    binp = OUT / "abiprobe"
    cc = subprocess.run(["cc", "-O2", "-static", "-nostdlib", "-no-pie", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
                         "-ffreestanding", "-Wall", "-o", str(binp), str(src)], capture_output=True, text=True)
    if not check("la sonda compila", cc.returncode == 0, cc.stderr): return 1
    # --- referencia: ESTE Linux ---
    ref = subprocess.run([str(binp), str(binp)], capture_output=True, text=True, timeout=120)
    (OUT / "host.txt").write_text(ref.stdout)
    href, hdone = parse(ref.stdout)
    if not check("la referencia Linux corre entera", hdone and len(href) >= 20, ref.stdout[-400:]): return 1
    info(f"referencia: {len(href)} comprobaciones")

    q = subprocess.Popen(
        ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-serial", "stdio", "-enable-kvm", "-cpu", "host",
         "-kernel", str(img / "kernel-x86_64-pc99"), "-initrd", str(img / "sotOs-root-image-x86_64-pc99"),
         "-drive", f"file={img / 'sotfs.img'},format=raw,if=none,id=sd0", "-device", "virtio-blk-pci,drive=sd0",
         "-netdev", f"user,id=net0,hostfwd=tcp::{PORT}-:22", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:57"],
        stdin=subprocess.DEVNULL, stdout=open(SLOG, "wb"), stderr=subprocess.STDOUT)
    hs = None
    try:
        end = time.time() + 120
        while time.time() < end and b"N2 inbound LISTEN" not in open(SLOG, "rb").read(): time.sleep(1)
        if not check("la VM escucha en :22", b"N2 inbound LISTEN" in open(SLOG, "rb").read()): return 1
        time.sleep(2)
        hs = HoneySession(PORT)
        if not check("el atacante entra por SSH", hs.open()): return 1
        run = lambda c, t=40: hs.run(c, timeout=t).strip()
        last = lambda c: (run(c).splitlines() or [""])[-1].strip()

        # --- la sonda viaja en base64 por la propia sesion, en trozos que entran por el pty ---
        b64 = base64.b64encode(binp.read_bytes()).decode()
        run("rm -f /tmp/.ap.b64 /tmp/abiprobe")
        for i in range(0, len(b64), 900):
            run(f"printf '%s' '{b64[i:i+900]}' >> /tmp/.ap.b64", 20)
        o = run("base64 -d /tmp/.ap.b64 > /tmp/abiprobe && chmod +x /tmp/abiprobe && wc -c < /tmp/abiprobe")
        if not check("la sonda llega entera al señuelo", o.strip().split()[-1:] == [str(binp.stat().st_size)], o): return 1
        # Bajo `timeout`: si una comprobacion cuelga, el TERM la mata y la shell sigue; la salida parcial queda en el archivo.
        run("timeout 200 /tmp/abiprobe /tmp/abiprobe > /tmp/abi.out 2>&1; echo probe-rc=$?", 220)
        gout = run("cat /tmp/abi.out", 30)
        (OUT / "guest.txt").write_text(gout)
        gref, gdone = parse(gout)
        check("la sonda corre entera en el señuelo (DONE)", gdone, gout[-600:])
        for k, v in href.items():
            gv = gref.get(k, "<falta>")
            check(f"igual que Linux · {k}", gv == v, f"linux={v!r} sotOs={gv!r}")
        extra = set(gref) - set(href)
        check("el señuelo no inventa comprobaciones", not extra, sorted(extra))

        # --- herramientas del señuelo ---
        o = run("trap 'echo TRAP-CORRIO' USR1; kill -USR1 $$; echo rc=$?")
        check("ash: `trap … USR1; kill -USR1 $$` ejecuta el trap", "TRAP-CORRIO" in o and "rc=0" in o, o)
        t0 = time.time(); o = run("sleep 1 & wait; echo rc=$?"); dt = time.time() - t0
        check("ash: `sleep 1 & wait` vuelve con 0 (sigsuspend + SIGCHLD)", "rc=0" in o and dt < 20, f"{o} dt={dt:.1f}")
        t0 = time.time(); o = run("timeout 1 sleep 5; echo rc=$?"); dt = time.time() - t0
        check("busybox timeout: `timeout 1 sleep 5` termina en ~1 s", re.search(r"rc=(143|124)", o) is not None and dt < 15, f"{o} dt={dt:.1f}")
        o = run("sh -c 'kill -TERM $$'; echo rc=$?")
        check("un shell que se manda SIGTERM sin trap muere con 143", "rc=143" in o, o)
        # Control de trabajos: un proceso parado se ve en T, continua, y despues muere con la señal.
        o = run("sleep 5 & p=$!; kill -STOP $p; sleep 0.3; echo state=$(cut -d' ' -f3 /proc/$p/stat); kill -CONT $p; sleep 0.2; "
                "echo state2=$(cut -d' ' -f3 /proc/$p/stat); kill -TERM $p; wait $p; echo rc=$?")
        check("ash: `kill -STOP` deja el sleep en T, `kill -CONT` lo reanuda (S) y SIGTERM lo mata con 143",
              "state=T" in o and "state2=S" in o and "rc=143" in o, o)
        # El offset de un archivo abierto es de la DESCRIPCION, compartida por fork: dos hijos que escriben
        # por el mismo fd heredado escriben uno DESPUES del otro, no uno encima del otro.
        run("rm -f /tmp/.o.txt; (/bin/echo uno; /bin/echo dos; /bin/echo tres) > /tmp/.o.txt")
        o = run("cat /tmp/.o.txt; rm -f /tmp/.o.txt")
        check("fork comparte el offset del archivo: `(echo uno; echo dos; echo tres) > f` deja las tres lineas", o.split() == ["uno", "dos", "tres"], o)
    finally:
        try:
            if hs: hs.close()
        except Exception: pass
        q.kill(); q.wait()
    log = open(SLOG, "rb").read().decode("latin-1")
    cov = [l for l in log.splitlines() if l.startswith("[cov] ENOSYS")]
    check("ningun ENOSYS de cobertura durante la sonda", not cov, cov[:8])
    faults = [l for l in log.splitlines() if "VMFault" in l and "abiprobe" in l]
    check("la sonda no provoca VMFault", not faults, faults[:3])
    print("=== LUCAS ABI PROBE: " + ("PASS" if not FAILS else f"FAIL ({len(FAILS)})") + f" · detalle en {OUT} ===")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
