#!/usr/bin/env python3
"""T5 (docs/management-plane.md §2.4) · ¿el canal de control cambia el TIEMPO de la maquina que el atacante mide?

Arranca la VM varias veces, alternando CON la UART de control (y por lo tanto con mgmtd) y SIN ella, y en cada arranque cronometra —con el
reloj del HOST— una carga de un syscall por vuelta dentro de la persona (60 000 vueltas de `[ -e /etc/passwd ]` por el SSH señuelo; cada
syscall es una falta que atiende orch).  Compara las medianas por arranque con una prueba de permutacion exacta.

Por que existe como experimento y no como gate: entre dos ARRANQUES iguales la carga varia ~3-4 %, asi que con un solo arranque por variante una
diferencia de 5 % es ruido o es real y no se sabe cual.  Hacen falta ~6 arranques por variante (~30 min).

Historia (docs/management-plane.md §7.3): la primera medicion dio +4,5 % con el canal (p = 0,13; 5 de 6 pares a favor).  La causa no era el
sondeo de orch ni los despertares de mgmtd sino el KERNEL: schedule() recorria los 64 bloques de control en CADA cambio de contexto mientras
hubiera CUALQUIER hilo dormido.  Con el arreglo (se recorre solo cuando vence el primero) el cociente paso a 0,989 (p = 0,58).

Usage: tools/mgmt-t5-experiment.py [--boots 6]      Necesita KVM, las imagenes y ssh.
"""
import argparse
import itertools
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from honey_ssh import HoneySession  # noqa: E402

LOOP = "i=0; while [ $i -lt 60000 ]; do [ -e /etc/passwd ]; i=$((i+1)); done; echo T5OK"


def one_boot(variant, runs=9):
    work = tempfile.mkdtemp(prefix="mgmt-t5.")
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", f"{ROOT}/build/images/sotfs.img", "-F", "raw", f"{work}/o.qcow2"], check=True)
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]
    a = ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-monitor", "none", "-serial", f"file:{work}/com1.log", "-enable-kvm", "-cpu", "host",
         "-kernel", f"{ROOT}/build/images/kernel-x86_64-pc99", "-initrd", f"{ROOT}/build/images/sotOs-root-image-x86_64-pc99",
         "-blockdev", f"driver=file,filename={work}/o.qcow2,node-name=f0", "-blockdev", "driver=qcow2,file=f0,node-name=disk0",
         "-device", "virtio-blk-pci,drive=disk0",
         "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56"]
    if variant == "control":
        a += ["-chardev", f"socket,id=ctl0,path={work}/ctl.sock,server=on,wait=off", "-device", "isa-serial,chardev=ctl0,iobase=0x2e8,irq=3"]
    p = subprocess.Popen(a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        end = time.time() + 300
        while time.time() < end:
            try:
                t = open(f"{work}/com1.log", "rb").read().decode("utf-8", "replace")
            except FileNotFoundError:
                t = ""
            if "daVE/mgmtprobe: done" in t and (variant == "plain" or "[mgmtd] arriba" in t):
                break
            time.sleep(1)
        s = HoneySession(port)
        if not s.open():
            return None
        s.run(LOOP.replace("60000", "20000"), timeout=60)                  # calentar
        res = []
        for _ in range(runs):
            t0 = time.perf_counter()
            r = s.run(LOOP, timeout=120)
            if "T5OK" in r:
                res.append(time.perf_counter() - t0)
        s.close()
        return statistics.median(res) if len(res) >= runs // 2 else None
    finally:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--boots", type=int, default=6, help="arranques POR VARIANTE")
    args = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK):
        print("SKIP · no hay /dev/kvm"); return 0
    med = {"control": [], "plain": []}
    for i in range(args.boots):
        for v in (("control", "plain") if i % 2 == 0 else ("plain", "control")):     # alternados: la deriva del host no se carga a una sola variante
            m = one_boot(v)
            if m is None:
                print(f"arranque {i} {v}: sin medicion"); continue
            med[v].append(m)
            print(f"arranque {i} {v}: mediana {m:.3f} s", flush=True)
    c, p = med["control"], med["plain"]
    if len(c) < 3 or len(p) < 3:
        print("FAIL · muy pocos arranques medidos"); return 1
    mc, mp = statistics.mean(c), statistics.mean(p)
    allv, n = c + p, len(c)
    obs = mc - mp
    cnt = tot = 0
    for idx in itertools.combinations(range(len(allv)), n):
        a = [allv[i] for i in idx]
        b = [allv[i] for i in range(len(allv)) if i not in idx]
        tot += 1
        cnt += abs(statistics.mean(a) - statistics.mean(b)) >= abs(obs) - 1e-12
    pv = cnt / tot
    print(f"\ncon el canal {mc:.4f} s · sin el {mp:.4f} s · cociente {mc / mp:.4f} ({(mc / mp - 1) * 100:+.1f} %) · permutacion p = {pv:.3f} ({tot} reparticiones)")
    print(f"desvio entre arranques: con {statistics.pstdev(c):.4f} · sin {statistics.pstdev(p):.4f}")
    ok = mc / mp < 1.03 or pv > 0.2
    print(("PASS" if ok else "FAIL") + " · el canal de control no se distingue del ruido entre arranques (cociente < 1,03, o p > 0,2)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
