#!/usr/bin/env python3
"""M-BLK · make a virtio-blk request wait long ON PURPOSE, two different ways, and check that the
driver's diagnostic tells them apart.

The open item is the cause of one historical line,

    [virtio-blk] write sector 524288 TIMEOUT · status still 0xFF

and two explanations were never separated: the DEVICE took long (the host allocating blocks of a
fresh image was the guess), or the GUEST did not run (a vCPU without CPU on a loaded host).  The
wait loop measures time with the TSC, which keeps counting while the guest is stopped, so a count
of cycles alone reads the same for both.  The driver now also prints how many times the loop went
round (`vueltas`) and the longest jump between two samples (`salto_max`).  This tool provokes each
cause and reads those two numbers:

    slow-device   QEMU throttles writes on the drive.  The guest spins the whole time.
                  Expected: salto_max is a small part of the wait.
    stalled-vcpu  QEMU is stopped (SIGSTOP) for a few seconds, again and again.  The guest does not
                  run and the time appears at once between two samples.
                  Expected: salto_max is most of the wait.
    fresh-image   nothing is provoked: each boot gets a NEW sparse copy of the image, written in
                  place (no -snapshot), which is the condition of the historical incident.
                  Expected on a healthy host: no slow request at all.

It does not prove what happened on the day of the incident: that log had neither number.  It shows
that the next occurrence will be classifiable, and how often the guessed cause shows up here.

    blk-wait-repro.py --out evidence/blk-wait-<date> [--boots 3] [--fresh-boots 10]

Exit 0 if both provoked causes were seen and classified as themselves; 2 (INCONCLUSIVE) if a
provoked condition produced no slow request to classify; 1 if one was classified as the other.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGES = os.path.join(ROOT, "build", "images")

# The three lines blk_wait_used() prints once a request has crossed its budget (src/sotfs/storage_virtio_blk.c).
DONE = re.compile(r"\[virtio-blk\] (\w+) sector (\d+) completo igual · (\d+) Mciclos · vueltas=(\d+) salto_max=(\d+) Mciclos")
HUNG = re.compile(r"\[virtio-blk\] (\w+) sector (\d+) COLGADO · .*?despues de (\d+) Mciclos · vueltas=(\d+) salto_max=(\d+) Mciclos")
SLOW = re.compile(r"\[virtio-blk\] (\w+) sector (\d+) lento · ")

# Above this share of the wait in ONE jump, the guest was not running; below the other, it was spinning.  Between the two
# the line is not classified: a stall in the middle of a genuinely slow request is both.
STALL_SHARE = 0.5
SPIN_SHARE = 0.1


def classify(total_mcycles, max_gap_mcycles):
    """'stalled-vcpu', 'slow-device' or 'mixed' for one finished wait."""
    if total_mcycles <= 0:
        return "mixed"
    share = max_gap_mcycles / total_mcycles
    if share >= STALL_SHARE:
        return "stalled-vcpu"
    if share <= SPIN_SHARE:
        return "slow-device"
    return "mixed"


def parse(serial_text):
    """Every wait the driver reported: finished ('done'), given up ('hung'), and how many only warned."""
    waits = []
    for kind, rx in (("done", DONE), ("hung", HUNG)):
        for m in rx.finditer(serial_text):
            total, spins, gap = int(m.group(3)), int(m.group(4)), int(m.group(5))
            waits.append({"end": kind, "op": m.group(1), "sector": int(m.group(2)), "mcycles": total,
                          "spins": spins, "max_gap_mcycles": gap, "class": classify(total, gap)})
    return {"waits": waits, "warned": len(SLOW.findall(serial_text))}


def qemu_cmd(image, extra_drive=""):
    return ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-vga", "none", "-serial", "stdio",
            "-enable-kvm", "-cpu", "host",
            "-kernel", os.path.join(IMAGES, "kernel-x86_64-pc99"),
            "-initrd", os.path.join(IMAGES, "sotOs-root-image-x86_64-pc99"),
            "-drive", f"file={image},format=raw,if=none,id=sd0{extra_drive}",
            "-device", "virtio-blk-pci,drive=sd0",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56"]


def boot(cmd, seconds, stall=None):
    """Run one boot for `seconds`; `stall` = (stopped_s, running_s) stops and resumes QEMU in a loop."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    chunks = []
    t = threading.Thread(target=lambda: chunks.append(p.stdout.read()), daemon=True)
    t.start()
    t0 = time.monotonic()
    stops = 0
    try:
        if stall:
            time.sleep(1.0)          # let it reach the first disk requests
            while time.monotonic() - t0 < seconds and p.poll() is None:
                p.send_signal(signal.SIGSTOP)
                time.sleep(stall[0])
                p.send_signal(signal.SIGCONT)
                stops += 1
                time.sleep(stall[1])
        else:
            while time.monotonic() - t0 < seconds and p.poll() is None:
                time.sleep(0.2)
    finally:
        if p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.kill()
        p.wait()
        t.join(5)
    return (chunks[0] if chunks else b"").decode("utf-8", "replace"), stops


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--boots", type=int, default=3, help="boots per provoked condition")
    ap.add_argument("--fresh-boots", type=int, default=10)
    ap.add_argument("--seconds", type=int, default=40, help="how long each boot is left running")
    ap.add_argument("--bps-write", type=int, default=128, help="write throttle of the slow-device condition, bytes/s")
    a = ap.parse_args()

    src = os.path.join(IMAGES, "sotfs.img")
    for f in ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img"):
        if not os.path.exists(os.path.join(IMAGES, f)):
            sys.exit(f"blk-wait-repro: build/images/{f} is missing (just build)")
    os.makedirs(a.out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="sotos-blk-wait-")
    conditions = [
        ("slow-device", a.boots, f",throttling.bps-write={a.bps_write}", None),
        ("stalled-vcpu", a.boots, "", (3.0, 0.5)),
        ("fresh-image", a.fresh_boots, "", None),
    ]
    report = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "provenance": open(os.path.join(IMAGES, "PROVENANCE")).read() if os.path.exists(os.path.join(IMAGES, "PROVENANCE")) else None,
              "seconds_per_boot": a.seconds, "stall_share": STALL_SHARE, "spin_share": SPIN_SHARE, "conditions": {}}
    try:
        for name, n, drive, stall in conditions:
            rows = []
            for i in range(1, n + 1):
                img = os.path.join(work, f"{name}-{i}.img")
                subprocess.run(["cp", "--sparse=always", src, img], check=True)      # a new file: nothing of it is allocated twice
                serial, stops = boot(qemu_cmd(img, drive), a.seconds, stall)
                os.remove(img)
                with open(os.path.join(a.out, f"{name}-{i:02d}.serial.log"), "w") as f:
                    f.write(serial)
                r = parse(serial)
                r.update({"boot": i, "stops": stops, "serial_bytes": len(serial),
                          "reached_blk": "[virtio-blk] init done" in serial})
                rows.append(r)
                print(f"{name} {i}/{n}: warned={r['warned']} waits={[(w['class'], w['mcycles'], w['spins'], w['max_gap_mcycles']) for w in r['waits']]}", flush=True)
            report["conditions"][name] = rows
    finally:
        shutil.rmtree(work, ignore_errors=True)

    def classes(name):
        return [w["class"] for r in report["conditions"][name] for w in r["waits"]]

    slow, stalled, fresh = classes("slow-device"), classes("stalled-vcpu"), classes("fresh-image")
    wrong = [c for c in slow if c == "stalled-vcpu"] + [c for c in stalled if c == "slow-device"]
    if wrong:
        verdict, rc = "FAIL", 1
    elif "slow-device" not in slow or "stalled-vcpu" not in stalled:
        verdict, rc = "INCONCLUSIVE", 2
    else:
        verdict, rc = "PASS", 0
    report["summary"] = {"slow-device": slow, "stalled-vcpu": stalled, "fresh-image": fresh,
                         "fresh_boots_with_a_slow_request": sum(1 for r in report["conditions"]["fresh-image"] if r["warned"] or r["waits"]),
                         "verdict": verdict}
    with open(os.path.join(a.out, "report.json"), "w") as f:
        json.dump(report, f, indent=1)
    print(f"\nslow-device  -> {slow}\nstalled-vcpu -> {stalled}\nfresh-image  -> {fresh or 'no slow request'}"
          f" ({report['summary']['fresh_boots_with_a_slow_request']} of {a.fresh_boots} boots)\nBLK WAIT REPRO: {verdict}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
