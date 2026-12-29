#!/usr/bin/env python3
"""La consola web de sotOs: un servidor local que lee el estado del repositorio y lanza las comprobaciones.

    python3 tools/console/server.py [--port 8765]        (o: just console)

Solo escucha en 127.0.0.1. Cada arranque genera una clave que la página lleva dentro; sin ella no se
lanza ni se detiene nada. Lo que se puede lanzar: las recetas que lista `just --summary`, sin
argumentos, y las acciones fijas de ACTIONS, sueltas o en una escalera (varias en orden; la primera
que falla corta). Una tarea a la vez; las demás esperan en una cola. Cambia el estado de un ítem de
la lista de trabajo o añade uno, en el archivo del árbol, sin confirmar nada. No hace commit ni push, y no
arranca Windows: de eso muestra el comando para copiarlo.
Estado propio (preferencias, registros de las tareas): build/console/, fuera de git.
"""
import argparse, json, os, re, secrets, signal, statistics, subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
STATE = ROOT / "build" / "console"
JOBS = STATE / "jobs"
PREFS = STATE / "prefs.json"
BACKLOG = ROOT / "tools/night/backlog.md"
NIGHT = ROOT / "build" / "night"          # stage logs a night shift or a campaign by hand left there: the dashboard reads them as runs too
ESTADOS = ("todo", "proposed", "needs-human", "blocked", "done")
AREAS = {"sothyper": ("H", "## Kernel"), "kernel": ("K", "## sotOs"), "sotos": ("S", "## Entorno")}      # area -> id letter, the heading its items end before
MEDIA = Path(os.environ.get("MEDIA", str(Path.home() / ".local/share/sotos-guest")))
TOKEN = secrets.token_urlsafe(24)
ENV = "set -a; [ -f tools/night/night.env ] && . tools/night/night.env; set +a; "
ACTIONS = {
    "tidy": ("Puerta de orden (tidy)", "bash tools/tidy-gate.sh"),
    "metal-iso": ("Construir la ISO de medida", 'GUEST_BZIMAGE="$LINUX_BZIMAGE" bash sotkernel/tools/make_baremetal_iso.sh "$HOME/.local/share/sotos-guest/sothyper-metal.iso"'),
    "metal-rehearsal": ("Ensayar la ISO bajo UEFI", 'bash sotkernel/tools/baremetal_guest_test.sh "$LINUX_BZIMAGE"'),
    "kernel-novmx": ("Compilar el kernel sin el módulo de VM", "cd sotkernel/tools && bash build_kernel.sh /tmp/sotk-novmx.elf"),
    # the Linux guest of the boot test, on the VM module, with its console as the output; it ends by itself (QEMU exits 33 when all went well)
    "linux-guest": ("Arrancar el invitado Linux sobre sotHyper", 'cd sotkernel/tools && bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-console-vmm.elf >/dev/null && '
                    "SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-console-vmk.elf >/dev/null && "
                    "{ timeout 120 qemu-system-x86_64 -kernel /tmp/sotk-console-vmk.elf -initrd /tmp/sotk-console-vmm.elf -display none -serial stdio "
                    "-device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -enable-kvm -cpu host -smp 1 -m 1024; rc=$?; "
                    'echo; if [ $rc = 33 ]; then echo "OK   · el invitado terminó (QEMU salió con 33)"; else echo "FAIL · QEMU salió con $rc, se esperaba 33"; exit 1; fi; }'),
}
DEFAULT_PREFS = {"theme": "dark", "accent": "#F2A33A", "density": "comfortable", "refresh": 10, "notify": False,
                 "pinned": ["test", "test-sotkernel-boot", "sotkernel-loc", "repo-check", "doctor"],
                 "tiles": {"git": True, "budget": True, "jobs": True, "backlog": True, "invariants": True, "health": True}, "backlog_filter": "abiertos",
                 "pipelines": {"Escalera rápida": ["tidy", "repo-check", "test"],
                               "Escalera completa": ["tidy", "repo-check", "test", "kernel-novmx", "test-sotkernel-boot"]}}
# What the dashboard reads out of a run's output: id, what it is, unit, the line that carries it (one group), and a limit it is drawn against.
MEASURES = [
    ("vmx_hidden", "Raíz VMX: lo que ve el invitado", "ticks", r"VMX root: rdtsc;cpuid;rdtsc costs (\d+) ticks to the guest", None),
    ("vmx_raw", "Raíz VMX: coste real de la salida", "ticks", r"VMX root: rdtsc;cpuid;rdtsc costs \d+ ticks to the guest \(the exit costs (\d+) as it is", None),
    ("linux_best", "Linux: mejor caso", "ticks", r"Linux guest: rdtsc;cpuid;rdtsc costs a process (\d+) ticks at best", ("pafish", 1000)),
    ("linux_median", "Linux tras una pausa: mediana", "ticks", r"after a pause costs a process (\d+) ticks \(median", ("pafish", 1000)),
    ("linux_mean", "Linux tras una pausa: media", "ticks", r"\(median of ten; mean (\d+)", ("pafish", 1000)),
    ("linux_traced", "Linux con una instrucción trazada", "ticks", r"a traced instruction \(two exits to the monitor\) costs the process (\d+) ticks", None),
    ("host_tests", "Pruebas de host que pasan", "pruebas", r"(\d+)/\d+ passed", None),
    ("tcb", "TCB de anillo 0", "líneas", r"TCB \(Ring 0, production image\) = (\d+) lines", ("presupuesto", 10000)),
]
MUT = os.environ.get("MUT_CONSOLE", "")      # a deliberate defect, for the test's mutants only

lock = threading.Lock()
job = None            # the running job: {"id", "proc", ...}
queue = []            # what runs after it, in order: {"action"} or {"pipeline"}, with "label"
cache = {}


def sh(args, timeout=20):
    try:
        return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def cached(key, ttl, fn):
    hit = cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    val = fn()
    cache[key] = (time.time(), val)
    return val


def recipes():
    return cached("recipes", 300, lambda: sorted(sh(["just", "--summary"]).split()))


def git_state():
    head = sh(["git", "log", "-8", "--format=%h\t%s\t%cr"]).strip().splitlines()
    ab = sh(["git", "rev-list", "--left-right", "--count", "origin/main...HEAD"]).split()
    return {"branch": sh(["git", "branch", "--show-current"]).strip() or "sin rama · " + sh(["git", "rev-parse", "--short", "HEAD"]).strip(),
            "dirty": len(sh(["git", "status", "--short"]).splitlines()),
            "behind": int(ab[0]) if len(ab) == 2 else None, "ahead": int(ab[1]) if len(ab) == 2 else None,
            "commits": [dict(zip(("id", "msg", "when"), l.split("\t"))) for l in head if l.count("\t") == 2],
            "night": [b.strip() for b in sh(["git", "branch", "--list", "night/*", "--format=%(refname:short)"]).splitlines()]}


def changes():
    """The working tree against HEAD: what is not committed yet.  Read only."""
    diff = sh(["git", "diff", "HEAD", "--no-color", "--stat=120", "--patch"], 30)
    return {"status": sh(["git", "status", "--short"]).splitlines(), "diff": diff[:400000], "cut": len(diff) > 400000}


def budget():
    out = sh([sys.executable, "sotkernel/tools/loc.py", "--modules", "--budget", "10000"], 60)
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+) / (\d+)\s+(.*)", line)
        if m:
            rows.append({"used": int(m[1]), "cap": int(m[2]), "name": m[3].strip()})
    return rows


def backlog():
    path = BACKLOG
    items, cur = [], None
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"### ([A-Z]+-\d+) · (.*)", line)
        if m:
            cur = {"id": m[1], "title": m[2], "area": "", "estado": "", "riesgo": "", "body": []}
            items.append(cur)
        elif line.startswith("## "):
            cur = None
        elif cur is not None:
            f = re.match(r"- (área|estado|riesgo): (.*)", line)
            if f:
                cur[{"área": "area"}.get(f[1], f[1])] = f[2].strip()
            elif line.strip():
                cur["body"].append(line)
    known = set(recipes())
    for it in items:
        it["body"] = "\n".join(it["body"])
        named = dict.fromkeys(re.findall(r"\bjust ([a-z0-9][a-z0-9-]*)", it["body"]))     # the recipes its text names, once each, in order:
        it["gates"] = [r for r in named if r in known or MUT == "gates-any"][:8]        # only real ones can be run from the item
    return items


def media():
    files, results = [], []
    if MEDIA.is_dir():
        for p in sorted(MEDIA.iterdir()):
            if p.is_file() and p.suffix in (".img", ".iso"):
                files.append({"name": p.name, "bytes": p.stat().st_size, "disk": p.stat().st_blocks * 512})
        for d in sorted((MEDIA / "results").glob("*")):
            if d.is_dir():
                results.append({"name": d.name, "files": sorted(f.name for f in d.iterdir() if f.is_file())})
    return {"dir": str(MEDIA), "files": files, "results": results}


def night():
    base = ROOT / "build/night"
    days = sorted(d.name for d in base.iterdir() if d.is_dir() and re.match(r"\d{4}-\d\d-\d\d$", d.name)) if base.is_dir() else []
    last = days[-1] if days else None
    report = (base / last / "report.md").read_text(encoding="utf-8", errors="replace")[:20000] if last and (base / last / "report.md").exists() else ""
    timer = {"enabled": "activado", "disabled": "instalado, sin activar"}.get(sh(["systemctl", "--user", "is-enabled", "sotos-night.timer"]).strip(), "no instalado")
    return {"days": days, "last": last, "report": report, "timer": timer}


def job_meta(jid):
    try:
        return json.loads((JOBS / (jid + ".json")).read_text())
    except (OSError, ValueError):
        return None


def resolve(action):
    if action in ACTIONS:
        return ACTIONS[action]
    if action in recipes() or MUT == "any-action":
        return "just " + action, "exec just " + action
    return None


def counts(text):
    out = {"ok": len(re.findall(r"^OK\b", text, re.M)), "fail": len(re.findall(r"^FAIL\b", text, re.M)), "skip": len(re.findall(r"^SKIP\b", text, re.M))}
    m = re.search(r"(\d+)/(\d+) passed", text)
    if m:
        out["passed"] = m[0]
    return out


def measures(text):
    out = {}
    for mid, _, _, pat, _ in MEASURES:
        m = re.search(pat, text)
        if m:
            out[mid] = int(m[1])
    return out


def guest_kernel(text):
    """Which Linux guest kernel a run booted, read off the line guest_kernel_id.sh prints before the Linux stages.  None: the run has no such line
    (it booted no Linux, or it is older than the line).  `pinned` is false for a reference kernel and for one that is not in guest-kernel.lock."""
    if MUT == "guest-none":
        return None
    m = re.search(r"^OK\s*· Linux guest kernel: (\S+) \(sha256 ([0-9a-f]+)…\), (the one|a REFERENCE)", text, re.M)
    if m:
        return {"name": m[1], "sum": m[2], "role": "stages" if m[3] == "the one" else "reference", "pinned": m[3] == "the one" or MUT == "guest-reference-is-pinned"}
    m = re.search(r"^FAIL\s*· Linux guest kernel: sha256 ([0-9a-f]+) is not in guest-kernel\.lock", text, re.M)
    return {"name": "", "sum": m[1][:16], "role": "unknown", "pinned": False} if m else None


def stage_map(text):
    """Each stage a log reports and how it went, its numbers masked so a stage has one name in every run; a name said twice gets a count."""
    out, seen = {}, {}
    for m in re.finditer(r"^(OK|FAIL|SKIP)\s*· (.*)$", text, re.M):
        name = re.sub(r"\d+", "N", m[2])[:220]
        seen[name] = seen.get(name, 0) + 1
        out[name if seen[name] == 1 else f"{name} ({seen[name]})"] = m[1]
    return out


def stage_changed(got):
    """Did a stage go different ways across runs?  `got` is its result in each run, oldest first, "-" where the run has no stage of that
    name.  Two different results say so.  So does a run without it BETWEEN two runs with it: that is how a stage whose name carries
    its verdict shows ("... met in this boot" one run, "... NOT met" the next).  A stage that only the newer runs have is new, and one
    that only the older runs have was removed or renamed, or the last run was cut short: neither changed its mind."""
    seen = [i for i, g in enumerate(got) if g != "-"]
    return len({got[i] for i in seen}) > 1 or (bool(seen) and "-" in got[seen[0]:seen[-1] + 1])


def step_parts(text, total):
    """A job's log cut into its steps: a ladder or a campaign writes a heading before each."""
    parts = re.split(r"^=== (?:paso|corrida) \d+ de \d+: .* ===$", text, flags=re.M) if total > 1 else [text]
    return parts[1:] if len(parts) > 1 else [text]


def read_text(f):
    try:
        return f.read_text(errors="replace") if f.stat().st_size < 8 << 20 else ""
    except OSError:
        return ""


def night_runs():
    """The stage logs under build/night/<date>/<item>/: one run each.  Its time is the file's; rc and seconds come from a summary.txt beside it when
    that has a line for it ("run1 rc=0 secs=294"), else the seconds are unknown and the result is read off the FAIL lines."""
    out = []
    for f in sorted(NIGHT.glob("*/*/*.log")) if NIGHT.is_dir() else []:
        text = read_text(f)
        c = counts(text)
        if not (c["ok"] or c["fail"] or c["skip"]):
            continue
        m = re.search(rf"^{re.escape(f.stem)} rc=(-?\d+) secs=(\d+)", read_text(f.parent / "summary.txt"), re.M)
        rc, secs = (int(m[1]), int(m[2])) if m else (1 if c["fail"] else 0, None)
        boot = "correct kernel boots" in text
        rel = str(f.relative_to(NIGHT))
        out.append({"id": "registro:" + rel, "src": "registro", "path": rel, "action": "test-sotkernel-boot" if boot else "registro:" + f.parent.name,
                    "label": "just test-sotkernel-boot" if boot else f.parent.name + " (registro)", "at": f.stat().st_mtime, "secs": secs, "rc": rc, "inferred": m is None,
                    "stopped": False, "good": rc == 0 and not c["fail"], "ok": c["ok"], "fail": c["fail"], "skip": c["skip"], "m": measures(text), "g": guest_kernel(text)})
    return out


def runs():
    """Every saved execution: one per step of a job (a ladder's steps and a campaign's runs one by one), and the stage logs under build/night."""
    out = []
    for p in sorted(JOBS.glob("*.json"))[-600:] if JOBS.is_dir() else []:
        m = job_meta(p.stem)
        steps = [d for d in (m or {}).get("steps", []) if isinstance(d, dict) and "action" in d]
        parts, at = None, (m or {}).get("start", 0)
        for i, d in enumerate(steps):
            if "m" not in d or "g" not in d:  # a job saved before the measures, or the guest kernel, were kept: read them out of its log
                parts = parts if parts is not None else step_parts(read_text(p.with_suffix(".log")), m.get("total", 1))
                d = {"m": measures(parts[i]) if i < len(parts) else {}, "g": guest_kernel(parts[i]) if i < len(parts) else None} | d
            at += d.get("secs", 0)
            out.append({"id": f"{m['id']}#{i}", "job": m["id"], "step": i, "of": m.get("total", 1), "src": "consola", "action": d["action"], "label": d.get("label", d["action"]), "at": at,
                        "secs": d.get("secs"), "rc": d.get("rc"), "stopped": bool(m.get("stopped")) and i == len(steps) - 1, "good": d.get("rc") == 0 and not d.get("fail"),
                        "ok": d.get("ok", 0), "fail": d.get("fail", 0), "skip": d.get("skip", 0), "m": d["m"], "g": d["g"]})
    return sorted(out + cached("night-runs", 15, night_runs), key=lambda r: r["at"])


def run_text(r):
    if r["src"] == "registro":
        return read_text(NIGHT / r["path"])
    parts = step_parts(read_text(JOBS / (r["job"] + ".log")), r["of"])
    return parts[r["step"]] if r["step"] < len(parts) else ""


def metrics(days=0, action=""):
    """The dashboard's numbers over the last `days` days (0: everything kept), for every action or for one.  A stopped run is a run, but it is neither
    a success nor a failure: it is left out of the rate, as in the health card."""
    now, every = time.time(), runs()
    rs = [r for r in every if not days or r["at"] >= now - days * 86400]
    acts = {}
    for r in rs:
        a = acts.setdefault(r["action"], {"action": r["action"], "label": r["label"], "runs": 0, "good": 0, "counted": 0, "secs": [], "launch": resolve(r["action"]) is not None})
        counted = not r["stopped"] or MUT == "metrics-stopped-counts"
        a["runs"] += 1
        a["counted"] += counted
        a["good"] += counted and r["good"]
        a["secs"] += [r["secs"]] if r["secs"] is not None and r["good"] else []
        a["last"] = {k: r[k] for k in ("good", "stopped", "at", "rc", "skip", "fail")}
    for a in acts.values():
        a["median"] = round(statistics.median(a["secs"]), 1) if a["secs"] else None
        del a["secs"]
    sel = [r for r in rs if not action or r["action"] == action]
    counted = [r for r in sel if not r["stopped"] or MUT == "metrics-stopped-counts"]
    days_out = {}
    for r in sel:
        d = days_out.setdefault(time.strftime("%Y-%m-%d", time.localtime(r["at"])), {"good": 0, "bad": 0, "stopped": 0})
        d["stopped" if r["stopped"] else "good" if r["good"] else "bad"] += 1
    unstable, compared = [], 0
    if action and MUT != "metrics-unstable-none":       # the stages that did not go the same way in every one of the last twelve runs of this action
        maps = [(r, stage_map(run_text(r))) for r in sel[-12:]]
        maps = [(r, sm) for r, sm in maps if sm]
        compared = len(maps)
        for name in sorted({n for _, sm in maps for n in sm}):
            got = [sm.get(name, "-") for _, sm in maps]
            if stage_changed(got) or (MUT == "metrics-new-is-unstable" and len(set(got)) > 1):
                unstable.append({"stage": name, "runs": got})
    guests = []          # the guest kernels the selected runs booted, in the order they first appear; a run with none is not in any
    for r in sel:
        g = r.get("g")
        if g:
            e = next((x for x in guests if (x["name"], x["sum"]) == (g["name"], g["sum"])), None)
            if e is None:
                guests.append(e := g | {"runs": 0, "first": r["at"]})
            e["runs"] += 1
            e["last"] = r["at"]
    expected = {}
    for r in every:
        if r["good"] and r["secs"] is not None:
            expected.setdefault(r["action"], []).append(r["secs"])
    return {"runs": sel[-60:], "shown": min(len(sel), 60), "actions": sorted(acts.values(), key=lambda a: -a["last"]["at"]),
            "totals": {"runs": len(sel), "counted": len(counted), "good": sum(r["good"] for r in counted), "stopped": sum(r["stopped"] for r in sel), "secs": round(sum(r["secs"] or 0 for r in sel)),
                       "unknown_secs": sum(r["secs"] is None for r in sel), "from_logs": sum(r["src"] == "registro" for r in sel)},
            "days": [{"day": k} | v for k, v in sorted(days_out.items())][-30:], "unstable": unstable[:40], "compared": compared, "guests": guests,
            "measures": [{"id": i, "name": n, "unit": u, "limit": {"name": lim[0], "v": lim[1]} if lim else None} for i, n, u, _, lim in MEASURES],
            "expected": {a: round(statistics.median(v), 1) for a, v in expected.items()}}


def work(j, steps):
    """Run the steps in order, into one log; the first that fails ends the run (a ladder is climbed from the bottom)."""
    global job
    logp = JOBS / (j["id"] + ".log")
    rc, done, first_bad = 0, [], 0
    for i, (action, label, cmd) in enumerate(steps):
        with open(logp, "ab") as log:
            if len(steps) > 1:
                log.write(f"\n=== {'corrida' if j.get('campaign') else 'paso'} {i + 1} de {len(steps)}: {label} ===\n".encode())
                log.flush()
            at = log.tell()
            t0 = time.time()
            with lock:
                if j.get("stopped"):
                    break
                j["proc"] = subprocess.Popen(["bash", "-c", ENV + cmd], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
                j["step"] = i
            rc = j["proc"].wait()
        with open(logp, "rb") as fh:
            fh.seek(at)
            part = fh.read().decode(errors="replace")
        done.append({"action": action, "label": label, "rc": rc, "secs": round(time.time() - t0, 1), "m": measures(part), "g": guest_kernel(part)} | counts(part))
        first_bad = first_bad or rc
        if rc != 0 and (not j.get("campaign") or MUT == "campaign-stops"):
            break
    rc = first_bad if j.get("campaign") and not j.get("stopped") else rc
    meta = {k: j[k] for k in ("id", "action", "label", "start")}
    meta.update(end=time.time(), rc=rc if not j.get("stopped") else -15, steps=done, total=len(steps), stopped=bool(j.get("stopped")), campaign=bool(j.get("campaign")))
    for k in ("ok", "fail", "skip"):
        meta[k] = sum(d[k] for d in done)
    passed = [d["passed"] for d in done if "passed" in d]
    if passed:
        meta["passed"] = passed[-1]
    (JOBS / (j["id"] + ".json")).write_text(json.dumps(meta))
    with lock:
        if job is j:
            job = None
        nxt = queue.pop(0) if queue else None
    if nxt:                                   # a queued entry that no longer resolves (a ladder deleted meanwhile) is dropped, and the one after it runs
        while nxt and start(nxt.get("action"), nxt.get("pipeline"), times=nxt.get("times", 1))[0] != 200:
            with lock:
                nxt = queue.pop(0) if queue else None


def start(action=None, pipeline=None, enqueue=False, times=1):
    """One action, a ladder, or one action `times` times over (a campaign: every run is made, a failure does not cut it short)."""
    global job
    times = times if isinstance(times, int) and not isinstance(times, bool) else 1
    if pipeline is not None and times != 1 or not 1 <= times <= 20:
        return 400, {"error": "una campaña repite una sola acción, de 1 a 20 veces"}
    if pipeline is not None:
        names = prefs()["pipelines"].get(pipeline)
        if not isinstance(names, list) or not names:
            return 400, {"error": "esa escalera no existe o está vacía"}
        label, slug = pipeline, "escalera"
    else:
        names, label, slug = [action], None, action
    steps = []
    for n in names:
        r = resolve(str(n))
        if r is None:
            return 400, {"error": "acción desconocida: " + str(n)}
        steps.append((str(n), r[0], r[1]))
    if times > 1:
        label, steps = f"{steps[0][1]} × {times}", steps * times
    with lock:
        if job is not None and enqueue:
            if len(queue) >= 20:
                return 409, {"error": "la cola está llena"}
            queue.append(({"pipeline": pipeline} if pipeline is not None else {"action": action, "times": times}) | {"label": label or steps[0][1]})
            return 202, {"queued": len(queue)}
        if job is not None:
            return 409, {"error": "ya hay una tarea en marcha: " + job["label"]}
        JOBS.mkdir(parents=True, exist_ok=True)
        jid = time.strftime("%Y%m%d-%H%M%S-") + re.sub(r"[^a-z0-9-]", "", slug.lower())
        (JOBS / (jid + ".log")).write_bytes(b"")
        job = {"id": jid, "action": action or pipeline, "label": label or steps[0][1], "start": time.time(), "proc": None, "step": 0, "total": len(steps),
               "campaign": times > 1}
        threading.Thread(target=work, args=(job, steps), daemon=True).start()
        return 200, {"id": jid}


def stop(jid):
    with lock:
        j = job
        if j is None or j["id"] != jid:
            return 404, {"error": "esa tarea no está en marcha"}
        j["stopped"] = True
        if j["proc"] is not None and j["proc"].poll() is None:
            os.killpg(j["proc"].pid, signal.SIGTERM)      # only what this server started
    return 200, {"stopped": jid}


def backlog_set(item, estado):
    """Change one item's state line.  The file is the person's working tree: nothing is committed."""
    if estado not in ESTADOS or not re.fullmatch(r"[A-Z]+-\d+", item or ""):
        return 400, {"error": "estado o ítem inválido"}
    lines = BACKLOG.read_text(encoding="utf-8").split("\n")
    inside = False
    for i, line in enumerate(lines):
        if line.startswith("### "):
            inside = line.startswith(f"### {item} ")
        elif inside and line.startswith("- estado:"):
            lines[i] = "- estado: " + estado
            BACKLOG.write_text("\n".join(lines), encoding="utf-8")
            return 200, {"id": item, "estado": estado}
    return 404, {"error": "no existe ese ítem"}


def backlog_add(b):
    one = lambda k, n: (str(b.get(k, "")).strip() if MUT == "multiline" else " ".join(str(b.get(k, "")).split()))[:n]      # one line each: a field cannot start a heading or another item
    area, title, estado = one("area", 20), one("title", 160), one("estado", 20) or "proposed"
    if area not in AREAS or not title or estado not in ESTADOS or not one("hecho", 400):
        return 400, {"error": "faltan el área, el título o el «hecho cuando»"}
    letter, before = AREAS[area]
    text = BACKLOG.read_text(encoding="utf-8")
    nums = [int(n) for n in re.findall(rf"^### {letter}-(\d+) ", text, re.M)]
    iid = f"{letter}-{max(nums, default=0) + 1:03d}"
    block = f"### {iid} · {title}\n- área: {area}\n- estado: {estado}\n- riesgo: {one('riesgo', 120) or 'sin valorar'}\n"
    if one("evidencia", 400):
        block += f"- evidencia: {one('evidencia', 400)}\n"
    block += f"- hecho cuando: {one('hecho', 400)}\n\n"
    at = text.find("\n" + before + "\n")
    text = text[:at + 1] + block + text[at + 1:] if at >= 0 else text.rstrip("\n") + "\n\n" + block
    BACKLOG.write_text(text, encoding="utf-8")
    return 200, {"id": iid}


def status():
    try:
        return json.loads((HERE / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def jobs_list():
    done = sorted(JOBS.glob("*.json"), reverse=True)[:25] if JOBS.is_dir() else []
    out = [m for m in (job_meta(p.stem) for p in done) if m]
    with lock:
        if job is not None:
            out.insert(0, {k: job[k] for k in ("id", "action", "label", "start", "step", "total")} | {"running": True})
    return out


def health():
    """Each action's record over the saved runs, a ladder's steps counted one by one: how it went the last twelve times, newest last."""
    out = {}
    for p in sorted(JOBS.glob("*.json"))[-400:] if JOBS.is_dir() else []:
        m = job_meta(p.stem)
        for d in (m or {}).get("steps", []):
            if not isinstance(d, dict) or "action" not in d or m.get("stopped"):
                continue
            good = (d.get("rc") == 0 and not d.get("fail")) or MUT == "health-all-good"
            h = out.setdefault(d["action"], {"action": d["action"], "label": d.get("label", d["action"]), "runs": 0, "bad": 0, "last": []})
            h["runs"] += 1
            h["bad"] += 0 if good else 1
            h["last"] = (h["last"] + [{"good": good, "at": m.get("end", 0), "secs": d.get("secs", 0), "skip": d.get("skip", 0), "job": m["id"]}])[-12:]
    return sorted(out.values(), key=lambda h: (h["last"][-1]["good"], -h["last"][-1]["at"]))     # the ones that failed last come first


def prefs():
    p = dict(DEFAULT_PREFS)
    try:
        p.update(json.loads(PREFS.read_text()))
    except (OSError, ValueError):
        pass
    p["tiles"] = DEFAULT_PREFS["tiles"] | p["tiles"]      # a card added after the file was written is on until switched off
    return p


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def local(self):      # a page from somewhere else that resolves a name to 127.0.0.1 does not get in
        return MUT == "any-host" or self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def keyed(self):
        return MUT == "no-token" or secrets.compare_digest(self.headers.get("X-Console-Token", ""), TOKEN)

    def do_GET(self):
        if not self.local():
            return self.send(403, {"error": "solo local"})
        path, _, query = self.path.partition("?")
        q = dict(kv.split("=", 1) for kv in query.split("&") if "=" in kv)
        if path == "/":
            return self.send(200, (HERE / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN).encode(), "text/html")
        if not self.keyed():
            return self.send(403, {"error": "falta la clave de la página"})
        if path == "/api/state":
            return self.send(200, {"git": git_state(), "budget": cached("budget", 120, budget), "backlog": backlog(), "jobs": jobs_list(), "health": health(), "queue": list(queue),
                                   "media": media(), "night": cached("night", 30, night), "root": str(ROOT), "status": status()})
        if path == "/api/recipes":
            return self.send(200, {"recipes": recipes(), "actions": {k: v[0] for k, v in ACTIONS.items()}})
        if path == "/api/prefs":
            return self.send(200, prefs())
        if path == "/api/changes":
            return self.send(200, changes())
        if path == "/api/metrics":
            return self.send(200, metrics(int(q["days"]) if q.get("days", "").isdigit() else 0, urllib.parse.unquote(q.get("action", ""))))
        if path == "/api/log":
            jid = re.sub(r"[^A-Za-z0-9-]", "", q.get("id", ""))
            f = JOBS / (jid + ".log")
            if not f.is_file():
                return self.send(404, {"error": "no existe"})
            off = int(q.get("from", "0") or 0)
            with open(f, "rb") as fh:
                fh.seek(off)
                chunk = fh.read(256 * 1024)
            with lock:
                running = job is not None and job["id"] == jid
            return self.send(200, {"text": chunk.decode(errors="replace"), "next": off + len(chunk), "running": running, "meta": job_meta(jid)})
        if path == "/api/result":
            base = (MEDIA / "results").resolve()
            f = (base / q.get("dir", "") / q.get("file", "")).resolve()
            if (base not in f.parents and MUT != "any-path") or not f.is_file() or f.suffix not in (".txt", ".log"):
                return self.send(404, {"error": "no existe"})
            raw = f.read_bytes()[:400000]
            return self.send(200, {"text": raw.decode("utf-16" if raw[:2] == b"\xff\xfe" else "utf-8", errors="replace")})
        self.send(404, {"error": "no existe"})

    def do_POST(self):
        if not self.local() or not self.keyed():
            return self.send(403, {"error": "falta la clave de la página"})
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 65536)) or b"{}")
        except ValueError:
            return self.send(400, {"error": "JSON inválido"})
        if self.path == "/api/run":
            if "pipeline" in body:
                return self.send(*start(pipeline=str(body["pipeline"]), enqueue=bool(body.get("queue"))))
            return self.send(*start(action=str(body.get("action", "")), enqueue=bool(body.get("queue")), times=body.get("times", 1)))
        if self.path == "/api/queue/clear":
            with lock:
                queue.clear()
            return self.send(200, {"queued": 0})
        if self.path == "/api/backlog/set":
            return self.send(*backlog_set(body.get("id"), body.get("estado")))
        if self.path == "/api/backlog/add":
            return self.send(*backlog_add(body))
        if self.path == "/api/stop":
            return self.send(*stop(body.get("id")))
        if self.path == "/api/prefs":
            p = prefs()
            p.update({k: v for k, v in body.items() if k in DEFAULT_PREFS and type(v) is type(DEFAULT_PREFS[k])})
            p["pipelines"] = {str(k)[:60]: [str(x) for x in v][:20] for k, v in p["pipelines"].items() if isinstance(v, list)}
            STATE.mkdir(parents=True, exist_ok=True)
            PREFS.write_text(json.dumps(p, indent=1))
            return self.send(200, p)
        self.send(404, {"error": "no existe"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    print(f"consola de sotOs: http://127.0.0.1:{a.port}/   (Ctrl-C para salir)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
