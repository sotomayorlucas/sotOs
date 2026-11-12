#!/usr/bin/env python3
"""Differential test: the Python spec and the C kernel core must agree after EVERY step.

Generates a random operation sequence (same distribution as arena_spec.fuzz), applies it to the
executable spec, feeds the identical sequence to core/test_harness (built from core/kern.c), and
compares the result and the full canonical state line by line.  The first divergence is printed
with the operation and both states.

  difftest.py                run 200 seeds x 400 steps against the C core as built
  difftest.py --mutant X     build the C core with -DMUT_X and REQUIRE a divergence (teeth)
"""
import argparse, os, random, subprocess, sys, tempfile
from arena_spec import Model, OBJ_TYPES, render, _h

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.environ.get("SOTK_CORE") or os.path.join(HERE, "..", "core")
MUTANTS = ("RETYPE_NO_ZERO", "REVOKE_SKIP", "KILL_NO_EPOCH", "REAP_NO_ACK", "REAP_KEEP_CAPS", "DELETE_ORPHANS")


def build(mutant=None, san=True):
    out = os.path.join(tempfile.gettempdir(), f"sotk_harness_{mutant or 'clean'}")
    cmd = ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wvla", "-I", CORE]
    if san:
        cmd += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    if mutant:
        cmd += [f"-DMUT_{mutant}"]
    cmd += [os.path.join(CORE, f) for f in ("test_harness.c", "kern.c", "arena.c")] + ["-o", out]
    subprocess.run(cmd, check=True)
    return out


def gen(seed, steps, ncpu=2):
    """Returns [(op line, spec result, spec state)] by running the spec while generating."""
    rng = random.Random(seed)
    m = Model(ncpu=ncpu)
    rows = []
    for _ in range(steps):
        r = rng.random()
        aids, cids = list(m.arenas), list(m.caps)
        res = "."
        if r < 0.10 or not aids:
            n = rng.randint(1, 8); v = m.arena_create(n); op = f"arena_create {n}"; res = "-" if v is None else str(v)
        elif r < 0.35:
            a, t, n = rng.choice(aids), rng.choice(list(OBJ_TYPES)), rng.randint(1, 3)
            v = m.retype(a, t, n); op = f"retype {a} {t} {n}"; res = "-" if v is None else str(v)
        elif r < 0.42 and cids:
            c, rt = rng.choice(cids), rng.randint(0, 7)
            v = m.derive(c, rt); op = f"derive {c} {rt}"; res = "-" if v is None else str(v)
        elif r < 0.46 and cids:
            c = rng.choice(cids); m.revoke(c); op = f"revoke {c}"
        elif r < 0.49 and cids:
            c = rng.choice(cids); m.delete(c); op = f"delete {c}"
        elif r < 0.52 and cids:
            c = rng.choice(cids); m.touch(c); op = f"touch {c}"
        elif r < 0.60 and len(cids) > 1:
            t, e = rng.choice(cids), rng.choice(cids); m.sleep_on(t, e); op = f"sleep_on {t} {e}"
        elif r < 0.64 and aids:
            a = rng.choice(aids); m.wake_all(a); op = f"wake_all {a}"
        elif r < 0.74 and aids:
            c, a = rng.randrange(ncpu), rng.choice(aids); m.enter_kernel(c, a); op = f"enter_kernel {c} {a}"
        elif r < 0.82 and aids:
            a = rng.choice(aids); m.arena_kill(a); op = f"arena_kill {a}"
        elif r < 0.90:
            c = rng.randrange(ncpu); m.ipi_handler(c); op = f"ipi_handler {c}"
        elif r < 0.95 and aids:
            a = rng.choice(aids); m.arena_reap(a); op = f"arena_reap {a}"
        else:
            h = m.schedule(); op = "schedule"; res = _h(h)
        m.traces.clear()
        rows.append((op, res, render(m)))
    return rows


def compare(binary, seeds, steps, ncpu=2, quiet=False):
    for seed in seeds:
        rows = gen(seed, steps, ncpu)
        inp = f"init {ncpu}\n" + "".join(op + "\n" for op, _, _ in rows)
        p = subprocess.run([binary], input=inp, capture_output=True, text=True)
        if p.returncode != 0:
            return (seed, -1, "harness exited %d: %s" % (p.returncode, p.stderr.strip()[:200]), "", "")
        out = p.stdout.splitlines()
        if len(out) != len(rows):
            return (seed, len(out), "line count differs", "", "")
        for i, ((op, res, st), line) in enumerate(zip(rows, out)):
            want = f"{res} | {st}"
            if line != want:
                return (seed, i, op, want, line)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutant", choices=MUTANTS)
    ap.add_argument("--seeds", type=int, default=200)
    ap.add_argument("--steps", type=int, default=400)
    ap.add_argument("--ncpu", type=int, default=2)
    a = ap.parse_args()
    binary = build(a.mutant)
    bad = compare(binary, range(a.seeds), a.steps, a.ncpu)
    if a.mutant:
        if bad is None:
            print(f"FAIL · mutant {a.mutant} was NOT detected by the differential test"); return 1
        print(f"OK   · mutant {a.mutant} detected: seed {bad[0]} step {bad[1]} ({bad[2]})"); return 0
    if bad:
        seed, i, op, want, got = bad
        print(f"DIVERGENCE seed {seed} step {i} op `{op}`\n  spec: {want}\n  C   : {got}"); return 1
    print(f"OK   · C core == spec on {a.seeds} seeds x {a.steps} steps x {a.ncpu} CPUs (result and full state, every step)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
