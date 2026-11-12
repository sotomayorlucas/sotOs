#!/usr/bin/env python3
"""tcb-loc: count the Ring 0 lines the TCB budget is measured in.

Rule (fixed here so the number cannot be argued later): non-blank, non-comment lines of what is LINKED INTO RING 0.
The sources are the ones tools/build_kernel.sh compiles (its KERNEL_SRCS list = the production image, SOTK_PRODUCTION=1;
plus SELFTEST_SRCS = the full image the tests boot), and every header under core/ except the CBMC/test harnesses'.
Comments and blank lines do not count; a line with code AND a comment counts once.  K3: this used to exclude every
test_*.c by name while the image linked three of them, so the number was below what ran in ring 0.
Usage: loc.py [--budget N] [--full] [-v] [--modules]
  --full     counts the full image (with the self-tests) instead of production.
  --modules  the count per budget module against its cap (docs/tcb-budget.md); a file in no module is an error, so a new
             file has to be assigned here when it is added (K3).
"""
import argparse, pathlib, re, sys

def count(path):
    text = path.read_text()
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)   # keep line count
    n = 0
    for line in text.splitlines():
        line = re.sub(r"//.*$", "", line) if path.suffix in (".c", ".h") else re.sub(r"[#;].*$", "", line)
        if line.strip():
            n += 1
    return n

ap = argparse.ArgumentParser()
ap.add_argument("--budget", type=int, default=0)  # the project cap is 10000 (docs/tcb-budget.md)
ap.add_argument("-v", action="store_true")
ap.add_argument("--full", action="store_true")
ap.add_argument("--modules", action="store_true")
a = ap.parse_args()
root = pathlib.Path(__file__).resolve().parent.parent / "core"
build = (pathlib.Path(__file__).resolve().parent / "build_kernel.sh").read_text()

def srclist(name):
    m = re.search(name + r'="([^"]*)"', build)
    if not m:
        sys.exit("loc.py: %s not found in build_kernel.sh" % name)
    return m.group(1).split()

srcs = srclist("KERNEL_SRCS") + (srclist("SELFTEST_SRCS") if a.full else [])
# The VMX root module is optional and counted apart (docs/tcb-budget.md, amendment 2026-10-29): not in the base total.
VMX_FILES = srclist("VMX_SRCS") + ["arch/x86_64/vmx.h", "arch/x86_64/vmx_priv.h", "arch/x86_64/svm_priv.h", "arch/x86_64/vm_cpu.h"]
headers = [p for p in root.rglob("*.h") if not p.name.startswith(("test_", "cbmc_")) and str(p.relative_to(root)) not in VMX_FILES]
files = sorted(set([root / f for f in srcs] + headers))
# K3 · module -> (cap, files).  Caps are docs/tcb-budget.md's table, re-based on 2026-10-29 with what was measured; the "objects"
# layer (objs.c: the capability objects over real memory, C1-C5) was written after the table and had no row.
MODULES = {
    "Arenas, capacidades, CDT":   (1300, "arena.c arena.h kern.c kern.h overflow.h kassert.h kstring.h"),
    "Hilos, scheduler, IPC":      (1300, "arch/x86_64/sched.c arch/x86_64/sched.h arch/x86_64/ipc.c arch/x86_64/ipc.h"),
    "Portales y fast path":       (500, "arch/x86_64/portal.c arch/x86_64/portal.h"),
    "Objetos de kernel":          (2400, "arch/x86_64/objs.c arch/x86_64/objs.h arch/x86_64/regcheck.h arch/x86_64/root.c arch/x86_64/syscall.c "
                                         "arch/x86_64/syscall.h arch/x86_64/uspace.c arch/x86_64/uspace.h"),
    "Decepcion (CPUID/RDTSC)":    (300, "arch/x86_64/cpuid.c arch/x86_64/vtsc.c"),
    "Consola grafica":            (250, "arch/x86_64/fbcon.c arch/x86_64/fbcon.h arch/x86_64/font8x16.h"),
    "Interrupciones, IPI, timers": (700, "arch/x86_64/irq.c arch/x86_64/irq.h arch/x86_64/apic.c arch/x86_64/apic.h arch/x86_64/bkl.c "
                                         "arch/x86_64/smp.c arch/x86_64/smp.h arch/x86_64/trampoline.S arch/x86_64/percpu.h "
                                         "arch/x86_64/sync.h arch/x86_64/tsc.c"),
    "Arranque, CPU, memoria, E/S": (1700, "arch/x86_64/entry.S arch/x86_64/isr.S arch/x86_64/main.c arch/x86_64/idt.c arch/x86_64/idt.h "
                                          "arch/x86_64/cpu.c arch/x86_64/cpu.h arch/x86_64/acpi.c arch/x86_64/acpi.h arch/x86_64/mem.h "
                                          "arch/x86_64/memmap.c arch/x86_64/memmap.h arch/x86_64/paging.c arch/x86_64/paging.h "
                                          "arch/x86_64/panic.c arch/x86_64/serial.c bootalloc.c bootalloc.h"),
    "libk":                       (400, "string.c kprintf.c kprintf.h"),
}
rows = [(count(p), p.relative_to(root)) for p in files]
total = sum(n for n, _ in rows)
vmx_total = sum(count(root / f) for f in VMX_FILES)
VMX_NOMINAL = 3000		# the estimate the 2026-09-29 table had for it, never measured until the spike
if a.modules:
    of = {f: m for m, (_, fs) in MODULES.items() for f in fs.split()}
    lost = [str(p) for _, p in rows if str(p) not in of]
    if lost:
        sys.exit("loc.py: not in any module (add it to MODULES): " + ", ".join(lost))
    bad = 0
    for m, (cap, fs) in MODULES.items():
        n = sum(c for c, p in rows if of[str(p)] == m)
        bad += n > cap
        print(f"{n:5d} / {cap:<5d} {'OVER' if n > cap else '    '} {m}")
    print(f"{total:5d} / {a.budget or 10000:<5d}      total (modules sum their caps to {sum(c for c, _ in MODULES.values())})")
    print(f"{vmx_total:5d} / {VMX_NOMINAL:<5d}      VMX root (optional module, apart from the total: SOTK_VMX=1)")
    sys.exit(1 if bad else 0)
if a.v:
    for n, p in rows:
        print(f"{n:6d}  {p}")
print(f"TCB (Ring 0, {'full image with self-tests' if a.full else 'production image'}) = {total} lines" + (f" / budget {a.budget}" if a.budget else ""))
sys.exit(1 if a.budget and total > a.budget else 0)
