#!/usr/bin/env python3
"""Source gate: leak regression gates must not false-fail on hosts without KVM.

The new leak gates are KVM-only because the normal build keeps PCID enabled.
On WSL/sandbox hosts without /dev/kvm, they should stop before launching QEMU
with exit 3 (BLOCKED), not boot QEMU with -enable-kvm and report a regression.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = (
    ROOT / "tools/arena-churn-gate.sh",
    ROOT / "tools/ls-churn-oom-gate.sh",
    ROOT / "tools/mmap-leak-gate.sh",
    ROOT / "tools/orch-vspace-leak-gate.sh",
)


def fail(script: Path, msg: str) -> None:
    print(f"[leak-gates-kvm] FAIL {script.relative_to(ROOT)}: {msg}")
    sys.exit(1)


for script in SCRIPTS:
    text = script.read_text()
    qemu_boot = re.search(r"\btimeout\s+(?:\"\$TIMEOUT\"|[0-9]+)\s+qemu-system-x86_64\b", text)
    if not qemu_boot:
        fail(script, "no timed qemu-system-x86_64 boot invocation found")
    qemu_pos = qemu_boot.start()
    prefix = text[:qemu_pos]
    if "/dev/kvm" not in prefix:
        fail(script, "missing /dev/kvm preflight before QEMU launch")
    if "exit 3" not in prefix:
        fail(script, "missing BLOCKED exit 3 before QEMU launch")
    if "KVM" not in prefix:
        fail(script, "preflight should name KVM in the operator-facing output")

print("[leak-gates-kvm] PASS: leak gates block before QEMU when KVM is absent")
