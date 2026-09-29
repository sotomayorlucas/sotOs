#!/usr/bin/env python3
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]

COVERED_MIN_CALLS = {
    "src/lucas/iomux.c": 6,
    "src/lucas/handlers_net.c": 8,
    "src/lucas/handlers_fs.c": 5,
    "src/lucas/handlers_proc.c": 1,
    "src/lucas/handlers_python.c": 1,
    "src/lucas/threading.c": 1,
}

DIRECT_STATE_ASSIGN = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*->state\s*=\s*SOTBOX_STATE_[A-Z0-9_]+\s*;"
)


def fail(msg: str) -> None:
    print(f"[sotbox-lifecycle-coverage] FAIL: {msg}")
    sys.exit(1)


for rel in ("src/lucas", "src/orch"):
    for path in sorted((ROOT / rel).glob("*.c")):
        text = path.read_text()
        direct = DIRECT_STATE_ASSIGN.findall(text)
        if direct:
            rendered = ", ".join(s.strip() for s in direct)
            fail(f"{path.relative_to(ROOT)} still has direct lifecycle state assignments: {rendered}")

for rel, minimum_calls in COVERED_MIN_CALLS.items():
    text = (ROOT / rel).read_text()
    if '#include <orch/sotbox.h>' not in text:
        fail(f"{rel} must include <orch/sotbox.h> for sotbox_set_state")

    calls = text.count("sotbox_set_state(")
    if calls < minimum_calls:
        fail(f"{rel} has {calls} sotbox_set_state calls, expected at least {minimum_calls}")

print("[sotbox-lifecycle-coverage] PASS: lifecycle paths use sotbox_set_state")
