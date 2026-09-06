#!/usr/bin/env python3
"""Source gate: parked SaveCaller reply caps use one delete-then-free helper."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
HELPER_FILE = ROOT / "src/orch/sotbox_table.c"
SCAN_FILES = (
    ROOT / "src/orch/sotbox_table.c",
    ROOT / "src/orch/fault_loop.c",
    ROOT / "src/orch/main.c",
    ROOT / "src/orch/fork.c",
    ROOT / "src/lucas/iomux.c",
    ROOT / "src/lucas/handlers_net.c",
)


def fail(msg: str) -> None:
    print(f"[reply-cap-cleanup] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> tuple[int, int, str]:
    match = re.search(rf"(?:static\s+)?void\s+{name}\([^)]*\)\s*\{{", text)
    if not match:
        fail(f"{name} not found")

    depth = 0
    for i in range(match.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return match.start(), i + 1, text[match.start(): i + 1]
    fail(f"{name} body did not close")
    raise AssertionError("unreachable")


helper_text = HELPER_FILE.read_text()
start, end, helper = fn_body(helper_text, "sotbox_drop_waiting_reply_cap")
for needle in (
    "seL4_CNode_Delete",
    "vka_cspace_free(st->vka, st->waiting_reply_cap)",
    "st->waiting_reply_cap = 0",
):
    if needle not in helper:
        fail(f"helper missing {needle}")

direct_free = re.compile(r"vka_cspace_free\([^;\n]*waiting_reply_cap\s*\)")
for path in SCAN_FILES:
    text = path.read_text()
    for match in direct_free.finditer(text):
        if path == HELPER_FILE and start <= match.start() < end:
            continue
        fail(
            f"{path.relative_to(ROOT)} directly frees waiting_reply_cap; "
            "use sotbox_drop_waiting_reply_cap()"
        )

print("[reply-cap-cleanup] PASS: waiting_reply_cap cleanup is centralized")
