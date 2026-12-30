#!/usr/bin/env python3
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
MAIN_C = ROOT / "src/orch/main.c"
TABLE_C = ROOT / "src/orch/sotbox_table.c"
SOTBOX_H = ROOT / "include/orch/sotbox.h"


def fail(msg: str) -> None:
    print(f"[sotbox-status-snapshot] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    m = re.search(rf"(?:void\s+|\*){name}\s*\([^)]*\)\s*\{{", text)
    if not m:
        fail(f"{name} not found")
    depth = 0
    for i in range(m.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1]
    fail(f"{name} body did not close")
    raise AssertionError("unreachable")


header = SOTBOX_H.read_text()
if "void            sotbox_status_snapshot(uint32_t from, orch_status_reply_t *reply);" not in header:
    fail("sotbox_status_snapshot declaration missing from include/orch/sotbox.h")

main = MAIN_C.read_text()
if main.count("sotbox_status_snapshot((uint32_t)sot_msg_get(&_m, 0), &reply)") != 2:
    fail("both ORCH_OP_QUERY_STATUS paths must answer the page the caller asked for")
if "orch_status_entry_t *e = &reply.entries[i]" in main:
    fail("main.c still builds status entries by slot index instead of compact snapshot helper")
if "synth_get_redirects_pid((uint32_t)st->synthetic_pid)" in main:
    fail("main.c still owns status metric population; move it into the helper")

table = TABLE_C.read_text()
body = fn_body(table, "sotbox_status_snapshot")
for needle in (
    "memset(reply, 0, sizeof(*reply));",
    "orch_status_entry_t *e = status_next(from, reply);",
    "e->slot_index            = i;",
    "e->synthetic_pid         = st->synthetic_pid;",
    "e->state                 = (int)st->state;",
    "e->synth_redirects       = synth_get_redirects_pid((uint32_t)st->synthetic_pid);",
    "e->curvature_alerts      = st->curvature_alerts;",
    "e->display_pid           = (uint32_t)st->display_pid;",
    "sotbox_dump_zombies(from, reply);",
):
    if needle not in body:
        fail(f"helper missing required status snapshot fragment: {needle}")

# nueve cajas o mas: la que no entra en esta respuesta tiene que contarse igual, o nadie la pide
if "reply->total++ < from || reply->entry_count >= ORCH_STATUS_MAX_ENTRIES" not in fn_body(table, "status_next"):
    fail("a box that does not fit in this answer must still count in the total")

if "&reply->entries[i]" in body or "reply->entry_count = 0;" in main:
    fail("status builder still has non-compact or duplicated reply initialization")

print("[sotbox-status-snapshot] PASS: status replies use one compact snapshot helper")
