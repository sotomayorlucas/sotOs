#!/usr/bin/env python3
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
EVENT_H = ROOT / "include/sotguard/event.h"
TRACE_H = ROOT / "include/sottrace/trace.h"
TRACE_C = ROOT / "src/sottrace/trace.c"
SOTBOX_H = ROOT / "include/orch/sotbox.h"
SOTBOX_C = ROOT / "src/orch/sotbox_table.c"
PIPE_C = ROOT / "src/orch/pipe.c"
FORK_C = ROOT / "src/orch/fork.c"
ORCH_MAIN = ROOT / "src/orch/main.c"
SOTSHELL = ROOT / "src/sotshell/commands_observe.c"


def fail(msg: str) -> None:
    print(f"[sotbox-lifecycle-trace] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    m = re.search(rf"void\s+{name}\s*\([^)]*\)\s*\{{", text)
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


event_h = EVENT_H.read_text()
if "SG_EV_LIFECYCLE_STATE       = 25" not in event_h:
    fail("SG_EV_LIFECYCLE_STATE must be event kind 25")

trace_h = TRACE_H.read_text()
if "void trace_emit_lifecycle_state(int slot, uint32_t synthetic_pid," not in trace_h:
    fail("trace_emit_lifecycle_state declaration missing")

trace_c = TRACE_C.read_text()
producer = fn_body(trace_c, "trace_emit_lifecycle_state")
for needle in (
    "ev.type = SG_EV_LIFECYCLE_STATE;",
    "ev.detail.tier.old_tier = old_state;",
    "ev.detail.tier.new_tier = new_state;",
    "ring_publish(ring_of(slot), &ev);",
):
    if needle not in producer:
        fail(f"trace_emit_lifecycle_state missing {needle}")
for token in (
    "case SG_EV_LIFECYCLE_STATE:",
    "STATE  %u->%u",
    "LIFECYCLE",
):
    if token not in trace_c:
        fail(f"trace formatter missing lifecycle token: {token}")

sotbox_h = SOTBOX_H.read_text()
if "void            sotbox_set_state(lucas_state_t *st, sotbox_state_t next_state);" not in sotbox_h:
    fail("sotbox_set_state declaration missing")

sotbox_c = SOTBOX_C.read_text()
setter = fn_body(sotbox_c, "sotbox_set_state")
for needle in (
    "sotbox_state_t old_state = st->state;",
    "st->state = next_state;",
    "trace_emit_lifecycle_state(st->slot_index, (uint32_t)st->synthetic_pid,",
):
    if needle not in setter:
        fail(f"sotbox_set_state missing {needle}")
if "st->state = SOTBOX_STATE_RUNNING;" in sotbox_c:
    fail("sotbox_table.c wait4 wakeup must use sotbox_set_state")

pipe_c = PIPE_C.read_text()
for direct in (
    "st->state          = SOTBOX_STATE_RUNNING;",
    "st->state              = SOTBOX_STATE_WAITING_FOR_PIPE_READ;",
    "st->state              = SOTBOX_STATE_WAITING_FOR_PIPE_WRITE;",
):
    if direct in pipe_c:
        fail(f"pipe.c still uses direct critical state assignment: {direct.strip()}")
for call in (
    "sotbox_set_state(st, SOTBOX_STATE_RUNNING);",
    "sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_PIPE_READ);",
    "sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_PIPE_WRITE);",
):
    if call not in pipe_c:
        fail(f"pipe.c missing {call}")

fork_c = FORK_C.read_text()
for direct in (
    "parent->state             = SOTBOX_STATE_WAITING_FOR_VFORK;",
    "parent->state = SOTBOX_STATE_RUNNING;",
    "parent->state             = SOTBOX_STATE_RUNNING;",
):
    if direct in fork_c:
        fail(f"fork.c still uses direct vfork parent state assignment: {direct.strip()}")
for call in (
    "sotbox_set_state(parent, SOTBOX_STATE_WAITING_FOR_VFORK);",
    "sotbox_set_state(parent, SOTBOX_STATE_RUNNING);",
):
    if call not in fork_c:
        fail(f"fork.c missing {call}")

orch_main = ORCH_MAIN.read_text()
if "case SG_EV_LIFECYCLE_STATE:" not in orch_main:
    fail("orch trace reply mapping must carry lifecycle old/new state")

sotshell = SOTSHELL.read_text()
if "STATE  %llu->%llu" not in sotshell:
    fail("sotshell sottrace must print lifecycle state transitions")

print("[sotbox-lifecycle-trace] PASS: lifecycle transitions are traceable on critical orch paths")
