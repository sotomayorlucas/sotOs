#!/usr/bin/env python3
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
STATE_H = ROOT / "src/lucas/state.h"
PROTO_H = ROOT / "include/orch/proto.h"
TABLE_C = ROOT / "src/orch/sotbox_table.c"
SPAWN_C = ROOT / "src/orch/spawn.c"
FORK_C = ROOT / "src/orch/fork.c"
SOTSHELL = ROOT / "src/sotshell/commands_process.c"

EXPECTED_LABELS = {
    "SOTBOX_STATE_RUNNING": "RUNNING",
    "SOTBOX_STATE_WAITING_FOR_CHILD": "WAIT_CHILD",
    "SOTBOX_STATE_WAITING_FOR_PIPE_READ": "WAIT_PIPE_READ",
    "SOTBOX_STATE_WAITING_FOR_PIPE_WRITE": "WAIT_PIPE_WRITE",
    "SOTBOX_STATE_EXITED": "EXITED",
    "SOTBOX_STATE_WAITING_FOR_FUTEX": "WAIT_FUTEX",
    "SOTBOX_STATE_WAITING_FOR_EPOLL": "WAIT_EPOLL",
    "SOTBOX_STATE_WAITING_FOR_SIGNAL": "WAIT_SIGNAL",
    "SOTBOX_STATE_WAITING_FOR_RECV": "WAIT_RECV",
    "SOTBOX_STATE_WAITING_FOR_ACCEPT": "WAIT_ACCEPT",
    "SOTBOX_STATE_WAITING_FOR_CONSOLE": "WAIT_CONSOLE",
    "SOTBOX_STATE_WAITING_FOR_VFORK": "WAIT_VFORK",
    "SOTBOX_STATE_WAITING_FOR_UNIX": "WAIT_UNIX",
    "SOTBOX_STATE_WAITING_FOR_POLL": "WAIT_POLL",
    "SOTBOX_STATE_WAITING_FOR_SELECT": "WAIT_SELECT",
    "SOTBOX_STATE_REAPING": "REAPING",
    "SOTBOX_STATE_REAPED": "REAPED",
    "SOTBOX_STATE_FAILED": "FAILED",
    "SOTBOX_STATE_WAITING_FOR_TIMER": "WAIT_TIMER",
}


def fail(msg: str) -> None:
    print(f"[sotbox-state-labels] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    m = re.search(rf"static\s+inline\s+const\s+char\s+\*\s*{name}\s*\([^)]*\)\s*\{{", text)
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


state_text = STATE_H.read_text()
state_values: dict[str, int] = {}
for name, value in re.findall(r"\b(SOTBOX_STATE_[A-Z0-9_]+)\s*=\s*(\d+)", state_text):
    state_values[name] = int(value)

if not state_values:
    fail("no SOTBOX_STATE_* enum values found")

missing_expectations = sorted(set(state_values) - set(EXPECTED_LABELS))
if missing_expectations:
    fail(f"gate missing expected labels for: {', '.join(missing_expectations)}")

missing_states = sorted(set(EXPECTED_LABELS) - set(state_values))
if missing_states:
    fail(f"enum missing expected states: {', '.join(missing_states)}")

proto_text = PROTO_H.read_text()
helper = fn_body(proto_text, "orch_sotbox_state_name")

for state_name, value in sorted(state_values.items(), key=lambda item: item[1]):
    label = EXPECTED_LABELS[state_name]
    if f"case {value}:" not in helper:
        fail(f"helper missing case {value} for {state_name}")
    case_pat = rf"case\s+{value}\s*:\s*return\s+\"{re.escape(label)}\"\s*;"
    if not re.search(case_pat, helper):
        fail(f"helper case {value} must return \"{label}\" for {state_name}")

if 'default: return "UNKNOWN";' not in helper:
    fail('helper must return "UNKNOWN" for unexpected state values')

sotshell_text = SOTSHELL.read_text()
if sotshell_text.count("orch_sotbox_state_name(e->state)") < 2:
    fail("sotshell must use orch_sotbox_state_name(e->state) in sotinfo and list")
if "state=%d exit=%d" in sotshell_text:
    fail("sotshell list still prints raw numeric state")
if re.search(r"case\s+0\s*:\s*state_name\s*=\s*\"RUNNING\"", sotshell_text):
    fail("sotshell still has a local partial state-name switch")

table_text = TABLE_C.read_text()
destroy_body = re.search(r"void\s+sotbox_destroy\s*\([^)]*\)\s*\{", table_text)
if not destroy_body:
    fail("sotbox_destroy not found")
depth = 0
start = destroy_body.end() - 1
for i in range(start, len(table_text)):
    if table_text[i] == "{":
        depth += 1
    elif table_text[i] == "}":
        depth -= 1
        if depth == 0:
            destroy_text = table_text[destroy_body.start():i + 1]
            break
else:
    fail("sotbox_destroy body did not close")

for token in (
    "sotbox_set_state(st, SOTBOX_STATE_REAPING);",
    "sotbox_set_state(st, SOTBOX_STATE_REAPED);",
):
    if token not in destroy_text:
        fail(f"sotbox_destroy missing terminal lifecycle transition: {token}")

spawn_text = SPAWN_C.read_text()
if spawn_text.count("sotbox_set_state(st, SOTBOX_STATE_FAILED);") < 3:
    fail("spawn failure paths must mark SOTBOX_STATE_FAILED before freeing the slot")

fork_text = FORK_C.read_text()
if fork_text.count("sotbox_set_state(child, SOTBOX_STATE_FAILED);") < 4:
    fail("fork/vfork failure paths must mark SOTBOX_STATE_FAILED before freeing the slot")

print("[sotbox-state-labels] PASS: every sotbox lifecycle state has an operator label")
