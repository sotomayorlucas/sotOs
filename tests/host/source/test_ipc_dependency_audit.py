#!/usr/bin/env python3
"""Gate for the Operability Phase A IPC dependency audit."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
DOC = ROOT / "docs/ipc-dependency-audit.md"

REQUIRED_SECTIONS = (
    "## Service Dependency Matrix",
    "## Blocking Rules",
    "## Reaping Safety",
    "## Failure And Degradation Modes",
    "## Source Anchors",
)

REQUIRED_ROWS = (
    "| `orch` |",
    "| `LucAs` |",
    "| `sottrace` |",
    "| `sotnet/net-synth` |",
    "| `sotfs/vfs` |",
    "| `compositor` |",
    "| `policy/egress` |",
    "| `procd` |",
    "| `sotshell` |",
)

REQUIRED_RULES = (
    "ORCH_NO_GUEST_INDEFINITE_WAIT",
    "TRACE_BACKPRESSURE_NONBLOCKING_REAP",
    "EGRESS_DOES_NOT_BLOCK_REAP",
    "COMPOSITOR_DOES_NOT_BLOCK_QUARANTINE",
    "LIVE_GATES_BLOCKED_NOT_FAIL",
    "REAPING_HAS_NO_SYNCHRONOUS_TRACE_DEPENDENCY",
)

REQUIRED_SOURCE_ANCHORS = (
    "src/orch/fault_loop.c",
    "src/orch/sotbox_table.c",
    "src/orch/main.c",
    "src/lucas/handlers_net.c",
    "src/lucas/handlers_fs.c",
    "src/sottrace/trace.c",
    "src/sotshell/main.c",
)


def fail(msg: str) -> None:
    print(f"[ipc-dependency-audit] FAIL: {msg}")
    sys.exit(1)


if not DOC.exists():
    fail("docs/ipc-dependency-audit.md is missing")

text = DOC.read_text()

for section in REQUIRED_SECTIONS:
    if section not in text:
        fail(f"missing section: {section}")

for row in REQUIRED_ROWS:
    if row not in text:
        fail(f"missing service matrix row: {row}")

for rule in REQUIRED_RULES:
    if rule not in text:
        fail(f"missing blocking/reaping rule: {rule}")

for source in REQUIRED_SOURCE_ANCHORS:
    if source not in text:
        fail(f"missing source anchor: {source}")

matrix = text.split("## Service Dependency Matrix", 1)[1].split("## Blocking Rules", 1)[0]
for column in (
    "| Service | Calls / Owns | May Block On | Timeout / Backpressure | Reaping Impact |",
    "| --- | --- | --- | --- | --- |",
):
    if column not in matrix:
        fail(f"service matrix missing expected table column line: {column}")

print("[ipc-dependency-audit] PASS: IPC dependency audit covers Phase A blocking rules")
