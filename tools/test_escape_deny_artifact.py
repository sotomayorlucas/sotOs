#!/usr/bin/env python3
"""Gate for retained escape-deny SSH attacker-path evidence."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/evidence/escape-deny.md"

REQUIRED_SECTIONS = (
    "## Command",
    "## Environment",
    "## Verdict",
    "## Escape Battery",
    "## Containment Results",
    "## Retained Artifact",
    "## Claim Boundary",
)

REQUIRED_TOKENS = (
    "bash tools/escape-deny-gate.sh",
    "ESCAPE-DENY: PASS",
    "attacker shell established",
    "no real host secret leaked",
    "only intentional honey shadow bait",
    "path traversal",
    "symlink escape",
    "/proc/self/fd",
    "sensitive write",
    "persistence write",
    "no ENOSYS tell",
    "runtime endured",
    "serial_sha256=",
    "client_sha256=",
    "serial_lines=",
    "client_lines=",
)


def fail(msg: str) -> None:
    print(f"[escape-deny-artifact] FAIL: {msg}")
    sys.exit(1)


if not REPORT.exists():
    fail("docs/evidence/escape-deny.md is missing")

text = REPORT.read_text()

for section in REQUIRED_SECTIONS:
    if section not in text:
        fail(f"missing section: {section}")

for token in REQUIRED_TOKENS:
    if token not in text:
        fail(f"missing evidence token: {token}")

if not re.search(r"serial_sha256=[0-9a-f]{64}", text):
    fail("serial_sha256 must be a 64-character lowercase hex digest")
if not re.search(r"client_sha256=[0-9a-f]{64}", text):
    fail("client_sha256 must be a 64-character lowercase hex digest")

if "ESCAPE-DENY: WARN" in text or "ESCAPE-DENY: FAIL" in text:
    fail("report records a non-passing escape-deny verdict")

print("[escape-deny-artifact] PASS: retained escape-deny evidence is present")
