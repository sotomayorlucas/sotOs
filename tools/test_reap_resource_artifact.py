#!/usr/bin/env python3
"""Gate for retained single-operation reclaim evidence."""

from pathlib import Path
import re
import sys

# ---------------------------------------------------------------------------
# SCOPE, stated in the output rather than left to be inferred.
#
# This checks that the evidence DOCUMENT is well-formed: required sections
# present, required claim tokens present, digests shaped like SHA-256, and no
# recorded non-passing verdict.
#
# It does NOT verify the run happened, and it CANNOT: the digests reference
# serial/client logs that the document itself describes as "transient /tmp boot
# artifacts", so there is nothing in this repository to compare them against.
# A document asserting a PASS it never earned passes this check.
#
# It was registered in the gate inventory alongside gates that boot the system,
# which made a documentation lint read as a containment proof.  The verdict line
# below now says which of the two it is.
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/evidence/reap-resource-single-operation.md"

REQUIRED_SECTIONS = (
    "## Command",
    "## Environment",
    "## Verdict",
    "## Single Operation Chain",
    "## Baseline Counters",
    "## Retained Artifact",
    "## Claim Boundary",
)

REQUIRED_TOKENS = (
    "bash tools/ls-churn-oom-gate.sh",
    "LS-CHURN OOM: PASS",
    "create -> destroy -> revoke -> reuse",
    "destroy resources",
    "arena revoked",
    "[arena] revoke",
    "reused=",
    "[munmap]",
    "residual-critical=0",
    "serial_sha256=",
)


def fail(msg: str) -> None:
    print(f"[reap-resource-artifact] FAIL: {msg}")
    sys.exit(1)


if not REPORT.exists():
    fail("docs/evidence/reap-resource-single-operation.md is missing")

text = REPORT.read_text()

for section in REQUIRED_SECTIONS:
    if section not in text:
        fail(f"missing section: {section}")

for token in REQUIRED_TOKENS:
    if token not in text:
        fail(f"missing evidence token: {token}")

if not re.search(r"serial_sha256=[0-9a-f]{64}", text):
    fail("serial_sha256 must be a 64-character lowercase hex digest")

if re.search(r"residual-critical=[1-9]", text):
    fail("report records non-zero critical residuals")

print("[reap-resource-artifact] DOC-OK: the evidence document is well-formed")
print("[reap-resource-artifact] NOT VERIFIED: the sha256 fields reference /tmp logs "
      "that are not retained here, so this says nothing about whether the run "
      "happened or is reproducible")
