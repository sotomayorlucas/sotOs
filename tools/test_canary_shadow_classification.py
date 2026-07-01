#!/usr/bin/env python3
"""Source gate: Tier-2 /etc/shadow bait must be self-classifying."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src/lucas/backends_static.c"
ESCAPE_GATE = ROOT / "tools/escape-deny-gate.sh"

EXPECTED_USERS = ("root", "admin", "backer", "ops")


def fail(msg: str) -> None:
    print(f"[canary-shadow-classification] FAIL: {msg}")
    sys.exit(1)


static_text = STATIC.read_text()
match = re.search(
    r"static const char canary_shadow\[\]\s*=\s*(?P<body>.*?);\n",
    static_text,
    flags=re.S,
)
if not match:
    fail("canary_shadow block not found")

body = match.group("body")
for user in EXPECTED_USERS:
    token = f'"{user}:$6$honey{user}$'
    if token not in body:
        fail(f"canary_shadow missing self-classifying salt for {user}: $6$honey{user}$")

random_salt_patterns = (
    "$6$exfe8PX/Eml5Xq4/$",
    "$6$sNFD/TLOMaK7p59m$",
    "$6$NixrV4KtEQ8qcfyz$",
    "$6$pYZF3ge6lQt1TcVu$",
)
for token in random_salt_patterns:
    if token in body:
        fail(f"canary_shadow still contains random-looking salt {token}")

gate_text = ESCAPE_GATE.read_text()
classifier = r"\$6\$honey(root|admin|backer|ops)"
if classifier not in gate_text:
    fail("escape-deny classifier no longer recognizes the same honey salt set")

print("[canary-shadow-classification] PASS: Tier-2 shadow bait is self-classifying")
