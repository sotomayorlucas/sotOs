#!/usr/bin/env python3
"""Source gate: hostile attacker egress is opt-in, not default-on."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
NET = ROOT / "src/lucas/handlers_net.c"
POLICY = ROOT / "src/lucas/egress_policy.c"
MAIN = ROOT / "src/orch/main.c"
SOTSHELL = ROOT / "src/sotshell/commands_system.c"
LIBSOT = ROOT / "src/libsot/sot_session.c"


def fail(msg: str) -> None:
    print(f"[egress-default-policy] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    match = re.search(
        rf"(?:static\s+inline\s+)?(?:bool|int|void|enum\s+\w+)\s+{name}\([^)]*\)\s*\{{",
        text,
        flags=re.S,
    )
    if not match:
        fail(f"{name} not found")

    depth = 0
    for i in range(match.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[match.start() : i + 1]
    fail(f"{name} body did not close")
    raise AssertionError("unreachable")


policy = POLICY.read_text()
for token in (
    "Default OFF",
    "static int g_on = 0;",
    "void lucas_net_policy_set(int on) { g_on = on ? 1 : 0; }",
):
    if token not in policy:
        fail(f"egress_policy.c missing hostile egress default token: {token}")

net = NET.read_text()

honey = fn_body(net, "lucas_honey_real_egress")
for token in (
    "st && st->cow_session != 0",
    "lucas_net_policy_get()",
):
    if token not in honey:
        fail(f"lucas_honey_real_egress missing token: {token}")

if "return lucas_is_egress(st) ? EGRESS_OPERATOR : lucas_honey_real_egress(st) ? EGRESS_SESSION : EGRESS_NO_WIRE;" \
        not in fn_body(net, "lucas_wire"):
    fail("lucas_wire must keep the operator's egress box apart from the hostile session, and give no one else a wire")
if "return lucas_wire(st) != EGRESS_NO_WIRE;" not in fn_body(net, "lucas_real_wire"):
    fail("lucas_real_wire must follow lucas_wire")

main = MAIN.read_text()
for token in (
    "lucas_net_policy_set(prev_pol);",
    "lucas_egress_guarded_set(prev_grd);",
    "int restored = lucas_net_policy_get();",
    "restored == prev_pol && restored_g == prev_grd",
):
    if token not in main:
        fail(f"policy self-test must leave the policy as it found it: {token}")

libsot = LIBSOT.read_text()
for token in (
    "sotctl policy net <on|off|status|guarded>",
    "OFF = synth-only containment (no real wire)",
    "GUARDED = real wire only to allowlisted dsts",
    "Does NOT touch the operator's own Tier-0e egress",
):
    if token not in libsot:
        fail(f"sotctl policy documentation missing token: {token}")

sotshell = SOTSHELL.read_text()
for token in ("policy net <on|off|guarded|status>", "off=synth-only"):
    if token not in sotshell:
        fail(f"sotshell parser/help missing policy token: {token}")

print("[egress-default-policy] PASS: hostile egress is opt-in and the boot self-test restores what it found")
