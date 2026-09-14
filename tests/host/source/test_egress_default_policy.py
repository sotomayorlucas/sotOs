#!/usr/bin/env python3
"""Source gate: hostile attacker egress is opt-in, not default-on."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
NET = ROOT / "src/lucas/handlers_net.c"
MAIN = ROOT / "src/orch/main.c"
SOTSHELL = ROOT / "src/sotshell/commands_system.c"
LIBSOT = ROOT / "src/libsot/sot_session.c"


def fail(msg: str) -> None:
    print(f"[egress-default-policy] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    match = re.search(
        rf"(?:static\s+inline\s+)?(?:bool|int|void)\s+{name}\([^)]*\)\s*\{{",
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


net = NET.read_text()
for token in (
    "Default OFF",
    "int g_lucas_net_egress_policy = 0;",
    "void lucas_net_policy_set(int on) { g_lucas_net_egress_policy = on ? 1 : 0; }",
):
    if token not in net:
        fail(f"handlers_net.c missing hostile egress default token: {token}")

honey = fn_body(net, "lucas_honey_real_egress")
for token in (
    "st && st->cow_session != 0",
    "g_lucas_net_egress_policy",
):
    if token not in honey:
        fail(f"lucas_honey_real_egress missing token: {token}")

real_wire = fn_body(net, "lucas_real_wire")
if "return lucas_is_egress(st) || lucas_honey_real_egress(st);" not in real_wire:
    fail("lucas_real_wire must preserve Tier-0e egress while gating hostile sessions")

main = MAIN.read_text()
for token in (
    "sot_render(SOTABI_OP_POLICY_NET, 0, pbuf, (int)sizeof(pbuf));  /* restore Phase A default */",
    "int restored = lucas_net_policy_get();",
    "off == 0 && on == 1 && restored == 0",
):
    if token not in main:
        fail(f"policy self-test must restore default off: {token}")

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

print("[egress-default-policy] PASS: hostile egress is opt-in and self-test restores default")
