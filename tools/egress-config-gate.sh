#!/usr/bin/env bash
# sotOs · egress mode is a DEPLOYMENT decision, and every mode must tell ONE story.
#
# Two properties, both found by a person typing `ping 1.1.1.1` into the honeypot:
#
#  1. The mode is set by the host (-fw_cfg name=opt/sotos/egress,string=...), is
#     applied without an operator, and its effective state — and WHERE it came
#     from — is printed at boot. A rejected value must not be attributed to fw_cfg.
#
#  2. No mode may leave a seam. In-guest containment applied halfway is the worst
#     of both worlds: it neither contains nor stays consistent. The raw-socket
#     path used to consult NO egress policy at all, so with egress OFF the attacker
#     could still ping the real internet while `apk` (TCP) could not even reach its
#     repos — ICMP out, TCP not. Here each containing mode must contain BOTH.
#
# Containment itself belongs OUTSIDE the sensor (host firewall, VLAN, the egress
# rules of the network it is deployed on); this gate only proves the sensor honours
# what it was told and never contradicts itself.
#
# This gate NEVER sends traffic to the internet on its own. The `on` case checks the
# configuration is applied; exercising the real wire is opt-in:
#     SOTOS_GATE_REAL_WIRE=1 tools/egress-config-gate.sh
#
# Usage: tools/egress-config-gate.sh
set -uo pipefail
cd "$(dirname "$0")/.."

PORT=18022
ASK=/tmp/egress-gate-askpass.sh
test -f build/images/sotfs.img || { echo "[egress-gate] build first: just build"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[egress-gate] BLOCKED · another qemu holds the image lock"; exit 2
fi
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
trap 'rm -f "$ASK"' EXIT

fail=0
say() { if [ "$2" -eq 1 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }
has() { LC_ALL=C grep -aq -- "$2" "$1" && echo 1 || echo 0; }
lacks() { LC_ALL=C grep -aq -- "$2" "$1" && echo 0 || echo 1; }

# boot MODE DRIVE  ->  writes /tmp/egress-gate.<label>.{serial,client}
#   MODE  = "" (no fw_cfg) | on | off | guarded | <anything>
#   DRIVE = 1 to run an attacker session that probes ICMP + TCP
boot() {
    local mode=$1 drive=$2 label=${1:-none} secs=${3:-60}
    local ser=/tmp/egress-gate.$label.serial cli=/tmp/egress-gate.$label.client
    local fw=(); [ -n "$mode" ] && fw=(-fw_cfg "name=opt/sotos/egress,string=$mode")
    rm -f "$ser" "$cli"
    if [ "$drive" = 1 ]; then
        ( sleep 36
          # TCP FIRST, and the session is ended by the CLIENT timeout, not by `exit`.
          # A `ping` that gets no reply never returns in this guest: setitimer is a
          # declared no-op and alarm(2) is not dispatched, so SIGALRM is never
          # delivered and busybox ping cannot time out of its parked recvfrom. Put
          # it last and it cannot starve the probe that comes after it.
          ( sleep 3
            printf 'wget -T3 -q -O /dev/null http://1.1.1.1/\n'; sleep 9
            printf 'ping -c1 -W3 1.1.1.1\n';                     sleep 8
          ) | timeout 40 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
              ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                -o PreferredAuthentications=password -o PubkeyAuthentication=no \
                -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > "$cli" 2>&1
        ) &
        local drv=$!
    fi
    timeout "$secs" qemu-system-x86_64 -m 4096 -display none \
        -serial file:"$ser" -serial file:/tmp/egress-gate.$label.audit \
        "${fw[@]}" -enable-kvm -cpu host \
        -kernel build/images/kernel-x86_64-pc99 \
        -initrd build/images/sotOs-root-image-x86_64-pc99 \
        -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        < /dev/null > /dev/null 2>&1
    [ "$drive" = 1 ] && wait "$drv" 2>/dev/null
    return 0
}

echo "── 1 · the mode is set by the host, applied unattended, and honestly attributed ──"
boot "" 0;        S=/tmp/egress-gate.none.serial
say "no fw_cfg key → default, and it says so"   "$(has $S 'egress .* · default (fw_cfg has no opt/sotos/egress key)')"
# The boot-time policy self-test flips the egress policy off->on->off. It used to
# restore a HARDCODED 0, so whatever the host asked for was wiped right after orch
# announced it: the log said GUARDED while every attacker connect took the
# synthetic fast-path. Saying a mode and STILL HAVING it are different facts, so
# each mode also asserts that the state survives the self-test (found P/G, restored
# P/G) — which needs no network traffic, `on` included.
boot off 0;       S=/tmp/egress-gate.off.serial
say "off → OFF, from fw_cfg"                    "$(has $S 'egress OFF (synth-only · no real wire) · from fw_cfg')"
say "off → state survives boot (self-test found 0/0, restored 0/0)" \
    "$(has $S 'restored=0 guarded=0 (found 0/0) · OK')"
boot guarded 0;   S=/tmp/egress-gate.guarded.serial
say "guarded → GUARDED, from fw_cfg"            "$(has $S 'egress GUARDED (allowlist + DNS · rest sinkholed) · from fw_cfg')"
say "guarded → state survives boot (self-test found 1/1, restored 1/1)" \
    "$(has $S 'restored=1 guarded=1 (found 1/1) · OK')"
boot on 0;        S=/tmp/egress-gate.on.serial
say "on → ON, from fw_cfg"                      "$(has $S 'egress ON (real wire to ANY destination) · from fw_cfg')"
say "on → state survives boot (self-test found 1/0, restored 1/0)" \
    "$(has $S 'restored=1 guarded=0 (found 1/0) · OK')"
boot bogus 0;     S=/tmp/egress-gate.bogus.serial
say "unknown value → rejected loudly"           "$(has $S 'is not on|off|guarded · IGNORED')"
say "…and NOT attributed to fw_cfg (default stands)" \
    "$(has $S 'egress .* · default (fw_cfg value rejected)')"
say "…and the state did not silently become 'on'" "$(lacks $S 'egress ON (real wire')"

echo ""
echo "── 2 · a containing mode contains BOTH ICMP and TCP (no seam) ──"
for mode in off guarded; do
    boot "$mode" 1 115
    S=/tmp/egress-gate.$mode.serial; C=/tmp/egress-gate.$mode.client
    say "[$mode] the attacker got a shell"                  "$(has $C 'wget\|ping')"
    say "[$mode] raw ICMP was sinkholed"                    "$(has $S 'SINKHOLE RAW proto=1 1.1.1.1')"
    say "[$mode] no raw packet reached the wire"            "$(lacks $S '\[sotnet-\] RAW send')"
    say "[$mode] no ICMP reply came back to the attacker"   "$(lacks $C '64 bytes from 1.1.1.1')"
    say "[$mode] nothing went out over a REAL TCP connect"  "$(lacks $S 'REAL connect 1.1.1.1')"
done
say "[guarded] TCP to a non-allowlisted host hit the GUARDED sinkhole" \
    "$(has /tmp/egress-gate.guarded.serial 'SINKHOLE 1.1.1.1:80')"
say "[guarded] …not the synthetic fast-path (that is what a lost policy looks like)" \
    "$(lacks /tmp/egress-gate.guarded.serial 'connect FAST-PATH')"

echo ""
echo "── 3 · real wire ──"
if [ "${SOTOS_GATE_REAL_WIRE:-0}" = 1 ]; then
    boot on 1 115
    S=/tmp/egress-gate.on.serial; C=/tmp/egress-gate.on.client
    say "[on] ICMP goes out for real"   "$(has $S '\[sotnet-\] RAW send')"
    say "[on] TCP goes out for real"    "$(has $S 'REAL connect 1.1.1.1')"
    say "[on] ICMP and TCP tell the SAME story (both out, neither sinkholed)" \
        "$(lacks $S 'SINKHOLE')"
else
    echo "SKIP · real-wire behaviour not exercised (this gate sends no traffic to the"
    echo "       internet on its own; SOTOS_GATE_REAL_WIRE=1 to opt in)"
fi

echo ""
if [ $fail -eq 0 ]; then echo "=== EGRESS CONFIG: PASS ==="; else
    echo "=== EGRESS CONFIG: FAIL ==="; echo "logs: /tmp/egress-gate.<mode>.{serial,client}"; fi
exit $fail
