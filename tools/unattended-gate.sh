#!/usr/bin/env bash
# sotOs · MVP gate · the sensor must SERVE and REPORT with nobody at the console.
#
# Every other gate in this tree scripts the operator console first — it logs in
# and types `sottrace json on` before doing anything. A deployed sensor has no
# such person, and that difference hid a product-level hole: wiring the audit
# UART selects the serial-interactive boot (imode=2 · orch's
# ORCH_OP_QUERY_INTERACTIVE), so the honeypot booted, served SSH, and emitted no
# structured telemetry at all until someone sat down and authenticated.
#
# So this gate runs QEMU with stdin on /dev/null: the console cannot be touched
# even in principle. If telemetry still flows, the product works unattended.
#
# Usage: tools/unattended-gate.sh [timeout_s]
set -uo pipefail
cd "$(dirname "$0")/.."

TIMEOUT="${1:-115}"
PORT=18022
SER=/tmp/unattended-gate.console.log
AUD=/tmp/unattended-gate.audit.ndjson
CLI=/tmp/unattended-gate.client.log
ASK=/tmp/unattended-gate-askpass.sh

test -f build/images/sotfs.img || { echo "[unattended] build first: just build"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[unattended] BLOCKED · another qemu holds the image lock"; exit 2
fi

printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
rm -f "$SER" "$AUD" "$CLI"

# an attacker turns up, reads bait, and pivots — nobody else is involved
( sleep 36
  ( sleep 3
    printf 'cat /etc/passwd\n';              sleep 3
    printf 'cat /root/.aws/credentials\n';   sleep 3
    printf 'ssh deploy@10.0.4.12\n';         sleep 4
    printf 'hostname\n';                     sleep 3
    printf 'exit\n';                         sleep 2
    printf 'exit\n';                         sleep 2
  ) | timeout 60 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
      ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > "$CLI" 2>&1
) &
DRIVER=$!

timeout "$TIMEOUT" qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$AUD" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$SER" 2>&1          # <-- the whole point: no console input
wait $DRIVER 2>/dev/null
rm -f "$ASK"

fail=0
say() { if [ "$2" -eq 1 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }

say "export turned itself on (no operator)" \
    "$(LC_ALL=C grep -aq 'structured export ON at boot' "$SER" && echo 1 || echo 0)"
say "nobody authenticated at the console" \
    "$(LC_ALL=C grep -aq 'sin acceso\|OPERATOR CONSOLE' "$SER" && echo 0 || echo 1)"

LC_ALL=C tr -d '\r' < "$AUD" 2>/dev/null | LC_ALL=C grep -a '^{"class_uid"' > "$AUD.clean"
n=$(wc -l < "$AUD.clean")
say "telemetry reached the audit channel ($n events)" "$([ "$n" -ge 50 ] && echo 1 || echo 0)"

say "the attacker actually got a shell" \
    "$(LC_ALL=C grep -aq 'root:x:0:0' "$CLI" && echo 1 || echo 0)"
say "the honeytoken read was reported" \
    "$(LC_ALL=C grep -aq 'aws/credentials' "$AUD.clean" && echo 1 || echo 0)"
say "the lateral pivot was reported as a finding" \
    "$(LC_ALL=C grep -aq '"class_uid":2004' "$AUD.clean" && echo 1 || echo 0)"

if [ "$n" -ge 1 ]; then
    python3 - "$AUD.clean" <<'PY'
import json, sys, collections
bad = 0; kinds = collections.Counter()
for line in open(sys.argv[1], errors="replace"):
    try:
        o = json.loads(line)
    except json.JSONDecodeError:
        bad += 1; continue
    kinds[o.get("class_name", "?")] += 1
print(f"{'PASS' if not bad else 'FAIL'} · every audit line parses ({bad} malformed)")
for k, v in sorted(kinds.items()):
    print(f"       {v:5d}  {k}")
sys.exit(1 if bad else 0)
PY
    [ $? -eq 0 ] || fail=1
fi

echo ""
if [ $fail -eq 0 ]; then echo "=== UNATTENDED SENSOR: PASS ==="; else
    echo "=== UNATTENDED SENSOR: FAIL ==="; echo "console: $SER · audit: $AUD"; fi
exit $fail
