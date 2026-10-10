#!/usr/bin/env bash
# sotOs · Hito 1 gate · human vs agent, over a REAL honey-SSH session.
#
# The host unit test (`just test-sottrace-cadence`) drives the aggregator with an
# injected clock.  This drives it with the real thing: two actual SSH sessions
# against the running honeypot, one typed the way a person types and one the way
# a script does, then asks tools/agent_classify.py to tell them apart from the
# NDJSON that came off the audit UART.
#
# The difference between the two is ONLY the shape of the input:
#   · the agent writes a whole command line in one go (one packet, no gaps)
#   · the person sends one character at a time with real pauses between them
# `ssh -tt` forces a pty, so each write leaves as its own packet — which is
# exactly what the canary shell sees from a real attacker.
#
# Needs COM2 for a clean audit stream, which also selects the serial-interactive
# operator boot (see tools/sottrace-json-gate.sh for why).  No source edit, no
# rebuild.
#
# Usage: tools/agent-cadence-gate.sh [timeout_s]
set -uo pipefail
cd "$(dirname "$0")/.."

TIMEOUT="${1:-220}"
OP_PW="${SOTOS_OP_PW:-sotdeception}"
SSH_PW="${SOTOS_SSH_PW:-hunter2}"
PORT=18022
LOG=/tmp/agent-cadence-gate.log
COM2LOG=/tmp/agent-cadence-gate.com2.log
NDJSON=/tmp/agent-cadence-gate.ndjson
ASK=/tmp/agent-cadence-askpass.sh

test -f build/images/sotfs.img || { echo "[cadence-gate] build first: just build"; exit 2; }
command -v ssh >/dev/null || { echo "[cadence-gate] needs an ssh client"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[cadence-gate] BLOCKED · another qemu holds the image lock"; exit 2
fi

printf '#!/bin/sh\necho %s\n' "$SSH_PW" > "$ASK"; chmod +x "$ASK"
SSH_OPTS=(-tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o PreferredAuthentications=password -o PubkeyAuthentication=no
          -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15)

# type a string ONE CHARACTER AT A TIME with a human pause between keystrokes
type_human() {
    local s=$1 gap=${2:-0.15}
    local i
    for (( i=0; i<${#s}; i++ )); do
        printf '%s' "${s:i:1}"
        sleep "$gap"
    done
    printf '\n'
}

echo "[cadence-gate] booting · COM1=operator, COM2=audit (${TIMEOUT}s)"
rm -f "$LOG" "$COM2LOG" "$NDJSON"

(
  # --- the operator: log in and turn the structured export on ---
  sleep 32
  printf '%s\r' "$OP_PW";      sleep 3
  for _ in 1 2 3 4 5 6; do printf '\r'; sleep 2; done
  printf 'sottrace json on\r'; sleep 3
  printf 'sottrace on\r';      sleep 4

  # --- attacker #1: a SCRIPT.  Whole lines, instantly. ---
  ( printf 'cat /etc/passwd\n'; sleep 2
    printf 'ls -la /root\n';    sleep 2
    printf 'id\n';              sleep 2
    printf 'uname -a\n';        sleep 2
    printf 'exit\n';            sleep 2
  ) | timeout 60 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
      ssh "${SSH_OPTS[@]}" root@127.0.0.1 > /tmp/agent-cadence-client-agent.log 2>&1 || true
  sleep 4

  # --- attacker #2: a PERSON.  One keystroke at a time, with pauses, IN A TERMINAL.  A person always sits behind a terminal emulator,
  #     and the terminal answers the cursor-position query on its own (the non-timing signal, SG_EV_SSH_CLIENT): typing through a pipe
  #     like this used to is what a program does, and the classifier now says so.  tmux is the terminal. ---
  TM="tmux -L sotcad$$"
  $TM new-session -d -s h -x 120 -y 36 \
      "env SSH_ASKPASS=$ASK SSH_ASKPASS_REQUIRE=force ssh ${SSH_OPTS[*]} root@127.0.0.1" 2>/dev/null
  sleep 6
  for line in 'cat /etc/passwd' 'ls -la /root' 'uname -a' 'exit'; do
      for (( i=0; i<${#line}; i++ )); do $TM send-keys -t h -l "${line:i:1}" 2>/dev/null; sleep 0.15; done
      $TM send-keys -t h Enter 2>/dev/null; sleep 2.5
  done
  sleep 3; $TM kill-server 2>/dev/null
  sleep 6
) | timeout "$TIMEOUT" qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$COM2LOG" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18080-:80 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > "$LOG" 2>&1
rm -f "$ASK"

fail=0
echo ""
echo "=== assertions ==="

LC_ALL=C tr -d '\r' < "$COM2LOG" 2>/dev/null | LC_ALL=C grep -a '^{"class_uid"' > "$NDJSON"
cad=$(LC_ALL=C grep -ac '"cadence"' "$NDJSON")
if [ "$cad" -ge 6 ]; then
    echo "PASS · $cad typing-cadence events on the audit channel"
else
    echo "FAIL · only $cad cadence events (expected >= 6: 2 sessions x >= 3 lines)"; fail=1
fi

if [ "$cad" -ge 1 ]; then
    python3 tools/agent_classify.py --json "$NDJSON" > /tmp/agent-cadence-report.json 2>/dev/null
    python3 - /tmp/agent-cadence-report.json <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
scored = {k: v for k, v in r.items() if v["verdict"] not in ("insufficient-evidence",)}
for k, v in sorted(r.items()):
    kr = v.get("keystroke_ratio")
    kr = f"{kr:.2f}" if kr is not None else "n/a"
    print(f"INFO · conn {k}: {v['verdict']:22} lines={v['lines']} "
          f"seg/byte={kr} ({v['segments']}/{v['typed_bytes']})")
verdicts = {v["verdict"] for v in scored.values()}
ok = True
if not scored:
    print("FAIL · no session had enough lines to score"); ok = False
if "agent-like" not in verdicts:
    print("FAIL · the scripted session was not called agent-like"); ok = False
if "human-like" not in verdicts:
    print("FAIL · the hand-typed session was not called human-like"); ok = False
terms = sorted(str((v.get("terminal") or {}).get("emulator")) for v in r.values())
if terms.count("True") >= 1 and terms.count("False") >= 1:
    print("PASS · the person had a terminal that answered the cursor queries and the script did not")
else:
    print(f"FAIL · terminal signal: expected one True and one False, got {terms}"); ok = False
if ok:
    print(f"PASS · both populations separated from a real SSH session ({len(scored)} scored)")
sys.exit(0 if ok else 1)
PY
    [ $? -eq 0 ] || fail=1
fi

echo ""
if [ $fail -eq 0 ]; then
    echo "=== HUMAN vs AGENT OVER REAL SSH: PASS ==="
else
    echo "=== HUMAN vs AGENT OVER REAL SSH: FAIL ==="
    echo "serial: $LOG · audit: $COM2LOG · ndjson: $NDJSON"
    echo "clients: /tmp/agent-cadence-client-{agent,human}.log"
fi
exit $fail
