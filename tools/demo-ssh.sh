#!/usr/bin/env bash
# sotOs · real SSH recon with separate client/operator evidence.
# Usage: demo-ssh.sh [attack]. Attack uses an existing host and checks only
# client observations; containment/recording require operator review.
# Exit: 0 observations complete, 1 failure/tell, 2 incomplete/inconclusive.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
MODE="${1:-standalone}"
[[ "$MODE" == standalone || "$MODE" == attack ]] || { echo 'usage: demo-ssh.sh [attack]'; exit 2; }
PORT="${DEMO_SSH_PORT:-18022}"
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT > 0 && PORT < 65536 )) || { echo 'invalid DEMO_SSH_PORT'; exit 2; }
SLOG="${DEMO_SSH_SERIAL_LOG:-/tmp/sotos-demo-ssh-serial.log}"
CLOG="${DEMO_SSH_CLIENT_LOG:-/tmp/sotos-demo-ssh-client.log}"
ASK=$(mktemp /tmp/sotos-demo-askpass-XXXXXX) || exit 2
QPID=""
cleanup() {
    if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; fi
    rm -f "$ASK"
}
trap cleanup EXIT
printf '#!/bin/sh\necho hunter2\n' > "$ASK"
chmod +x "$ASK"
rm -f "$CLOG"
say() { printf '%s\n' "$*"; }
rule() { say '════════════════════════════════════════════════════════════════'; }
rule
say "sotOs · SSH DECEPTION DEMO ($MODE)"
rule

if [[ "$MODE" == attack ]]; then
    # Inspect the listener without connecting. The previous bare TCP probe
    # created an incomplete SSH peer. The real SSH client now connects first.
    if command -v ss >/dev/null 2>&1; then
        listeners=$(ss -H -ltn "sport = :$PORT") || { say 'INCONCLUSIVE · cannot inspect local listener'; exit 2; }
        if [[ -z "$listeners" ]]; then
            say "[demo] no local listener on :$PORT."
            say "Open 'just run-demo' and wait for sotos>, or run this script without attack."
            exit 2
        fi
    fi
    say "[1/3] Targeting the existing host on :$PORT; run watch in the operator serial console."
else
    if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
        say '[demo] QEMU is already running. Use: just demo-ssh attack'
        exit 2
    fi
    if [[ -f build/CMakeCache.txt ]] && grep -q '^SOTOS_DEMO_FULL:BOOL=ON' build/CMakeCache.txt; then
        say '[demo] FULL build: other fixtures may add faults; build-lean isolates the SSH demo.'
    fi
    for path in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
        [[ -f "$path" ]] || { say "[demo] missing $path; run just build"; exit 2; }
    done
    say "[1/4] Booting standalone host on :$PORT…"
    timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0,hostfwd=tcp::$PORT-:22 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
    QPID=$!
    for i in $(seq 1 60); do
        LC_ALL=C grep -qaF 'N2 inbound LISTEN' "$SLOG" && break
        kill -0 "$QPID" 2>/dev/null || break
        sleep 1
    done
    LC_ALL=C grep -qaF 'N2 inbound LISTEN' "$SLOG" || {
        say "INCONCLUSIVE · raw SSH listener marker not observed; inspect $SLOG"
        exit 2
    }
    sleep 2
fi

# Full tokens never occur in stdin, so PTY echo alone cannot satisfy exact
# output-line checks. Completion depends on both write and cat succeeding.
NONCE=$(python3 -c 'import secrets; print(secrets.token_hex(8))') || exit 2
WRITE_TOKEN="SOTOS_DEMO_WRITE_${NONCE}_OK"
DONE_TOKEN="SOTOS_DEMO_DONE_${NONCE}_OK"
say '[2] Attacker connects, inspects identity/passwd, writes a file and reads it back…'
wait_for_shell() {
    if [[ "$MODE" == standalone ]]; then
        python3 tools/demo-ssh-evidence.py ready "$CLOG" --operator-log "$SLOG" >&2
    else
        python3 tools/demo-ssh-evidence.py ready "$CLOG" >&2
    fi
}
commands() {
    wait_for_shell || return 2
    printf 'whoami\n'; sleep 2; printf 'id\n'; sleep 2
    printf 'uname -a\n'; sleep 2; printf 'cat /etc/passwd\n'; sleep 3
    printf "printf '%%s%%s\\\\n' 'SOTOS_DEMO_WRITE_' '%s_OK' > /etc/cron.d/persist && cat /etc/cron.d/persist && printf '%%s%%s\\\\n' 'SOTOS_DEMO_DONE_' '%s_OK'\n" "$NONCE" "$NONCE"
    sleep 4; printf 'exit\n'; sleep 2
}
if commands | timeout --foreground 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 > "$CLOG" 2>&1; then
    SSH_RC=0
else
    SSH_RC=$?
fi
sleep 2
say '[3] THE LIE · client observations:'
if python3 tools/demo-ssh-evidence.py client "$CLOG" "$WRITE_TOKEN" "$DONE_TOKEN" "$SSH_RC"; then
    CLIENT_RC=0
else
    CLIENT_RC=$?
fi
say "Client transcript: $CLOG"
[[ ! -f "$CLOG" ]] || cat "$CLOG"

if [[ "$MODE" == attack ]]; then
    say 'THE TRUTH · inspect credential capture and session containment with watch in the operator serial console.'
    rule
    if (( CLIENT_RC == 0 )); then
        say 'CLIENT CHECK: PASS · identity/passwd returned; write, readback and completion observed.'
        say 'Containment and recording are pending operator verification; this mode has no operator serial evidence.'
    else
        say "CLIENT CHECK: INCOMPLETE · rc=$CLIENT_RC; inspect client transcript and host readiness."
    fi
    rule
    exit "$CLIENT_RC"
fi

# Reconstructed text is diagnostic only. All assertions below use raw serial.
python3 tools/serial-normalize.py "$SLOG" "$SLOG.norm" || true
say '[4/4] THE TRUTH · correlate raw credential, session and tamper path:'
if python3 tools/demo-ssh-evidence.py operator "$SLOG"; then OPERATOR_RC=0; else OPERATOR_RC=$?; fi
if python3 tools/serial-absent.py "$SLOG" 'Invocation of invalid cap' 'CapFault' 'code=139' 'PANIC: '; then
    FAULT_RC=0
else
    FAULT_RC=$?
fi
rule
say "Operator raw: $SLOG · diagnostic: $SLOG.norm"
if (( CLIENT_RC == 1 || FAULT_RC == 1 )); then
    say "DECEPTION DEMO: FAIL · client=$CLIENT_RC operator=$OPERATOR_RC faults=$FAULT_RC"
    exit 1
fi
if (( CLIENT_RC == 0 && OPERATOR_RC == 0 && FAULT_RC == 0 )); then
    say 'DECEPTION DEMO: PASS · client execution observed; raw console reports matching credential/session containment.'
    say 'Serial writer authentication and faults beyond the serial-absent tear model are outside this check.'
    exit 0
fi
say "DECEPTION DEMO: INCONCLUSIVE · client=$CLIENT_RC operator=$OPERATOR_RC faults=$FAULT_RC"
exit 2
