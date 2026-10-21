#!/usr/bin/env bash
# sotOs · fidelity tells found by a PERSON typing into the honeypot, kept fixed.
#
# Each of these was invisible to every automated gate in the tree and obvious in two
# minutes of hand-typing, because the gates checked that the right bytes arrive and a
# person checks that the SCREEN makes sense. They stay fixed only if something asserts
# them:
#
#   ping     A ping that gets no reply used to hang forever, and one that got a reply
#            printed a single line and froze. The guest never delivered SIGALRM
#            (setitimer was a declared no-op, alarm(2) was not even dispatched), and
#            busybox ping needs it to resend each second and to give up after -W. A real
#            filtered host prints "100% packet loss" and returns the prompt.
#   apk/apt  The shell printed its prompt BEFORE the tool's output, and `$?` was always 0:
#                prod-db-01:~# apk updatte
#                prod-db-01:~# ERROR: 'updatte' is not an apk command.
#            The process the attacker typed exited at once while the tool ran in a
#            separate box. It is now held until that box ends and takes its REAL code.
#   files    A file called "fixture.apk" in root's home says "test bench".
#
# The TTL fixes (raw ICMP delivers the IP header, so ttl= is not a payload byte read as
# one; and the 255 that QEMU's user-mode NAT writes on every reply is replaced by a
# plausible value) need a REAL reply, so they are opt-in like every other check
# that touches the internet:   SOTOS_GATE_REAL_WIRE=1 tools/fidelity-tells-gate.sh
#
# Runs with egress OFF, so nothing leaves the host unless you opt in.
# Usage: tools/fidelity-tells-gate.sh
set -uo pipefail
cd "$(dirname "$0")/.."

PORT=18022
ASK=/tmp/fidelity-gate-askpass.sh
test -f build/images/sotfs.img || { echo "[fidelity] build first: just build"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[fidelity] BLOCKED · another qemu holds the image lock"; exit 2
fi
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
trap 'rm -f "$ASK"' EXIT

fail=0
say() { if [ "$2" -eq 1 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }
has()   { grep -aqE -- "$2" "$1" && echo 1 || echo 0; }
lacks() { grep -aqE -- "$2" "$1" && echo 0 || echo 1; }
# strip ANSI and CRs so assertions read plain text
clean() { LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$1"; }

# boot MODE SCRIPT-FN TIMEOUT
boot_and_drive() {
    local egress=$1 fn=$2 secs=$3 cli=/tmp/fidelity-gate.client serial=/tmp/fidelity-gate.serial
    rm -f "$cli" "$serial"
    ( sleep 36
      "$fn" | timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
          ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > "$cli" 2>&1
    ) &
    local drv=$!
    timeout "$secs" qemu-system-x86_64 -m 4096 -display none \
        -serial file:"$serial" -serial file:/tmp/fidelity-gate.audit \
        -fw_cfg "name=opt/sotos/egress,string=$egress" -enable-kvm -cpu host \
        -kernel build/images/kernel-x86_64-pc99 \
        -initrd build/images/sotOs-root-image-x86_64-pc99 \
        -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        < /dev/null > /dev/null 2>&1
    wait "$drv" 2>/dev/null
    clean "$cli" > "$cli.txt"
}

# ── session 1 (egress OFF): everything that needs no network ───────────────────────────
drive_offline() {
    sleep 3
    printf 'ls /root\n';                                     sleep 3
    # no reply is ever going to come: it must still END, with the loss summary
    printf 'ping -c2 -W2 1.1.1.1; echo "PING_RC=$?"\n';     sleep 12
    # the tool's output must come BEFORE the next prompt, and $? must be the tool's
    printf 'apk updatte; echo "APK_RC=$?"\n';                sleep 14
    printf 'echo STILL-ALIVE\n';                             sleep 3
    printf 'exit\n';                                         sleep 2
}
echo "── booting (egress OFF) and driving a hand-typed-style session ──"
boot_and_drive off drive_offline 120
C=/tmp/fidelity-gate.client.txt

echo ""
echo "── files ──"
say "no file called 'fixture' in root's home"     "$(lacks $C 'fixture')"

echo ""
echo "── ping ──"
say "a ping with no reply ENDS (loss summary printed)" "$(has $C '2 packets transmitted, 0 packets received, 100% packet loss')"
say "…and the prompt is back afterwards (PING_RC seen)"  "$(has $C 'PING_RC=')"
say "…and the session is still usable"                   "$(has $C 'STILL-ALIVE')"

echo ""
echo "── the prompt comes back AFTER the tool's output ──"
# 'apk updatte' prints one error line. The prompt must NOT sit between the command and it.
ORDER=$(awk '/^prod-db-01:\/# apk updatte/{seen=1; next} seen && NF {print; exit}' "$C")
# ANCHORED at the start of the line: in the buggy form the error shares its line with the
# prompt ("prod-db-01:~# ERROR: ..."), so matching the text anywhere in the line passes on
# the bug too. Verified against the original broken transcript: the unanchored form
# passes it, this one fails it.
say "the line after the command is apk's output, not a prompt" \
    "$(echo "$ORDER" | grep -qE "^ERROR: .updatte. is not an apk command" && echo 1 || echo 0)"
say "\$? is apk's REAL exit code (it used to be always 0)"  "$(has $C 'APK_RC=1')"

# ── session 2: apt, through the decoy Debian host ──────────────────────────────────────
drive_apt() {
    sleep 3
    printf 'ssh deploy@10.0.4.12\n';                         sleep 6
    printf 'apt-get badcmd; echo "APT_RC=$?"\n';            sleep 16
    printf 'echo STILL-ALIVE-DEB\n';                         sleep 3
    printf 'exit\n';                                         sleep 2
    printf 'exit\n';                                         sleep 2
}
echo ""
echo "── booting again to drive apt (Debian persona, via the lateral pivot) ──"
boot_and_drive off drive_apt 120
C=/tmp/fidelity-gate.client.txt
# el prompt es el del usuario con que se entro al vecino (deploy@ → `debian-app-01:~$`), no uno fijo de root
ORDER=$(awk '/^debian-app-01:[^ ]*[#$] apt-get badcmd/{seen=1; next} seen && NF {print; exit}' "$C")
say "apt: the line after the command is its output, not a prompt" \
    "$(echo "$ORDER" | grep -qE "^E: Invalid operation badcmd" && echo 1 || echo 0)"
say "apt: \$? is apt's REAL exit code (100)"               "$(has $C 'APT_RC=100')"
say "apt: the session survives it"                          "$(has $C 'STILL-ALIVE-DEB')"

# ── opt-in: the TTL, which needs a real reply ──────────────────────────────────────────
echo ""
echo "── TTL ──"
if [ "${SOTOS_GATE_REAL_WIRE:-0}" = 1 ]; then
    drive_ping_real() {
        sleep 3
        printf 'ping -c3 -W3 1.1.1.1\n';                     sleep 12
        printf 'exit\n';                                     sleep 2
    }
    boot_and_drive on drive_ping_real 100
    C=/tmp/fidelity-gate.client.txt
    say "three replies arrive, one per second (ping no longer freezes after one)" \
        "$(has $C '3 packets transmitted, 3 packets received')"
    TTLS=$(grep -aoE 'ttl=[0-9]+' "$C" | sort -u | wc -l)
    say "ttl is one coherent value across replies (not a payload byte per packet)" \
        "$([ "$TTLS" -eq 1 ] && echo 1 || echo 0)"
    # La red de usuario de QEMU arma la respuesta con TTL 255 (MAXTTL); una respuesta
    # que cruzo un router no puede traer 255.  sotnet la corrige a un valor verosimil.
    TTL=$(grep -aoE 'ttl=[0-9]+' "$C" | head -1 | cut -d= -f2)
    say "ttl is not the user-mode NAT's 255 and looks like a host some hops away (got ${TTL:-none})" \
        "$([ -n "$TTL" ] && [ "$TTL" -ne 255 ] && [ "$TTL" -ge 32 ] && [ "$TTL" -le 128 ] && echo 1 || echo 0)"
else
    echo "SKIP · needs a real reply (sends 3 ICMP packets to 1.1.1.1); SOTOS_GATE_REAL_WIRE=1 to opt in"
fi

echo ""
if [ $fail -eq 0 ]; then echo "=== FIDELITY TELLS: PASS ==="; else
    echo "=== FIDELITY TELLS: FAIL ==="; echo "client: /tmp/fidelity-gate.client.txt · serial: /tmp/fidelity-gate.serial"; fi
exit $fail
