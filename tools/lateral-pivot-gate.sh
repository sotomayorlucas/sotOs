#!/usr/bin/env bash
# sotOs · lateral pivot · the decoy second host must be COHERENT, in both directions.
#
# `ssh deploy@10.0.4.12` from the canary shell swaps the session's persona and
# replaces the ssh process with a shell, so the attacker lands on another distro.
# The illusion holds only if EVERY identity surface moves together — prompt,
# hostname(1), uname nodename, uname release, /etc/os-release — and only if
# leaving puts all of them back.
#
# This exists because two bugs got that wrong in ways a smoke test would miss:
#   · the restore flag was inherited by forked children, so the first command
#     after the pivot undid it (busybox forks once per command);
#   · uname resolved its nodename from the GLOBAL persona before the session's,
#     so the kernel and /etc moved to Debian while the hostname stayed Alpine —
#     the login banner promised one host and `uname -n` answered another, on the
#     same screen.
# Both left a working-looking pivot, which is why each surface is asserted.
#
# Usage: tools/lateral-pivot-gate.sh [timeout_s]
set -uo pipefail
cd "$(dirname "$0")/.."

TIMEOUT="${1:-180}"
PORT=18022
LOG=/tmp/lateral-pivot-gate.log
OUT=/tmp/lateral-pivot-gate.client.log
ASK=/tmp/lateral-pivot-askpass.sh

test -f build/images/sotfs.img || { echo "[pivot-gate] build first: just build"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[pivot-gate] BLOCKED · another qemu holds the image lock"; exit 2
fi

printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
rm -f "$LOG" "$OUT"

( sleep 34
  ( sleep 3
    printf 'hostname; uname -a\n';            sleep 4
    printf 'ssh deploy@10.0.4.12\n';          sleep 6
    printf 'hostname; uname -a\n';            sleep 4
    printf 'id; pwd\n';                       sleep 4
    printf 'cat /etc/os-release | head -2\n'; sleep 4
    printf 'ping -c 1 -W 2 10.0.2.2 | head -20\n'; sleep 4
    printf 'which ls strace; md5sum /usr/bin/ls /usr/bin/cat; stat -c SIZE=%%s /usr/bin/ls; wc -c < /usr/bin/ls\n'; sleep 4
    printf 'exit\n';                          sleep 4
    printf 'hostname; uname -a\n';            sleep 4
    printf 'id\n';                            sleep 3
    printf 'cat /etc/os-release | head -2\n'; sleep 4
    printf 'ssh ops@10.0.4.20\n';             sleep 6
    printf 'id; pwd\n';                       sleep 4
    printf 'exit\n';                          sleep 4
    printf 'ssh backup@10.0.4.30\n';          sleep 6
    printf 'id; pwd\n';                       sleep 4
    printf 'exit\n';                          sleep 4
    printf 'exit\n';                          sleep 3
  ) | timeout 140 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
      ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > "$OUT" 2>&1
) &
DRIVER=$!

timeout "$TIMEOUT" qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial file:/tmp/lateral-pivot-gate.com2 \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$LOG" 2>&1
wait $DRIVER 2>/dev/null
rm -f "$ASK"

# strip ANSI + the DSR query so the assertions read plain text
CLEAN=/tmp/lateral-pivot-gate.clean
LC_ALL=C sed 's/\x1b\[[0-9;]*[a-zA-Z]//g; s/\r//g' "$OUT" > "$CLEAN" 2>/dev/null

fail=0
say() { if [ "$2" -eq 1 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }

# ---- the pivot happened at all ----
say "orch logged the decoy pivot" \
    "$(LC_ALL=C grep -aqc 'DECOY HOST' "$LOG" >/dev/null && LC_ALL=C grep -aq 'DECOY HOST' "$LOG" && echo 1 || echo 0)"

# ---- slice the transcript by PROMPT, not by the echoed command ----
# The client echoes commands WITH their prompt ("debian-app-01:/# exit"), so a
# /^exit$/ range never closes and swallows the rest of the session. Cutting on
# the prompt is also what actually marks which host each line belongs to.
# `next` matters: the line that STARTS the decoy section is itself printed at
# the ORIGIN prompt ("prod-db-01:/# ssh deploy@..."), so without skipping it the
# range opens and closes on the same line and the slice comes out empty.
after=$(LC_ALL=C awk '/ssh deploy@10\.0\.4\.12/{on=1; next} on&&/^prod-db-01:/{exit} on' "$CLEAN")
say "prompt moved to the decoy host" \
    "$(echo "$after" | grep -q '^debian-app-01:' && echo 1 || echo 0)"
say "hostname(1) reports the decoy host" \
    "$(echo "$after" | grep -qx 'debian-app-01' && echo 1 || echo 0)"
say "uname nodename matches hostname(1)" \
    "$(echo "$after" | grep -q 'Linux debian-app-01 ' && echo 1 || echo 0)"
say "uname release is the decoy's kernel" \
    "$(echo "$after" | grep -q 'Linux debian-app-01 6\.12\.' && echo 1 || echo 0)"
say "/etc came with it" \
    "$(echo "$after" | grep -qi 'Debian GNU/Linux' && echo 1 || echo 0)"
# the user is part of the identity: a login as deploy@ that lands as root (uid=0, prompt `#`)
# was the tell that the first recording of the pivot showed on screen
say "logged in as the user named in ssh (uid=1000(deploy))" \
    "$(echo "$after" | grep -q 'uid=1000(deploy)' && echo 1 || echo 0)"
# and with that user's groups, as initgroups would build them from the decoy's /etc/group
say "with that user's groups (gid=1000(deploy), then sudo, docker, users)" \
    "$(echo "$after" | grep -q 'gid=1000(deploy) groups=1000(deploy),27(sudo),998(docker),100(users)' && echo 1 || echo 0)"
say "landed in that user's home" \
    "$(echo "$after" | grep -qx '/home/deploy' && echo 1 || echo 0)"
# the tell that started all this: banner says one host, uname says another
say "no split identity on the decoy (no Alpine left behind)" \
    "$(echo "$after" | grep -q 'Linux prod-db-01 ' && echo 0 || echo 1)"

# the programs of the decoy are that distro's, and reading one gives the file that runs: every
# binary used to have the same md5 and `which`, a script, ran as an ELF read as text (S-049);
# ping printed thousands of empty replies a second (S-031)
say "ping(8) of iputils sends one and gets one" \
    "$(echo "$after" | grep -q '1 packets transmitted, 1 received' && [ "$(echo "$after" | grep -c 'bytes from')" = 1 ] && echo 1 || echo 0)"
say "which finds the distro's programs" \
    "$(echo "$after" | grep -qx '/usr/bin/ls' && echo "$after" | grep -qx '/usr/bin/strace' && echo 1 || echo 0)"
BIN=src/test/sotOs-glibc-dyn/bin
say "ls and cat read as Debian's own files" \
    "$(echo "$after" | grep -q "^$(md5sum < $BIN/debian-ls | cut -d' ' -f1)  /usr/bin/ls" && echo "$after" | grep -q "^$(md5sum < $BIN/debian-cat | cut -d' ' -f1)  /usr/bin/cat" && echo 1 || echo 0)"
say "stat and read agree on the size" \
    "$(n=$(stat -c %s $BIN/debian-ls); echo "$after" | grep -qx "SIZE=$n" && echo "$after" | grep -qx "$n" && echo 1 || echo 0)"

# ---- AFTER exit: everything must be back ----
# everything from the first origin prompt that follows the decoy session
back=$(LC_ALL=C awk '/^debian-app-01:/{seen=1} seen&&/^prod-db-01:/{on=1} on' "$CLEAN")
say "returned to the origin host" \
    "$(echo "$back" | grep -q 'Linux prod-db-01 6\.6\.' && echo 1 || echo 0)"
# EXACTLY one: the cat typed on the origin host.  It used to pass on the strength of the
# decoy's `cat /etc/os-release` being RE-EXECUTED on the origin (the pivot child consumed the
# input but the parent's read cursor stayed behind and replayed it) -- two would mean replay.
say "origin /etc restored (typed here, not replayed)" \
    "$([ "$(echo "$back" | grep -ci 'Alpine Linux')" = 1 ] && echo 1 || echo 0)"
say "root again on the origin host" \
    "$(echo "$back" | grep -q 'uid=0(root)' && echo 1 || echo 0)"
say "no decoy identity leaked back" \
    "$(echo "$back" | grep -q 'debian-app-01' && echo 0 || echo 1)"

# ---- the other two neighbours: each one's user exists in ITS persona's /etc/passwd ----
# (ops@ and backup@ used to land on boxes whose passwd had no such account)
say "ops@10.0.4.20 lands as ops (uid=1001(ops) gid=100(users)) in /home/ops" \
    "$(grep -q 'uid=1001(ops) gid=100(users) groups=100(users)' "$CLEAN" && grep -qx '/home/ops' "$CLEAN" && echo 1 || echo 0)"
say "backup@10.0.4.30 lands as backup (uid=1001(backup) gid=1001(backup)) in /home/backup" \
    "$(grep -q 'uid=1001(backup) gid=1001(backup) groups=1001(backup)' "$CLEAN" && grep -qx '/home/backup' "$CLEAN" && echo 1 || echo 0)"

# ---- the restore must fire ONCE PER PIVOT, by the pivoting process only ----
n_restore=$(LC_ALL=C grep -ac 'lateral pivot · sesion' "$LOG")
say "persona restored once per pivot (3 pivots, got $n_restore · children must not restore)" \
    "$([ "$n_restore" -eq 3 ] && echo 1 || echo 0)"

echo ""
if [ $fail -eq 0 ]; then echo "=== LATERAL PIVOT: PASS ==="; else
    echo "=== LATERAL PIVOT: FAIL ===";  echo "client: $CLEAN · serial: $LOG"; fi
exit $fail
