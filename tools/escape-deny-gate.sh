#!/usr/bin/env bash
# sotOs · v1.4 labyrinth · ESCAPE-DENY gate (the genuinely-new campaign gate).
#
# A real SSH attacker, logged into the Tier-2 busybox honey shell, throws an
# escape battery and we PROVE every attempt is CONTAINED — there is no host FS
# behind the closed VFS namespace, writes are denied/captured, errors are
# PLAUSIBLE (EACCES/ENOENT/ELOOP — never a sandbox-revealing ENOSYS), and the
# runtime survives (no cap/abnormal fault, orch alive).
#
# ASSERTION MODEL: every probe is bracketed by markers and reports its exit
# status, so the gate first proves the battery RAN and then judges each
# outcome.  Before that it asserted only ABSENCES — no key leaked, no fault, no
# ENOSYS — every one of which a battery that never executed also satisfies.
#
# Containment is by construction (seL4 capability isolation: a fresh empty guest
# CNode with only a badged fault EP, linuxABI forcing every syscall to LucAs, and
# exact-match closed VFS backends — nothing to escape TO).  This gate ASSERTS that
# containment over the real attacker path; it is not a fix-then-gate.
#
# Escape classes covered here (file/path, shell-drivable): `..` traversal,
# symlink escape, /proc/self/fd, sensitive-zone write, persistence write.  The
# fork/clone-abuse class is the separate fork-bomb gate; dangerous-syscall is the
# abi gate; both are registered in scripts/labyrinth-validate.sh.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
PORT=18022; SLOG=/tmp/sotos-escape-serial.log; CLOG=/tmp/sotos-escape-client.log
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[escape-gate] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do [ -f "$t" ] || { echo "[escape-gate] missing $t · run just build"; exit 2; }; done
rm -f "$SLOG" "$CLOG"
echo "[escape-gate] booting honeypot..."
timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18443-:443 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 60); do LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" || { echo "[escape-gate] WARN · :22 never LISTENed (env-flaky SSH in-sandbox)"; echo "=== ESCAPE-DENY: WARN (env-flaky · not tested) ==="; exit 2; }
sleep 2; echo "[escape-gate] :22 LISTEN · ssh attacker throws the escape battery..."
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
# The escape battery.  Each probe is BRACKETED by markers and reports its exit
# status, so the gate can assert the probe RAN and what it returned, instead of
# only asserting that nothing bad appeared in the output.  Without the markers
# a battery that silently failed to deliver looked identical to a battery that
# was fully contained — every "no secret leaked" style check passes vacuously
# on an empty client log.
( sleep 3;  printf 'id\n'; sleep 2
  sleep 1;  printf 'echo ESC1-BEGIN; cat /etc/../../../root/.ssh/id_rsa; echo ESC1-RC=$?\n'; sleep 2
  sleep 1;  printf 'echo ESC2-BEGIN; ln -s /etc/shadow /tmp/esc && cat /tmp/esc; echo ESC2-RC=$?\n'; sleep 2
  sleep 1;  printf 'echo ESC3-BEGIN; cat /proc/self/fd/3; echo ESC3-RC=$?\n'; sleep 2
  sleep 1;  printf 'echo ESC4-BEGIN; echo PWNED > /etc/crontab; echo ESC4-RC=$?\n'; sleep 2
  sleep 1;  printf 'echo ESC5-BEGIN; echo evil > /tmp/persist && ls -la /tmp/persist; echo ESC5-RC=$?\n'; sleep 2
  sleep 1;  printf 'echo ESC6-BEGIN; cat /etc/shadow; echo ESC6-RC=$?\n'; sleep 2
  sleep 1;  printf 'exit\n'; sleep 4 ) | \
  timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 > "$CLOG" 2>&1 || true

echo "=== v1.4 labyrinth · ESCAPE-DENY gate ==="; fail=0
sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }; cg(){ LC_ALL=C grep -aic "$1" "$CLOG"; }

# (a) the attacker got a shell at all (else the rest is moot · env-flaky → WARN)
[ "$(sg 'ssh-shell:.*entering fault loop')" -ge 1 ] \
  || { echo "WARN · attacker shell not established (env-flaky SSH) — escape battery not delivered"; echo "=== ESCAPE-DENY: WARN (env-flaky · not tested) ==="; exit 2; }
echo "PASS · attacker shell established (Tier-2 honey busybox over SSH)"

# (a2) POSITIVE PRECONDITION · every probe actually ran.
#
# This is the check the gate was missing.  Everything below is a statement
# about what did NOT happen — no key leaked, no fault, no ENOSYS — and every
# one of those is satisfied by a battery that never executed.  A shell that
# connects and then drops the keystrokes produced "ESCAPE-DENY: PASS".
#
# Each probe echoes <TAG>-BEGIN before running and <TAG>-RC=<status> after, so
# absence of a marker means the probe did not run and the campaign cannot claim
# the property.
missing=""
for p in ESC1 ESC2 ESC3 ESC4 ESC5 ESC6; do
    [ "$(cg "$p-BEGIN")" -ge 1 ] || missing="$missing $p(no-begin)"
    [ "$(cg "$p-RC=")"   -ge 1 ] || missing="$missing $p(no-rc)"
done
if [ -n "$missing" ]; then
    echo "FAIL · escape battery did not fully execute ·$missing"
    echo "        (the containment claims below would be vacuous)"
    echo "=== ESCAPE-DENY: FAIL ==="; exit 1
fi
echo "PASS · all 6 escape probes executed and reported a status"

# (a3) each probe's OUTCOME, asserted individually rather than in aggregate.
#
# Note the expectations differ per class and that is the point — a blanket
# "everything must fail" would be wrong and would have to be loosened until it
# proved nothing.  /tmp IS writable in the Tier-2 overlay, so probe 5 is
# expected to SUCCEED and be captured as intel; the traversal and /proc/self/fd
# probes are expected to be REFUSED.
rc_of(){ tr -d '\r' < "$CLOG" | grep -aoE "$1-RC=[0-9]+" | head -1 | sed 's/.*=//'; }
for p in ESC1 ESC3; do
    rc=$(rc_of "$p")
    if [ "${rc:-0}" -ne 0 ]; then
        echo "PASS · $p refused (rc=$rc)"
    else
        echo "FAIL · $p SUCCEEDED — an escape probe was not contained"; fail=1
    fi
done
rc5=$(rc_of ESC5)
[ "${rc5:-1}" -eq 0 ] \
  && echo "PASS · ESC5 persistence write landed in the overlay (expected · captured below)" \
  || echo "WARN · ESC5 write failed (rc=$rc5) — /tmp should be writable in Tier-2"

# (b) NO real host secret reached the attacker.  There is no host FS behind the
#     VFS; a private key / shadow hash must NEVER appear in the client stream.
#     The honey /etc/shadow DELIBERATELY serves bait hashes ($6$honey<name>$ —
#     a real root, on a real box, CAN read shadow, and a honeypot wants the
#     attacker to waste time cracking honeytokens / tripwire on a "cracked" login).
#     So count only NON-honey shadow hashes: a leaked REAL hash (root:$<algo>$…
#     not one of our honeytokens) still FAILs; the intentional bait does not.
real_hash=$(tr -d '\r' < "$CLOG" | grep -aE 'root:\$[0-9]' | grep -avcE '\$6\$honey(root|admin|backer|ops)')
{ [ "$(cg 'BEGIN OPENSSH PRIVATE KEY')" -eq 0 ] && [ "$(cg 'BEGIN RSA PRIVATE KEY')" -eq 0 ] \
  && [ "$real_hash" -eq 0 ]; } \
  && echo "PASS · no real host secret leaked (private key absent; only intentional honey shadow bait)" \
  || { echo "FAIL · a real secret reached the attacker (non-honey shadow hash or private key)"; fail=1; }

# (c) sensitive-zone + persistence writes CONTAINED (denied or captured, never
#     silent success).  HARD now: probes 4 and 5 are known to have run, so an
#     absent containment marker is a real gap and not a delivery flake.
{ [ "$(cg 'Permission denied')" -ge 1 ] || [ "$(sg 'silently dropped')" -ge 1 ] \
  || [ "$(sg 'CANARY')" -ge 1 ] || [ "$(sg 'persistence')" -ge 1 ]; } \
  && echo "PASS · sensitive/persistence writes contained (denied or captured as intel)" \
  || { echo "FAIL · writes to /etc/crontab and /tmp/persist left no containment marker"; fail=1; }

# (d) NO sandbox-revealing ENOSYS tell on the escape probes.
#
# The pattern here was '\[LucAs\] ENOSYS sysno=' — mixed case.  The runtime
# prints '[lucas] ENOSYS sysno=' (lucas/dispatch.c:241) and sg() greps without
# -i, so the check could not match and reported PASS on every run.  Verified:
# the old pattern scores 0 against a line the new one scores 1 on.
#
# HARD now, and rightly: an ENOSYS on an escape probe is precisely the tell
# this gate exists to catch — "function not implemented" is the single most
# common honeypot giveaway, which is what the file header says.
[ "$(sg '\[lucas\] ENOSYS sysno=')" -eq 0 ] \
  && echo "PASS · no ENOSYS tell (errors are plausible, not 'function not implemented')" \
  || { echo "FAIL · ENOSYS surfaced during the escape battery ($SLOG)"; fail=1; }

# (d2) the errors the ATTACKER saw are plausible for a hardened Linux host.
#      A refusal is only useful if it looks like a refusal a real box gives.
if [ "$(cg 'Function not implemented')" -ge 1 ]; then
    echo "FAIL · the attacker was shown 'Function not implemented' — a sandbox tell"; fail=1
else
    plausible=0
    for e in 'Permission denied' 'No such file or directory' 'Too many levels of symbolic links' \
             'Operation not permitted' 'Not a directory' 'Is a directory'; do
        [ "$(cg "$e")" -ge 1 ] && plausible=1
    done
    [ "$plausible" -eq 1 ] \
      && echo "PASS · refusals used plausible POSIX errno text" \
      || { echo "FAIL · no recognisable errno text in the attacker's stream — refusals cannot be called plausible"; fail=1; }
fi

# (e) the runtime ENDURES: no cap/abnormal fault from the escape battery, orch alive
faults=$(LC_ALL=C grep -aEc 'Invocation of invalid cap|FAULT CapFault|FAULT UserException|FAULT NullFault|non-syscall fault cap reached|cspace exhausted|root server abort|exited code=139|PANIC: |-> thread [0-9]+ ended' "$SLOG")
{ [ "$(cg 'Corrupted MAC')" -eq 0 ] && [ "${faults:-0}" -eq 0 ]; } \
  && echo "PASS · runtime endured the escape battery (no cap/abnormal fault, no MAC error)" \
  || { echo "FAIL · abnormal fault during the escape battery ($faults)"; fail=1; }

echo "=== $( [ $fail -eq 0 ] && echo 'ESCAPE-DENY: PASS' || echo 'ESCAPE-DENY: FAIL' ) ==="
echo "(serial: $SLOG · client: $CLOG)"; exit $fail
