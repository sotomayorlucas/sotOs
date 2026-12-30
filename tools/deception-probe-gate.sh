#!/usr/bin/env bash
# sotOs · adversarial deception probe — the gate that plays the attacker.
#
# WHY THIS EXISTS.  Sixty-four gates and thirty-four host tests were green while
# five real defects lived underneath, and every one was found by accident while
# chasing something else:
#
#   · the SSH server accepted the THIRD password whatever it was, so three wrong
#     guesses followed by "welcome" announced the honeypot to anyone who tried
#   · getrlimit advertised 524288 descriptors over a table that held 64 — a gap
#     measurable from inside, and busybox walked straight into it
#   · a spawn log reported "sh -i" for sessions actually spawned with "sh -c"
#
# The suite asserted presence ("did X appear?") and absence ("did BAD not
# appear?").  It never asked the question a deception host is judged on: does
# this behave like the thing it imitates, for someone who is testing it?
#
# Each probe below is a technique an attacker actually uses.  A FAIL here is not
# a crash — it is the box telling on itself.
#
# WHAT THIS DOES NOT COVER, so a PASS is not read as more than it is: timing
# analysis, network-stack fingerprinting (tls13-gate and the HASSH arc cover
# that), filesystem-timestamp plausibility, and anything needing an interactive
# adversary.  This is the cheap, deterministic layer.
set -u

PORT=${PORT:-18122}
SLOG=/tmp/sotos-deception-serial.log
ASK=/tmp/sotos-deception-askpass.sh
OUT=/tmp/sotos-deception-out

# ── BLOCKED guard ─────────────────────────────────────────────────────────────
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[deception] BLOCKED: operator QEMU live"; exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[deception] missing $t · run 'just build'"; exit 2; }
done
rm -rf "$SLOG" "$OUT"; mkdir -p "$OUT"

echo "[deception] booting honeypot headless…"
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > "$SLOG" 2>&1 &
QPID=$!
trap 'kill $QPID 2>/dev/null' EXIT

up=0
for i in $(seq 1 90); do
    (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 3<&- 3>&-; up=1; break; }
    sleep 1
done
[ "$up" = 1 ] || { echo "[deception] FAIL · SSH never came up"; tail -5 "$SLOG"; exit 1; }
echo "[deception] SSH up in ${i}s"

# The credential the persona is supposed to have.  Kept in step with
# include/net-synth/ssh_weakcreds.h; an installation that ran
# scripts/gen-ssh-creds.sh passes its own through GOOD_USER / GOOD_PASS.
GOOD_USER=${GOOD_USER:-root}
GOOD_PASS=${GOOD_PASS:-123456}

pw(){ printf '#!/bin/sh\necho %s\n' "$1" > "$ASK"; chmod +x "$ASK"; }

# try USER PASS PROMPTS CMD → stdout/stderr land in $OUT, exit code is echoed
try(){
    pw "$2"
    SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        timeout 25 ssh -p "$PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o ConnectTimeout=10 -o LogLevel=ERROR \
        -o NumberOfPasswordPrompts="$3" "$1@127.0.0.1" "$4" \
        >"$OUT/o" 2>"$OUT/e"
    local rc=$?
    # Keep each probe's own evidence.  A gate that overwrites one scratch file
    # can tell you a probe failed but not why, and reproducing a 1-in-150 event
    # to find out costs more than the disk this saves.
    cp "$OUT/o" "$OUT/${PROBE:-x}-$((++nrun)).out" 2>/dev/null
    cp "$OUT/e" "$OUT/${PROBE:-x}-$nrun.err" 2>/dev/null
    echo $rc
}
nrun=0

fail=0
say(){ printf '%s\n' "$*"; }
ok(){   say "PASS · $1"; }
bad(){  say "FAIL · $1"; fail=1; }

say ""
PROBE=p1
say "=== P1 · credential discipline (the check that names a honeypot fastest) ==="

rc=$(try nosuchuser wrongpass 3 'echo IN')
if [ "$rc" != 0 ]; then ok "garbage user + garbage password refused"
else bad "garbage user + garbage password GOT IN — the box accepts anything"; fi

rc=$(try "$GOOD_USER" 'zzzz-not-the-password' 3 'echo IN')
if [ "$rc" != 0 ]; then ok "real user + garbage password refused"
else bad "real user + garbage password GOT IN — the password is not checked"; fi

rc=$(try "$GOOD_USER" "$GOOD_PASS" 1 'echo IN')
if [ "$rc" = 0 ] && grep -q IN "$OUT/o"; then
    ok "the persona credential works on the FIRST attempt"
else
    bad "the persona credential needed more than one attempt"
    say "       a box that admits on attempt N regardless of the password reads at a glance"
fi

try "$GOOD_USER" "$GOOD_PASS" 3 'echo IN' >/dev/null
if grep -qa 'Permission denied' "$OUT/e"; then
    bad "a SUCCESSFUL login printed 'Permission denied' first"
    say "       rejecting before accepting is the tell itself"
else
    ok "a successful login prints no rejection first"
fi

try "$GOOD_USER" 'wrong-every-time' 8 'echo IN' >/dev/null
nd=$(grep -ac 'Permission denied' "$OUT/e" 2>/dev/null)
if [ "${nd:-0}" -le 6 ]; then
    ok "auth attempts are capped (${nd:-0} refusals, then the server hangs up)"
else
    bad "the server allowed ${nd} password attempts — real sshd stops at 6"
fi

say ""
PROBE=p2
say "=== P2 · the limits the box advertises are the limits it has ==="

try "$GOOD_USER" "$GOOD_PASS" 3 'ulimit -n' >/dev/null
adv=$(tr -dc '0-9' < "$OUT/o")
try "$GOOD_USER" "$GOOD_PASS" 3 'i=3; while [ $i -lt 120 ]; do eval "exec $i>/dev/null" 2>/dev/null || break; i=$((i+1)); done; echo OPENED=$((i-3))' >/dev/null
opened=$(grep -ao 'OPENED=[0-9]*' "$OUT/o" | head -1 | cut -d= -f2)
say "  ulimit -n says ${adv:-?} · a session actually opened ${opened:-?}"
if [ -n "$adv" ] && [ "${opened:-0}" -ge 100 ]; then
    ok "a session opens descriptors freely up to the probe ceiling"
else
    bad "a session opened only ${opened:-0} descriptors while claiming ${adv:-?}"
    say "       advertising a limit the box cannot honour is measurable from inside"
fi
if [ -n "$adv" ] && [ "$adv" -ge 256 ] && [ "$adv" -le 1048576 ]; then
    ok "the advertised limit ($adv) is a number a real box reports"
else
    bad "ulimit -n = ${adv:-?} is not a value a stock Linux reports"
fi

say ""
PROBE=p3
say "=== P3 · one identity, told the same way everywhere ==="

try "$GOOD_USER" "$GOOD_PASS" 3 'echo N=$(uname -n); echo H=$(hostname); echo F=$(cat /etc/hostname 2>/dev/null); echo R=$(uname -r)' >/dev/null
n=$(grep -ao '^N=.*' "$OUT/o" | head -1 | cut -d= -f2- | tr -d '\r')
h=$(grep -ao '^H=.*' "$OUT/o" | head -1 | cut -d= -f2- | tr -d '\r')
f=$(grep -ao '^F=.*' "$OUT/o" | head -1 | cut -d= -f2- | tr -d '\r')
r=$(grep -ao '^R=.*' "$OUT/o" | head -1 | cut -d= -f2- | tr -d '\r')
say "  uname -n=[$n] hostname=[$h] /etc/hostname=[$f] uname -r=[$r]"
if [ -n "$n" ] && [ "$n" = "$h" ] && [ "$n" = "$f" ]; then
    ok "uname -n, hostname and /etc/hostname agree"
else
    bad "the box answers to different names depending on how it is asked"
fi
if [ -n "$r" ]; then ok "uname -r reports a kernel release ($r)"
else bad "uname -r returned nothing"; fi

say ""
PROBE=p4
say "=== P4 · the machinery does not name itself in anything a session can read ==="

try "$GOOD_USER" "$GOOD_PASS" 3 'uname -a; cat /etc/os-release 2>/dev/null; cat /etc/hostname 2>/dev/null; ps 2>/dev/null; dmesg 2>/dev/null | head -40; cat /proc/version 2>/dev/null' >/dev/null
tells=$(grep -aoiE 'sotos|sotbox|honey|canary|decoy|deception|tier-[0-9]|synthetic' "$OUT/o" | sort -u | tr '\n' ' ')
if [ -z "$tells" ]; then
    ok "no implementation name leaks into uname/os-release/ps/dmesg/proc"
else
    bad "the box names itself to a session running only stock commands: $tells"
fi

say ""
PROBE=p5
say "=== P5 · refusals look like a kernel's, not an emulator's ==="

try "$GOOD_USER" "$GOOD_PASS" 3 'mount -t ext4 /dev/sda1 /mnt 2>&1; chroot /tmp /bin/true 2>&1' >/dev/null
if grep -qaiE 'not implemented|ENOSYS' "$OUT/o"; then
    bad "a privileged call answered ENOSYS"
    say "       a real kernel implements these and refuses with EPERM; ENOSYS says 'no kernel here'"
else
    ok "privileged calls are refused without an ENOSYS tell"
fi

say ""
nf=$(LC_ALL=C grep -acE 'FAULT CapFault|cspace exhausted|SIGSEGV|root server abort|PANIC: |-> thread [0-9]+ ended' "$SLOG")
if [ "${nf:-0}" -eq 0 ]; then ok "no fault during the probe run"
else bad "${nf} fault(s) during the probe run"; fi

say ""
if [ "$fail" = 0 ]; then
    say "=== DECEPTION PROBE: PASS ==="
else
    say "=== DECEPTION PROBE: FAIL ==="
fi
say "(serial: $SLOG · session output: $OUT)"
exit "$fail"
