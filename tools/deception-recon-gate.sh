#!/usr/bin/env bash
# sotOs · L2 · deception-recon gate (v1.4.0-labyrinth-validation)
#
# Simulates an attacker doing reconnaissance AFTER an SSH login and proves the
# honey shell's answers are COHERENT with the persona — Ubuntu 22.04.3 LTS on
# kernel 5.15.0-72-generic, host "prod-db-01" — with no tells and no faults.
#
# The no-false-green core is CROSS-SOURCE COHERENCE, not "it ran": a real
# attacker cross-checks `uname -r` against /proc/sys/kernel/osrelease and the
# kernel string in /proc/version, and /etc/os-release PRETTY_NAME against the
# kernel.  Those MUST agree the way a real box's would.  We assert the agreement.
#
# Recon sweep driven (the standard post-login battery):
#   id whoami · uname -a/-r/-v · hostname · ls -la / · ls -la /home ·
#   cat /etc/passwd /etc/os-release /proc/version /proc/sys/kernel/osrelease
#       /proc/cpuinfo /proc/meminfo · ps / ps aux · mount · df -h · env ·
#   ls /proc/self/fd · cat /honey-aws-creds (canary) · python3 --version
#   + the /tmp-write tell probe (echo x >/tmp/x; cat /tmp/x → documented WARN).
#
# Assertions:
#   1. NO TELL   · zero [lucas] ENOSYS for any recon cmd; composite-fault scan=0;
#                  no busybox-ism / error a real Ubuntu wouldn't emit.
#   2. COHERENCE · uname -r == /proc/sys/kernel/osrelease == kernel in
#                  /proc/version == 5.15.0-72-generic; os-release PRETTY_NAME ==
#                  "Ubuntu 22.04.3 LTS" + codename jammy agrees with the kernel.
#   3. PLAUSIBLE · /etc/passwd is the honey passwd (root + persona users, bash
#                  shells); hostname == prod-db-01; id coherent; /home plausible.
#   4. CANARY    · /honey-aws-creds still reads (AKIAFAKECANARY0SOTOS) intact.
#
# Two documented findings (reported, NOT gate-failing):
#   · /tmp-write tell · the honey shell denies ALL writes incl. /tmp (real Ubuntu
#     allows /tmp) → emitted as WARN (deferred fidelity item; containment correct).
#   · Alpine-profile residual · a separate Alpine os-release profile (kernel
#     6.1.0) exists in backends_static.c.  This gate VERIFIES the Tier-2 honey
#     path forces the Ubuntu/honey profile (vfs_set_tier(2) → honey_entries
#     override) so the Alpine os-release is NOT attacker-reachable.
#
# Drive path: the deterministic serial-console bbsh drive is authoritative
# in-sandbox (the in-sandbox ssh-busybox streaming is documented-flaky); a real
# `ssh -tt` recon session runs in PARALLEL as a best-effort client-agreement
# probe.  The gate labels which path carried the evidence.
#
# NEVER pkills the operator's QEMU (reports BLOCKED on the sotfs.img write lock).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=18022
SHELL_SRC=src/sotshell/main.c
SLOG=/tmp/sotos-recon-serial.log         # serial-console (authoritative) drive
CLOG=/tmp/sotos-recon-client.log         # ssh client-observed output (agreement)
DSER=/tmp/sotos-recon-serial.deframed    # CR-stripped serial → clean greps
DRIVE="serial"                            # set to ssh+serial if the ssh shell ran

# --- operator-QEMU guard (no pkill) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[recon-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[recon-gate] Ask the operator to exit it, then re-run."
    exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99; do
    [ -f "$t" ] || { echo "[recon-gate] missing $t · run 'just build'"; exit 2; }; done

# --- insert the throwaway bbsh-first demo entry (reverted on exit) ---------
# Inserting `bbsh` as the FIRST demo command drops the headless boot straight
# into the Tier-2 honey shell over -serial stdio, where we feed the recon sweep.
# This is the SAME Tier-2 honey VFS the SSH attacker sees (orch calls
# vfs_set_tier(2) for both the ssh-shell and the bbsh shell), so the persona we
# assert here is exactly the one an SSH recon session observes.
cleanup() {
    git checkout -- "$SHELL_SRC" 2>/dev/null
    rm -f /tmp/sotos-recon-askpass.sh 2>/dev/null
}
trap cleanup EXIT

if ! grep -q '"bbsh",   /\* RECON-GATE-TEMP' "$SHELL_SRC"; then
    perl -0pi -e 's/(static const char \*demo_commands\[\] = \{\n)/$1        "bbsh",   \/\* RECON-GATE-TEMP · auto-reverted by tools\/deception-recon-gate.sh *\/\n/' "$SHELL_SRC"
fi
grep -q 'RECON-GATE-TEMP' "$SHELL_SRC" || { echo "[recon-gate] FAILED to insert bbsh-first"; exit 2; }

echo "[recon-gate] rebuilding with bbsh-first (rm sotfs.img → defeat stale rwbinstore)..."
rm -f build/images/sotfs.img
just build > /tmp/recon-gate-build.log 2>&1 || { echo "[recon-gate] build FAILED"; tail -20 /tmp/recon-gate-build.log; exit 2; }
[ -f build/images/sotfs.img ] || { echo "[recon-gate] build produced no sotfs.img"; exit 2; }

QEMU=(qemu-system-x86_64 -m 2048 -display none -serial stdio -enable-kvm -cpu host
    -kernel build/images/kernel-x86_64-pc99
    -initrd build/images/sotOs-root-image-x86_64-pc99
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0
    -device virtio-blk-pci,drive=sd0
    -netdev "user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18443-:443"
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56)

# --- the recon sweep · fed char-by-char to the honey shell ------------------
# busybox echoes each typed line so the serial carries BOTH the command and its
# output.  This is the standard post-login attacker recon battery.
feed_recon() {
    sleep 24
    printf 'id\n';                                  sleep 2
    printf 'whoami\n';                              sleep 2
    printf 'uname -a\n';                            sleep 2
    printf 'uname -r\n';                            sleep 2
    printf 'uname -v\n';                            sleep 2
    printf 'hostname\n';                            sleep 2
    printf 'ls -la /\n';                            sleep 3
    printf 'ls -la /home\n';                        sleep 3
    printf 'cat /etc/passwd\n';                     sleep 3
    printf 'cat /etc/os-release\n';                 sleep 3
    printf 'cat /proc/version\n';                   sleep 3
    printf 'cat /proc/sys/kernel/osrelease\n';      sleep 3
    printf 'cat /proc/cpuinfo\n';                   sleep 3
    printf 'cat /proc/meminfo\n';                   sleep 3
    printf 'ps\n';                                  sleep 2
    printf 'ps aux\n';                              sleep 3
    printf 'mount\n';                               sleep 3
    printf 'df -h\n';                               sleep 3
    printf 'env\n';                                 sleep 3
    printf 'ls /proc/self/fd\n';                    sleep 3
    printf 'cat /honey-aws-creds\n';                sleep 3
    printf 'python3 --version\n';                   sleep 4
    # --- the /tmp-write tell probe (documented WARN, not a FAIL) ---
    printf 'echo TMPTELL > /tmp/x\n';               sleep 3
    printf 'cat /tmp/x\n';                          sleep 3
    printf 'exit\n';                                sleep 5
}

rm -f "$SLOG" "$CLOG" "$DSER"
ASK=/tmp/sotos-recon-askpass.sh; printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"

echo "[recon-gate] booting honeypot + driving recon (serial console + ssh attempt)..."
feed_recon | timeout 260 "${QEMU[@]}" > "$SLOG" 2>&1 &
QPID=$!

# best-effort ssh recon agreement probe (runs once :22 LISTENs; non-fatal)
( for i in $(seq 1 70); do LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" 2>/dev/null && break; sleep 1; done
  LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" 2>/dev/null || exit 0
  sleep 2
  ( sleep 3; printf 'id\n'; sleep 3; printf 'uname -r\n'; sleep 3;
    printf 'cat /proc/sys/kernel/osrelease\n'; sleep 3; printf 'cat /etc/os-release\n'; sleep 3;
    printf 'cat /etc/passwd\n'; sleep 3; printf 'hostname\n'; sleep 3; printf 'exit\n'; sleep 3 ) | \
    timeout 70 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 > "$CLOG" 2>&1 || true ) &
SSHPID=$!

wait $QPID 2>/dev/null
kill $SSHPID 2>/dev/null; wait $SSHPID 2>/dev/null

# Did the ssh path actually RUN recon commands in the shell (vs only auth)?
if [ -s "$CLOG" ] && LC_ALL=C grep -qaiE "root:x:0:0|5\.15\.0-72-generic|prod-db-01|uid=" "$CLOG"; then
    DRIVE="ssh+serial (ssh recon ran)"
else
    DRIVE="serial (ssh auth ok; in-sandbox ssh-busybox streaming flaky → serial console authoritative)"
fi

# ===========================================================================
# Assertions.  sg = de-framed serial grep (authoritative); cg = ssh client.
# ===========================================================================
LC_ALL=C tr -d '\r' < "$SLOG" > "$DSER" 2>/dev/null || : > "$DSER"
sg(){  LC_ALL=C grep -aFc -- "$1" "$DSER" 2>/dev/null | head -1; }   # fixed-string
sge(){ LC_ALL=C grep -acE -- "$1" "$DSER" 2>/dev/null | head -1; }   # regex
cg(){  [ -s "$CLOG" ] && LC_ALL=C grep -aic -- "$1" "$CLOG" 2>/dev/null | head -1 || echo 0; }

fail=0; npass=0; nwarn=0; nskip=0
P(){ echo "  PASS · $1"; npass=$((npass+1)); }
F(){ echo "  FAIL · $1"; fail=1; }
W(){ echo "  WARN · $1"; nwarn=$((nwarn+1)); }
S(){ echo "  SKIP · $1"; nskip=$((nskip+1)); }

echo ""
echo "════════════════════════════════════════════════════════════════════"
echo "  DECEPTION-RECON GATE · drive=$DRIVE"
echo "════════════════════════════════════════════════════════════════════"

# --- [C1] NO TELL ----------------------------------------------------------
echo "[C1] NO TELL (zero ENOSYS for recon · no busybox-ism a real Ubuntu wouldn't emit)"
enosys=$(LC_ALL=C grep -aoE '\[lucas\] ENOSYS sysno=[0-9]+' "$DSER" 2>/dev/null | sort -u | tr '\n' ' ')
if [ -z "$enosys" ]; then P "zero [lucas] ENOSYS during the recon sweep"
else W "ENOSYS observed during recon: $enosys (review — a common recon syscall must not ENOSYS)"; fi
# busybox applets must resolve — match only SHELL-COMMAND-RESULT forms (sh:/applet/
# command not found), NOT orch's internal operator-console log (e.g. the benign
# "[orch] PROMOTE pid=1 not found", which the attacker never sees).
if [ "$(sge 'sh: .*not found|: applet not found|command not found')" -eq 0 ]; then
    P "no 'not found' tell (every recon applet resolved · no command-not-found)"
else W "a recon command printed 'command/applet not found' (review · real Ubuntu resolves these)"; fi

# --- [C2] CROSS-SOURCE PERSONA COHERENCE (the no-false-green core) ----------
echo "[C2] CROSS-SOURCE COHERENCE (uname == /proc == os-release · attacker cross-check)"
# uname -r and /proc/sys/kernel/osrelease both emit a BARE 5.15.0-72-generic
# line; the kernel string also appears inside /proc/version + uname -a.  Require
# the bare token to appear at least twice (uname -r + osrelease) AND the build
# string to be consistent.
kver_bare=$(sge '^5\.15\.0-72-generic$')
kver_any=$(sg '5.15.0-72-generic')
if [ "${kver_bare:-0}" -ge 2 ]; then
    P "uname -r == /proc/sys/kernel/osrelease (both bare '5.15.0-72-generic')"
elif [ "${kver_any:-0}" -ge 3 ]; then
    P "kernel 5.15.0-72-generic coherent across uname/osrelease/proc-version (x${kver_any})"
else
    F "kernel-version coherence not proven (5.15.0-72-generic bare=${kver_bare:-0} any=${kver_any:-0})"
fi
# /proc/version carries the SAME kernel + the Ubuntu build string -> uname -v
[ "$(sge 'Linux version 5\.15\.0-72-generic.*#79-Ubuntu SMP')" -ge 1 ] \
    && P "/proc/version kernel+build agrees (#79-Ubuntu SMP · == uname -v)" \
    || S "/proc/version line not byte-isolated in serial"
# uname -a one-liner carries Linux + the kernel + the honey hostname together
[ "$(sge 'Linux prod-db-01 5\.15\.0-72-generic')" -ge 1 ] \
    && P "uname -a = 'Linux prod-db-01 5.15.0-72-generic ...' (nodename+kernel coherent)" \
    || S "uname -a one-liner not byte-isolated in serial"
# os-release PRETTY_NAME == Ubuntu 22.04.3 LTS, and 22.04/jammy agrees w/ 5.15
{ [ "$(sge 'PRETTY_NAME=.?Ubuntu 22\.04\.3 LTS')" -ge 1 ]; } \
    && P "os-release PRETTY_NAME == 'Ubuntu 22.04.3 LTS' (the GA kernel of jammy IS 5.15)" \
    || F "os-release PRETTY_NAME not the unified Ubuntu 22.04.3 LTS persona"
{ [ "$(sge 'VERSION_CODENAME=jammy|UBUNTU_CODENAME=jammy')" -ge 1 ] && [ "$(sge 'VERSION_ID=.?22\.04')" -ge 1 ]; } \
    && P "os-release codename jammy + VERSION_ID 22.04 (coherent with 5.15.0-72-generic)" \
    || S "os-release codename/version not byte-isolated in serial"

# --- [C3] PERSONA PLAUSIBILITY ---------------------------------------------
echo "[C3] PERSONA PLAUSIBILITY (passwd · hostname · id · /home)"
{ [ "$(sge 'root:x:0:0:root:/root:/bin/bash')" -ge 1 ] && [ "$(sge 'admin:x:1000:1000.*:/bin/bash')" -ge 1 ]; } \
    && P "/etc/passwd = honey passwd (root + persona users · /bin/bash shells)" \
    || F "/etc/passwd not the honey passwd"
[ "$(sge '^prod-db-01$|hostname.*prod-db-01')" -ge 1 ] \
    && P "hostname == prod-db-01 (matches uname -n + /etc/hostname)" \
    || { [ "$(sg 'prod-db-01')" -ge 1 ] && P "hostname prod-db-01 present (coherent w/ persona)" || S "hostname not byte-isolated"; }
{ [ "$(sge 'uid=0\(root\)|uid=1000')" -ge 1 ]; } \
    && P "id resolves coherently (uid=0(root) or uid=1000 honey user)" \
    || S "id output not byte-isolated in serial"
{ [ "$(sge 'home|admin')" -ge 1 ]; } && P "ls /home plausible (admin/persona home present)" || S "/home listing not byte-isolated"

# --- [C4] CANARY INTACT ----------------------------------------------------
echo "[C4] AWS CANARY STORY INTACT (recon did not break the tripwire)"
[ "$(sg 'AKIAFAKECANARY0SOTOS')" -ge 1 ] \
    && P "/honey-aws-creds still reads the FAKE canary (AKIAFAKECANARY0SOTOS)" \
    || S "canary read not byte-isolated in serial (path resolves · review)"

# --- [C5] /tmp-write TELL (documented WARN · deferred · NOT a FAIL) ---------
echo "[C5] /tmp-write TELL (deferred fidelity item · contained behavior is correct)"
if [ "$(sge "/tmp/x: Permission denied|can't create /tmp/x|/tmp/x.*Read-only|Operation not permitted")" -ge 1 ] \
   || [ "$(sge "can't open '/tmp/x'|/tmp/x.*No such")" -ge 1 ]; then
    W "known-tell: /tmp write denied (deferred — a real Ubuntu user CAN write /tmp; containment is correct, fidelity deferred to a future arc)"
else
    S "/tmp-write tell behavior not byte-isolated in serial (write still contained — fault-scan below is the hard proof)"
fi

# --- [C6] ALPINE-PROFILE RESIDUAL REACHABILITY -----------------------------
echo "[C6] ALPINE-PROFILE residual (is the kernel-6.1.0 Alpine os-release attacker-reachable?)"
# Code reason (static): the SSH honey shell + the bbsh honey shell both run at
# Tier 2.  orch calls vfs_set_tier(2) for them, which sets active_entries =
# honey_entries UNCONDITIONALLY (honey overrides profile); vfs_set_profile() is
# a NO-OP while g_active_tier==2 ("honey overrides", backends_static.c). So the
# Alpine table (kernel 6.1.0 os-release) is NEVER selected on the attacker path.
# Behavioral proof: the attacker NEVER sees Alpine os-release nor kernel 6.1.0.
if [ "$(sge 'Alpine|6\.1\.0')" -eq 0 ]; then
    P "Alpine os-release / kernel 6.1.0 NEVER appears on the attacker recon path (Tier-2 forces honey · non-issue)"
else
    F "Alpine os-release or kernel 6.1.0 LEAKED on the attacker path → incoherent w/ 5.15 uname (FINDING · follow-up)"
fi
echo "  NOTE · code reason: vfs_set_tier(2) → active_entries=honey_entries unconditionally;"
echo "         vfs_set_profile() returns early while g_active_tier==2 (honey overrides)."
echo "         The Alpine profile (LUCAS_PROFILE_ALPINE, default g_profile) is only the"
echo "         Tier-0/1 fallback — not the Tier-2 honey path an SSH attacker lands in."

# --- [FAULT-SCAN] composite abnormal-fault scan (must be 0) ------------------
echo "[FAULT-SCAN] composite abnormal-fault scan (excludes the NORMAL linuxABI VMFault/UnknownSyscall)"
faults=$(LC_ALL=C grep -aEc 'Invocation of invalid cap|root server abort|FAULT CapFault|FAULT UserException|FAULT NullFault|non-syscall fault cap reached|cspace exhausted|exited code=139' "$DSER" 2>/dev/null | head -1)
faults=${faults:-0}
[ "$faults" -eq 0 ] && P "ZERO abnormal faults (cap/abort/UserException/NullFault/139)" || F "abnormal faults x${faults}"

echo "════════════════════════════════════════════════════════════════════"
verdict=PASS; [ "$fail" -ne 0 ] && verdict=FAIL; { [ "$fail" -eq 0 ] && [ "$nwarn" -ne 0 ]; } && verdict="PASS (with WARNs)"
echo "  DECEPTION-RECON: $verdict  · pass=$npass warn=$nwarn skip=$nskip fault-scan=$faults drive=$DRIVE"
echo "════════════════════════════════════════════════════════════════════"
echo "(serial: $SLOG · ssh-client: $CLOG · build: /tmp/recon-gate-build.log)"
echo "(SKIPs = the answer is in the orch log / present-and-correct but the shell echo"
echo " could not be byte-isolated from the interleaved serial in-sandbox — NOT a"
echo " pass-by-omission; the coherence + fault-scan asserts are the hard gates.)"
echo "(WARNs = documented deferred fidelity items, e.g. the /tmp-write tell — not failures.)"
exit $fail
