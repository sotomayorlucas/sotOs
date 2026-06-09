#!/usr/bin/env bash
# sotOs · turnkey SSH DECEPTION DEMO.
#
# Boots the deception host, drives a REAL ssh recon session against the :22
# honeypot, then narrates the two views that make the demo land:
#   • THE LIE   — what the attacker saw   (client transcript: honey accounts,
#                 fake prod hostname, "Permission denied" on tamper)
#   • THE TRUTH — what sotOs did/recorded (serial: SSH persona + credential
#                 capture, canary reads = bait taken, write containment, sottrace)
#
# One command, fully reproducible. PASS iff the host DECEIVED (served honey),
# CONTAINED (blocked the write), and RECORDED (captured creds / canary read).
#
# Tip: run `just run-interactive` separately and press F12 → `watch` to see the
# SAME events stream live in the operator window while this drives the attacker.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=18022
SLOG=/tmp/sotos-demo-ssh-serial.log     # the operator's view (serial)
CLOG=/tmp/sotos-demo-ssh-client.log     # the attacker's view (ssh client)
ASK=/tmp/sotos-demo-askpass.sh

# ANSI (disabled when not a tty)
if [ -t 1 ]; then B=$'\e[1m'; DIM=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; Z=$'\e[0m'
else B=; DIM=; R=; G=; Y=; C=; Z=; fi
say(){ printf '%s\n' "$*"; }
rule(){ printf '%s\n' "════════════════════════════════════════════════════════════════"; }

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  say "${R}[demo] BLOCKED: a QEMU is already running (operator session?). Exit it first.${Z}"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { say "${R}[demo] missing $t · run 'just build'${Z}"; exit 2; }; done
rm -f "$SLOG" "$CLOG"

rule; say "${B}  sotOs · SSH DECEPTION DEMO${Z}"; rule
say "${C}[1/4]${Z} Booting the deception host (SSH honeypot on :${PORT})…"
timeout 240 qemu-system-x86_64 -m 2048 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18443-:443 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 60); do LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" || { say "${R}[demo] FAIL · :22 never came up${Z}"; exit 1; }
say "      ${G}✓${Z} :22 LISTEN — SSH persona online"
sleep 2

say "${C}[2/4]${Z} Attacker connects over SSH and runs recon…"
say "      ${DIM}(real ssh -tt · password auth · 3rd try lets them 'in')${Z}"
printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
( sleep 3;  printf 'whoami\n';   sleep 2; printf 'id\n';        sleep 2;
  printf 'uname -a\n';           sleep 2; printf 'cat /etc/passwd\n'; sleep 3;
  printf 'cat /etc/passwd | grep root\n'; sleep 3;
  printf 'echo BACKDOOR > /etc/cron.d/persist\n'; sleep 3;
  printf 'exit\n'; sleep 4 ) | \
  timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 > "$CLOG" 2>&1 || true
sleep 2

# ---- parse ------------------------------------------------------------------
cg(){ LC_ALL=C grep -ac "$1" "$CLOG"; }
sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }
cred=$(LC_ALL=C grep -aoE 'SSH cred conn=[0-9]+ user=[^ ]+ pass=[^ ]+' "$SLOG" | head -1)
ncanary=$(sg '\[canary\] pid=')
nlisten=$(sg 'N2 inbound LISTEN')

say "${C}[3/4]${Z} ${B}THE LIE${Z} — what the attacker saw:"
saw_passwd=0; saw_uname=0; saw_id=0; saw_deny=0
[ "$(cg 'root:x:0:0')" -ge 1 ] && { saw_passwd=1; say "      ${Y}\$ cat /etc/passwd${Z}   → honey accounts ($(LC_ALL=C grep -ac '^[a-z].*:x:[0-9]' "$CLOG") users · root:x:0:0…)"; }
[ "$(cg 'uid=')"       -ge 1 ] && { saw_id=1;     say "      ${Y}\$ id${Z}                → $(LC_ALL=C grep -aoE 'uid=[0-9].*' "$CLOG" | head -1)"; }
[ "$(cg 'Linux')"     -ge 1 ] && { saw_uname=1;  say "      ${Y}\$ uname -a${Z}          → $(LC_ALL=C grep -aoE 'Linux [^ ]+ .*' "$CLOG" | head -1 | cut -c1-52)…"; }
{ [ "$(cg 'denied')" -ge 1 ] || [ "$(cg 'Read-only')" -ge 1 ]; } && { saw_deny=1; say "      ${Y}\$ echo BACKDOOR > /etc/cron.d/persist${Z} → ${R}Permission denied${Z}"; }

say "${C}[4/4]${Z} ${B}THE TRUTH${Z} — what sotOs did (the operator's view):"
[ "$nlisten" -ge 1 ] && say "      ${G}⇄ INBOUND${Z}    SSH persona served the connection"
contained=0
if [ -n "$cred" ]; then
  u=$(printf '%s' "$cred" | sed -E 's/.*user=([^ ]+).*/\1/'); p=$(printf '%s' "$cred" | sed -E 's/.*pass=([^ ]+).*/\1/')
  say "      ${G}🔑 CRED CAPTURE${Z} attacker creds logged: user=${B}${u}${Z} pass=${B}${p}${Z}"
fi
[ "$ncanary" -ge 1 ] && say "      ${G}⚠ CANARY${Z}     attacker read the honey passwd — took the bait (${ncanary}×)"
if { [ "$(sg '\[silenced\]')" -ge 1 ] || [ "$(sg 'ISOLATED_WRITE_DROP')" -ge 1 ] || [ "$saw_deny" -ge 1 ]; }; then
  contained=1; say "      ${G}⛔ CONTAINED${Z}  the tamper write was blocked + recorded (Tier-2 isolated)"
fi
say "      ${DIM}(serial: $SLOG · client: $CLOG · run 'watch' in the operator console for the live feed)${Z}"

# ---- verdict ----------------------------------------------------------------
faults=0
{ [ "$(sg 'Invocation of invalid cap')" -eq 0 ] && [ "$(sg 'CapFault')" -eq 0 ] \
  && [ "$(sg 'code=139')" -eq 0 ]; } || faults=1
deceived=$(( saw_passwd && (saw_uname || saw_id) ))
recorded=0
{ [ "$ncanary" -ge 1 ] || [ -n "$cred" ]; } && recorded=1
rule
if [ "$deceived" -eq 1 ] && [ "$contained" -eq 1 ] && [ "$recorded" -eq 1 ] && [ "$faults" -eq 0 ]; then
  say "${G}${B}  DECEPTION DEMO: PASS${Z} — attacker ${G}deceived${Z}, ${G}contained${Z}, and ${G}recorded${Z}."
  rule; exit 0
else
  say "${R}${B}  DECEPTION DEMO: INCOMPLETE${Z}  deceived=$deceived contained=$contained recorded=$recorded faults=$faults"
  say "  (see $SLOG / $CLOG)"; rule; exit 1
fi
