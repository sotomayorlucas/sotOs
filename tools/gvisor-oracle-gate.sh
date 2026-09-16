#!/usr/bin/env bash
# sotOs · ADR 0008 · run gVisor's syscall suite ON sotOs and diff it against the
# SAME binary on this Linux host.
#
# The verdict is deliberately NOT "everything passed".  gVisor's suite is an
# adversarial oracle: it is dense in the edge cases a hand-written battery never
# reaches, so on a young ABI it is SUPPOSED to go red, and each red case is the
# finding.  What this gate asserts is that the measurement is trustworthy:
#   · the oracle actually ran (a binary that never spawned proves nothing),
#   · sotOs did not fault while running it,
#   · and the host/sotOs divergence is reported case by case.
#
# That is the same discipline tools/fidelity/fidelity-diff.sh already applies
# against a real Alpine box: measure against something external, do not assert.
#
# The suite is a keyboard-driven operator command (`syscalltest`), so this drives
# it the way tools/gtk3-demo-window-gate.sh does: boot with a virtio keyboard so
# sotShell takes the interactive path, F12 to the operator console, type.
#
# Usage:  bash tools/gvisor-oracle-gate.sh ['<gtest_filter>']
#         SOTOS_ORACLE_BUDGET=600 bash tools/gvisor-oracle-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

FILTER="${1:-LseekTest.*:Pread64Test.*:Pwrite64Test.*:ChmodTest.*}"
BUDGET="${SOTOS_ORACLE_BUDGET:-420}"
SLOG=/tmp/sotos-oracle-serial.log
HOSTLOG=/tmp/sotos-oracle-host.log
MON=/tmp/sotos-oracle-mon.sock
ORACLE=build/gvisor-syscalls.bin

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[oracle] BLOCKED: another QEMU holds the sotfs.img lock"; exit 3; fi
[ -f "$ORACLE" ] || { echo "[oracle] $ORACLE missing · run: bash src/test/gvisor-syscalls/build.sh"; exit 2; }
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[oracle] missing $t · run 'just build'"; exit 2; }; done
rm -f "$SLOG" "$MON"; : > "$SLOG"

mon(){ python3 - "$MON" "$1" <<'PY' 2>/dev/null || true
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall((sys.argv[2]+"\n").encode()); time.sleep(0.2); s.close()
PY
}
waitfor(){ for i in $(seq 1 "${2:-60}"); do LC_ALL=C grep -qa "$1" "$SLOG" 2>/dev/null && return 0; sleep 1; done; return 1; }
# HMP `sendkey` takes key NAMES, not characters.
typeline(){ python3 - "$MON" "$1" <<'PY' 2>/dev/null || true
import socket,sys,time
NAME={' ':'spc','.':'dot','*':'shift-8','-':'minus','_':'shift-minus',':':'shift-semicolon',
      '/':'slash','=':'equal',',':'comma'}
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.2)
def k(n):
    s.sendall(("sendkey %s\n"%n).encode()); time.sleep(0.06)
for ch in sys.argv[2]:
    if ch.isdigit() or (ch.isalpha() and ch.islower()): k(ch)
    elif ch.isalpha(): k('shift-'+ch.lower())
    elif ch in NAME: k(NAME[ch])
k('ret'); time.sleep(0.3); s.close()
PY
}

# ---- reference leg · the identical ELF on this Linux host ----------------
echo "[oracle] host reference · $ORACLE --gtest_filter=$FILTER"
timeout 300 "./$ORACLE" --gtest_filter="$FILTER" > "$HOSTLOG" 2>&1
echo "[oracle] host: $(LC_ALL=C grep -ac '^\[       OK \]' "$HOSTLOG") ok · $(LC_ALL=C grep -acE '^\[  FAILED  \] [A-Za-z]' "$HOSTLOG") failed"

# ---- sotOs leg ----------------------------------------------------------
echo "[oracle] booting sotOs headless · virtio-gpu+keyboard (interactive path)…"
timeout "$BUDGET" qemu-system-x86_64 -m 4096 -display none -vga none \
  -serial "file:$SLOG" -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci \
  -monitor "unix:$MON,server,nowait" &
QPID=$!; trap 'kill $QPID 2>/dev/null; rm -f "$MON"' EXIT

waitfor 'busybox canary shell' 140 || { echo "[oracle] FAIL · never reached interactive boot"; tail -5 "$SLOG"; exit 1; }
sleep 3
echo "[oracle] canary shell up · F12 → operator console"
mon "sendkey f12"; sleep 2
waitfor 'OPERATOR CONSOLE' 15 || echo "[oracle] WARN · operator console banner not seen (continuing)"
sleep 1
echo "[oracle] typing 'syscalltest $FILTER'…"
typeline "syscalltest $FILTER"
waitfor 'syscalltest\] handler DONE' $((BUDGET - 60)) \
  || echo "[oracle] WARN · handler DONE not seen inside the budget"
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

# ---- verdict ------------------------------------------------------------
echo; echo "=== gVisor syscall oracle · sotOs vs Linux host ==="; fail=0
sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }

[ "$(sg '\[syscalltest\] gvisor-syscalls.bin found')" -ge 1 ] \
  && echo "PASS · oracle binary loaded from the binstore" \
  || { echo "FAIL · oracle never loaded (baked in? run build.sh + just build)"; fail=1; }
[ "$(sg '\[==========\]')" -ge 1 ] \
  && echo "PASS · the suite actually ran inside sotOs" \
  || { echo "FAIL · no gtest banner on the serial · the suite never started"; fail=1; }

# A GUEST fault is not a broken gate.  sotOs contains a client that burns its
# fault cap and suspends it — the same convention tools/demo/auto.py states in
# its verdict ("eso es la contencion funcionando, no un fallo").  What would be
# broken is sotOs ITSELF dying.  So count them separately: a contained guest is
# a FINDING (the oracle located a fault loop, which is exactly its job) that
# also truncates the run, and only a host-level failure fails the gate.
gf=$(LC_ALL=C grep -acE 'FAULT UserException|CapFault|VMFault' "$SLOG")
contained=$(LC_ALL=C grep -ac 'non-syscall fault cap reached' "$SLOG")
if [ "${gf:-0}" -eq 0 ]; then
    echo "PASS · no faults while running it"
elif [ "${contained:-0}" -ge 1 ]; then
    echo "FINDING · ${gf} guest fault(s) · the client was CONTAINED and suspended."
    echo "          A repeated fault at one IP is a real divergence: the guest"
    echo "          spins on an unhandled exception instead of getting a syscall"
    echo "          result.  It also CUTS THE RUN SHORT — every case after it"
    echo "          shows up as ABSENT below, not as a pass."
    LC_ALL=C grep -aE 'FAULT UserException|CapFault|VMFault' "$SLOG" | tail -1 | sed 's/^/          last: /'
    LC_ALL=C grep -aE '\[ RUN      \]' "$SLOG" | tail -1 | sed 's/^.*\] /          while running: /'
else
    echo "FAIL · ${gf} fault(s) and no containment — sotOs itself broke"; fail=1
fi

python3 - "$SLOG" "$HOSTLOG" <<'PY'
import re, sys
def cases(path, strip_guest=False):
    out = {}
    for line in open(path, 'rb').read().decode('utf-8', 'replace').splitlines():
        if strip_guest:
            # sotOs tags guest stdout with a BOX-DRAWING bar, not an ASCII pipe:
            # "\u2502guest:1\u2502 [  FAILED  ] ...".  Matching '|' finds nothing and
            # every case silently reads as "sotOs never reported it".
            line = re.sub(r'^.*?[|\u2502]guest:\d+[|\u2502]\s?', '', line)
        m = re.match(r'\[\s+(OK|FAILED)\s+\]\s+(\S+)', line)
        if m and '.' in m.group(2):
            out.setdefault(m.group(2), m.group(1))
    return out
sot  = cases(sys.argv[1], strip_guest=True)
host = cases(sys.argv[2])
if not sot:
    print("INFO · no per-case results parsed from the sotOs serial"); sys.exit(0)
both = sorted(set(host) & set(sot))
div  = [c for c in both if host[c] != sot[c]]
miss = sorted(set(host) - set(sot))
print("INFO · %d case(s) comparable · %d agree · %d diverge · %d never reported by sotOs"
      % (len(both), len(both) - len(div), len(div), len(miss)))
for c in div:
    print("DIVERGE · %-52s host=%-6s sotOs=%s" % (c, host[c], sot[c]))
for c in miss[:15]:
    print("ABSENT  · %-52s host=%s sotOs=(no result)" % (c, host[c]))
if len(miss) > 15:
    print("ABSENT  · … and %d more" % (len(miss) - 15))
PY

echo "=== $( [ $fail -eq 0 ] && echo 'GVISOR-ORACLE: MEASURED' || echo 'GVISOR-ORACLE: BROKEN' ) ==="
echo "(sotOs serial: $SLOG · host reference: $HOSTLOG)"
exit $fail
