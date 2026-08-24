#!/usr/bin/env bash
# sotOs · determinism gate — the same seed must produce the same run.
#
# WHY THIS EXISTS.  Positioning sotOs as a deterministic fault-injection harness
# is a claim about a property, and a property nobody measures is one the code
# loses quietly.  That is not a hypothetical here: sixty-four gates were green
# today while five real defects lived underneath, every one found by accident.
#
# It also settles a question that cost hours.  A failure that vanished when two
# printf calls were added looked like a race; the evidence later said it was a
# random draw whose position in the PRNG stream the extra syscalls had shifted.
# With a fixed seed, that distinction stops being a matter of opinion: a
# reproducible run is reproducible, and whatever still differs is the real
# non-determinism.
#
# HOW.  Every dispatched syscall folds into two per-process digests (dispatch.c),
# printed at exit_group:
#
#   seq   syscall NUMBERS only  — the control flow the program took
#   full  numbers + args + returns — the data it saw as well
#
# seq matching while full differs is not a failure of reproducibility so much as
# a map of what is left: the path is stable, some VALUE is not (a timestamp, an
# address).  The gate reports the two separately for exactly that reason.
#
# REQUIRES a build with the seed compiled in:
#   cmake -DSotOsDeterminismSeed=run-42 .. && just build
# A stock build has no fixed seed and this gate will (correctly) report drift.
set -u

PORT=${PORT:-18132}
SEED_EXPECTED=${SEED_EXPECTED:-1}
A=/tmp/sotos-determinism-A.log
B=/tmp/sotos-determinism-B.log

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[determinism] BLOCKED: operator QEMU live"; exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[determinism] missing $t · run 'just build'"; exit 2; }
done

# One boot + one identical honey session, serial captured.
run_once() {
    local LOG="$1"
    rm -f "$LOG"
    timeout 300 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
        -kernel build/images/kernel-x86_64-pc99 \
        -initrd build/images/sotOs-root-image-x86_64-pc99 \
        -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        > "$LOG" 2>&1 &
    local qp=$!
    local up=0 i
    for i in $(seq 1 90); do
        (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 3<&- 3>&-; up=1; break; }
        sleep 1
    done
    if [ "$up" != 1 ]; then kill $qp 2>/dev/null; return 1; fi
    printf '#!/bin/sh\necho %s\n' "${GOOD_PASS:-123456}" > /tmp/det-ask.sh
    chmod +x /tmp/det-ask.sh
    SSH_ASKPASS=/tmp/det-ask.sh SSH_ASKPASS_REQUIRE=force \
        timeout 25 ssh -p "$PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o ConnectTimeout=10 -o LogLevel=ERROR -o NumberOfPasswordPrompts=3 \
        "${GOOD_USER:-root}@127.0.0.1" 'id >/dev/null; uname -r' >/dev/null 2>&1
    sleep 2
    kill $qp 2>/dev/null
    wait $qp 2>/dev/null
    return 0
}

echo "[determinism] run A…"
run_once "$A" || { echo "[determinism] FAIL · run A never served SSH"; tail -5 "$A"; exit 1; }
echo "[determinism] run B…"
run_once "$B" || { echo "[determinism] FAIL · run B never served SSH"; tail -5 "$B"; exit 1; }

fail=0
say(){ printf '%s\n' "$*"; }

# Was the build actually seeded?  A gate that silently measures a stock build
# would report drift and blame the code for a missing -D.
seeded=$(LC_ALL=C grep -ac 'DETERMINISM MODE' "$A")
if [ "${seeded:-0}" -gt 0 ]; then
    say "PASS · the build carries a fixed seed ($(LC_ALL=C grep -ao 'seed=[^ ]*' "$A" | head -1))"
else
    if [ "$SEED_EXPECTED" = 1 ]; then
        say "FAIL · this build has NO fixed seed — rebuild with"
        say "       cmake -DSotOsDeterminismSeed=<string> .. && just build"
        say "       (SEED_EXPECTED=0 to measure a stock build's drift on purpose)"
        fail=1
    else
        say "NOTE · stock build · measuring how far an unseeded boot drifts"
    fi
fi

# The digests, in order of appearance.  Comparing the SEQUENCE of digests keeps
# the comparison honest about box ordering as well as box content.
# EXCLUSIONS, and the criterion rather than the list.
#
# A process is excluded iff it reads the TSC IN-GUEST to measure elapsed cycles.
# The logical clock (src/lucas/clock.c) covers time that flows through our
# handlers; a guest executing RDTSC through the vDSO fast path never reaches
# them, and trapping that needs CR4.TSD, which is not done.  Demanding such a
# process report the same cycle count twice is demanding a broken stopwatch.
#
#   fastpath_probe  counts sched_yield cycles (Task9 fast-path gate)
#   ubench_libc     "min cycle count < 1000 proves the call went through the
#                   in-guest vDSO" — measuring that IS its purpose
#
# The criterion is what matters: widening this list to whatever happens to fail
# is how a gate becomes decorative.  Both entries were checked against their
# source before being added.
#
# FAIL-SAFE: a process whose comm cannot be determined (a torn log line, a
# missing spawn record) is INCLUDED, never dropped.  That is not theoretical --
# a trailing CR from the CRLF console made every name mismatch once, and the
# gate over-reported rather than passing in error.
EXCLUDE=${EXCLUDE:-fastpath_probe,ubench_libc}

# Attach each [dtrace] line to the comm of the most recent procd spawn.
dig(){
    LC_ALL=C awk -v ex="$EXCLUDE" '
        # The console is CRLF · without this every comm carries a trailing  and
        # matches nothing, which the fail-safe below then reports as "include".
        { gsub(//, "") }
        /\[procd\] spawn/ { for (i = 1; i <= NF; i++)
                                if ($i ~ /^comm=/) { c = substr($i, 6) } }
        /\[dtrace\]/ {
            keep = 1
            if (c != "") { n = split(ex, a, ","); for (i = 1; i <= n; i++)
                             if (c == a[i]) keep = 0 }
            if (keep) { sub(/.*\[dtrace\] /, ""); print (c == "" ? "?" : c) " " $0 }
            else      { print "EXCLUDED " c > "/dev/stderr" }
        }' "$1" 2>>"$OUTEX"
}
OUTEX=/tmp/sotos-determinism-excluded.txt
: > "$OUTEX"
na=$(dig "$A" | wc -l); nb=$(dig "$B" | wc -l)
say ""
say "  run A · $na process(es) fingerprinted"
say "  run B · $nb process(es) fingerprinted"
if [ "$na" -eq 0 ] || [ "$nb" -eq 0 ]; then
    say "FAIL · no [dtrace] fingerprints — nothing exited, or the build predates them"
    fail=1
fi

seqa=$(dig "$A" | sed 's/.*\(seq=[0-9a-f]*\).*/\1/'); seqb=$(dig "$B" | sed 's/.*\(seq=[0-9a-f]*\).*/\1/')
fula=$(dig "$A" | sed 's/.*\(full=[0-9a-f]*\)/\1/');  fulb=$(dig "$B" | sed 's/.*\(full=[0-9a-f]*\)/\1/')
cnta=$(dig "$A" | sed 's/\(n=[0-9]*\).*/\1/');        cntb=$(dig "$B" | sed 's/\(n=[0-9]*\).*/\1/')

if [ "$cnta" = "$cntb" ]; then
    say "PASS · both runs made the same number of syscalls per process"
else
    say "FAIL · syscall COUNTS differ between runs — the two boots did different work"
    diff <(printf '%s\n' "$cnta") <(printf '%s\n' "$cntb") | head -8 | sed 's/^/       /'
    fail=1
fi

if [ "$seqa" = "$seqb" ]; then
    say "PASS · control flow identical — the same syscalls in the same order"
else
    say "FAIL · control FLOW diverged — the runs took different paths"
    diff <(printf '%s\n' "$seqa") <(printf '%s\n' "$seqb") | head -8 | sed 's/^/       /'
    fail=1
fi

if [ "$fula" = "$fulb" ]; then
    say "PASS · arguments and return values identical — the run is reproducible"
else
    if [ "$seqa" = "$seqb" ]; then
        say "FAIL · same path, different VALUES — reproducible control flow, but"
        say "       some argument or return still varies (a timestamp, an address)."
        say "       This is the remaining non-determinism, and it is the smaller half."
    else
        say "FAIL · values differ (expected · the paths already diverged)"
    fi
    fail=1
fi

nex=$(sort -u "$OUTEX" 2>/dev/null | wc -l)
if [ "${nex:-0}" -gt 0 ]; then
    say ""
    say "  excluded (measure real time by design · see EXCLUDE):"
    sort -u "$OUTEX" | sed 's/^/    /'
fi

say ""
if [ "$fail" = 0 ]; then say "=== DETERMINISM: PASS ==="
else say "=== DETERMINISM: FAIL ==="; fi
say "(runs: $A · $B)"
exit "$fail"
