#!/usr/bin/env bash
# sotOs · pool re-entrancy guard gate
#
# Confirms the IN-FLIGHT re-entrancy guards are present in BOTH the python and
# doom spawn-pool functions in src/orch/main.c.
#
# WHY code-assertion-only (boot trigger deferred):
#   Driving the re-entrant scenario headless requires:
#     doom:   spawn doom, while *still running*, send a second 'doom' command;
#             timing of the double-trigger depends on the WAD-load latency which
#             varies with KVM availability.
#     python: spawn python3, while *still running* send 'os.system("python3")';
#             python3.12-static is only present in a build-full image (not the
#             fast 'just build' lean image); egress-tier python needs the TAP
#             interface which requires operator-level network setup.
#   Both scenarios require precise serial-injection timing against a live QEMU
#   that is simultaneously rendering / running the REPL.  Faking a pass without
#   actually triggering the guard would be dishonest.
#
# MANUAL REPRO (operator, on real hardware or with -enable-kvm):
#   doom:
#     1. Boot the image.  At the auto-demo canary shell prompt type 'doom'.
#     2. While Chocolate Doom is loading the WAD (< 3 s), type 'doom' again.
#     3. Assert serial shows:
#          [doom] pool box still live (slot=N) · ignoring re-entrant request
#        and NO "[doom] (terminal) spawn rc=-1" memory-corruption fault.
#   python:
#     1. At the canary shell type 'python3'.  The REPL appears.
#     2. In the REPL type: import os; os.system('python3')
#     3. Assert serial shows:
#          [python] pool box still live (slot=N) · ignoring re-entrant request
#        and NO "[python] (canary) spawn rc=-1" or stale-slot TCB fault.
#
# Modelled on tools/bbsh-gate.sh (same Exit-3 on QEMU-lock, same grep harness).
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

MAIN_C=src/orch/main.c

# --- operator-QEMU guard (no pkill — it holds the sotfs.img write lock) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[pool-reentry-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[pool-reentry-gate] Ask the operator to exit it, then re-run."
    exit 3
fi

fail=0
echo "=== pool re-entrancy guard gate (code-assertion) ==="

# Helper: check that a guard block is present around the named static variable.
# We look for the seL4_objects_owned test on the state struct AND the log message
# tagged with the pool name, both within the function body.
check_guard() {
    local pool="$1"        # e.g. "doom" or "python"
    local struct="$2"      # e.g. "s_term_doom_st" or "s_py_st"

    # 1. The seL4_objects_owned field check on the static struct
    if LC_ALL=C grep -q "${struct}\.seL4_objects_owned" "$MAIN_C"; then
        echo "PASS · [${pool}] guard: ${struct}.seL4_objects_owned check present"
    else
        echo "FAIL · [${pool}] guard: ${struct}.seL4_objects_owned NOT found in $MAIN_C"
        fail=1
    fi

    # 2. The diagnostic printf tagged with the pool name and the sentinel phrase
    if LC_ALL=C grep -q "\[${pool}\] pool box still live" "$MAIN_C"; then
        echo "PASS · [${pool}] guard: printf sentinel '[${pool}] pool box still live' present"
    else
        echo "FAIL · [${pool}] guard: printf sentinel '[${pool}] pool box still live' NOT found"
        fail=1
    fi

    # 3. The early return is immediately after the printf (not just a printf with no return).
    #    The printf format is "[pool] pool box still live …" so the pool tag comes first.
    #    Match on the closing argument-list line (slot_index);) then look for return; within
    #    the next few lines using awk.
    local blk
    blk=$(LC_ALL=C awk "/\\[${pool}\\] pool box still live/{found=1} found{print; if(/return;/){exit}}" "$MAIN_C" | head -8)
    if echo "$blk" | LC_ALL=C grep -q "return;"; then
        echo "PASS · [${pool}] guard: early return present after sentinel printf"
    else
        echo "FAIL · [${pool}] guard: early return NOT found after sentinel printf"
        fail=1
    fi
}

check_guard "doom"   "s_term_doom_st"
check_guard "python" "s_py_st"

# 4. Sibling pools (apt/apk/heavy-exec) still have their guards — regression check
for sibling in "s_apt_st" "s_apk_st" "s_hx_st"; do
    if LC_ALL=C grep -q "${sibling}\.seL4_objects_owned" "$MAIN_C"; then
        echo "PASS · sibling guard ${sibling}.seL4_objects_owned present (no regression)"
    else
        echo "FAIL · sibling guard ${sibling}.seL4_objects_owned MISSING (regression)"
        fail=1
    fi
done

echo ""
echo "NOTE: boot-trigger test deferred — see MANUAL REPRO comment at top of this file."
echo "=== $( [ $fail -eq 0 ] && echo 'POOL RE-ENTRANCY GUARD: PASS' || echo 'POOL RE-ENTRANCY GUARD: FAIL' ) ==="
exit $fail
