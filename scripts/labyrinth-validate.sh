#!/usr/bin/env bash
# sotOs · v1.4.0-labyrinth-validation · adversarial-campaign validation runner (L6).
#
# The pivot AFTER pozo ε: from FEATURES to ADVERSARIAL VALIDATION — prove the
# deception host DECEIVES, CONTAINS, and ENDURES when an attacker pokes it for a
# while.  This runner orchestrates the campaign's 5 gates into one cohesive verdict
# (mirrors scripts/v1.0-rc1-validate.sh: per-gate PASS/WARN/FAIL + a cross-cutting
# composite abnormal-fault scan over every gate's serial log → one SUMMARY).
#
#   L1 escape-deny        · path/symlink/proc/write/truth-view/syscall/fork-abuse
#                           all contained with PLAUSIBLE Linux errors, no fault.
#   L2 deception-recon    · attacker recon sweep over the honey shell; persona
#                           cross-source COHERENT, zero ENOSYS tell, no fault.
#   L3 tls-matrix         · the full 1.2+1.3 suite/group matrix + JA3S/JA4S==nginx
#                           fingerprint + adversarial malformed-input probes.
#   L4 interactive-workload· real Doom engine (+SDL2) over N frames w/ scripted input.
#   L5 lifetime-soak      · mixed fork/SSH/TLS/CPython/Doom loop; NO drift, NO
#                           abnormal fault, NO lifetime/revoke-class (v1.0-freeze) fault.
#
# IMAGE DISCIPLINE (the binstore persist-coupling gotcha + the GATE-TEMP demo edit):
#   · escape-deny + deception-recon REBUILD the image themselves (they insert a
#     GATE-TEMP `bbsh`-first demo entry, then revert the SOURCE on exit — but the
#     BUILT sotfs.img keeps `bbsh`-first until the next clean rebuild).
#   · tls-matrix / interactive-workload / lifetime-soak boot headless `< /dev/null`
#     and need a CLEAN image (a captive `bbsh`-first would swallow the demo loop at
#     EOF before Doom/the soak ran).
#   So we run the two REBUILDING gates FIRST, then do ONE clean rebuild to wipe the
#   GATE-TEMP image, then run the three `</dev/null` gates.
#
# SANDBOX-BASELINE HONESTY (per the project's discipline + the v1.0-rc1 cert): the
# deep boot gates are env-flaky in a non-KVM sandbox (boot-heavy/timing/IO).  The
# gates ALREADY self-downgrade env-flakiness to WARN (interactive-workload,
# lifetime-soak) or SKIP-with-reason (tls-matrix Leg B), and judge by EVIDENCE +
# composite-fault-scan, NOT exit 0.  The AUTHORITATIVE PASS is an operator-KVM run.
# This runner propagates each gate's rc and re-scans every serial log for the
# cross-cutting invariant (no abnormal fault anywhere) — the part that holds even
# in-sandbox.
#
# Usage: scripts/labyrinth-validate.sh
#   NEVER pkills the operator's QEMU (sotfs.img write-lock) — reports BLOCKED.
# Exit 0 iff every gate passes (rc 0) AND the composite fault scan is clean.
set -u
cd "$(dirname "$0")/.." || { echo "[labyrinth] cannot cd to repo root"; exit 2; }

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[labyrinth] BLOCKED · operator QEMU is running (holds the sotfs.img write-lock) — exit it and retry"
    exit 2
fi

REPORT="docs/labyrinth-validation-report.txt"; : > "$REPORT"
say(){ echo "$*" | tee -a "$REPORT"; }

say "============== sotOs v1.4.0 · labyrinth adversarial validation =============="
say "    $(date -u '+%Y-%m-%dT%H:%M:%SZ')  ·  commit $(git rev-parse --short HEAD)"
say "    deceives · contains · endures — under sustained attack"
say ""

# --- one clean rebuild up front (so the </dev/null gates have an image) -------
say "[labyrinth] clean rebuild (rm sotfs.img → defeat rwbinstore persist-coupling) ..."
rm -f build/images/sotfs.img
if ! just build >/dev/null 2>&1; then say "[labyrinth] BUILD FAILED"; exit 2; fi
say "[labyrinth] build OK"
say ""

declare -A RESULT
declare -A LOGS
hard_fail=0

# run_gate KEY "criterion" SCRIPT "serial-log[,serial-log...]"
run_gate(){
    local key="$1" crit="$2" script="$3" logs="$4"
    say "---------- gate: $key  ·  $crit ----------"
    if [ ! -f "$script" ]; then say "  MISSING · $script"; RESULT[$key]="MISSING"; hard_fail=1; return; fi
    # generous per-gate ceiling: some gates chain a wrapped gate + a fallback boot
    # (interactive-workload: doom-gate ~250s + a 450s captive-bbsh fallback).
    timeout 1000 bash "$script" >>"$REPORT" 2>&1; local rc=$?
    LOGS[$key]="$logs"
    if [ "$rc" -eq 0 ]; then
        say "  PASS · $key"; RESULT[$key]="PASS"
    elif [ "$rc" -eq 3 ]; then
        say "  BLOCKED · $key (operator QEMU went live mid-run)"; exit 2
    else
        say "  FAIL · $key (rc=$rc)"; RESULT[$key]="FAIL"; hard_fail=1
    fi
    say ""
}

# === GROUP 1 · the two gates that REBUILD their own image (GATE-TEMP bbsh-first) ===
# They revert the SOURCE on exit but leave a GATE-TEMP sotfs.img behind → run them
# before the clean </dev/null gates.
run_gate "escape-deny"          "containment · escape attempts all denied w/ plausible errors" \
         "tools/escape-deny-gate.sh"        "/tmp/sotos-escape-serial.log"
run_gate "deception-recon"      "deception · recon persona coherent · zero ENOSYS tell" \
         "tools/deception-recon-gate.sh"    "/tmp/sotos-recon-serial.log"

# --- clean rebuild to wipe the GATE-TEMP image before the </dev/null gates -----
say "[labyrinth] clean rebuild (wipe the GATE-TEMP bbsh-first image for the </dev/null gates) ..."
rm -f build/images/sotfs.img
if ! just build >/dev/null 2>&1; then say "[labyrinth] BUILD FAILED (mid-run)"; exit 2; fi
say "[labyrinth] build OK"
say ""

# === GROUP 2 · the </dev/null gates (need the clean image) =====================
run_gate "tls-matrix"           "TLS 1.2+1.3 matrix + JA3S/JA4S==nginx + adversarial reject" \
         "tools/tls-matrix-gate.sh"         "/tmp/tls13-gate-serial.log,/tmp/tls-matrix-adv-serial.log"
run_gate "interactive-workload" "real Doom/SDL2 sustains N frames + scripted input" \
         "tools/interactive-workload-gate.sh" "/tmp/sotos-doom-serial.log,/tmp/sotos-doom-fallback-serial.log"
run_gate "lifetime-soak"        "mixed fork/SSH/TLS/CPython/Doom · no drift · no lifetime-class fault" \
         "tools/lifetime-soak-gate.sh"      "/tmp/sotos-lifetime-soak-serial.log"

# === cross-cutting composite invariant scan (all gate serial logs) ============
# Catches every ABNORMAL fault class lucas prints + the escalations, across EVERY
# gate's serial — the cross-cutting "no fault anywhere" invariant.  DELIBERATELY
# EXCLUDES the two NORMAL-CONSTANT classes: "FAULT VMFault" (every resolved lazy
# page fault) and "FAULT UnknownSyscall" (the normal linuxABI Linux-syscall path).
# Each gate already runs its own scan; this is the campaign-wide safety net (mirrors
# scripts/v1.0-rc1-validate.sh).  It is the part of the verdict that holds even when
# a deep boot gate is env-flaky in-sandbox.
say "========== composite invariant scan (all gate serial logs) =========="
FAULT_RE='Invocation of invalid cap|FAULT CapFault|FAULT UserException|FAULT NullFault|FAULT Timeout|non-syscall fault cap reached|cspace exhausted|root server abort|SIGSEGV|Caught fault|exited code=139'
comp_fail=0
for key in "${!LOGS[@]}"; do
    IFS=',' read -ra flist <<< "${LOGS[$key]}"
    for f in "${flist[@]}"; do
        [ -f "$f" ] || continue
        n=$(LC_ALL=C grep -aEc "$FAULT_RE" "$f" 2>/dev/null | head -1); n=${n:-0}
        if [ "$n" -eq 0 ]; then say "  clean · $key ($f)";
        else say "  FAULT · $key: $n abnormal hit(s) in $f"; comp_fail=1; hard_fail=1; fi
    done
done
# The v1.0-freeze lifetime signature gets its own loud line (the lifetime-soak gate's
# raison d'être): zero "exited code=139" + zero ifetch-fault at faultIP=0x40017c.
LSOAK=/tmp/sotos-lifetime-soak-serial.log
if [ -f "$LSOAK" ]; then
    c139=$(LC_ALL=C grep -aEc 'exited code=139' "$LSOAK" 2>/dev/null | head -1); c139=${c139:-0}
    cif=$(LC_ALL=C grep -aEc 'faultIP=0x40017c' "$LSOAK" 2>/dev/null | head -1); cif=${cif:-0}
    if [ "$c139" -eq 0 ] && [ "$cif" -eq 0 ]; then
        say "  clean · v1.0-freeze lifetime signature absent (code=139:0 · 0x40017c:0)"
    else
        say "  FAULT · v1.0-freeze lifetime signature RETURNED (code=139:$c139 · 0x40017c:$cif)"; hard_fail=1
    fi
fi
say ""

say "================ v1.4.0 LABYRINTH SUMMARY ================"
for key in "${!RESULT[@]}"; do printf '  %-22s %s\n' "$key" "${RESULT[$key]}"; done | sort -k2 | tee -a "$REPORT"
say ""
if [ "$hard_fail" -eq 0 ]; then
    say "========== sotOs v1.4.0 LABYRINTH VALIDATION: PASS =========="
    say "  · DECEIVES  · recon persona cross-source coherent, zero ENOSYS tell"
    say "  · CONTAINS  · every escape (path/symlink/proc/write/truth/syscall/fork) denied w/ plausible errors"
    say "  · ENDURES   · mixed fork/SSH/TLS/CPython/Doom soak — no drift, no abnormal fault,"
    say "                no v1.0-freeze lifetime/revoke-class fault — across every gate's serial log."
    say "  See docs/labyrinth-validation-cert.md for the honest cert + Limits (scaled-proxy · 24h-KVM = v1.5.0)."
    exit 0
else
    say "========== sotOs v1.4.0 LABYRINTH VALIDATION: FAIL (a gate or the composite scan) =========="
    say "  (in-sandbox the deep boot gates are env-flaky — judge by composite-fault=0 + regression-delta;"
    say "   the AUTHORITATIVE PASS is an operator-KVM run, per docs/labyrinth-validation-cert.md.)"
    exit 1
fi
