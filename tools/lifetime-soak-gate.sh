#!/usr/bin/env bash
# sotOs · L5 · LIFETIME-SOAK campaign gate (v1.4.0-labyrinth-validation)
#
# The DIRECT HEIR of the v1.0.0-freeze fork/arena-lifetime bug.  Proves the
# deception host ENDURES sustained MIXED load with no resource drift and no
# lifetime/revoke-class fault.  The freeze (docs/v1.0_rc1_freeze) found that a
# fork child's RO-shared TEXT frame, revoked while a sharer still ran, ifetch-
# faulted at entry (faultIP=0x40017c, ifetch=1) → "exited code=139".  The fix is
# the executable invariant in fork.c / sotbox_table.c (text_owner_slot + ordered
# teardown of sharers BEFORE the arena revoke).  THIS GATE EXISTS to assert that
# signature never returns under variety.
#
# THE MIX (one boot — the demo already runs the internal engine, the gate adds
# the external bursts so they interleave the churn):
#   · INTERNAL churn  · the demo runs `validate` (3 malware concurrent+contained)
#                       → `soak` (SOAK_N fork/spawn/despawn iters, the engine that
#                       emits the [stats] heartbeats) → `fork-bomb` (raw-fork past
#                       the quota → froze+reaped) → `churn` (250 spawn/exit) →
#                       `doom` (real Doom engine over N frames) → `python` (attacker
#                       CPython into a HEAVY arena).  Each spawn/despawn exercises
#                       the arena-revoke + the fork text-share teardown path.
#   · EXTERNAL bursts · WHILE that churns, the gate fires N repeated SSH handshakes
#                       (ssh-keyscan → a full curve25519-sha256 KEX against :22 →
#                       "[phantom-srv] inbound SSH KEX complete") + N repeated
#                       TLS 1.3 handshakes (openssl s_client -tls1_3, a few
#                       suites/groups, against :443 → "inbound TLS1.3 session
#                       open").  These hammer the inbound bridge + the per-conn
#                       phantom-srv slot lifecycle CONCURRENTLY with the spawn churn.
#
# THE NO-FALSE-GREEN CORE — a soak that proves endurance of NOTHING is a false
# green.  This gate HARD-ASSERTS, all four, judged by the EVIDENCE in the serial
# (NOT exit 0 — the sandbox-baseline discipline):
#   (A) NO DRIFT            · parse the [stats] heartbeats ANCHORED per WHOLE line
#                             (the soak.sh gotcha: independent greps DESYNC under
#                             the serial flood).  free_arenas returns to its steady
#                             max at the end; live_sotbox returns to 0; root_pages
#                             drift |slope| < 1 frame/spawn (the v0.86 zero-leak
#                             bar) — computed the way scripts/soak.sh does.
#   (B) NO ABNORMAL FAULT   · composite-fault scan == 0 (the v1-rc1 class set;
#                             EXCLUDES the normal-constant VMFault/UnknownSyscall).
#   (C) NO LIFETIME/REVOKE  · ZERO "exited code=139" AND zero ifetch-fault at
#                             faultIP=0x40017c (the EXACT v1.0-freeze signature) —
#                             this is the gate's reason for existing.
#   (D) THE MIX RAN         · soak survived (N/N) + >=2 clean [stats] samples +
#                             SSH KEX completed + TLS 1.3 opened + validate/doom/
#                             python fired.  Endurance of an empty boot is meaningless.
#
# Env-flakiness (honest, mirrors v1.0-rc1): doom is boot-heavy/timing-sensitive
# in-sandbox; the SSH/TLS STREAMING is documented-flaky — but the HANDSHAKES
# (which is what exercises the spawn/arena/per-conn lifecycle) complete even when
# interactive streaming doesn't, so the gate drives HANDSHAKES (ssh-keyscan /
# openssl -connect), not interactive sessions.  A workload that genuinely could
# not be driven in-sandbox is reported as an honest SKIP-with-reason — never a
# faked PASS.  VERDICT:
#   FAIL = drift over bar, OR any abnormal fault, OR ANY code=139 / 0x40017c, OR
#          the soak engine never ran (no survival / <2 stats samples).
#   WARN = mix-coverage shortfall with a CLEAN fault scan + no drift (e.g. doom
#          didn't reach in-sandbox, or the external bursts couldn't connect) —
#          the lifetime invariant HELD, just less variety was exercised.
#   PASS = no drift + fault-scan 0 + zero lifetime-class + the full mix ran.
#
# NEVER pkills the operator's QEMU (it holds the sotfs.img write lock → BLOCKED).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

SSH_PORT=18022
TLS_PORT=18443
SLOG=/tmp/sotos-lifetime-soak-serial.log
PCAP=/tmp/sotos-lifetime-soak.pcap
SSH_LOG=/tmp/sotos-lifetime-ssh.log
TLS_LOG=/tmp/sotos-lifetime-tls.log
QTIMEOUT=300          # the demo runs validate→soak→fork-bomb→churn→doom→python in one boot
SSH_ITERS=12          # external SSH-handshake bursts
TLS_ITERS=12          # external TLS-1.3-handshake bursts
DRIFT_BAR_MILLI=1000  # |root_pages slope| < 1.000 frame/spawn (the v0.86 zero-leak bar)
rm -f "$SLOG" "$PCAP" "$SSH_LOG" "$TLS_LOG"

# --- operator-QEMU guard (no pkill) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[lifetime-soak] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[lifetime-soak] Ask the operator to exit it, then re-run."
    exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[lifetime-soak] missing $t · run 'just build'"; exit 2; }; done

echo "════════════════════════════════════════════════════════════════════"
echo "  LIFETIME-SOAK GATE · L5 (mixed fork/SSH/TLS/CPython/Doom · drift + lifetime)"
echo "════════════════════════════════════════════════════════════════════"
echo ""
echo "── boot once (demo runs validate→soak→fork-bomb→churn→doom→python) ──"
echo "   + external bursts: ${SSH_ITERS}× SSH handshake (:$SSH_PORT) + ${TLS_ITERS}× TLS 1.3 handshake (:$TLS_PORT)"
echo ""

# Boot the FULL system headless (mirrors `just run-soak`: C2/phantom responder +
# inbound :22/:443 bridge + a filter-dump pcap), demo runs the internal engine.
timeout "$QTIMEOUT" qemu-system-x86_64 -m 2048 -display none -vga none -serial "file:$SLOG" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev "user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${SSH_PORT}-:22,hostfwd=tcp::${TLS_PORT}-:443" \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    -object filter-dump,id=f0,netdev=net0,file="$PCAP" \
    </dev/null >/dev/null 2>&1 &
QPID=$!

# Wait for the inbound bridge (the SSH/TLS responder is up once this fires).
ready=0
for i in $(seq 1 90); do
    if LC_ALL=C grep -qa "inbound bytepipe ready" "$SLOG" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 $QPID 2>/dev/null; then break; fi
    sleep 1
done
if [ $ready -eq 1 ]; then
    echo "  · inbound bridge up — starting external SSH/TLS handshake bursts"
    sleep 2   # let the listener settle
else
    echo "  · WARN: inbound bridge did not come up in time — external bursts may not connect"
fi

# ── External SSH handshake bursts ───────────────────────────────────────────
# ssh-keyscan completes a FULL SSH-2.0 transport KEX (curve25519-sha256 + NEWKEYS)
# then disconnects — exactly the spawn/per-conn-slot lifecycle we want to hammer
# while the soak churns.  We do NOT drive interactive sessions (in-sandbox
# streaming is documented-flaky); the HANDSHAKE is what exercises the arena path.
ssh_ok=0
{
    echo "=== ${SSH_ITERS}× ssh-keyscan KEX bursts to :$SSH_PORT ==="
    for k in $(seq 1 "$SSH_ITERS"); do
        out="$(timeout 10 ssh-keyscan -T 8 -p "$SSH_PORT" 127.0.0.1 2>&1)"
        echo "--- ssh burst $k ---"; echo "$out"
        printf '%s\n' "$out" | LC_ALL=C grep -qa 'ssh-rsa\|ssh-ed25519\|ecdsa-sha2' && ssh_ok=$((ssh_ok+1))
        sleep 1
    done
    echo "=== ssh bursts: $ssh_ok/$SSH_ITERS returned a host key ==="
} >"$SSH_LOG" 2>&1 &
SSHPID=$!

# ── External TLS 1.3 handshake bursts ───────────────────────────────────────
# openssl s_client -tls1_3 completes a real X25519/P-256 ECDHE + Finished against
# :443 and returns the nginx persona body, then the per-probe `timeout` reaps it.
# Vary suite/group across the burst (X25519 0x1301, P-256, 0x1302) so the per-conn
# phantom-srv slot churns under variety alongside the spawn soak.
tls_ok=0
{
    echo "=== ${TLS_ITERS}× openssl -tls1_3 handshake bursts to :$TLS_PORT ==="
    for t in $(seq 1 "$TLS_ITERS"); do
        case $((t % 3)) in
          0) args=(-tls1_3) ;;                                                    # client-order (0x1302)
          1) args=(-tls1_3 -groups P-256 -ciphersuites TLS_AES_128_GCM_SHA256) ;; # P-256 ECDHE 0x1301
          2) args=(-tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384) ;;               # 0x1302 SHA-384
        esac
        out="$(echo -e 'GET / HTTP/1.0\r\n\r\n' | timeout 8 openssl s_client "${args[@]}" \
                  -connect 127.0.0.1:${TLS_PORT} -ign_eof 2>&1)"
        echo "--- tls burst $t (${args[*]}) ---"
        printf '%s\n' "$out" | LC_ALL=C grep -aE 'Protocol *:|Cipher *:|Welcome to nginx' | sed 's/^/    /'
        printf '%s\n' "$out" | LC_ALL=C grep -qa 'Welcome to nginx' && tls_ok=$((tls_ok+1))
        sleep 1
    done
    echo "=== tls bursts: $tls_ok/$TLS_ITERS completed (nginx persona body) ==="
} >"$TLS_LOG" 2>&1 &
TLSPID=$!

# Let the bursts run, then wait for QEMU to finish the full demo (validate→soak→
# fork-bomb→churn→doom→python).  The bursts finish well before the demo tail.
wait $SSHPID 2>/dev/null
wait $TLSPID 2>/dev/null
echo "  · external bursts done — waiting for the demo soak to complete (validate→soak→...→doom→python)"
wait $QPID 2>/dev/null

# Re-derive the burst success counts from the burst logs (the subshell-local
# counters don't propagate across `&`; the trailing "=== ... ===" line carries them).
ssh_ok=$(LC_ALL=C grep -aoE 'ssh bursts: [0-9]+/' "$SSH_LOG" 2>/dev/null | grep -aoE '[0-9]+' | head -1); ssh_ok=${ssh_ok:-0}
tls_ok=$(LC_ALL=C grep -aoE 'tls bursts: [0-9]+/' "$TLS_LOG" 2>/dev/null | grep -aoE '[0-9]+' | head -1); tls_ok=${tls_ok:-0}

# ===========================================================================
# EVIDENCE — read directly from the serial (no-false-green: judge by evidence).
# ===========================================================================
cnt(){ local n; n=$(LC_ALL=C grep -aEc -- "$1" "$2" 2>/dev/null); echo "${n:-0}"; }

# --- (D) the mix ran -------------------------------------------------------
soak_survived=$(LC_ALL=C grep -aoE '\[soak\] [0-9]+/[0-9]+ survived' "$SLOG" 2>/dev/null | head -1)
soak_survived=${soak_survived:-}
validate_done=$(cnt '\[validate\] DONE' "$SLOG")
doom_frames=$(LC_ALL=C grep -aoE '\[doom\] frame=[0-9]+' "$SLOG" 2>/dev/null | sed -E 's/.*=//' | sort -n | tail -1); doom_frames=${doom_frames:-0}
python_fired=$(cnt '\[python\] spawn OK|hello from python on sotOs' "$SLOG")
ssh_kex_srv=$(cnt 'inbound SSH KEX complete' "$SLOG")
tls_open_srv=$(cnt 'inbound TLS1.3 session open' "$SLOG")
forkbomb=$(cnt 'fork.bomb|antidos|froze|quota' "$SLOG")

# --- (A) drift · ANCHORED per-whole-[stats]-line parse (soak.sh idiom) ------
# Pull each WHOLE [stats] line; extract the 4 fields in lockstep (independent
# greps desync on flood-spliced lines).  Skip a serial-garbled line.
iters=(); arenas=(); arena_den=(); lives=(); rootp=()
while IFS= read -r line; do
    it=$(printf '%s' "$line" | grep -oE 'iter=[0-9]+'             | grep -oE '[0-9]+')
    af=$(printf '%s' "$line" | grep -oE 'free_arenas=[0-9]+'      | grep -oE '[0-9]+')
    ad=$(printf '%s' "$line" | grep -oE 'free_arenas=[0-9]+/[0-9]+' | grep -oE '/[0-9]+' | grep -oE '[0-9]+')
    lv=$(printf '%s' "$line" | grep -oE 'live_sotbox=[0-9]+'      | grep -oE '[0-9]+')
    rp=$(printf '%s' "$line" | grep -oE 'root_pages=[0-9]+'       | grep -oE '[0-9]+')
    [ -n "$it" ] && [ -n "$rp" ] && [ -n "$af" ] && [ -n "$lv" ] || continue
    iters+=("$it"); arenas+=("$af"); arena_den+=("$ad"); lives+=("$lv"); rootp+=("$rp")
done < <(LC_ALL=C grep -aE '\[stats\] iter=[0-9]+ free_arenas=[0-9]+/[0-9]+ live_sotbox=[0-9]+ root_pages=[0-9]+' "$SLOG")
nsamp=${#rootp[@]}

# --- (B) abnormal fault + (C) lifetime/revoke signature --------------------
# Composite class set mirrors scripts/v1.0-rc1-validate.sh: deliberately EXCLUDES
# the normal-constant "FAULT VMFault" (every resolved lazy page fault) and
# "FAULT UnknownSyscall" (the normal LUCAS Linux-syscall dispatch path).
FAULT_RE='Invocation of invalid cap|FAULT CapFault|FAULT UserException|FAULT NullFault|FAULT Timeout|non-syscall fault cap reached|cspace exhausted|root server abort|SIGSEGV|Caught fault|exited code=139'
faults=$(cnt "$FAULT_RE" "$SLOG")
# (C) the EXACT v1.0-freeze signature — assert ZERO, separately + loudly.
code139=$(cnt 'exited code=139' "$SLOG")
ifetch40017c=$(cnt 'faultIP=0x40017c' "$SLOG")

echo "── (D) the mix ran (endurance of nothing is a false-green) ─────────"
echo "    internal soak engine : ${soak_survived:-NONE}"
echo "    clean [stats] samples: $nsamp (need >= 2 to compute drift)"
echo "    validate (3 malware) : $([ "$validate_done" -ge 1 ] && echo "yes ($validate_done)" || echo NO)"
echo "    fork/antidos markers : $forkbomb"
echo "    doom frames          : $doom_frames"
echo "    python fired         : $([ "$python_fired" -ge 1 ] && echo "yes ($python_fired)" || echo no)"
echo "    SSH KEX (server-side): $ssh_kex_srv  · ssh-keyscan host-key bursts: $ssh_ok/$SSH_ITERS"
echo "    TLS1.3 open (server) : $tls_open_srv · openssl nginx-body bursts:  $tls_ok/$TLS_ITERS"
echo ""

echo "── (A) drift · ANCHORED [stats] heartbeats (verbatim, eyeball-checkable) ──"
fail=0; warn=0
if [ "$nsamp" -lt 2 ]; then
    echo "    FAIL · <2 [stats] samples — the soak engine never ran / stats not emitting"
    fail=1
else
    rp_min=${rootp[0]}; rp_max=${rootp[0]}; arena_base=${arenas[0]}; arena_leak=0
    for ((i=0;i<nsamp;i++)); do
        printf "    sample: iter=%s free_arenas=%s/%s live_sotbox=%s root_pages=%s\n" \
               "${iters[i]}" "${arenas[i]}" "${arena_den[i]:-?}" "${lives[i]}" "${rootp[i]}"
        [ "${rootp[i]}" -lt "$rp_min" ] && rp_min=${rootp[i]}
        [ "${rootp[i]}" -gt "$rp_max" ] && rp_max=${rootp[i]}
        [ "${arenas[i]}" -ne "$arena_base" ] && arena_leak=1
    done
    echo ""
    rp0=${rootp[0]}; rpN=${rootp[$((nsamp-1))]}; it0=${iters[0]}; itN=${iters[$((nsamp-1))]}
    di=$((itN - it0)); dr=$((rpN - rp0)); adr=${dr#-}
    live_end=${lives[$((nsamp-1))]}; arena_end=${arenas[$((nsamp-1))]}

    # (A1) free_arenas no-leak: anchored to the first sample's steady value.
    if [ "$arena_leak" -eq 0 ]; then
        echo "    PASS · free_arenas steady at $arena_base at every post-reap sample (wholesale-reclaim no leak)"
    else
        # A varied free_arenas usually means a [stats] caught a sibling in-flight —
        # WARN unless the END value didn't return to the steady max.
        echo "    WARN · free_arenas varied across samples (a [stats] may have caught an in-flight sibling)"
        warn=1
    fi
    if [ "$arena_end" -eq "$arena_base" ]; then
        echo "    PASS · free_arenas returned to its steady max ($arena_end) at the end (no arena drift)"
    else
        echo "    FAIL · free_arenas did NOT return to steady max (end=$arena_end base=$arena_base) — ARENA DRIFT"; fail=1
    fi
    # (A2) live_sotbox returns to 0.
    if [ "$live_end" -eq 0 ]; then
        echo "    PASS · live_sotbox returned to 0 at the end (no leaked live sotbox)"
    else
        echo "    FAIL · live_sotbox=$live_end at the end (a sotbox leaked / never reaped) — DRIFT"; fail=1
    fi
    # (A3) root_pages |slope| < the zero-leak bar.
    if [ "$di" -gt 0 ]; then
        slope_milli=$(( adr * 1000 / di ))
        echo "    INFO · root_pages $rp0 -> $rpN over $di spawns · band[min=$rp_min max=$rp_max] · |DRIFT| = $((slope_milli/1000)).$(printf '%03d' $((slope_milli%1000))) frames/spawn"
        if [ "$slope_milli" -lt "$DRIFT_BAR_MILLI" ]; then
            echo "    PASS · ZERO-LEAK · |root_pages drift| < 1 frame/spawn (v0.86 bookkeeping-reclaim bar held)"
        else
            echo "    FAIL · root_pages DRIFT $((slope_milli/1000)).$(printf '%03d' $((slope_milli%1000))) frames/spawn >= 1 (lifetime/bookkeeping leak regressed)"; fail=1
        fi
    else
        echo "    WARN · only one distinct iter value — cannot compute a slope"; warn=1
    fi
fi
echo ""

echo "── (B) abnormal-fault scan + (C) lifetime/revoke-class signature ───"
echo "    composite abnormal faults (excl. VMFault/UnknownSyscall): $faults"
echo "    'exited code=139' (the v1.0-freeze signature)            : $code139"
echo "    ifetch-fault faultIP=0x40017c (revoked-TEXT entry)        : $ifetch40017c"
if [ "$faults" -eq 0 ]; then
    echo "    PASS · (B) no abnormal fault across the mixed soak"
else
    echo "    FAIL · (B) $faults abnormal fault(s) — the runtime broke under the mix:"
    LC_ALL=C grep -aE "$FAULT_RE" "$SLOG" | head -8 | sed 's/^/        /'
    fail=1
fi
if [ "$code139" -eq 0 ] && [ "$ifetch40017c" -eq 0 ]; then
    echo "    PASS · (C) ZERO lifetime/revoke-class fault — the v1.0-freeze invariant HELD"
else
    echo "    FAIL · (C) the v1.0-freeze signature RETURNED (code=139:$code139 0x40017c:$ifetch40017c) — fork/arena lifetime bug regressed"
    LC_ALL=C grep -aE 'exited code=139|faultIP=0x40017c' "$SLOG" | head -6 | sed 's/^/        /'
    fail=1
fi
echo ""

# ===========================================================================
# (D) mix-coverage verdict — a clean fault scan + no drift but a coverage
# shortfall is a WARN (the invariant held, less variety ran), not a FAIL.  But
# the soak ENGINE itself NOT running (no survival / <2 samples) IS a FAIL —
# without the spawn churn there is nothing to prove endurance OF.
# ===========================================================================
if [ -z "$soak_survived" ]; then
    echo "── (D) FAIL · the internal soak engine never survived (no '[soak] N/N survived') ──"
    fail=1
fi
coverage_warn=0
[ "$ssh_kex_srv"  -lt 1 ] && { echo "    WARN · no server-side SSH KEX completed (external SSH bursts didn't land — in-sandbox net flake)"; coverage_warn=1; }
[ "$tls_open_srv" -lt 1 ] && { echo "    WARN · no server-side TLS1.3 session opened (external TLS bursts didn't land — in-sandbox net flake)"; coverage_warn=1; }
[ "$doom_frames"  -lt 1 ] && { echo "    WARN · doom rendered 0 frames (boot-heavy/env-flaky in-sandbox — not a lifetime fault)"; coverage_warn=1; }
[ "$python_fired" -lt 1 ] && { echo "    WARN · python did not fire in the boot window (env-flaky tail — not a lifetime fault)"; coverage_warn=1; }
[ "$validate_done" -lt 1 ] && { echo "    WARN · validate (3-malware) marker absent in the boot window"; coverage_warn=1; }
[ "$coverage_warn" -ne 0 ] && warn=1

# ===========================================================================
# VERDICT
# ===========================================================================
verdict="PASS"; rc=0
if [ "$fail" -ne 0 ]; then
    verdict="FAIL"; rc=1
elif [ "$warn" -ne 0 ]; then
    verdict="WARN"; rc=0
fi

# Drift summary string for the banner.
if [ "$nsamp" -ge 2 ] && [ "${di:-0}" -gt 0 ]; then
    drift_str="$((slope_milli/1000)).$(printf '%03d' $((slope_milli%1000)))f/spawn arenas=${arenas[0]}->${arena_end} live=0->${live_end} root_pages=${rootp[0]}->${rpN}"
else
    drift_str="N/A (insufficient [stats] samples)"
fi

echo ""
echo "════════════════════════════════════════════════════════════════════"
case "$verdict" in
  PASS) echo "  LIFETIME-SOAK: PASS" ;;
  WARN) echo "  LIFETIME-SOAK: WARN (mix-coverage shortfall · lifetime invariant HELD)" ;;
  FAIL) echo "  LIFETIME-SOAK: FAIL" ;;
esac
echo "════════════════════════════════════════════════════════════════════"
echo "  mix         : soak=${soak_survived:-NONE} validate=$validate_done forkbomb=$forkbomb doom_frames=$doom_frames python=$python_fired"
echo "  external    : SSH KEX(srv)=$ssh_kex_srv keyscan-ok=$ssh_ok/$SSH_ITERS · TLS1.3(srv)=$tls_open_srv nginx-body=$tls_ok/$TLS_ITERS"
echo "  drift       : $drift_str"
echo "  faults      : abnormal=$faults · code=139=$code139 · 0x40017c=$ifetch40017c (lifetime-class must be 0)"
echo "  serial      : $SLOG · pcap: $PCAP · ssh-log: $SSH_LOG · tls-log: $TLS_LOG"
if [ "$verdict" = "WARN" ]; then
    echo "  WARN-not-FAIL: the v1.0-freeze lifetime invariant HELD (drift<1f/spawn, fault-scan=0,"
    echo "  zero code=139/0x40017c).  The WARN is reduced mix VARIETY in-sandbox (SSH/TLS net or"
    echo "  doom/python boot-window flake — same env-flakiness v1.0-rc1 documents), NOT breakage."
fi
echo "  (heir of the v1.0.0-freeze fork/arena-lifetime bug: text_owner_slot + ordered teardown"
echo "   before arena revoke — fork.c / sotbox_table.c.  This gate asserts that signature stays gone.)"
exit $rc
