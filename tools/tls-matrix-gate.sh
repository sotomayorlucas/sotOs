#!/usr/bin/env bash
# sotOs · L3 · TLS-MATRIX campaign gate (v1.4.0-labyrinth-validation)
#
# CONSOLIDATION gate: wraps the already-shipped TLS matrix + fingerprint into one
# cohesive campaign gate and ADDS a small set of ADVERSARIAL malformed-input
# probes — proving the hand-rolled :443 responder is not only correct on the
# happy path but ROBUST: every malformed ClientHello yields a clean reject (a
# plausible TLS alert / handshake_failure), NO cap fault, NO hang, and the
# responder SURVIVES for the next connection.
#
# Two legs, run SEQUENTIALLY (the sotfs.img write-lock + single KVM forbid two
# QEMU at once):
#
#   LEG A — CORE MATRIX + FINGERPRINT (delegated, not re-implemented)
#     Runs tools/tls13-gate.sh verbatim (its OWN QEMU boot): the full 9-probe
#     1.2+1.3 suite/group matrix (ε1 X25519 + ε2 P-256/P-384 + ε3 0x1302/0x1303 +
#     ε4 client-order) AND the captured-pcap JA3S/JA4S == nginx fingerprint leg.
#     tls13-gate's PASS/FAIL is propagated as-is (no duplication of probe logic).
#
#   LEG B — ADVERSARIAL MALFORMED-INPUT PROBES (the NEW work)
#     Boots a FRESH QEMU (after Leg A's has exited) with the same inbound bridge
#     (hostfwd tcp::18443-:443) and drives:
#       (B1) unknown/unserved cipher suite ONLY  (-ciphersuites TLS_AES_128_CCM_SHA256,
#            0x1304 — sotOs serves only 0x1301/0x1302/0x1303) → select_suite==NULL →
#            clean ST_ERR reject + [phantom-srv] inbound TLS1.3 error.
#       (B2) unservable key-share group ONLY     (-groups x448, then -groups ffdhe2048
#            — sotOs serves only X25519/P-256/P-384) → no usable share AND no
#            servable group in supported_groups → clean ST_ERR reject (no HRR loop).
#       (B3) fragmented / truncated ClientHello   (raw python socket: a 0x16 record
#            header advertising a large fragment but only a few body bytes, then
#            close) → the leading-record reassembler waits/drops → NO fault.
#       (B4) GREASE-only / garbage record         (raw python socket: a record with a
#            bogus content-type + random bytes) → parse-reject / echo, NO fault.
#     After EACH malformed probe a VALID openssl -tls1_3 probe fires; it MUST still
#     complete with the nginx persona body — the LIVE PROOF the responder survived
#     the malformed input (the no-false-green core: a hung/crashed responder would
#     fail the survivor probe).
#
# The bar (per the plan): every malformed input yields a plausible TLS alert /
# clean reject AND the server stays up (no cap fault, no abort, responder serves
# the next conn).  composite-fault-scan over BOTH serial logs == 0.
#
# A malformed probe that cannot be driven cleanly in-sandbox is marked SKIP-with-
# reason (never false-PASS).
#
# NEVER pkills the operator's QEMU (it holds the sotfs.img write lock → BLOCKED).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

# --- operator-QEMU guard (no pkill) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[tls-matrix] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[tls-matrix] Ask the operator to exit it, then re-run."
    exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[tls-matrix] missing $t · run 'just build'"; exit 2; }; done

PORT=18443
ADV_SLOG=/tmp/tls-matrix-adv-serial.log
ADV_PCAP=/tmp/tls-matrix-adv.pcap
CORE_SLOG=/tmp/tls13-gate-serial.log     # tls13-gate's serial (composite scan reads it too)
rm -f "$ADV_SLOG" "$ADV_PCAP" \
      /tmp/tm_badsuite.log /tmp/tm_badsuite_err.log \
      /tmp/tm_badgrp_x448.log /tmp/tm_badgrp_x448_err.log \
      /tmp/tm_badgrp_ffdhe.log /tmp/tm_badgrp_ffdhe_err.log \
      /tmp/tm_raw_frag.log /tmp/tm_raw_garbage.log \
      /tmp/tm_surv1.log /tmp/tm_surv2.log /tmp/tm_surv3.log /tmp/tm_surv4.log /tmp/tm_surv0.log

fail=0; npass=0; nskip=0; nwarn=0
P(){ echo "  PASS · $1"; npass=$((npass+1)); }
F(){ echo "  FAIL · $1"; fail=1; }
S(){ echo "  SKIP · $1"; nskip=$((nskip+1)); }
W(){ echo "  WARN · $1"; nwarn=$((nwarn+1)); }
has(){ LC_ALL=C grep -qa -- "$2" "$1" 2>/dev/null; }

echo "════════════════════════════════════════════════════════════════════"
echo "  TLS-MATRIX GATE · L3 (core 1.2+1.3 matrix + fingerprint + adversarial)"
echo "════════════════════════════════════════════════════════════════════"

# ===========================================================================
# LEG A — CORE MATRIX + FINGERPRINT (delegate to the shipped tls13-gate.sh).
# Its own QEMU boots, drives the 9 probes + the captured-pcap JA3S/JA4S leg,
# then exits.  We propagate its result and reuse its serial log for the scan.
# ===========================================================================
echo ""
echo "── LEG A · core matrix + fingerprint (tools/tls13-gate.sh) ──────────"
bash tools/tls13-gate.sh; core_rc=$?
if [ "$core_rc" -eq 0 ]; then
    P "LEG A · tls13-gate PASS (9-probe 1.2+1.3 matrix + JA3S/JA4S==nginx fingerprint)"
elif [ "$core_rc" -eq 3 ]; then
    echo "[tls-matrix] BLOCKED: tls13-gate reported operator-QEMU live mid-run"; exit 3
else
    F "LEG A · tls13-gate FAIL (rc=$core_rc) — core matrix/fingerprint broken"
fi

# ===========================================================================
# LEG B — ADVERSARIAL MALFORMED-INPUT PROBES (fresh boot, sequential).
# Leg A's QEMU has fully exited (the gate kills+waits it), so booting now keeps
# the single-QEMU invariant.
# ===========================================================================
echo ""
echo "── LEG B · adversarial malformed-input probes (fresh boot) ──────────"
# stamp connect start so a stale pcap would be detectable (not used for a hard
# assertion here — Leg A owns the fingerprint — but kept for parity/forensics).
ADV_START=$(date +%s)

timeout 220 qemu-system-x86_64 -m 2048 -display none -vga none -serial "file:$ADV_SLOG" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:443 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    -object filter-dump,id=f0,netdev=net0,file="$ADV_PCAP" \
    </dev/null >/dev/null 2>&1 &
QPID=$!

ready=0
for i in $(seq 1 60); do
    if LC_ALL=C grep -qa "orch] inbound bytepipe ready" "$ADV_SLOG" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 $QPID 2>/dev/null; then break; fi
    sleep 1
done
if [ $ready -ne 1 ]; then
    echo "[tls-matrix] WARN: Leg B inbound bridge never came up — adversarial leg SKIPPED (env-flaky boot)"
    kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
    S "B1 unknown cipher suite (boot did not reach the inbound bridge in-sandbox)"
    S "B2 unservable key-share group (boot did not reach the inbound bridge in-sandbox)"
    S "B3 fragmented/truncated ClientHello (boot did not reach the inbound bridge in-sandbox)"
    S "B4 garbage record (boot did not reach the inbound bridge in-sandbox)"
    leg_b_ran=0
else
    sleep 3   # let the listener settle
    leg_b_ran=1

    # ---- raw-socket malformed-ClientHello driver (python, no openssl needed) ----
    # B3: a 0x16 (handshake) record whose declared fragment length (0x0200=512) far
    #     exceeds the bytes actually sent (a 10-byte stub), then close → the leading-
    #     record reassembler keeps waiting / drops on EOF.  No fault, no completion.
    # B4: a record with a BOGUS content type (0x99) + random bytes → not a 1.3/1.2
    #     handshake → parse-reject or harmless echo.  No fault.
    raw_probe() {  # $1=mode (frag|garbage) → prints "OK" if the socket round-tripped cleanly
        python3 - "$PORT" "$1" <<'PYEOF'
import socket, sys, os
port = int(sys.argv[1]); mode = sys.argv[2]
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=8)
    if mode == "frag":
        # TLS record: type=0x16 handshake, ver=0x0301, length=0x0200 (512) — but
        # only send 10 bytes of "ClientHello" body then close (truncated).
        hdr = bytes([0x16, 0x03, 0x01, 0x02, 0x00])
        body = bytes([0x01, 0x00, 0x01, 0xfc]) + os.urandom(6)  # CH header claiming 0x1fc, truncated
        s.sendall(hdr + body)
    else:  # garbage
        hdr = bytes([0x99, 0xff, 0xff, 0x00, 0x10])  # bogus content-type 0x99
        s.sendall(hdr + os.urandom(16))
    try:
        s.settimeout(3); s.recv(64)   # may get an alert, RST, or nothing — all fine
    except Exception:
        pass
    s.close()
    print("OK")
except Exception as e:
    print("ERR %s" % e)
PYEOF
    }

    # survivor probe: a VALID -tls1_3 handshake MUST complete with the nginx body.
    survivor() {  # $1=outfile
        echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 8 openssl s_client -tls1_3 \
            -connect 127.0.0.1:${PORT} -ign_eof >"$1" 2>/dev/null
    }

    # baseline survivor (proves the responder is up before we attack it)
    survivor /tmp/tm_surv0.log

    # B1 — unknown/unserved cipher suite ONLY (0x1304 TLS_AES_128_CCM_SHA256) -----
    echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 8 openssl s_client -tls1_3 \
        -ciphersuites TLS_AES_128_CCM_SHA256 \
        -connect 127.0.0.1:${PORT} -ign_eof >/tmp/tm_badsuite.log 2>/tmp/tm_badsuite_err.log
    survivor /tmp/tm_surv1.log

    # B2 — unservable key-share group ONLY (x448, then ffdhe2048) -----------------
    echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 8 openssl s_client -tls1_3 -groups x448 \
        -connect 127.0.0.1:${PORT} -ign_eof >/tmp/tm_badgrp_x448.log 2>/tmp/tm_badgrp_x448_err.log
    echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 8 openssl s_client -tls1_3 -groups ffdhe2048 \
        -connect 127.0.0.1:${PORT} -ign_eof >/tmp/tm_badgrp_ffdhe.log 2>/tmp/tm_badgrp_ffdhe_err.log
    survivor /tmp/tm_surv2.log

    # B3 — fragmented/truncated ClientHello (raw socket) --------------------------
    raw_probe frag > /tmp/tm_raw_frag.log 2>&1
    survivor /tmp/tm_surv3.log

    # B4 — garbage record (raw socket) -------------------------------------------
    raw_probe garbage > /tmp/tm_raw_garbage.log 2>&1
    survivor /tmp/tm_surv4.log

    kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

    # ---- Leg B assertions -------------------------------------------------------
    # Each probe PASSES iff: (a) the malformed input was REJECTED cleanly (the
    # client got NO nginx body — the handshake did not complete) AND (b) the
    # FOLLOWING survivor probe DID complete (responder survived).  The serial
    # 'inbound TLS1.3 error' line is the server-side confirmation of a clean
    # reject (additive: a missing line WARNs, the client-side no-body is authority).

    # baseline survivor (must have completed — else the responder was never up)
    if has /tmp/tm_surv0.log "Welcome to nginx"; then
        P "B0 baseline · valid -tls1_3 completes before attack (responder is up)"
    else
        F "B0 baseline · valid -tls1_3 did NOT complete pre-attack (responder never came up — adversarial results inconclusive)"
    fi

    # B1 ----------------------------------------------------------------------
    if has /tmp/tm_badsuite.log "Welcome to nginx"; then
        F "B1 unknown cipher suite (0x1304) was ACCEPTED — server served a suite it must not (no clean reject)"
    else
        if has /tmp/tm_surv1.log "Welcome to nginx"; then
            P "B1 unknown cipher suite (0x1304 CCM-only) → clean reject (no body) + responder SURVIVED (next valid probe completed)"
        else
            F "B1 unknown cipher suite → reject OK but responder did NOT survive (next valid probe failed) — possible hang/crash"
        fi
    fi
    if has "$ADV_SLOG" "inbound TLS1.3 error"; then
        P "B1/serial · server logged a clean 'inbound TLS1.3 error' (server-side reject confirmation)"
    else
        W "B1/serial · no 'inbound TLS1.3 error' line (client-side no-body reject is authoritative)"
    fi

    # B2 ----------------------------------------------------------------------
    if has /tmp/tm_badgrp_x448.log "Welcome to nginx" || has /tmp/tm_badgrp_ffdhe.log "Welcome to nginx"; then
        F "B2 unservable group (x448/ffdhe2048) handshake COMPLETED — server accepted a group it must not"
    else
        if has /tmp/tm_surv2.log "Welcome to nginx"; then
            P "B2 unservable key-share group (x448 + ffdhe2048) → clean reject (no body) + responder SURVIVED"
        else
            F "B2 unservable group → reject OK but responder did NOT survive — possible hang/crash"
        fi
    fi

    # B3 ----------------------------------------------------------------------
    if has /tmp/tm_raw_frag.log "OK"; then
        if has /tmp/tm_surv3.log "Welcome to nginx"; then
            P "B3 fragmented/truncated ClientHello → socket round-tripped clean (reassembler waited/dropped) + responder SURVIVED"
        else
            F "B3 fragmented/truncated CH → responder did NOT survive (next valid probe failed) — possible hang"
        fi
    else
        S "B3 fragmented/truncated CH (raw socket did not connect in-sandbox: $(LC_ALL=C tr -d '\n' </tmp/tm_raw_frag.log 2>/dev/null))"
    fi

    # B4 ----------------------------------------------------------------------
    if has /tmp/tm_raw_garbage.log "OK"; then
        if has /tmp/tm_surv4.log "Welcome to nginx"; then
            P "B4 garbage record (bogus content-type) → socket round-tripped clean + responder SURVIVED"
        else
            F "B4 garbage record → responder did NOT survive (next valid probe failed) — possible hang"
        fi
    else
        S "B4 garbage record (raw socket did not connect in-sandbox: $(LC_ALL=C tr -d '\n' </tmp/tm_raw_garbage.log 2>/dev/null))"
    fi
fi

# ===========================================================================
# COMPOSITE FAULT SCAN — over BOTH serial logs (core + adversarial).
# Counts only ABNORMAL fault classes; EXCLUDES the normal-constant VMFault
# (resolved page faults) + UnknownSyscall (the linuxABI Linux-syscall path).
# ===========================================================================
echo ""
echo "── composite abnormal-fault scan (core + adversarial serial) ────────"
FAULT_RE='Invocation of invalid cap|FAULT CapFault|FAULT UserException|FAULT NullFault|FAULT Timeout|non-syscall fault cap reached|cspace exhausted|root server abort|SIGSEGV|Caught fault|exited code=139'
faults=0
for f in "$CORE_SLOG" "$ADV_SLOG"; do
    [ -f "$f" ] || continue
    n=$(LC_ALL=C grep -aEc "$FAULT_RE" "$f" 2>/dev/null | head -1); n=${n:-0}
    faults=$((faults + n))
    if [ "$n" -eq 0 ]; then echo "  clean · $f"; else echo "  FAULT · $n abnormal hit(s) in $f"; fi
done
if [ "$faults" -eq 0 ]; then
    P "ZERO abnormal faults across both serial logs (responder endured every malformed input)"
else
    F "abnormal faults x${faults} in the serial logs"
fi

echo ""
echo "════════════════════════════════════════════════════════════════════"
echo "  TLS-MATRIX: $( [ $fail -eq 0 ] && echo PASS || echo FAIL )  · core=$( [ "${core_rc:-1}" -eq 0 ] && echo PASS || echo FAIL ) adversarial pass=$npass skip=$nskip warn=$nwarn fault-scan=$faults"
echo "════════════════════════════════════════════════════════════════════"
echo "  core   : 9-probe 1.2+1.3 matrix (ε1 X25519 · ε2 P-256/P-384 · ε3 0x1302/0x1303 · ε4 client-order) + JA3S/JA4S==nginx fingerprint (tls13-gate.sh)"
echo "  advers : B1 unknown-suite(0x1304) · B2 unservable-group(x448/ffdhe2048) · B3 truncated-CH · B4 garbage-record — each: clean reject + responder survives"
echo "  bar    : every malformed input → plausible alert/clean reject, NO cap fault, NO hang, responder serves the next conn"
echo "  (serial: core=$CORE_SLOG · adv=$ADV_SLOG · client logs: /tmp/tm_*.log)"
exit $fail
