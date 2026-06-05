#!/usr/bin/env bash
# sotOs · TLS 1.3 (ε1 X25519 + ε2 P-256/P-384 + ε3 suite agility) live-interop gate.
#
# Proves the hand-rolled TLS 1.3 server (suites 0x1301 AES-128-GCM-SHA256 and
# 0x1302 AES-256-GCM-SHA384; groups X25519, secp256r1, secp384r1) completes a
# REAL `openssl s_client -tls1_3` handshake against the honeypot's inbound :443
# path and returns the fake-nginx persona body — AND that a TLS 1.2 client still
# falls back to the shipped BearSSL (mine2g) path (dispatch by supported_versions).
# A persona body over each group/suite = Finished verified = the ECDHE shared
# secret + key schedule + AEAD are all correct on the wire (the X-coordinate trap
# for the prime curves, and the full SHA-384/AES-256 ladder for 0x1302, are dead
# end-to-end, not just in the host oracle test).
#
# ε3 server-preference policy: 0x1302 > 0x1303 > 0x1301.  An openssl client that
# does NOT pin -ciphersuites offers all three 1.3 suites → the SERVER picks
# 0x1302.  So probe (1) (no pin) is the LIVE PROOF of server preference, and the
# group-isolation probes (3)/(4) pin 0x1301 to keep deterministic 0x1301 wire
# coverage while varying only the group.
#
# Boots the full system headless with QEMU user-net hostfwd tcp::18443-:443 (the
# same inbound bridge the ja3s / honeypot recipes use), waits for the inbound
# bridge, then drives six openssl probes:
#   (1) -tls1_3                          → offers all 3 → server prefers 0x1302  (HARD)
#                                          TLSv1.3 + TLS_AES_256_GCM_SHA384 + body
#   (2) -tls1_2                          → TLSv1.2 + ECDHE-RSA-AES128-GCM-SHA256 (HARD)
#   (3) -tls1_3 -groups P-256 (pin 1301) → ε2 P-256 ECDHE → TLSv1.3 + 0x1301 + body (HARD)
#   (4) -tls1_3 -groups P-384 (pin 1301) → ε2 P-384 ECDHE → TLSv1.3 + 0x1301 + body (HARD)
#   (5) -tls1_3 -groups P-256:X25519     → server accepts P-256 first, no HRR    (HARD)
#   (6) -tls1_3 -ciphersuites 0x1302     → ε3 AES-256-GCM-SHA384 + nginx body    (HARD)
#
# NEVER pkills the operator's QEMU (it holds the sotfs.img write lock → BLOCKED).
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

# --- operator-QEMU guard (no pkill) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[tls13-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[tls13-gate] Ask the operator to exit it, then re-run."
    exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[tls13-gate] missing $t · run 'just build'"; exit 2; }; done

PORT=18443
SLOG=/tmp/tls13-gate-serial.log
rm -f "$SLOG" /tmp/c13.log /tmp/b13.log /tmp/c12.log /tmp/c12err.log /tmp/chrr.log /tmp/bhrr.log \
      /tmp/bp256.log /tmp/cp256.log /tmp/bp384.log /tmp/cp384.log /tmp/b1302.log /tmp/c1302.log

timeout 150 qemu-system-x86_64 -m 2048 -display none -vga none -serial "file:$SLOG" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:443 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    </dev/null >/dev/null 2>&1 &
QPID=$!

# Wait for the inbound bridge to come up.
ready=0
for i in $(seq 1 60); do
    if LC_ALL=C grep -qa "orch] inbound bytepipe ready" "$SLOG" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 $QPID 2>/dev/null; then break; fi
    sleep 1
done
[ $ready -eq 1 ] || { echo "[tls13-gate] FAIL: inbound bridge never came up"; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; exit 1; }
sleep 3   # let the listener settle

# openssl prints the "New, TLSv1.x, Cipher is ..." + "Protocol :" banner to
# STDOUT (NOT under -quiet, which suppresses it).  We mix the banner with the
# HTTP body on stdout and grep both.  -ign_eof keeps the conn open after our
# GET so the full handshake banner is emitted; `timeout` reaps it.
# (1) TLS 1.3 interop ------------------------------------------------------
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/b13.log 2>/tmp/c13.log
# (2) TLS 1.2 fallback -----------------------------------------------------
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_2 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/c12.log 2>/tmp/c12err.log
# (3) ε2 · P-256 ONLY → server accepts the P-256 key_share directly (no HRR).
#     ε3: PIN 0x1301 so this isolates the GROUP variable (server now prefers
#     0x1302 by default) and retains deterministic 0x1301 live wire coverage. ---
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 -groups P-256 \
    -ciphersuites TLS_AES_128_GCM_SHA256 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/bp256.log 2>/tmp/cp256.log
# (4) ε2 · P-384 ONLY → server accepts the P-384 key_share directly.
#     ε3: PIN 0x1301 (group isolation + 0x1301 wire coverage). ----------------
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 -groups P-384 \
    -ciphersuites TLS_AES_128_GCM_SHA256 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/bp384.log 2>/tmp/cp384.log
# (5) ε2 · P-256:X25519 → client sends P-256 first; ε2 SERVES P-256 so the
#     server accepts it directly (one-shot, NO HRR — direct-accept policy).
#     Suite-agnostic (offers all three) → asserts only TLSv1.3 + body. --------
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 -groups P-256:X25519 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/bhrr.log 2>/tmp/chrr.log
# (6) ε3 · 0x1302 EXPLICIT → AES-256-GCM-SHA384 end-to-end.  -ciphersuites pins
#     the 1.3 suite; a persona body proves Finished verified + decrypt under the
#     SHA-384 key schedule + AES-256-GCM record layer (not a 0x1301 fallback). -
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 \
    -ciphersuites TLS_AES_256_GCM_SHA384 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/b1302.log 2>/tmp/c1302.log

kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

has(){ LC_ALL=C grep -qa "$2" "$1"; }
fail=0; warn=0
echo "=== TLS 1.3 (ε1 X25519 + ε2 P-256/P-384 + ε3 suite agility) interop gate ==="

# (1) TLS 1.3 · all-three offered → SERVER PREFERS 0x1302 (preference proof).
#     openssl offers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:
#     TLS_AES_128_GCM_SHA256 by default; the server's §4 policy (0x1302 first)
#     means a no-pin client MUST land on 0x1302.  (banner+body = /tmp/b13.log) --
if has /tmp/b13.log "TLSv1.3" && has /tmp/b13.log "TLS_AES_256_GCM_SHA384"; then
    echo "PASS · TLS 1.3 server-preference: all-3 offered → server picked 0x1302 (TLS_AES_256_GCM_SHA384)"
    LC_ALL=C grep -aE "Protocol *:|Cipher *:|New, TLSv" /tmp/b13.log | sed 's/^/        /'
else
    echo "FAIL · TLS 1.3 server-preference broken (expected 0x1302 from an all-3-offered client)"; fail=1
fi
if has /tmp/b13.log "Welcome to nginx" && has /tmp/b13.log "Server: nginx"; then
    echo "PASS · nginx persona body returned over TLS 1.3 (Finished verified)"
else
    echo "FAIL · no persona body over TLS 1.3 (handshake aborted / decrypt error)"; fail=1
fi

# (2) TLS 1.2 fallback (banner + body on stdout = /tmp/c12.log) -------------
if has /tmp/c12.log "TLSv1.2" && has /tmp/c12.log "ECDHE-RSA-AES128-GCM-SHA256"; then
    echo "PASS · TLS 1.2 fallback to mine2g (TLSv1.2 · ECDHE-RSA-AES128-GCM-SHA256)"
    LC_ALL=C grep -aE "Protocol *:|Cipher *:|New, TLSv" /tmp/c12.log | sed 's/^/        /'
else
    echo "FAIL · TLS 1.2 fallback broken"; fail=1
fi
if has /tmp/c12.log "Welcome to nginx" && has /tmp/c12.log "Server: nginx"; then
    echo "PASS · nginx persona body returned over TLS 1.2 (app-data path verified)"
else
    echo "FAIL · no persona body over TLS 1.2 (handshake aborted / decrypt error)"; fail=1
fi

# (3) ε2 · P-256 ONLY, 0x1301 pinned (HARD · banner+body = /tmp/bp256.log) ---
if has /tmp/bp256.log "TLSv1.3" && has /tmp/bp256.log "TLS_AES_128_GCM_SHA256" && has /tmp/bp256.log "Welcome to nginx"; then
    echo "PASS · ε2 P-256 ECDHE (suite pinned 0x1301): TLSv1.3 + nginx body (Finished verified, X-coord secret correct)"
    LC_ALL=C grep -aE "Server Temp Key|Negotiated TLS|Cipher *:" /tmp/cp256.log | sed 's/^/        /'
else
    echo "FAIL · ε2 P-256 ECDHE did not complete (no TLSv1.3+0x1301+body)"; fail=1
fi
# (4) ε2 · P-384 ONLY, 0x1301 pinned (HARD · /tmp/bp384.log) ----------------
if has /tmp/bp384.log "TLSv1.3" && has /tmp/bp384.log "TLS_AES_128_GCM_SHA256" && has /tmp/bp384.log "Welcome to nginx"; then
    echo "PASS · ε2 P-384 ECDHE (suite pinned 0x1301): TLSv1.3 + nginx body (Finished verified, 48B X-coord secret correct)"
    LC_ALL=C grep -aE "Server Temp Key|Negotiated TLS|Cipher *:" /tmp/cp384.log | sed 's/^/        /'
else
    echo "FAIL · ε2 P-384 ECDHE did not complete (no TLSv1.3+0x1301+body)"; fail=1
fi
# (5) ε2 · P-256:X25519 direct-accept, NO HRR (HARD · /tmp/bhrr.log) ---------
if has /tmp/bhrr.log "TLSv1.3" && has /tmp/bhrr.log "Welcome to nginx"; then
    echo "PASS · ε2 P-256:X25519 completes (server accepts P-256 first — no gratuitous HRR)"
else
    echo "FAIL · ε2 P-256:X25519 did not complete"; fail=1
fi
# (6) ε3 · 0x1302 EXPLICIT (HARD · banner+body = /tmp/b1302.log) -------------
#     Assert the banner SUITE NAME, not merely TLSv1.3: -ciphersuites is the
#     only knob that selects a 1.3 suite, and the server prefers 0x1302 anyway
#     — so a silent -ciphersuites failure would still show 0x1302 here; the body
#     under SHA-384/AES-256 is the real proof, and asserting the suite name still
#     catches a fall-back to 0x1301 (which would happen if the server lacked
#     0x1302 and openssl downgraded its single pinned suite).
if has /tmp/b1302.log "TLSv1.3" && has /tmp/b1302.log "TLS_AES_256_GCM_SHA384" \
   && has /tmp/b1302.log "Welcome to nginx" && has /tmp/b1302.log "Server: nginx"; then
    echo "PASS · ε3 0x1302 AES-256-GCM-SHA384: TLSv1.3 + nginx body (SHA-384 schedule + AES-256 record verified)"
    LC_ALL=C grep -aE "Protocol *:|Cipher *:|New, TLSv" /tmp/b1302.log | sed 's/^/        /'
else
    echo "FAIL · ε3 0x1302 did not complete (no TLSv1.3+TLS_AES_256_GCM_SHA384+body)"; fail=1
fi

# serial sanity: the 1.3 session actually opened + no fault/abort -----------
if has "$SLOG" "inbound TLS1.3 session open"; then
    echo "PASS · serial: TLS 1.3 inbound session opened"
else
    echo "FAIL · serial: no TLS 1.3 inbound session (mis-routed to 1.2?)"; fail=1
fi
# (soft) ε3: the SERVER reports having selected 0x1302 on the wire (proves the
# server, not just openssl, chose the suite).  Soft because the suite= field is
# an additive observability tag — a missing line WARNs but does not fail (the
# banner-suite assertions above are the authority).
if has "$SLOG" "suite=0x1302"; then
    echo "PASS · serial: server selected suite 0x1302 (server-side suite confirmation)"
    LC_ALL=C grep -aoE "inbound TLS1.3 · conn=[0-9]+ in=[0-9]+ out=[0-9]+ suite=0x[0-9a-fA-F]+" "$SLOG" \
        | sort -u | sed 's/^/        /'
else
    echo "WARN · serial: no 'suite=0x1302' line (server-side suite tag absent; banner assertion stands)"; warn=1
fi
if [ "$(LC_ALL=C grep -ac 'Invocation of invalid cap\|root server abort' "$SLOG")" -eq 0 ]; then
    echo "PASS · no cap fault / abort"
else
    echo "FAIL · fault/abort in serial"; fail=1
fi

echo "=== $( [ $fail -eq 0 ] && echo 'TLS13-GATE: PASS' || echo 'TLS13-GATE: FAIL' )$( [ $warn -ne 0 ] && echo ' (with WARNs)') ==="
echo "(serial: $SLOG · client logs: /tmp/c13.log /tmp/c12.log /tmp/c12err.log /tmp/chrr.log /tmp/cp256.log /tmp/cp384.log /tmp/c1302.log · bodies: /tmp/b13.log /tmp/c12.log /tmp/bhrr.log /tmp/bp256.log /tmp/bp384.log /tmp/b1302.log)"
exit $fail
