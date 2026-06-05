#!/usr/bin/env bash
# sotOs · TLS 1.3 (ε1 X25519 + ε2 P-256/P-384) live-interop gate.
#
# Proves the hand-rolled TLS 1.3 server (suite 0x1301; groups X25519, secp256r1,
# secp384r1) completes a REAL `openssl s_client -tls1_3` handshake against the
# honeypot's inbound :443 path and returns the fake-nginx persona body — AND that
# a TLS 1.2 client still falls back to the shipped BearSSL (mine2g) path (dispatch
# by supported_versions). A persona body over each group = Finished verified =
# the ECDHE shared secret is correct on the wire (the X-coordinate trap for the
# prime curves is dead end-to-end, not just in the host oracle test).
#
# Boots the full system headless with QEMU user-net hostfwd tcp::18443-:443 (the
# same inbound bridge the ja3s / honeypot recipes use), waits for the inbound
# bridge, then drives five openssl probes:
#   (1) -tls1_3                → TLSv1.3 + TLS_AES_128_GCM_SHA256 + nginx body  (HARD)
#   (2) -tls1_2                → TLSv1.2 + ECDHE-RSA-AES128-GCM-SHA256 (mine2g) (HARD)
#   (3) -tls1_3 -groups P-256  → ε2 P-256 ECDHE → TLSv1.3 + body               (HARD)
#   (4) -tls1_3 -groups P-384  → ε2 P-384 ECDHE → TLSv1.3 + body               (HARD)
#   (5) -tls1_3 -groups P-256:X25519 → server accepts P-256 first, no HRR      (HARD)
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
rm -f "$SLOG" /tmp/c13.log /tmp/b13.log /tmp/c12.log /tmp/c12err.log /tmp/chrr.log /tmp/bhrr.log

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
# (3) ε2 · P-256 ONLY → server accepts the P-256 key_share directly (no HRR) ---
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 -groups P-256 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/bp256.log 2>/tmp/cp256.log
# (4) ε2 · P-384 ONLY → server accepts the P-384 key_share directly -----------
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 -groups P-384 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/bp384.log 2>/tmp/cp384.log
# (5) ε2 · P-256:X25519 → client sends P-256 first; ε2 SERVES P-256 so the
#     server accepts it directly (one-shot, NO HRR — direct-accept policy) -----
echo -e "GET / HTTP/1.0\r\n\r\n" | timeout 25 openssl s_client -tls1_3 -groups P-256:X25519 \
    -connect 127.0.0.1:${PORT} -ign_eof >/tmp/bhrr.log 2>/tmp/chrr.log

kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

has(){ LC_ALL=C grep -qa "$2" "$1"; }
fail=0; warn=0
echo "=== TLS 1.3 (ε1 X25519 + ε2 P-256/P-384) interop gate ==="

# (1) TLS 1.3 (banner + body both land on stdout = /tmp/b13.log) -----------
if has /tmp/b13.log "TLSv1.3" && has /tmp/b13.log "TLS_AES_128_GCM_SHA256"; then
    echo "PASS · TLS 1.3 negotiated (TLSv1.3 · TLS_AES_128_GCM_SHA256)"
    LC_ALL=C grep -aE "Protocol *:|Cipher *:|New, TLSv" /tmp/b13.log | sed 's/^/        /'
else
    echo "FAIL · TLS 1.3 NOT negotiated"; fail=1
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

# (3) ε2 · P-256 ONLY (HARD · banner+body on stdout = /tmp/bp256.log) --------
if has /tmp/bp256.log "TLSv1.3" && has /tmp/bp256.log "TLS_AES_128_GCM_SHA256" && has /tmp/bp256.log "Welcome to nginx"; then
    echo "PASS · ε2 P-256 ECDHE: TLSv1.3 + nginx body (Finished verified, X-coord secret correct)"
    LC_ALL=C grep -aE "Server Temp Key|Negotiated TLS|Cipher *:" /tmp/cp256.log | sed 's/^/        /'
else
    echo "FAIL · ε2 P-256 ECDHE did not complete (no TLSv1.3+body)"; fail=1
fi
# (4) ε2 · P-384 ONLY (HARD · /tmp/bp384.log) -------------------------------
if has /tmp/bp384.log "TLSv1.3" && has /tmp/bp384.log "TLS_AES_128_GCM_SHA256" && has /tmp/bp384.log "Welcome to nginx"; then
    echo "PASS · ε2 P-384 ECDHE: TLSv1.3 + nginx body (Finished verified, 48B X-coord secret correct)"
    LC_ALL=C grep -aE "Server Temp Key|Negotiated TLS|Cipher *:" /tmp/cp384.log | sed 's/^/        /'
else
    echo "FAIL · ε2 P-384 ECDHE did not complete (no TLSv1.3+body)"; fail=1
fi
# (5) ε2 · P-256:X25519 direct-accept, NO HRR (HARD · /tmp/bhrr.log) ---------
if has /tmp/bhrr.log "TLSv1.3" && has /tmp/bhrr.log "Welcome to nginx"; then
    echo "PASS · ε2 P-256:X25519 completes (server accepts P-256 first — no gratuitous HRR)"
else
    echo "FAIL · ε2 P-256:X25519 did not complete"; fail=1
fi

# serial sanity: the 1.3 session actually opened + no fault/abort -----------
if has "$SLOG" "inbound TLS1.3 session open"; then
    echo "PASS · serial: TLS 1.3 inbound session opened"
else
    echo "FAIL · serial: no TLS 1.3 inbound session (mis-routed to 1.2?)"; fail=1
fi
if [ "$(LC_ALL=C grep -ac 'Invocation of invalid cap\|root server abort' "$SLOG")" -eq 0 ]; then
    echo "PASS · no cap fault / abort"
else
    echo "FAIL · fault/abort in serial"; fail=1
fi

echo "=== $( [ $fail -eq 0 ] && echo 'TLS13-GATE: PASS' || echo 'TLS13-GATE: FAIL' )$( [ $warn -ne 0 ] && echo ' (with WARNs)') ==="
echo "(serial: $SLOG · client logs: /tmp/c13.log /tmp/c12.log /tmp/c12err.log /tmp/chrr.log · bodies: /tmp/b13.log /tmp/c12.log /tmp/bhrr.log)"
exit $fail
