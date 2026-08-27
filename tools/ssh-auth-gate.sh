#!/usr/bin/env bash
# arc-ζ2 gate: a real OpenSSH client completes the ENCRYPTED transport + userauth.
# `ssh -v` negotiates curve25519-sha256 + aes128-ctr + hmac-sha2-256, exchanges
# NEWKEYS (so encrypted packets flow), and reaches "Permission denied (password)"
# — proving the KDF + AES-CTR/HMAC codec + USERAUTH_FAILURE all work end-to-end.
#
# Usage: tools/ssh-auth-gate.sh [port] [serial-log]   (run AGAINST a live booted sotOs)
set -uo pipefail
PORT="${1:-18022}"; LOG="${2:-/tmp/hp-ssh.log}"
cd "$(dirname "$0")/.." || exit 2

# PREFLIGHT.  Sin esto el gate acusaba al producto de algo que no hizo.
#
# `sshpass` no esta instalado en el entorno de build (bootstrap.sh no lo
# instala y ONBOARDING.md no lo nombra), y la invocacion de abajo termina en
# `|| true`.  O sea que el comando fallaba con "command not found", $OUT se
# quedaba con ese texto, y los cinco greps no matcheaban nada.  Lo que
# imprimia el gate era:
#
#     FAIL  curve25519-sha256 not negotiated
#     FAIL  did not reach the password prompt
#
# Dos acusaciones contra el KEX y el userauth del producto, que estan sanos.
# Un gate que culpa a un subsistema ajeno cuando lo que falta es una
# herramienta del host es peor que un gate que no corre: manda a alguien a
# depurar criptografia que anda.
#
# Salida 2 = no se pudo evaluar.  Salida 1 = el producto fallo.  No son lo
# mismo y este gate no los distinguia.
command -v sshpass >/dev/null 2>&1 || {
    echo "[zeta2-gate] SKIP - sshpass no esta instalado."
    echo "  Fedora: sudo dnf install -y sshpass   Debian/Ubuntu: sudo apt install -y sshpass"
    echo "  Este gate NO evaluo el producto; no leas su ausencia como un PASS ni como un FAIL."
    exit 2
}
if ! timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT" 2>/dev/null; then
    echo "[zeta2-gate] SKIP - nada escuchando en 127.0.0.1:$PORT."
    echo "  Este gate corre CONTRA un sotOs ya booteado; no arranca uno."
    echo "  Levantalo con 'just run-honeypot' y volve a correrlo."
    exit 2
fi

echo "[zeta2-gate] sshpass + ssh -v -p $PORT (password auth, single connection) ..."
OUT="$(sshpass -p deception ssh -v -p "$PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o ConnectTimeout=12 -o NumberOfPasswordPrompts=2 \
        probe@127.0.0.1 true 2>&1 || true)"
printf '%s\n' "$OUT" | LC_ALL=C grep -aiE "kex:|host key|NEWKEYS|cipher|Authentications that can continue|Permission denied|Corrupted MAC|message authentication|bad packet" | head -20

kex="$(printf '%s' "$OUT"   | LC_ALL=C grep -aiE 'kex: .*curve25519-sha256' || true)"
newk="$(printf '%s' "$OUT"  | LC_ALL=C grep -aiE 'SSH2_MSG_NEWKEYS (received|sent)' || true)"
auth="$(printf '%s' "$OUT"  | LC_ALL=C grep -aiE 'Permission denied \(password\)|Authentications that can continue' || true)"
badmac="$(printf '%s' "$OUT"| LC_ALL=C grep -aiE 'Corrupted MAC|message authentication code incorrect' || true)"
marker=""; [ -f "$LOG" ] && marker="$(LC_ALL=C grep -aE 'inbound SSH userauth' "$LOG" | head -1 || true)"

[ -n "$kex" ]  && echo "  PASS  kex negotiated curve25519-sha256" || echo "  FAIL  curve25519-sha256 not negotiated"
[ -n "$newk" ] && echo "  PASS  NEWKEYS exchanged (encrypted transport active)" || echo "  WARN  no NEWKEYS line"
# Ojo con la forma de este check.  "no hay corrupcion de MAC" se cumple
# trivialmente cuando el cliente no llego a hablar: sin salida no hay linea
# de MAC corrupto.  Cuando faltaba sshpass, esta era la unica linea PASS del
# gate, y lo era por vacuidad.  Ahora exige haber negociado algo primero.
if [ -z "$kex" ]; then
    echo "  SKIP  MAC corruption no evaluable (no hubo transporte)"
elif [ -z "$badmac" ]; then
    echo "  PASS  no MAC corruption"
else
    echo "  FAIL  $badmac"
fi
[ -n "$auth" ] && echo "  PASS  reached userauth: $auth" || echo "  FAIL  did not reach the password prompt"
[ -n "$marker" ] && echo "  PASS  serial: $marker" || echo "  INFO  userauth marker not in $LOG"

if [ -n "$kex" ] && [ -z "$badmac" ] && [ -n "$auth" ]; then
    echo "=== ARC-zeta2 GATE: PASS (encrypted SSH transport + userauth) ==="; exit 0
fi
echo "=== ARC-zeta2 GATE: FAIL ==="; exit 1
