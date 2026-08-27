#!/usr/bin/env bash
# sotOs · preflight compartido para gates · se hace `source`, no se ejecuta.
#
# POR QUE EXISTE
#
#   Tres gates fallaban por la misma razon y ninguno lo decia. Cada uno acusaba
#   a un subsistema del producto que estaba sano:
#
#     tools/ssh-auth-gate.sh   sshpass no instalado
#                              -> "FAIL curve25519-sha256 not negotiated"
#     tools/ssh-kex-gate.sh    nada booteado en :18022
#                              -> "FAIL no host key - KEX did not complete
#                                  (incorrect signature / H mismatch?)"
#     tools/real-vfs-gate.sh   el log que grepea no existia
#                              -> cinco FAIL de marcadores, uno por assert
#
#   Los tres pasan cuando la precondicion se cumple. O sea que el producto
#   nunca fallo: fallaba el entorno, y el gate traducia eso a una acusacion
#   tecnica y concreta contra criptografia o VFS que andan bien. Alguien
#   siguiendo ese mensaje se va a depurar codigo sano.
#
#   La causa de fondo es que un gate mezcla dos preguntas distintas en un solo
#   codigo de salida:
#
#       exit 1  el producto se porto mal        <- un hallazgo
#       exit 2  no pude evaluar el producto     <- una tarea de entorno
#
#   Sin esa separacion, "rojo" no significa nada hasta que alguien lea el
#   script. Con ella, un 2 nunca miente sobre el producto.
#
# USO
#   . "$(dirname "$0")/gate-preflight.sh"
#   gate_need_tool sshpass "Fedora: sudo dnf install -y sshpass"
#   gate_need_port 18022   "levantalo con 'just run-honeypot'"
#   gate_need_log  "$LOG"  "corre el boot que lo produce primero"

gate_skip() {
    echo "[preflight] SKIP - $1"
    shift
    for extra in "$@"; do [ -n "$extra" ] && echo "  $extra"; done
    echo "  Este gate NO evaluo el producto. No leas su ausencia como PASS ni como FAIL."
    exit 2
}

gate_need_tool() {
    command -v "$1" >/dev/null 2>&1 || gate_skip "falta la herramienta '$1' en el host" "${2:-}"
}

gate_need_port() {
    timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1" 2>/dev/null \
        || gate_skip "nada escuchando en 127.0.0.1:$1" \
                     "Este gate corre CONTRA un sotOs ya booteado; no arranca uno." "${2:-}"
}

gate_need_log() {
    # Un log ausente y un log sin el marcador NO son lo mismo, y grep los
    # devuelve igual (cero lineas, mas un error a stderr que nadie mira).
    [ -f "$1" ] || gate_skip "no existe el log '$1'" "${2:-}"
    [ -s "$1" ] || gate_skip "el log '$1' esta vacio" "${2:-}"
}
