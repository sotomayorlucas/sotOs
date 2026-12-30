#!/usr/bin/env bash
# sotOs · del arranque a la consola del operador, por teclado.  SOURCE this:
#     . tools/lib/operator-console.sh
#
# Con teclado, sotShell abre PRIMERO el login del operador y su asistente (src/sotshell/main.c,
# dave/deception/console.c); despues la consola del operador, y F12 alterna con la shell canary.  El
# orden viejo era el contrario: dieciseis gates esperaban la shell canary como señal de arranque y
# llevaban tres meses sin llegar a su prueba (S-023).  El paso esta aca, una sola vez, para que el
# proximo cambio del arranque se arregle en un lugar.  tools/demo/stage.py hace lo mismo en Python.
#
# El que lo usa ya tiene `mon` (una orden al monitor de QEMU) y $SLOG (el serial).

# operator_console [segundos] · 0 si la pantalla quedo en la consola del operador
operator_console() {
    local i k
    _oc_wait 'deception session setup' "${1:-240}" || { echo "[operator-console] el login no aparecio"; return 1; }
    sleep 1
    for k in $(python3 -c 'import sys; sys.path.insert(0, "tools/demo"); import stage; print(*stage.keystrokes(sys.argv[1]))' \
                       "${SOTOS_OP_PW:-sotdeception}"); do mon "sendkey $k"; sleep 0.1; done
    mon "sendkey ret"
    # Cada pantalla del asistente avanza con Enter; uno de mas en la consola es una linea vacia.
    for i in 1 2 3 4 5 6 7 8 9 10; do
        _oc_wait 'OPERATOR CONSOLE' 3 && { sleep 1; return 0; }
        if LC_ALL=C grep -qa 'Wrong password' "$SLOG"; then echo "[operator-console] contraseña rechazada (SOTOS_OP_PW)"; return 1; fi
        mon "sendkey ret"
    done
    _oc_wait 'OPERATOR CONSOLE' 20 || { echo "[operator-console] el asistente no termino en la consola"; return 1; }
    sleep 1
}

# operator_to_canary · F12 desde la consola del operador; 0 si la shell canary quedo lista para teclear
operator_to_canary() { _oc_flip 'canary content active'; }

# canary_to_operator · F12 de vuelta
canary_to_operator() { _oc_flip 'OPERATOR CONSOLE'; }

_oc_wait() { local i; for i in $(seq 1 "$2"); do LC_ALL=C grep -qa "$1" "$SLOG" 2>/dev/null && return 0; sleep 1; done; return 1; }

# La marca tiene que salir DESPUES del F12: las dos vistas ya la imprimieron alguna vez.
_oc_flip() {
    local i from; from=$(stat -c %s "$SLOG" 2>/dev/null || echo 0)
    mon "sendkey f12"
    for i in $(seq 1 60); do
        LC_ALL=C grep -qa "$1" <(tail -c "+$((from + 1))" "$SLOG") && { sleep 1; return 0; }
        sleep 1
    done
    echo "[operator-console] F12 no llego a «$1»"; return 1
}
