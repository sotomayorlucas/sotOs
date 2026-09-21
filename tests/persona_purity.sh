#!/usr/bin/env bash
# ── EL PORTON DE PUREZA DE persona/ ────────────────────────────────────────
#
# El modulo Persona guarda HECHOS y nada mas.  No puede nombrar los mecanismos
# por los que esos hechos se presentan: las puertas del sistema operativo, sus
# arboles de estado, ni las capas que proyectan.
#
# Que no los nombre no es estetica.  El dia que un hecho se escriba "como lo
# sirve tal capa", deja de ser un hecho y pasa a ser una implementacion — y dos
# implementaciones del mismo hecho se separan.  Eso es exactamente el defecto
# que este arco viene sacando de todos lados.
#
# Por eso la regla se rastrilla, no se promete.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PAT='syscall|/proc|Nt[A-Z]|registry|lucas|dave'
hits=$(grep -nE "$PAT" persona/*.h persona/*.c 2>/dev/null || true)
if [ -n "$hits" ]; then
    echo "=== persona-purity: FAIL · el modulo nombra su propia proyeccion ==="
    printf '%s\n' "$hits"
    exit 1
fi
n_h=$(ls persona/*.h 2>/dev/null | wc -l)
n_c=$(ls persona/*.c 2>/dev/null | wc -l)
n_p=$(ls persona/*.toml 2>/dev/null | wc -l)
[ "$n_p" -ge 2 ] || { echo "=== persona-purity: FAIL · hacen falta >=2 personas, hay $n_p ==="; exit 1; }

# Dos personas que solo se distinguen por el nombre del archivo no prueban nada.
hosts=$(grep -h '^hostname' persona/*.toml | sort -u | wc -l)
users=$(grep -h '^user ' persona/*.toml | sort -u | wc -l)
[ "$hosts" -ge 2 ] && [ "$users" -ge 2 ] \
    || { echo "=== persona-purity: FAIL · las personas comparten hostname o usuario ==="; exit 1; }

echo "persona/: $n_h encabezado(s), $n_c fuente(s), $n_p persona(s)"
echo "hostnames distintos: $hosts · usuarios distintos: $users"
echo "=== persona-purity: PASS · solo hechos ==="
