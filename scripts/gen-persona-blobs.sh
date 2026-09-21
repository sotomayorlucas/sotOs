#!/usr/bin/env bash
# Embebe las personas declarativas (persona/*.toml) como arreglos C, para que
# la caja pueda cargarlas sin depender de ningun sistema de archivos del host.
#
# Se GENERA en tiempo de compilacion a proposito: una copia escrita a mano se
# separaria del archivo el dia que alguien edite uno de los dos.
set -euo pipefail
OUT="${1:?usage: gen-persona-blobs.sh <salida.h>}"
ROOT="$(git rev-parse --show-toplevel)"
{
echo "/* GENERADO por scripts/gen-persona-blobs.sh · no editar a mano. */"
echo "#pragma once"
echo
syms=()
for f in "$ROOT"/persona/*.toml; do
    [ -e "$f" ] || continue
    b="$(basename "$f" .toml)"
    sym="persona_blob_$(printf '%s' "$b" | tr -c 'a-zA-Z0-9' '_')"
    syms+=("$sym")
    echo "static const char ${sym}[] ="
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/    "/' -e 's/$/\\n"/' "$f"
    echo "    ;"
    echo
done
echo "static const char *const persona_blobs[] = {"
for s in "${syms[@]}"; do echo "    $s,"; done
echo "};"
echo "#define PERSONA_BLOBS_N ((int)(sizeof(persona_blobs)/sizeof(persona_blobs[0])))"
} > "$OUT"
echo "[gen-persona-blobs] $OUT · ${#syms[@]} persona(s)"
