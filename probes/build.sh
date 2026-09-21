#!/usr/bin/env bash
# ── recon · EL MISMO CODIGO, DOS OBJETIVOS ─────────────────────────────────
#
# Un ejecutable nativo de Linux (estatico, para que corra sin depender de
# ninguna biblioteca de la caja) y uno de Windows x64.  Mismo archivo fuente:
# si las preguntas fueran distintas, comparar las dos respuestas no probaria
# nada.
#
# El compilador cruzado no esta en esta maquina, asi que el objetivo de Windows
# se arma en un contenedor.  Se deja escrito en vez de pedirle a quien lea que
# lo instale a mano.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)/probes"

echo "[recon] nativo (estatico)…"
cc -std=gnu99 -Wall -Wextra -Werror -O1 -static -o recon-linux recon.c

echo "[recon] Windows x64…"
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    x86_64-w64-mingw32-gcc -std=gnu99 -Wall -Wextra -Werror -O1 -o recon.exe recon.c
else
    command -v podman >/dev/null || { echo "[recon] falta mingw-w64 y falta podman"; exit 2; }
    podman run --rm -v "$PWD:/w:z" -w /w docker.io/library/debian:13-slim bash -c '
        apt-get -qq update >/dev/null 2>&1
        apt-get -qq install -y gcc-mingw-w64-x86-64 >/dev/null 2>&1
        x86_64-w64-mingw32-gcc -std=gnu99 -Wall -Wextra -Werror -O1 -o recon.exe recon.c'
fi

for f in recon-linux recon.exe; do
    printf '  %-14s %8s bytes  %s\n' "$f" "$(stat -c %s "$f")" "$(file -b "$f" | cut -c1-46)"
done
