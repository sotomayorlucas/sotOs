#!/usr/bin/env bash
# daVE · K2 · winedetect.exe · las detecciones de Wine de una muestra (ver winedetect.c).  Uso: bash build.sh [salida.exe]
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../winedetect.exe}"
x86_64-w64-mingw32-gcc -O1 -Wall -fno-ident -o "$OUT" winedetect.c -ladvapi32
x86_64-w64-mingw32-strip "$OUT"
echo "winedetect-src/build.sh · listo → $OUT"
