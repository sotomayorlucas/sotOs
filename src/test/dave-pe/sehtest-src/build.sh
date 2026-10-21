#!/usr/bin/env bash
# daVE · SEH de x64 · sehtest.exe (ver sehtest.c).  Uso: bash build.sh [salida.exe]
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../sehtest.exe}"
x86_64-w64-mingw32-gcc -O1 -Wall -fno-ident -o "$OUT" sehtest.c
x86_64-w64-mingw32-strip "$OUT"
echo "sehtest-src/build.sh · listo → $OUT"
