#!/usr/bin/env bash
# daVE · evadeprobe.exe · lo que una muestra evasiva pregunta antes de decidir si corre (ver evadeprobe.c).  Uso: bash build.sh [salida.exe]
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../evadeprobe.exe}"
x86_64-w64-mingw32-gcc -O1 -Wall -Wno-format-truncation -fno-ident -o "$OUT" evadeprobe.c -ladvapi32
x86_64-w64-mingw32-strip "$OUT"
echo "evadeprobe-src/build.sh · listo → $OUT"
