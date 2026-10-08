#!/usr/bin/env bash
# daVE · k1hello.exe · un PE32+ de consola NORMAL: mingw-w64 con su CRT,
# kernel32 y msvcrt (ver k1hello.c).  Uso: bash build.sh [salida.exe]
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../k1hello.exe}"
x86_64-w64-mingw32-gcc -O1 -Wall -fno-ident -o "$OUT" k1hello.c
x86_64-w64-mingw32-strip "$OUT"
echo "k1hello-src/build.sh · listo → $OUT"
