#!/usr/bin/env bash
# daVE · rtlprobe.exe · la superficie de ntdll por la API publica (ver rtlprobe.c).  Uso: bash build.sh [salida.exe]
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../rtlprobe.exe}"
x86_64-w64-mingw32-gcc -O1 -Wall -fno-ident -o "$OUT" rtlprobe.c
x86_64-w64-mingw32-strip "$OUT"
echo "rtlprobe-src/build.sh · listo → $OUT"
