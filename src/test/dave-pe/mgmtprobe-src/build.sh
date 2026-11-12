#!/usr/bin/env bash
# daVE · mgmtprobe.exe · compila un PE32+ REAL con mingw-w64 (no a mano, byte a
# byte, como el resto de src/test/dave-pe).  Importa NtWriteFile y
# NtTerminateProcess de ntdll.dll por tabla de importaciones — nada de
# kernel32, nada de CRT: por eso corre en daVE sin que nadie lo recompile
# "para daVE".  Si no hay mingw-w64 instalado, bajalo sin root:
#
#   apt-get download gcc-mingw-w64-x86-64-win32 \
#       gcc-mingw-w64-x86-64-win32-runtime gcc-mingw-w64-base \
#       binutils-mingw-w64-x86-64 binutils-mingw-w64-base \
#       mingw-w64-x86-64-dev mingw-w64-common
#   for f in *.deb; do dpkg-deb -x "$f" <prefijo>; done
#   ln -s x86_64-w64-mingw32-gcc-13-win32 <prefijo>/usr/bin/x86_64-w64-mingw32-gcc
#
# Uso: MINGW_PREFIX=<prefijo> bash build.sh [salida.exe]
set -euo pipefail
cd "$(dirname "$0")"

PREFIX="${MINGW_PREFIX:-}"
if [ -n "$PREFIX" ]; then
    export PATH="$PREFIX/usr/bin:$PATH"
    LIBDIR="$PREFIX/usr/x86_64-w64-mingw32/lib"
else
    LIBDIR="/usr/x86_64-w64-mingw32/lib"
fi

OUT="${1:-../mgmtprobe.exe}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

x86_64-w64-mingw32-as start.S -o "$TMP/start.o"
x86_64-w64-mingw32-gcc -c -O1 -ffreestanding -fno-stack-protector \
    -fno-asynchronous-unwind-tables -fno-ident -fno-builtin \
    mgmtprobe.c -o "$TMP/mgmtprobe.o"
x86_64-w64-mingw32-gcc -nostdlib -nostartfiles -Wl,-e,_start \
    -Wl,--subsystem,console -Wl,--disable-dynamicbase \
    -Wl,--disable-nxcompat -o "$OUT" "$TMP/start.o" "$TMP/mgmtprobe.o" \
    -L"$LIBDIR" -lntdll

echo "mgmtprobe-src/build.sh · listo → $OUT"
