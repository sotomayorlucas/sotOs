#!/usr/bin/env bash
# ── recon · TRES OBJETIVOS, NO DOS ──────────────────────────────────────────
#
# Un ejecutable nativo de Linux (estatico, para que corra sin depender de
# ninguna biblioteca de la caja), uno de Windows x64 normal (CRT + kernel32,
# el ORACULO que corre en Windows real o wine) y uno freestanding contra
# Nt/Zw directo (`recon_dave.exe`, el que corre ADENTRO de daVE · ver el
# comentario de cabecera de recon.c y de probes/recon_dave_nt.c).  Las tres
# comparten `recon.c`: si las preguntas fueran distintas, comparar las
# respuestas no probaria nada.
#
# El compilador cruzado no esta en esta maquina, asi que los dos objetivos de
# Windows se arman en un contenedor.  Se deja escrito en vez de pedirle a
# quien lea que lo instale a mano.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)/probes"

echo "[recon] nativo (estatico)…"
cc -std=gnu99 -Wall -Wextra -Werror -O1 -static -o recon-linux recon.c

echo "[recon] Windows x64 (CRT + kernel32 · el oraculo)…"
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    x86_64-w64-mingw32-gcc -std=gnu99 -Wall -Wextra -Werror -O1 -o recon.exe recon.c
else
    command -v podman >/dev/null || { echo "[recon] falta mingw-w64 y falta podman"; exit 2; }
    podman run --rm -v "$PWD:/w:z" -w /w docker.io/library/debian:13-slim bash -c '
        apt-get -qq update >/dev/null 2>&1
        apt-get -qq install -y gcc-mingw-w64-x86-64 >/dev/null 2>&1
        x86_64-w64-mingw32-gcc -std=gnu99 -Wall -Wextra -Werror -O1 -o recon.exe recon.c'
fi

# ── recon_dave.exe · freestanding, contra Nt/Zw directo ─────────────────────
#
# Necesita las cabeceras de ntdll de wine (mismo arbol que
# src/test/dave-ntdll/build.sh clona) para NTSTATUS/UNICODE_STRING/las Nt* —
# no las trae mingw, y usar las suyas en vez de las de wine para este tipo de
# codigo es lo que ese build.sh explica que rompe (los `__WINESRC__` #ifdef de
# los structs cambian de forma segun la cabecera).
#
# Nada de -Wall/-Wextra/-Werror aca: es la MISMA relajacion que
# src/test/dave-ntdll/build.sh ya usa para este ecosistema, no una nueva.
#
# NO se enlaza contra winshim.c (la suite ntdll SI lo hace) · el motivo esta
# en la cabecera de probes/recon_dave_rt.c: winshim.c trae funciones que
# recon no usa pero que igual quedan como imports del PE (no hay forma de
# descartarlas: son simbolos globales dentro de un solo bloque de ensamblador
# COFF), y algunas de esas —Rtl*— no estan en dave/nt_table.c.  Un import sin
# resolver tira el binario abajo aunque el codigo que lo pide nunca corra.
echo "[recon] Windows x64 (Nt/Zw directo, sin CRT · para daVE)…"
WINE="../external/wine-tests"
if [ ! -d "$WINE/include" ]; then
    echo "[recon] falta $WINE/include · corre 'bash src/test/dave-ntdll/build.sh' una vez" \
        "(clona el arbol de tests de wine, sparse) o cloná a mano." >&2
    exit 2
fi
DAVE_CFLAGS="-std=gnu99 -O1 -DDAVE_FREESTANDING -D__WINESRC__ \
    -nostdlib -nodefaultlibs -e mainCRTStartup -Wl,--no-insert-timestamp \
    -I $WINE/include -I $WINE/include/ddk"
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    x86_64-w64-mingw32-gcc $DAVE_CFLAGS \
        -o recon_dave.exe recon.c recon_dave_rt.c recon_dave_nt.c -lntdll
else
    command -v podman >/dev/null || { echo "[recon] falta mingw-w64 y falta podman"; exit 2; }
    podman run --rm -v "$(cd .. && pwd):/w:z" -w /w/probes docker.io/library/debian:13-slim bash -c '
        apt-get -qq update >/dev/null 2>&1
        apt-get -qq install -y gcc-mingw-w64-x86-64 >/dev/null 2>&1
        x86_64-w64-mingw32-gcc -std=gnu99 -O1 -DDAVE_FREESTANDING -D__WINESRC__ \
            -nostdlib -nodefaultlibs -e mainCRTStartup -Wl,--no-insert-timestamp \
            -I ../external/wine-tests/include -I ../external/wine-tests/include/ddk \
            -o recon_dave.exe recon.c recon_dave_rt.c recon_dave_nt.c -lntdll'
fi

# LA COPIA QUE ENTRA EN LA IMAGEN · src/CMakeLists.txt empaqueta la copia
# versionada en src/test/dave-pe/, no este archivo (mismo trato que
# src/test/dave-ntdll/build.sh le da a la suite ntdll — dos maquinas sin
# mingw ni wine montado tienen que poder armar la imagen igual). Solo se
# pisa si cambio, para no ensuciar el arbol en cada build.
if ! cmp -s recon_dave.exe ../src/test/dave-pe/recon_dave.exe 2>/dev/null; then
    cp recon_dave.exe ../src/test/dave-pe/recon_dave.exe
    echo "[recon] copia para la imagen ACTUALIZADA · src/test/dave-pe/recon_dave.exe"
fi

for f in recon-linux recon.exe recon_dave.exe; do
    printf '  %-14s %8s bytes  %s\n' "$f" "$(stat -c %s "$f")" "$(file -b "$f" | cut -c1-46)"
done
