#!/usr/bin/env bash
# daVE · compila el trozo de ntdll que NO se escribe a mano.
#
# EL PORQUE esta en dave/nt/native/ntdll_native.c.  Esto es la mecanica:
#
#   1. mingw-w64 compila el .c a un objeto PE  (-nostdlib · no hay libc)
#   2. se enlaza a una DIRECCION FIJA — la RVA donde module.c lo va a poner —
#      asi no hace falta reubicar nada.  daVE no le pone ASLR a su ntdll, y eso
#      ya estaba dicho como divergencia anotada; aqui se cobra.
#   3. objcopy saca .text/.rdata/.data a un blob PLANO
#   4. nm da las direcciones y se genera una tabla C con (nombre, rva)
#
# La salida es dave/nt/native/ntdll_native_blob.h · GENERADO, no se edita.
#
# Que el blob sea PLANO y no un PE es a proposito: module.c ya tiene bastante
# con construir una imagen; darle ademas un enlazador seria una segunda
# implementacion de lo que dave/pe/pe.c ya hace, y para siete funciones no
# vale la pena.  El precio es la direccion fija, que esta arriba.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

SRC=dave/nt/native/ntdll_native.c
OUT=dave/nt/native/ntdll_native_blob.h
# La RVA donde vive dentro del ntdll sintetizado · tiene que coincidir con
# DAVE_MODULE_NATIVE_RVA en dave/nt/module.h.  Esta escrito en los dos sitios
# y el test lo COMPRUEBA, que es lo unico que impide que se separen.
NAT_RVA=0x00020000
NTDLL_BASE=0x00007FFE00000000
BASE=$(printf '0x%X' $(( NTDLL_BASE + NAT_RVA )))

WINLIBS="/mnt/windows/Users/Lucas/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64"
NATIVE="$(command -v x86_64-w64-mingw32-gcc 2>/dev/null || true)"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
winp() { printf 'Z:%s' "$(readlink -f "$1" | tr '/' '\\')"; }

if [ -n "$NATIVE" ]; then
    CC=(x86_64-w64-mingw32-gcc); OBJCOPY=x86_64-w64-mingw32-objcopy; NM=x86_64-w64-mingw32-nm
    S="$SRC"; D="$TMP/n.dll"
elif command -v wine >/dev/null 2>&1 && [ -x "$WINLIBS/bin/gcc.exe" ]; then
    CC=(wine "$WINLIBS/bin/gcc.exe"); OBJCOPY="wine $WINLIBS/bin/objcopy.exe"
    NM="wine $WINLIBS/bin/nm.exe"
    S="$(winp "$SRC")"; D="$(winp "$TMP/n.dll")"
else
    echo "[dave-native] sin mingw-w64 · no se puede generar $OUT"; exit 2
fi

echo "[dave-native] enlazando en $BASE (ntdll+$NAT_RVA)"
"${CC[@]}" -O1 -nostdlib -nodefaultlibs -ffreestanding -fno-asynchronous-unwind-tables \
    -fno-stack-protector -mno-red-zone -shared -Wl,--entry=0 \
    -Wl,--image-base="$BASE" -Wl,--no-insert-timestamp \
    -Wl,--disable-reloc-section -Wl,--disable-auto-import \
    -o "$D" "$S" 2>&1 | grep -v 'warning:' || true
[ -f "$TMP/n.dll" ] || { echo "[dave-native] el enlace fallo"; exit 1; }

# NINGUN PUNTERO ABSOLUTO EN DATOS.  El blob corre en otra base que la de enlace y SIN reubicar, asi que un dato con la direccion de
# otro (`static const char *X[] = {"a"}`, un UNICODE_STRING static con su Buffer) apunta a basura en ejecucion.  Paso: las rutas
# de los .mui salian «System32\<basura>\whoami.exe.mui».  Se enlaza otra vez CON .reloc solo para contar las DIR64: tiene que dar 0.
if [ -n "$NATIVE" ]; then
    "${CC[@]}" -O1 -nostdlib -nodefaultlibs -ffreestanding -fno-asynchronous-unwind-tables \
        -fno-stack-protector -mno-red-zone -shared -Wl,--entry=0 -Wl,--image-base="$BASE" \
        -Wl,--disable-auto-import -o "$TMP/r.dll" "$S" 2>/dev/null
    nrel=$(x86_64-w64-mingw32-objdump -p "$TMP/r.dll" | grep -c DIR64)
    [ "$nrel" -eq 0 ] || { echo "[dave-native] Error: $nrel punteros absolutos en datos (DIR64) · el blob no se reubica"; \
        x86_64-w64-mingw32-objdump -p "$TMP/r.dll" | grep DIR64 | head; exit 1; }
fi

$OBJCOPY -O binary --only-section=.text --only-section=.rdata \
         --only-section=.data --only-section=.dndata \
         "$(readlink -f "$TMP/n.dll" | { [ -n "$NATIVE" ] && cat || tr '/' '\\' | sed 's|^|Z:|'; })" \
         "$TMP/blob.bin" 2>/dev/null || \
  $OBJCOPY -O binary "$D" "$(winp "$TMP/blob.bin")"
[ -s "$TMP/blob.bin" ] || { echo "[dave-native] objcopy no produjo nada"; exit 1; }

python3 - "$TMP/blob.bin" "$TMP/n.dll" "$OUT" "$NAT_RVA" <<'PY'
import sys, struct
blob = open(sys.argv[1], "rb").read()
dll  = open(sys.argv[2], "rb").read()
out, nat_rva = sys.argv[3], int(sys.argv[4], 16)

# Las exportaciones salen del PE recien enlazado · leerlas de ahi y no de una
# lista escrita a mano es lo que impide que la lista y el codigo se separen.
pe = struct.unpack_from("<I", dll, 0x3C)[0]
nsec = struct.unpack_from("<H", dll, pe + 6)[0]
opt = pe + 24
image_base = struct.unpack_from("<Q", dll, opt + 24)[0]
edir_rva = struct.unpack_from("<I", dll, opt + 112)[0]
secs = []
for i in range(nsec):
    o = opt + struct.unpack_from("<H", dll, pe + 20)[0] + i * 40
    nm = dll[o:o+8].rstrip(b"\0").decode()
    vs, va, rs, ra = struct.unpack_from("<IIII", dll, o + 8)
    secs.append((nm, va, vs, ra, rs))
def r2o(rva):
    for nm, va, vs, ra, rs in secs:
        if va <= rva < va + max(vs, rs): return ra + (rva - va)
    return None
# El comienzo del blob es la primera seccion que objcopy emitio.
first_va = min(va for _, va, _, _, _ in secs if va)

names = []
_allnames = []
if edir_rva:
    eo = r2o(edir_rva)
    nnam = struct.unpack_from("<I", dll, eo + 24)[0]
    afun, anam, aord = struct.unpack_from("<III", dll, eo + 28)
    for i in range(nnam):
        nr = struct.unpack_from("<I", dll, r2o(anam) + i * 4)[0]
        o = r2o(nr); e = dll.index(b"\0", o); nm = dll[o:e].decode()
        oi = struct.unpack_from("<H", dll, r2o(aord) + i * 2)[0]
        fr = struct.unpack_from("<I", dll, r2o(afun) + oi * 4)[0]
        # _allnames lleva TODOS los simbolos · el lado del nucleo necesita los
        # offsets de la fontaneria interna (la IAT, la cuenta de manejadores).
        _allnames.append((nm, fr - first_va))
        # Pero los `dave_native_*` NO se exportan al binario: son fontaneria, y
        # un ntdll real no tiene esos simbolos.  Exportarlos seria regalar una
        # HUELLA — una muestra que enumere las exportaciones veria nombres que
        # no existen en ninguna maquina de verdad.
        if nm.startswith("dave_native_"): continue
        names.append((nm, fr - first_va))

# La tabla de importaciones · su offset DENTRO del blob.
#
# SALE DEL SIMBOLO, no del principio de la seccion.  La primera version tomaba
# la VA de `.dndata` dando por hecho que `dave_native_imports` era lo primero
# que hay ahi.  El enlazador no promete nada de eso: en cuanto entro
# `dave_native_veh_count` lo puso ANTES, y module.c habria escrito las
# direcciones de los stubs encima de la cuenta de manejadores.
#
# Es el defecto de siempre —dos registros del mismo hecho, la direccion de la
# tabla derivada de otra cosa— y este se rompia en silencio: la cuenta habria
# valido lo que valiera el puntero de la primera syscall.

w = open(out, "w")
w.write("""/* GENERADO por tools/dave-build-native.sh · NO SE EDITA.
 *
 * El trozo de ntdll que se COMPILA en vez de escribirse a mano.  El porque
 * esta en dave/nt/native/ntdll_native.c; la mecanica, en el script.
 *
 * Va enlazado a una direccion FIJA (ntdll + DAVE_MODULE_NATIVE_RVA), asi que
 * no lleva reubicaciones: se copia tal cual.  Lo unico que module.c escribe
 * despues son las entradas de `dave_native_imports`, que es una IAT hecha a
 * mano — ver el enum del .c.  Su offset sale del SIMBOLO y no del principio
 * de la seccion: el enlazador reordena `.dndata` a su gusto. */
#ifndef DAVE_NTDLL_NATIVE_BLOB_H
#define DAVE_NTDLL_NATIVE_BLOB_H

#include <stdint.h>

""")
w.write("#define DAVE_NATIVE_BLOB_RVA   0x%08Xu\n" % nat_rva)
# EL TRAMO VIRTUAL, que NO es el numero de bytes copiados.
#
# El .bss no tiene contenido en el archivo —por eso objcopy no lo emite— pero
# SI ocupa direcciones: `dn_arena` y `dn_used` viven ahi.  Declarar como
# tamaño solo los bytes copiados hace que la caja mapee de menos y que la
# primera llamada que toque una estatica falle LEYENDO una direccion que cae
# justo detras del blob.  Paso, y el fault decia `addr=0x7ffe00023008` sin
# mencionar .bss por ningun lado.
vend = max(va + max(vs, rs) for _, va, vs, ra, rs in secs if va)
w.write("#define DAVE_NATIVE_BLOB_SIZE  %du\n" % len(blob))
w.write("/* El tramo VIRTUAL · incluye .bss, que no tiene bytes en el archivo\n"
        " * pero si ocupa direcciones.  Ver el comentario del generador. */\n")
w.write("#define DAVE_NATIVE_BLOB_VSIZE %du\n" % (vend - first_va))
_sym = dict(_allnames)
for _need in ("dave_native_imports", "dave_native_veh_count"):
    if _need not in _sym:
        print("falta el simbolo %s en el PE enlazado" % _need); sys.exit(1)
w.write("#define DAVE_NATIVE_IMP_OFF    0x%Xu   /* dave_native_imports */\n"
        % _sym["dave_native_imports"])
# El offset de la CUENTA de manejadores · el lado del nucleo la lee para saber
# si vale la pena despachar.  Sale de los simbolos del PE, no de una cuenta a
# mano: la lista crece y el offset se mueve.
veh_off = _sym["dave_native_veh_count"]
w.write("/* La CUENTA de manejadores vectorizados · la lista vive en usuario\n"
        " * (es donde vive en Windows) y lo que cruza es este entero. */\n")
w.write("#define DAVE_NATIVE_VEH_COUNT_OFF 0x%Xu\n\n" % veh_off)
w.write("static const uint8_t DAVE_NATIVE_BLOB[%d] = {\n" % len(blob))
for i in range(0, len(blob), 12):
    w.write("    " + " ".join("0x%02X," % b for b in blob[i:i+12]) + "\n")
w.write("};\n\n")
w.write("/* Nombre → offset DENTRO del blob.  Salen de la tabla de\n"
        " * exportaciones del PE recien enlazado, no de una lista a mano: una\n"
        " * lista escrita al lado del codigo se separa de el. */\n")
w.write("static const struct { const char *name; uint32_t off; }\n")
w.write("DAVE_NATIVE_EXPORTS[] = {\n")
for nm, off in sorted(names):
    w.write('    { "%s", 0x%Xu },\n' % (nm, off))
w.write("};\n\n#endif /* DAVE_NTDLL_NATIVE_BLOB_H */\n")
w.close()
print("[dave-native] %s · %d bytes · %d exportaciones · imports en +0x%X"
      % (out, len(blob), len(names), _sym["dave_native_imports"]))
PY
