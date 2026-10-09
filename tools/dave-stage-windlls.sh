#!/usr/bin/env bash
# daVE · K1 · las DLL PE de Wine y los archivos NLS que necesitan, al binstore.
#
# daVE sintetiza SOLO ntdll.  Un .exe de Windows normal importa de kernel32,
# msvcrt, advapi32… y hasta hoy cada una de esas importaciones se ataba a un
# stub NOT_IMPLEMENTED (whoami.exe moria en su segunda syscall).  Antes de
# sintetizar esas DLL se prueba REUTILIZAR las de Wine: son PE puros de 64 bits
# (x86_64-windows) que hablan solo con ntdll —ninguna de esta lista usa
# __wine_unix_call— y lo que les falta es lo que ntdll de daVE no exporta
# todavia (medido: 257 nombres en la union; ver docs/dave-oracle.md).
#
# Se copian del Wine del sistema a build/dave-windlls/ (gitignorado) y el
# packer del binstore las toma por nombre; si no hay Wine, el packer dice
# «skip (absent)» y el gate que las usa da SKIP.  NO se commitean: 17 MiB de
# binarios ajenos no van al repo, y el dia que se les quite la marca de Wine
# (K2) el resultado sera un artefacto de build igual que este.
#
# Los NLS no son opcionales: kernelbase los mapea en su DllMain
# (RtlGetLocaleFileMappingAddress → locale.nls; NtGetNlsSectionPtr(9) →
# sortdefault.nls; paginas de codigo ANSI/OEM y normalizacion) y desreferencia
# el puntero sin mirar el estado.  Sin ellos no hay kernelbase que arranque.
set -euo pipefail
cd "$(dirname "$0")/.."
WINE_DLLS=${WINE_DLLS:-/usr/lib/x86_64-linux-gnu/wine/x86_64-windows}
WINE_NLS=${WINE_NLS:-/usr/share/wine/nls}
OUT=build/dave-windlls
DLLS="kernelbase kernel32 msvcrt ucrtbase advapi32 sechost version sspicli netutils"
NLS="locale.nls sortdefault.nls l_intl.nls normnfc.nls c_1252.nls c_437.nls c_20127.nls c_28591.nls c_850.nls c_1250.nls c_1251.nls"
if [ ! -f "$WINE_DLLS/kernelbase.dll" ]; then
  echo "[dave-windlls] sin Wine en $WINE_DLLS · no se escenifica nada (el gate dara SKIP)" >&2
  exit 0
fi
mkdir -p "$OUT"
# K2 · NUNCA se escenifica una DLL de Wine sin limpiar: llevaria «Wine builtin DLL», wine_get_unix_file_name y 37 recursos que
# dicen «Wine kernel DLL», y una muestra lo detecta al primer GetProcAddress.  strip --strip-all (DWARF y tabla de simbolos,
# el 90 % de las cadenas) y despues tools/dave-dewine.py (ver su cabecera).  Sin un strip que entienda PE, no se escenifica
# nada y el gate da SKIP: mejor sin DLL que con DLL que delatan.
STRIP="$(command -v x86_64-w64-mingw32-strip || true)"
if [ -z "$STRIP" ] && strip --help 2>/dev/null | grep -q "pe-x86-64"; then STRIP=strip; fi
if [ -z "$STRIP" ]; then
  echo "[dave-windlls] sin strip para PE (x86_64-w64-mingw32-strip) · NO se escenifican DLL (no van sin limpiar)" >&2
  rm -f "$OUT"/*.dll; exit 0
fi
n=0; bad=0
for d in $DLLS; do
  src="$WINE_DLLS/$d.dll"
  [ -f "$src" ] || { echo "[dave-windlls] falta $src" >&2; continue; }
  dst="$OUT/$d.dll"
  # Se rehace si la fuente o la herramienta cambiaron · el sello es el sha de las dos.
  stamp="$(cat "$src" tools/dave-dewine.py | sha256sum | cut -c1-16)"
  if [ -f "$dst" ] && [ "$(cat "$dst.sello" 2>/dev/null)" = "$stamp" ]; then n=$((n+1)); continue; fi
  "$STRIP" --strip-all -o "$dst.tmp" "$src"
  if python3 tools/dave-dewine.py "$dst.tmp" "$dst" > "$dst.informe"; then echo "$stamp" > "$dst.sello"; n=$((n+1))
  else echo "[dave-windlls] $d.dll · QUEDAN MARCAS · no se escenifica" >&2; cat "$dst.informe" >&2; rm -f "$dst"; bad=1; fi
  rm -f "$dst.tmp"
done
for f in $NLS; do
  src="$WINE_NLS/$f"
  [ -f "$src" ] || { echo "[dave-windlls] falta $src" >&2; continue; }
  cmp -s "$src" "$OUT/$f" || cp "$src" "$OUT/$f"
  n=$((n+1))
done
# user32.dll MINIMO · codigo propio (dave/dlls/user32/), no de Wine: la de Wine arrastra gdi32 y win32u.  Ver su cabecera.
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  if x86_64-w64-mingw32-gcc -O1 -Wall -D_USER32_ -shared -nostartfiles -Wl,--entry=DllMain -Wl,--dynamicbase -Wl,--enable-reloc-section -fno-ident \
       -o "$OUT/user32.dll" dave/dlls/user32/user32.c dave/dlls/user32/user32.def -lkernel32 \
     && x86_64-w64-mingw32-strip "$OUT/user32.dll"; then n=$((n+1))
  else echo "[dave-windlls] user32.dll (propio) no compilo" >&2; rm -f "$OUT/user32.dll"; fi
fi
echo "[dave-windlls] $n archivos en $OUT (DLL sin marca de Wine: tools/dave-dewine.py) ($(du -sh "$OUT" | cut -f1)) · $(ls "$WINE_DLLS/../.." 2>/dev/null | head -0)wine $(wine --version 2>/dev/null || echo '?')"
