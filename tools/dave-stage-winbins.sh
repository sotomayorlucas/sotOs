#!/usr/bin/env bash
# daVE · binarios de WINDOWS para probar, NUNCA en el repositorio.
#
# Regla (Lucas, 2026-10-09): los binarios de Microsoft se usan para probar nuestro codigo pero no se exponen — no van al repo ni
# a nada que se publique.  Este script los toma de una instalacion de Windows montada (WINROOT, por defecto /mnt/windows) o, si no
# esta montada, de un cache LOCAL fuera del arbol (~/.cache/sotos-winbins), y los deja en build/dave-winbins/ (gitignorado), de
# donde los toman el binstore y los unit.  Cada uno se identifica por su sha256: los tests miran su contenido (RVAs, metadatos .NET,
# importaciones), asi que OTRA version no sirve y se trata como ausente, diciendolo.  Lo que falte da SKIP, no FAIL.
#
# OJO: lo que entra al binstore termina en build/images/sotfs.img.  Una imagen construida con estos binarios es para probar en
# esta maquina; no se publica.
set -uo pipefail
cd "$(dirname "$0")/.."
WINROOT=${WINROOT:-/mnt/windows}
CACHE=${SOTOS_WINBINS_CACHE:-$HOME/.cache/sotos-winbins}
OUT=build/dave-winbins
mkdir -p "$OUT" "$CACHE"
# nombre en el binstore | ruta en la instalacion | sha256 (Windows 11 26100 y .NET 4.8.1 de la instalacion de referencia)
TABLE="
whoami.exe|Windows/System32/whoami.exe|23240ef9f8b0a9a3
whoami.exe.mui|Windows/System32/es-ES/whoami.exe.mui|1504ea9b550ee061
dotnet64.exe|Windows/Microsoft.NET/Framework64/v4.0.30319/InstallUtil.exe|24810d7b6b1f76cb
dotnet32.exe|Windows/Microsoft.NET/Framework/v4.0.30319/InstallUtil.exe|0f37995a89d58dfe
pe32.exe|Windows/Microsoft.NET/Framework/v4.0.30319/AddInProcess32.exe|6fcafc5befae962a
"
ok=0; miss=0
while IFS='|' read -r name rel sha; do
  [ -n "$name" ] || continue
  src=""
  for cand in "$WINROOT/$rel" "$CACHE/$name"; do
    [ -f "$cand" ] || continue
    if [ "$(sha256sum "$cand" | cut -c1-16)" = "$sha" ]; then src="$cand"; break; fi
    echo "[dave-winbins] $cand · otra version (sha distinto) · no se usa" >&2
  done
  if [ -z "$src" ]; then rm -f "$OUT/$name"; miss=$((miss+1)); echo "[dave-winbins] falta $name (montar la particion de Windows en $WINROOT)" >&2; continue; fi
  [ "$src" = "$CACHE/$name" ] || cp -f "$src" "$CACHE/$name"
  cmp -s "$src" "$OUT/$name" || cp -f "$src" "$OUT/$name"
  ok=$((ok+1))
done <<< "$TABLE"
echo "[dave-winbins] $ok binarios de Windows en $OUT (fuera del repo) · $miss ausentes"
