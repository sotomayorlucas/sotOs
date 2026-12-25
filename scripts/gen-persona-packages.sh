#!/usr/bin/env bash
# ── LA LISTA DE PAQUETES DE CADA PERSONA, SACADA DE LO QUE SE INSTALO ──────
#
# `rpm -qa` contestaba una lista de Fedora escrita a mano, la MISMA para las
# cuatro personas.  Asi que la caja «openSUSE Leap 15.6» respondia:
#
#     bash-5.2.37-1.fc42.x86_64
#     coreutils-9.6-8.fc42.x86_64
#
# paquetes fc42 —de Fedora— en un box SUSE.  openSUSE numera distinto
# (`coreutils-8.32-150400.9.9.1`), asi que un solo `rpm -qa` tiraba abajo la
# persona entera.  Y un `rpm -q bash` decia una version que el bash de la caja
# no tiene.
#
# Esto lo genera desde `src/test/personas/<os_id>.manifest`, que es lo que
# tools/persona-import.sh escribio al traer los binarios de los repos
# oficiales: nombre de paquete, NVRA y sha256 por archivo.  O sea que la lista
# deja de ser inventada y pasa a ser CIERTA —y trazable— para cada persona.
#
# Se genera en tiempo de compilacion, no a mano: un manifiesto que cambie sin
# que cambie la lista serian dos copias del mismo hecho separandose, que es
# justo lo que este arco viene sacando de todos lados.
set -euo pipefail
OUT="${1:?usage: gen-persona-packages.sh <salida.h>}"
ROOT="$(git rev-parse --show-toplevel)"
DIR="$ROOT/src/test/personas"

{
echo "/* GENERADO por scripts/gen-persona-packages.sh · no editar a mano."
echo " * Fuente: los .manifest de src/test/personas/ (los escribe tools/persona-import.sh). */"
echo "#pragma once"
echo
ids=()
for m in "$DIR"/*.manifest; do
    [ -e "$m" ] || continue
    id="$(basename "$m" .manifest)"
    sym="$(printf '%s' "$id" | tr -c 'a-zA-Z0-9' '_')"
    ids+=("$id:$sym")
    echo "/* ── $id ── */"
    # UNA sola pasada ordenada, dos arreglos · los indices de `names` y `vers`
    # tienen que corresponderse fila a fila.  Generarlos con dos `sort -u`
    # separados funcionaba pero dejaba la correspondencia a que nadie tocara
    # uno sin el otro: dos copias del mismo orden, listas para separarse.
    TMP="$(mktemp)"
    grep -v '^#' "$m" | awk 'NF>=5 {print $2" "$3}' | sort -u > "$TMP"
    echo "static const char *const lucas_pkgnames_${sym}[] = {"
    while read -r name vers; do
        [ -n "$vers" ] || continue
        printf '    "%s",\n' "$name"
    done < "$TMP"
    echo "};"
    # La VERSION sola, sin el nombre · cada distro la formatea a su manera:
    # rpm imprime "nombre-version", dpkg -l las pone en columnas.  Hornear una
    # de las dos convenciones aqui la dejaria mal para la otra.
    echo "static const char *const lucas_pkgvers_${sym}[] = {"
    while read -r name vers; do
        [ -n "$vers" ] || continue
        printf '    "%s",\n' "$vers"
    done < "$TMP"
    echo "};"
    rm -f "$TMP"
    echo
done

echo "typedef struct {"
echo "    const char        *os_id;"
echo "    const char *const *names;   /* nombre del paquete  */"
echo "    const char *const *vers;    /* version-release.arch, SIN el nombre */"
echo "    int                n;"
echo "} lucas_pkg_list_t;"
echo
echo "static const lucas_pkg_list_t lucas_pkg_lists[] = {"
for e in "${ids[@]}"; do
    id="${e%%:*}"; sym="${e##*:}"
    echo "    { \"$id\", lucas_pkgnames_${sym}, lucas_pkgvers_${sym},"
    echo "      (int)(sizeof(lucas_pkgvers_${sym})/sizeof(lucas_pkgvers_${sym}[0])) },"
done
echo "};"
echo "#define LUCAS_PKG_LISTS_N ((int)(sizeof(lucas_pkg_lists)/sizeof(lucas_pkg_lists[0])))"
} > "$OUT"
echo "[gen-persona-packages] $OUT · $(grep -c '^    "' "$OUT") entradas"
