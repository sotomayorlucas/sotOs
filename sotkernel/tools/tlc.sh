#!/usr/bin/env bash
# TLC for the sotKernel models in sotkernel/spec.  Same JRE/jar resolution as ../tools/tlc.sh, but
# WITHOUT -deadlock: here a deadlock is the thing being modelled (the BKL/IPI protocol).
set -euo pipefail
CFG="${1:?uso: tlc.sh <config.cfg> <spec.tla>}"; SPEC="${2:?uso: tlc.sh <config.cfg> <spec.tla>}"
JAR="${TLA2TOOLS:-$HOME/.local/share/tla2tools.jar}"
# Donde suele quedar el jar: la variable, la carpeta personal, y las dos rutas de una instalacion de sistema.
for _j in "${TLA2TOOLS:-}" "$HOME/.local/share/tla2tools.jar" /usr/local/share/tla/tla2tools.jar /usr/share/java/tla2tools.jar; do
    if [ -n "$_j" ] && [ -f "$_j" ]; then JAR="$_j"; break; fi
done
JAVA=$(command -v java || ls -d "$HOME"/.local/opt/jre-*/bin/java 2>/dev/null | head -1)
[ -x "${JAVA:-}" ] && [ -f "$JAR" ] || { echo "sin java o tla2tools.jar (ver tools/tlc.sh del repo)" >&2; exit 1; }
cd "$(dirname "$0")/../spec"
exec "$JAVA" -XX:+UseParallelGC -Xmx2g -jar "$JAR" -nowarning -workers 4 -config "$CFG" "$SPEC"
