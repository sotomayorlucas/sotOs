#!/usr/bin/env bash
# Corre TLC sobre un modelo de formal/tla/.
#
# Resuelve el JRE sin pedir root: PATH primero, despues ~/.local/opt/jre-*.
# En esta maquina no hay java del sistema y sudo pide autenticacion
# interactiva, asi que la instalacion portable es la unica via — y es
# reproducible: la tarball de Temurin se baja a ~/.local/opt/ y se extrae.
set -euo pipefail

CFG="${1:?uso: tlc.sh <config.cfg> <spec.tla>}"
SPEC="${2:?uso: tlc.sh <config.cfg> <spec.tla>}"
JAR="${TLA2TOOLS:-$HOME/.local/share/tla2tools.jar}"
# Donde suele quedar el jar: la variable, la carpeta personal, y las dos rutas de una instalacion de sistema.
for _j in "${TLA2TOOLS:-}" "$HOME/.local/share/tla2tools.jar" /usr/local/share/tla/tla2tools.jar /usr/share/java/tla2tools.jar; do
    if [ -n "$_j" ] && [ -f "$_j" ]; then JAR="$_j"; break; fi
done

if command -v java >/dev/null 2>&1; then
    JAVA=java
else
    JAVA=$(ls -d "$HOME"/.local/opt/jre-*/bin/java 2>/dev/null | head -1 || true)
fi
if [ -z "${JAVA:-}" ] || ! "$JAVA" -version >/dev/null 2>&1; then
    cat >&2 <<'MSG'
No hay JRE.  Instalacion portable, sin root:
  mkdir -p ~/.local/opt && cd ~/.local/opt
  curl -L -o jre.tgz "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jre/hotspot/normal/eclipse"
  tar xzf jre.tgz && mv jdk-*-jre jre-21
MSG
    exit 1
fi
if [ ! -f "$JAR" ]; then
    echo "Falta $JAR · bajalo de https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar" >&2
    exit 1
fi

# El directorio del modelo · por defecto formal/tla, donde viven los de sotOs.
# daVE guarda los suyos en docs/dave-tla/ porque su goal lo pide ahi, asi que
# el directorio es un parametro y no una constante: tener dos copias de este
# script para dos carpetas es exactamente el defecto que el arbol viene
# pagando — dos caminos para el mismo hecho.
DIR="${TLA_DIR:-$(dirname "$0")/../formal/tla}"
cd "$DIR"
echo "[tlc] $SPEC · $CFG  (en $DIR)"
exec "$JAVA" -XX:+UseParallelGC -Xmx3g -jar "$JAR" \
     -deadlock -nowarning -workers 4 -config "$CFG" "$SPEC"
