#!/usr/bin/env bash
# sotOs · una orden dentro del entorno de tools/container/Containerfile.
#
#   tools/container/run.sh build                 arma (o rearma) la imagen
#   tools/container/run.sh just test             la orden que sea, en la raiz del repositorio
#   SOTOS_IMAGE=otra SOTOS_MEM=8g … run.sh …     otra imagen · otro tope de memoria (5 GiB: entra una VM de los gates)
#
# El repositorio se monta en SU MISMA ruta, porque CMake guarda rutas absolutas en build/.  Cada orden tiene su /tmp y su
# lista de procesos: dos gates de arranque pueden correr a la vez, cada uno en su copia del arbol.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
image=${SOTOS_IMAGE:-localhost/sotos-dev}
engine=$(command -v podman || command -v docker) || { echo "hace falta podman o docker" >&2; exit 3; }
[ $# -gt 0 ] || { sed -n '2,10p' "$0"; exit 2; }
if [ "$1" = build ]; then exec "$engine" build -t "$image" "$root/tools/container"; fi
args=(run --rm --memory "${SOTOS_MEM:-5g}" --memory-swap "${SOTOS_MEM:-5g}" -v "$root:$root" -w "$root" --security-opt label=disable)
[ -w /dev/kvm ] && args+=(--device /dev/kvm)
case $engine in *podman) args+=(--group-add keep-groups);; esac
[ -t 0 ] && args+=(-it)
exec "$engine" "${args[@]}" "$image" bash -lc 'git config --global --add safe.directory "*"; exec "$@"' _ "$@"
