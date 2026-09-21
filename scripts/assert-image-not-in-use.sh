#!/usr/bin/env bash
# ── NO REESCRIBIR UNA IMAGEN QUE UNA VM ESTA LEYENDO ──────────────────────
#
# Pasó, y costó dos corridas del oráculo gVisor (≈25 min cada una):
#
#   23:41  arranca el oráculo · QEMU abre build/images/sotfs.img
#   23:43  un `just build` de otra cosa REESCRIBE esa misma imagen
#   →      la VM siguió leyendo bloques de una imagen que cambió debajo
#
# El resultado no es un fallo ruidoso: la corrida SIGUE y termina dando
# números, sólo que no son de ninguna versión del árbol en particular.  Una
# medición que miente en silencio es peor que ninguna — es el mismo defecto que
# esta sesión viene persiguiendo, aparecido ahora en la herramienta.
#
# El guardia es barato: si alguien tiene la imagen abierta, no se escribe.
set -euo pipefail
IMG="${1:?usage: assert-image-not-in-use.sh <imagen>}"
[ -e "$IMG" ] || exit 0          # todavía no existe · nada que proteger

HOLDERS=""
if command -v fuser >/dev/null 2>&1; then
    HOLDERS=$(fuser "$IMG" 2>/dev/null || true)
elif command -v lsof >/dev/null 2>&1; then
    HOLDERS=$(lsof -t -- "$IMG" 2>/dev/null || true)
else
    # Sin ninguna de las dos, se mira /proc a mano antes que no mirar nada.
    for fd in /proc/[0-9]*/fd/*; do
        [ "$(readlink -f "$fd" 2>/dev/null)" = "$(readlink -f "$IMG")" ] || continue
        HOLDERS="$HOLDERS $(echo "$fd" | cut -d/ -f3)"
    done
fi

# `|| true` en las dos: grep sin coincidencias devuelve 1, y bajo `set -e` eso
# mataba este guardia en silencio — justo el modo de fallo que viene a impedir.
HOLDERS=$(echo "$HOLDERS" | tr -s ' ' '\n' | { grep -E '^[0-9]+$' || true; } | sort -u | tr '\n' ' ')
if [ -z "${HOLDERS// /}" ]; then exit 0; fi

echo "════════════════════════════════════════════════════════════════════" >&2
echo " $IMG ESTA EN USO · no se reescribe" >&2
for p in $HOLDERS; do
    echo "   pid $p · $(tr '\0' ' ' < /proc/"$p"/cmdline 2>/dev/null | cut -c1-90)" >&2
done
echo "" >&2
echo " Una VM leyendo esta imagen mientras se reescribe da una medicion que" >&2
echo " NO corresponde a ninguna version del arbol, y no falla: da numeros." >&2
echo " Espera a que termine, o matala, y volve a construir." >&2
echo "════════════════════════════════════════════════════════════════════" >&2
exit 1
