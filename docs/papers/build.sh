#!/usr/bin/env bash
# Compila la serie de papers sotOs a PDF.
#
# LaTeX vive en MiKTeX (Windows), no en el árbol de Fedora, así que este script
# está pensado para correr desde el checkout de Windows con Git Bash o desde
# `just papers`. Dos pasadas: la primera resuelve el contenido, la segunda las
# referencias cruzadas (\ref) que la primera dejó indefinidas.
set -uo pipefail
cd "$(dirname "$0")" || exit 2

PDFLATEX=${PDFLATEX:-/c/Users/Lucas/AppData/Local/Programs/MiKTeX/miktex/bin/x64/pdflatex.exe}
[ -x "$PDFLATEX" ] || { echo "no encuentro pdflatex en $PDFLATEX"; exit 2; }

# Dos series en el mismo directorio, con registros distintos:
#   p* · VERIFICACIÓN — sobre trabajo medido. Cada cifra es una medición.
#   s* · SISTEMA      — descripción de diseño respaldada por archivo:línea.
# La distinción está declarada en el método de cada paper y no debe difuminarse:
# la fuerza de las afirmaciones no es la misma.
PAPERS="p1-grafo-capabilities p2-defectos-silenciosos p3-cuando-el-instrumento-miente
        s1-arquitectura-confinamiento s2-host-abi-linux s3-superficie-engano s4-plano-de-datos s5-ilusion-de-sistema s6-registro-y-politica"
fail=0

for p in $PAPERS; do
  printf '%-40s ' "$p"
  for pass in 1 2; do
    "$PDFLATEX" -interaction=nonstopmode -halt-on-error "$p.tex" > "$p.pass$pass.log" 2>&1
    rc=$?
    [ "$rc" -eq 0 ] || break
  done
  if [ "$rc" -ne 0 ]; then
    echo "FALLA (ver $p.pass$pass.log)"
    grep -m3 -E '^! ' "$p.pass$pass.log" | sed 's/^/    /'
    fail=1
    continue
  fi
  # Una referencia sin resolver deja un "??" en el PDF y no falla la compilación:
  # es exactamente la clase de defecto silencioso que estos papers documentan.
  if grep -q 'undefined' "$p.pass2.log"; then
    echo "FALLA (referencias sin resolver tras dos pasadas)"
    grep -m3 'undefined' "$p.pass2.log" | sed 's/^/    /'
    fail=1
    continue
  fi
  pages=$(grep -o '([0-9]* pages\?' "$p.pass2.log" | tail -1 | tr -dc '0-9')
  echo "ok · ${pages:-?} pág · $(du -h "$p.pdf" | cut -f1)"
done

rm -f ./*.aux ./*.out ./*.toc ./*.pass1.log 2>/dev/null
echo
[ "$fail" -eq 0 ] && { echo "los PDF están en $(pwd)"; exit 0; }
exit 1
