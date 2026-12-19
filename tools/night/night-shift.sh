#!/usr/bin/env bash
# Turno nocturno: una sesion desatendida de Claude Code que trabaja la lista tools/night/backlog.md
# en una rama night/<fecha>, dentro de un arbol de trabajo aparte.  No toca main, no hace push.
#
#   tools/night/night-shift.sh            lanza el turno
#   tools/night/night-shift.sh --dry-run  prepara la rama y el arbol, muestra la orden y no lanza nada
#   tools/night/night-shift.sh --status   el ultimo turno: rama, commits, informe
#
# Ajustes (entorno, o tools/night/night.env, que no se versiona):
#   NIGHT_HOURS=7             horas de trabajo; pasado ese plazo no se empieza otro item
#   NIGHT_MODE=auto           modo de permisos de la sesion (claude --permission-mode)
#   NIGHT_MODEL=              modelo; vacio = el de la configuracion del usuario
#   NIGHT_BUDGET_USD=         tope de gasto de la sesion; vacio = sin tope
#   NIGHT_WORKTREES=          carpeta de los arboles; por defecto ../sotOs-ramas/night
#   LINUX_BZIMAGE=            bzImage para la etapa «Linux sobre el hipervisor» (sin el, esa etapa dice SKIP)
set -euo pipefail

REPO=$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)
cd "$REPO"
# shellcheck disable=SC1091
[ -f tools/night/night.env ] && . tools/night/night.env

DATE=${NIGHT_DATE:-$(date +%F)}
HOURS=${NIGHT_HOURS:-7}
MODE=${NIGHT_MODE:-auto}
BRANCH=night/$DATE
WT=${NIGHT_WORKTREES:-$(dirname "$REPO")/sotOs-ramas/night}/$DATE
STATE=$REPO/build/night
OUT=$STATE/$DATE

status() {
    local last
    last=$(ls -1d "$STATE"/20??-??-?? 2>/dev/null | tail -1 || true)
    [ -n "$last" ] || { echo "no hay turnos en $STATE"; exit 0; }
    local d base
    d=$(basename "$last"); base=$(cat "$last/base" 2>/dev/null || echo "?")
    echo "turno      $d"
    echo "rama       night/$d  (base $(git rev-parse --short "$base" 2>/dev/null || echo "$base"))"
    echo "arbol      $(cat "$last/worktree" 2>/dev/null || echo "?")"
    if [ -e "$STATE/.lock" ] && ! flock -n "$STATE/.lock" true; then echo "estado     EN CURSO"; else echo "estado     terminado"; fi
    [ -f "$last/exit" ] && echo "sesion     codigo de salida $(cat "$last/exit")"
    if git rev-parse -q --verify "night/$d" >/dev/null && [ "$base" != "?" ]; then
        echo "commits    $(git rev-list --count "$base..night/$d")"
        git log --format='           %h %s' "$base..night/$d" | cut -c1-150
    fi
    if [ -f "$last/report.md" ]; then echo "informe    $last/report.md"; else echo "informe    NO ESCRITO (ver $last/session.log)"; fi
}

case "${1:-}" in
    --status) status; exit 0 ;;
    --dry-run) DRY=1 ;;
    "") DRY=0 ;;
    *) sed -n 2,16p "$0"; exit 2 ;;
esac

command -v claude >/dev/null || { echo "night: no encuentro 'claude' en el PATH" >&2; exit 1; }
mkdir -p "$OUT"

# Un turno a la vez: dos sesiones sobre /tmp/sotk-* y las mismas imagenes se pisan.
exec 9>"$STATE/.lock"
flock -n 9 || { echo "night: ya hay un turno en curso ($STATE/.lock)" >&2; exit 1; }

# ---- la base.  La rama sale del estado REAL del arbol de main, no de HEAD: si hay trabajo sin confirmar, se toma una
# instantanea como objeto commit (indice temporal + commit-tree).  Eso no toca el indice, ni el arbol, ni ninguna rama.
if git rev-parse -q --verify "$BRANCH" >/dev/null; then
    BASE=$(cat "$OUT/base" 2>/dev/null || git merge-base HEAD "$BRANCH")
    echo "night: la rama $BRANCH ya existe; se continua sobre ella"
else
    if [ -n "$(git status --porcelain)" ]; then
        IDX=$(mktemp); trap 'rm -f "$IDX"' EXIT
        cp "$(git rev-parse --git-path index)" "$IDX"
        GIT_INDEX_FILE=$IDX git add -A
        TREE=$(GIT_INDEX_FILE=$IDX git write-tree)
        BASE=$(git commit-tree "$TREE" -p HEAD -m "noche · instantánea del árbol de trabajo de $(git rev-parse --abbrev-ref HEAD) ($DATE)

No es un commit para incorporar: es el punto de partida del turno nocturno, con el
trabajo sin confirmar que había en el árbol.  Los commits del turno van encima.")
        echo "night: el arbol tiene cambios sin confirmar; base = instantanea $(git rev-parse --short "$BASE") sobre $(git rev-parse --short HEAD)"
    else
        BASE=$(git rev-parse HEAD)
    fi
    git branch "$BRANCH" "$BASE"
fi
echo "$BASE" > "$OUT/base"

if [ ! -d "$WT" ]; then
    mkdir -p "$(dirname "$WT")"
    git worktree add -q "$WT" "$BRANCH"
fi
echo "$WT" > "$OUT/worktree"

# Lo que bootstrap.sh descarga y git ignora (external/*) no viene con la rama.  Se copia con enlaces duros desde el arbol
# principal: no ocupa disco y, al ser directorios de verdad, las reglas de .gitignore los siguen cubriendo (un enlace
# simbolico no es un directorio para git: apareceria como archivo nuevo y `git clean` lo borraria).
while IFS= read -r e; do
    e=${e%/}
    [ -e "$REPO/$e" ] && [ ! -e "$WT/$e" ] || continue
    mkdir -p "$(dirname "$WT/$e")"
    cp -al "$REPO/$e" "$WT/$e" 2>/dev/null || cp -a "$REPO/$e" "$WT/$e"
done < <(git ls-files --others --ignored --exclude-standard --directory -- external)

NOW=$(date +%s)
export NIGHT_DEADLINE=$((NOW + HOURS * 3600))
export NIGHT_REPORT=$OUT/report.md
export NIGHT_OUT=$OUT
export QEMU_KVM=1
[ -n "${LINUX_BZIMAGE:-}" ] && export LINUX_BZIMAGE

PROMPT="Eres la sesión del turno nocturno de sotOs. Lee .claude/skills/night-shift/SKILL.md y síguelo de principio a fin.
Estás en el árbol de trabajo $WT, rama $BRANCH, base $(git rev-parse --short "$BASE").
NIGHT_REPORT=$NIGHT_REPORT · NIGHT_OUT=$NIGHT_OUT · NIGHT_DEADLINE=$NIGHT_DEADLINE ($(date -d "@$NIGHT_DEADLINE" '+%F %H:%M')).
Nadie va a responder hasta la mañana: no preguntes, decide según la skill y deja escrito lo que no pudiste decidir."

CMD=(claude -p "$PROMPT"
     --permission-mode "$MODE"
     --settings "$REPO/tools/night/settings.json"
     --add-dir "$OUT"
     --strict-mcp-config --no-chrome
     --disallowedTools "WebFetch WebSearch")
[ -n "${NIGHT_MODEL:-}" ] && CMD+=(--model "$NIGHT_MODEL")
[ -n "${NIGHT_BUDGET_USD:-}" ] && CMD+=(--max-budget-usd "$NIGHT_BUDGET_USD")

echo "night: rama $BRANCH · arbol $WT · hasta $(date -d "@$NIGHT_DEADLINE" '+%H:%M') · modo $MODE"
echo "night: registro en $OUT/session.log"
if [ "$DRY" = 1 ]; then
    printf 'night: (dry-run) no se lanza:\n  cd %q &&' "$WT"; printf ' %q' "${CMD[@]}"; echo
    exit 0
fi

cd "$WT"
set +e
# 20 minutos de gracia sobre el plazo para el cierre (bateria final e informe); despues, SIGINT.
# La maquina no debe suspenderse por inactividad a mitad del turno (la noche del 2026-12-19 durmio 4 de sus 7 horas).  El
# inhibidor dura lo que dura la sesion.  Cerrar la tapa sigue suspendiendo: logind no consulta inhibidores para eso.
INHIBIT=()
command -v systemd-inhibit >/dev/null && INHIBIT=(systemd-inhibit --what=sleep:idle --who="sotOs turno nocturno" --why="turno $DATE en curso")
"${INHIBIT[@]}" timeout --signal=INT --kill-after=120 $((HOURS * 3600 + 1200)) "${CMD[@]}" > "$OUT/session.log" 2>&1 9>&-
RC=$?
set -e
echo "$RC" > "$OUT/exit"
cd "$REPO"

# El informe lo escribe la sesion.  Si no lo hizo, se dice, y se deja lo que si se sabe.
if [ ! -s "$NIGHT_REPORT" ]; then
    {
        echo "# Turno nocturno $DATE — SIN INFORME"
        echo
        echo "La sesión terminó con código $RC sin escribir su informe (124 = se agotó el plazo)."
        echo "Los commits de abajo existen, pero nada en este archivo dice cómo se verificaron: ver \`session.log\`."
        echo
        echo '```'
        git log --format='%h %s' "$BASE..$BRANCH"
        git -C "$WT" status --short | sed 's/^/sin confirmar: /'
        echo '```'
    } > "$NIGHT_REPORT"
fi
echo "night: terminado (codigo $RC) · $(git rev-list --count "$BASE..$BRANCH") commits en $BRANCH · informe $NIGHT_REPORT"
exit "$RC"
