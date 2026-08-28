#!/usr/bin/env bash
# sotOs · pool re-entrancy guard gate
#
# Confirms the IN-FLIGHT re-entrancy guard is present: pedir una segunda caja
# para un demo que ya tiene una viva deja la primera con su heavy arena
# huerfana, asi que la peticion re-entrante se ignora en vez de pisar la caja.
#
# ESTE GATE AUDITABA CINCO NOMBRES, NO LA OPERACION.
#
#   Buscaba `s_term_doom_st`, `s_py_st`, `s_apt_st`, `s_apk_st` y `s_hx_st` --
#   cinco estructuras estaticas, cada una con su copia de la guarda -- mas el
#   centinela literal "[pool] pool box still live".  Ninguno de esos cinco
#   identificadores existe hoy en src/orch/main.c, y el gate reportaba NUEVE
#   fallas seguidas, tres de ellas etiquetadas "(regression)".
#
#   No hubo ninguna regresion. Hubo un refactor que MEJORA la guarda: las cinco
#   copias se reemplazaron por orch_demo_acquire(), que la implementa UNA sola
#   vez sobre un array g_demo_box[ORCH_DEMO_BOXES] con dueño por slot:
#
#       for (i...) { if (!g_demo_box[i].seL4_objects_owned) continue;
#                    if (mismo dueño) { printf("[%s] box still live (slot=%d)"
#                                              " · ignoring re-entrant request");
#                                       return NULL; } }
#
#   Las tres cosas que el gate queria -- el test de seL4_objects_owned, el
#   centinela con el tag del pool, y la salida temprana -- estan las tres.
#   Hasta el tag por pool se conserva, porque el printf usa "%s" con el nombre
#   del dueño. Lo unico que cambio es que el mensaje ya no dice "pool".
#
#   Ahora se assertea la operacion en su unico lugar. Un gate que enumera
#   nombres convierte cualquier refactor en un rojo -- y falla peor en la otra
#   direccion: si mañana alguien agrega un sexto pool, la version vieja lo daba
#   por cubierto sin haberlo mirado nunca.
#
# WHY code-assertion-only (boot trigger deferred):
#   Driving the re-entrant scenario headless requires:
#     doom:   spawn doom, while *still running*, send a second 'doom' command;
#             timing of the double-trigger depends on the WAD-load latency which
#             varies with KVM availability.
#     python: spawn python3, while *still running* send 'os.system("python3")';
#             python3.12-static is only present in a build-full image (not the
#             fast 'just build' lean image); egress-tier python needs the TAP
#             interface which requires operator-level network setup.
#   Both scenarios require precise serial-injection timing against a live QEMU
#   that is simultaneously rendering / running the REPL.  Faking a pass without
#   actually triggering the guard would be dishonest.
#
# MANUAL REPRO (operator, on real hardware or with -enable-kvm):
#   doom:
#     1. Boot the image.  At the auto-demo canary shell prompt type 'doom'.
#     2. While Chocolate Doom is loading the WAD (< 3 s), type 'doom' again.
#     3. Assert serial shows:
#          [doom] box still live (slot=N) · ignoring re-entrant request
#        and NO "[doom] (terminal) spawn rc=-1" memory-corruption fault.
#   python:
#     1. At the canary shell type 'python3'.  The REPL appears.
#     2. In the REPL type: import os; os.system('python3')
#     3. Assert serial shows:
#          [python] box still live (slot=N) · ignoring re-entrant request
#
# Modelled on tools/bbsh-gate.sh (same Exit-3 on QEMU-lock, same grep harness).
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

MAIN_C=src/orch/main.c

# --- operator-QEMU guard (no pkill — it holds the sotfs.img write lock) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[pool-reentry-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
    echo "[pool-reentry-gate] Ask the operator to exit it, then re-run."
    exit 3
fi

fail=0
echo "=== pool re-entrancy guard gate (code-assertion) ==="

if LC_ALL=C grep -q 'orch_demo_acquire' "$MAIN_C"; then
    echo "PASS · orch_demo_acquire() presente · guarda unica para todos los pools"
else
    echo "FAIL · orch_demo_acquire() NO esta en $MAIN_C · la guarda se movio otra vez"
    echo "       Buscar quien decide reusar una caja de demo y apuntar este gate ahi."
    fail=1
fi

# Acotar al cuerpo de la funcion: un grep sobre todo el archivo pasaria por
# usos sueltos de seL4_objects_owned que no son la guarda.
BODY=$(LC_ALL=C sed -n '/orch_demo_acquire/,/^}/p' "$MAIN_C")

chk_body() {
    if printf '%s' "$BODY" | LC_ALL=C grep -q "$2"; then
        echo "PASS · $1"
    else
        echo "FAIL · $1"
        fail=1
    fi
}
chk_body "testea seL4_objects_owned antes de reusar un slot" "seL4_objects_owned"
chk_body "imprime un centinela con el tag del dueño"         "box still live"
chk_body "y sale temprano en vez de pisar la caja viva"      "return NULL;"

# Cobertura: cada pool tiene que pedir su caja POR la guarda comun, en vez de
# tener un estatico propio sin proteger.  Esto es lo que la version vieja no
# podia comprobar: enumeraba cinco nombres y un sexto pool pasaba inadvertido.
echo "--- pools que piden su caja por la guarda comun ---"
POOLS=$(LC_ALL=C grep -oE 'orch_demo_acquire\("[a-z0-9_-]+"' "$MAIN_C" \
        | sed 's/.*("//;s/"//' | sort -u)
if [ -z "$POOLS" ]; then
    echo "FAIL · ningun pool llama a orch_demo_acquire(\"<nombre>\")"
    fail=1
else
    for p in $POOLS; do echo "  PASS · $p"; done
    echo "  ($(printf '%s\n' "$POOLS" | wc -l) pool(s) cubierto(s) por la guarda)"
fi

# Y que no haya quedado ningun estatico de pool con su propia copia: eso seria
# una caja fuera de la guarda comun, que es justo el bug que esto previene.
STRAY=$(LC_ALL=C grep -oE 's_[a-z_]+_st\.seL4_objects_owned' "$MAIN_C" | sort -u)
if [ -n "$STRAY" ]; then
    echo "FAIL · quedan estaticos de pool con guarda propia, fuera de orch_demo_acquire:"
    printf '        %s\n' $STRAY
    fail=1
else
    echo "PASS · ningun pool se guarda por su cuenta fuera de la funcion comun"
fi

echo ""
echo "NOTE: boot-trigger test deferred — see MANUAL REPRO comment at top of this file."
echo "=== $( [ $fail -eq 0 ] && echo 'POOL RE-ENTRANCY GUARD: PASS' || echo 'POOL RE-ENTRANCY GUARD: FAIL' ) ==="
exit $fail
