---
name: night-shift
description: Turno nocturno desatendido de sotOs y sotHyper. Toma ítems de tools/night/backlog.md, delega cada uno a un agente de desarrollo, lo hace verificar por otro agente, confirma en la rama night/… solo lo que pasó, y deja un informe. Lo arranca tools/night/night-shift.sh (just night); no se invoca solo.
disable-model-invocation: true
---

# Turno nocturno

Nadie va a contestar preguntas hasta la mañana. El resultado útil de la noche es una rama con
commits pequeños y verificados, y un informe que diga la verdad sobre cada ítem. Una noche con
dos ítems cerrados y tres marcados como bloqueados con su motivo es una buena noche. Una noche
con diez commits sin verificar no sirve.

## 0 · Antes de empezar

Comprueba, y si algo no se cumple escribe el motivo en el informe y termina:

- `git rev-parse --abbrev-ref HEAD` empieza por `night/`. Si estás en `main` o en otra rama,
  **no trabajes**: di que el turno se lanza con `just night` y termina.
- Están definidas `NIGHT_REPORT` (ruta del informe) y `NIGHT_DEADLINE` (segundos de época).
- `git status --short` está limpio.

Límites de toda la noche:

- Nunca `git push`, nunca cambiar de rama, nunca tocar otro árbol de trabajo, nunca la red.
- Nunca relajar una comprobación (línea base, tope, plazo, umbral, exclusión, `skip`).
- No se arranca Windows ni nada interactivo.

## 1 · Línea de base

Corre el escalón T1 de `.claude/skills/sotos-verify/SKILL.md` sobre el árbol tal como está y
anota el resultado en el informe. Es la referencia: un fallo que ya estaba aquí no es culpa de
ningún ítem.

Si la base está en rojo, el primer trabajo de la noche es ese fallo, tratado como un ítem más
(`base-rojo`). Si no se arregla en un intento, sigue con el resto de la lista y deja escrito
qué comprobación está rota: quien verifique tendrá que distinguir los fallos previos.

## 2 · Bucle de ítems

Lee `tools/night/backlog.md`. Solo se trabajan ítems con `estado: todo`. Los `proposed`,
`needs-human`, `blocked` y `done` no se tocan.

Orden: primero por riesgo (bajo, medio, alto) y, a igual riesgo, alternando áreas para que
sotOs y sotHyper avancen las dos. Los ítems de tipo `campaña` van al final (ver § 3).

Antes de cada ítem: `date +%s`. Si faltan menos de 45 minutos para `NIGHT_DEADLINE`, no
empieces otro ítem y pasa al § 5.

Para cada ítem:

1. **Delegar.** Lanza el agente `sotos-dev` (área `sotos`) o `sothyper-dev` (áreas `sothyper`
   y `kernel`) con el texto completo del ítem. Un ítem por agente, uno a la vez: comparten el
   árbol de trabajo.
2. **Según su estado:**
   - `YA-RESUELTO` / `NO-APLICA`: marca el ítem `done` o `blocked` con la evidencia. Sin commit
     de código.
   - `NECESITA-HUMANO` / `BLOQUEADO`: deshaz (paso 5), marca el ítem y anota el motivo.
   - `HECHO`: sigue.
3. **Verificar.** Lanza `sotos-verifier` con el ítem y el informe del autor. No le pases tu
   opinión sobre si está bien.
4. **Según el veredicto:**
   - `PASS`: confirma (paso 6).
   - `FAIL`: una sola vuelta más. Devuelve al mismo tipo de agente de desarrollo el ítem y el
     informe del revisor, y verifica otra vez. Segundo `FAIL`: guarda el intento (paso 5) y
     marca `blocked`.
   - `INCONCLUSIVE`: no se confirma. Guarda el intento (paso 5) y marca `needs-human` con lo
     que faltó para poder evaluar.
5. **Deshacer guardando el intento.**
   ```
   git add -A && git diff --cached > "$NIGHT_OUT/<id>.patch"
   git reset -q && git checkout -- . && git clean -fdq
   ```
   El parche queda junto al informe por si a la mañana sirve de punto de partida.
6. **Confirmar.** Un commit por ítem, con el cambio de código y el cambio de estado del ítem
   en `tools/night/backlog.md`. Mensaje:
   ```
   noche · <id> · <qué cambió, en una línea y en español>

   <por qué, en dos o tres líneas>
   Verificado: <escalón> — <comandos que pasaron>
   No verificado: <etapas SKIP, Intel/AMD, hardware>
   ```
   más las líneas de atribución que indique la sesión.
7. **Anotar** el ítem en el informe (§ 5) en ese momento, no al final: si la sesión se corta,
   el informe tiene que estar al día.

Si dos ítems seguidos del mismo área terminan `blocked` por la misma causa, deja de tomar
ítems que dependan de esa causa y anótala una vez.

## 3 · Campañas

Un ítem de tipo `campaña` no cambia código: corre algo muchas veces y guarda la evidencia
(arranques repetidos, la batería del kernel con KVM, una medición). Se corren al final, con
el tiempo que quede, con un plazo propio menor que lo que falta para `NIGHT_DEADLINE`.

La salida va a `$NIGHT_OUT/<id>/`. El informe dice cuántas corridas, cuántas pasaron, cuántas
fallaron y cuántas no se pudieron evaluar, con la ruta de los registros. Una campaña no se
marca `done`: se anota su resultado y la fecha en el ítem, y queda para la noche siguiente.

## 4 · Si la lista se acaba

Lanza `sotos-auditor` sobre una zona que la lista no haya tocado esta noche, alternando entre
sotOs y sotHyper. Añade sus propuestas al final de `tools/night/backlog.md` con
`estado: proposed` y confírmalas en un commit `noche · propuestas · <zona>`.

**Las propuestas no se ejecutan la misma noche.** Pasan a `todo` cuando una persona las lee.
Es el único punto del sistema donde alguien decide qué trabajo vale la pena, y se conserva.

## 5 · Cierre

1. Corre el escalón T1 completo sobre el estado final de la rama. Si algo que pasaba en la
   línea de base ahora falla, busca el commit culpable (`git bisect` con la comprobación
   rota), reviértelo con `git revert` y márcalo `blocked`. La rama no se entrega peor de lo
   que se recibió.
2. Escribe `NIGHT_REPORT` con esta forma:

```
# Turno nocturno <fecha>

Rama `night/<fecha>` · base <commit corto> · <n> commits · de <hora> a <hora>

## Resultado
<dos o tres frases: qué quedó hecho y qué es lo primero que hay que mirar>

## Línea de base y cierre
| Comprobación | Al empezar | Al terminar |

## Ítems
| Ítem | Área | Resultado | Commit | Verificado con | No verificado |

## Bloqueados y pendientes de una persona
<por ítem: qué pasó, qué faltó, dónde está el parche>

## Campañas
<corridas, resultados, ruta de los registros>

## Propuestas nuevas
<títulos, para promover a todo o descartar>

## Cómo incorporarlo
<los comandos de .claude/skills/night-review/SKILL.md con los nombres de esta noche>
```

3. Tu mensaje final es el apartado «Resultado» y la ruta del informe.

Reglas del informe: cada «hecho» lleva el comando que lo respalda; lo que no se corrió se dice
que no se corrió; un `SKIP` se cuenta como no verificado.
