# Turno nocturno

Una sesión desatendida de Claude Code que trabaja una lista de ítems de sotOs y de sotHyper
(el hipervisor) mientras nadie mira, y deja a la mañana una rama con commits verificados y un
informe.

```
just night-dry       # prepara la rama y el árbol, muestra la orden, no lanza nada
just night           # lanza el turno ahora (bloquea hasta que termina)
just night-status    # el último turno: rama, commits, informe
just night-install   # instala, sin activar, el temporizador de las 23:30
```

## Qué hace

1. Crea la rama `night/<fecha>` y un árbol de trabajo en `../sotOs-ramas/night/<fecha>`.
   Si `main` tiene cambios sin confirmar, la rama parte de una **instantánea** de ese árbol
   (un objeto commit hecho con un índice temporal: no toca el índice, el árbol ni ninguna
   rama). Así el turno trabaja sobre lo que hay de verdad, no sobre un `HEAD` atrasado.
2. Lanza `claude -p` en ese árbol con la skill `night-shift`.
3. La sesión corre la línea de base, toma los ítems `todo` de `backlog.md` y, para cada uno:
   un agente lo implementa, otro lo verifica sin fiarse del primero, y solo un `PASS` se
   confirma. Lo que no pasa se deshace y queda como parche en `build/night/<fecha>/`.
4. Al final corre la batería completa sobre la rama y escribe `build/night/<fecha>/report.md`.

A la mañana: «revisa el turno de anoche» en Claude Code (skill `night-review`).

## Piezas

| Pieza | Dónde | Papel |
| --- | --- | --- |
| `night-shift` | `.claude/skills/` | el protocolo del turno |
| `sotos-verify` | `.claude/skills/` | qué comprobar según lo que se tocó y cómo leer el resultado |
| `sothyper` | `.claude/skills/` | mapa, compilación, pruebas e invariantes del hipervisor |
| `night-review` | `.claude/skills/` | revisión matutina e incorporación a `main` |
| `sotos-dev` | `.claude/agents/` | implementa un ítem fuera del anillo 0 |
| `sothyper-dev` | `.claude/agents/` | implementa un ítem del hipervisor o del kernel |
| `sotos-verifier` | `.claude/agents/` | verificación independiente; no puede editar |
| `sotos-auditor` | `.claude/agents/` | propone ítems nuevos; no puede editar |
| `backlog.md` | aquí | la lista de trabajo |
| `settings.json` | aquí | permisos de la sesión nocturna |
| `night-shift.sh` | aquí | el lanzador |

Las skills `sotos-verify` y `sothyper` y los cuatro agentes sirven también de día, en una
sesión normal.

## Límites, y qué los hace cumplir

| Límite | Lo hace cumplir |
| --- | --- |
| No toca `main` ni el árbol principal | la sesión corre en otro árbol y en otra rama; `git switch`, `git checkout main` y `git worktree` están denegados |
| No publica nada | `git push`, `git remote`, `gh` denegados |
| No usa la red ni conectores | `curl`, `wget`, `ssh`, `WebFetch`, `WebSearch` denegados; `--strict-mcp-config` y `--no-chrome` |
| No instala nada, no usa `sudo` | denegados |
| No arranca Windows ni sesiones a mano | `run_windows.sh` y `run_linux.sh` denegados |
| Solo se confirma lo verificado | el protocolo de la skill y el agente verificador |
| Las propuestas del auditor no se ejecutan | el protocolo: entran como `proposed` y las promueve una persona |
| Termina | `NIGHT_HOURS` (por defecto 7) más 20 minutos de cierre; después `timeout` corta la sesión |

**Lo que esto no es:** un aislamiento. Las reglas de `settings.json` filtran las órdenes que
la sesión escribe; no encierran lo que un script del repositorio haga por dentro, y la sesión
puede correr `python3` y `bash`. La protección real es que trabaja en una rama desechable de
un árbol aparte y que nada sale de la máquina sin que alguien lo incorpore. Los dos últimos
límites de la tabla anterior son instrucciones, no mecanismos.

Los gates de arranque y las herramientas del kernel escriben en `/tmp/sotk-*` y usan QEMU con
KVM. Mientras corre el turno conviene no correr esas mismas pruebas a mano.

## Ajustes

Variables de entorno, o `tools/night/night.env` (no se versiona):

| Variable | Por defecto | |
| --- | --- | --- |
| `NIGHT_HOURS` | `7` | horas de trabajo |
| `NIGHT_MODE` | `auto` | modo de permisos de la sesión; `dontAsk` deniega todo lo que `settings.json` no permite expresamente |
| `NIGHT_MODEL` | el del usuario | modelo de la sesión |
| `NIGHT_BUDGET_USD` | sin tope | tope de gasto de la sesión |
| `NIGHT_WORKTREES` | `../sotOs-ramas/night` | dónde van los árboles |
| `LINUX_BZIMAGE` | sin definir | núcleo invitado para la etapa «Linux sobre el hipervisor» |

## Programarlo

`just night-install` copia las dos unidades a `~/.config/systemd/user/` y no activa nada.

```
systemctl --user enable --now sotos-night.timer     # activar
systemctl --user list-timers sotos-night.timer      # cuándo corre
systemctl --user disable --now sotos-night.timer    # desactivar
loginctl enable-linger "$USER"                      # que corra sin sesión abierta
```

La sesión usa la cuenta con la que `claude` está autenticado en esta máquina.

El lanzador toma un inhibidor de `systemd` para que la máquina no se suspenda por inactividad
mientras dura el turno. Cerrar la tapa de un portátil la suspende igual, y el turno queda
congelado hasta que se abra: el plazo (`NIGHT_HOURS`) es de reloj, no de trabajo.

## Qué le falta a esta máquina

Medido el 2026-12-19 (ítems `E-…` y `H-006`, `H-007` de `backlog.md`):

- **TLA+**: instalado en `/usr/local/share/tla/tla2tools.jar`, fuera de la ruta que buscan los
  `tlc.sh`. `tools/night/night.env` exporta `TLA2TOOLS`; sin esa variable las recetas siguen
  diciendo que falta.
- **Linux invitado**: `LINUX_BZIMAGE` en `tools/night/night.env` apunta al kernel que arrancan
  las etapas. Desde el 2026-12-25 es el del perfil `guest-test` de sotLinux (ADR 0012); el
  `vmlinuz-virt` de Alpine queda como referencia, en `LINUX_BZIMAGE_REF`. La suma del kernel
  tiene que estar en `sotkernel/tools/guest-kernel.lock`: la tanda dice cuál arrancó en su
  primera línea de Linux, y con uno que no está ahí falla. La etapa exige además
  `Linux version 6\.`: un kernel 7.x la hace fallar.
- **PIL**: falta el módulo de Python; tres etapas de arranque UEFI dicen
  `SKIP · OVMF or python PIL missing`.
- **AMD**: la máquina es Intel; las etapas SVM dicen `SKIP`. Lo que el turno cambie en
  `svm*.c` queda compilado y sin ejecutar.
- **clang-format 18.1.8**: `just format-check` no evalúa con la 21.

## Mantener la lista

El turno rinde lo que rinda `backlog.md`. Un ítem bueno nombra el archivo, da la evidencia y
tiene un «hecho cuando» que es un comando con su mutante. Los ítems vagos terminan en
`blocked`. Las propuestas del auditor llegan como `proposed`: leerlas y pasarlas a `todo` (o
borrarlas) es el trabajo humano que alimenta la noche siguiente.
