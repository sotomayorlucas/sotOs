---
tipo: componente
area: consola
tags: [componente, consola]
estado: completo
---

# sotshell · consola del operador

**sotshell** (`src/sotshell/`) es la UI del operador: el `sotos> ` prompt que ve la **verdad** (todos los sotBox, sus tiers, exit state) — a diferencia de un sotBox Linux que ve `/proc` sintético.

## Archivos

| Archivo | Qué hace | Funciones |
|---|---|---|
| `main.c` | bucle de comandos interactivo/autónomo, `sotinfo`, consola por UART/teclado, sesión de personas, TUI de engaño | |
| `parser.c` | tokenizer con comillas, pipes/redirecciones, expansión glob | `tokenize`, `classify_token`, `assemble_cmds` |
| `readline.c` | edición estilo readline (ANSI, flechas, Home/End, backspace, Tab, redibujado) | `sotshell_readline_init`, `read_line` |
| `history.c` | historial en RAM (ring de 32) | `history_add`, `history_prev`, `history_next` |
| `completion.c` | Tab-completado (builtins + rutas VFS vía `ORCH_OP_SOTFS_LS`) | |
| `glob.c` | matcher de wildcards + listado sotFS | `glob_match`, `glob_expand` |
| `sotnano.c` | editor gap-buffer (sotnano) | `sotnano_gap_init/move_to/insert/delete/serialize` |

## Comandos clave

`persona <nombre>`, `sotinfo`, `sottrace on/off`, `dave [<nombre.exe>|list]`, `linux-bins`, `spawn`, `policy`, `systemctl`, `cron`, `dpkg-install`, `doomwl`…

## La consola como sink del framebuffer

El stdout de sotshell se teea al framebuffer de orch (`ORCH_OP_FB_PUTS`) cuando la consola del operador está activa (`orch_fb_puts`). `dave list`/`linux-bins` pintan el inventario del binstore en la consola, no solo el firehose.

## El porqué

> El operador ve la *verdad* (todas las sesiones del atacante, los tiers, los eventos) — la asimetría con la vista falsificada del atacante es el punto entero del sistema. El `sotinfo` resume los sotBoxes vivos agrupados por `cow_session`.

Ver [[sotctl]], [[console_fb]], [[03 Nucleo/orch|orch]].
