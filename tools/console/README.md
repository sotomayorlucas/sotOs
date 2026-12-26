# Consola web de sotOs

Una página local para ver el estado del repositorio y lanzar las comprobaciones.

```
just console            # http://127.0.0.1:8765/
just console 9000       # otro puerto
just test-console       # la prueba del servidor y sus cuatro mutantes
```

## Qué lee

| Sección | De dónde |
|---|---|
| Repositorio | `git` (rama, commits, sin confirmar, por subir y por traer) |
| Presupuesto | `sotkernel/tools/loc.py` |
| Invariantes y medidas | `tools/console/status.json`, **mantenido a mano** |
| Lista de trabajo | `tools/night/backlog.md` |
| Cambios | `git status` y `git diff HEAD`, solo lectura |
| Cómo fue cada acción | los registros de `build/console/jobs/`, las últimas doce corridas de cada una |
| Comprobaciones de un ítem | las recetas `just …` que nombra su texto en la lista de trabajo, si existen |
| Campaña | una acción de 2 a 20 veces seguidas, sin cortar al primer fallo; una fila por corrida |
| Tablero | cada ejecución guardada como números y gráficos: cuántas, cuántas salieron bien, cuánto duran, las etapas OK/FAIL/SKIP y las medidas que imprime la salida (ticks, pruebas, líneas), por acción y por periodo; las etapas que no dieron siempre lo mismo; y lanzar desde ahí. Lee también los registros de etapas de `build/night/<fecha>/<ítem>/*.log` |
| Turno nocturno | `build/night/<fecha>/report.md` y el temporizador de systemd |
| Invitados | `~/.local/share/sotos-guest` (o `MEDIA=`): imágenes, ISO y `results/` |

## Qué lanza

Las recetas que lista `just --summary`, sin argumentos, y las acciones fijas de `ACTIONS` en
`server.py`. Sueltas, o en una **escalera**: varias en orden, y la primera que falla corta. Una
tarea a la vez. Antes de lanzar carga `tools/night/night.env` si existe.

Si ya hay una tarea en marcha, la siguiente espera en una **cola** (hasta 20) y corre al terminar.
La acción `linux-guest` arranca el invitado Linux de la prueba de arranque sobre el módulo de VM
y muestra su consola; necesita `LINUX_BZIMAGE` en `night.env` y KVM.

El tablero dice **qué kernel invitado** arrancó cada ejecución: lo lee de la línea que la tanda
imprime antes de sus etapas de Linux, con el nombre que ese kernel tiene en
`sotkernel/tools/guest-kernel.lock` y si es el fijado para las etapas, uno de referencia o uno
sin fijar. Si en el periodo hubo más de uno, lo avisa: las medidas de esas ejecuciones no son
del mismo kernel.

## Qué escribe en el árbol

Solo `tools/night/backlog.md`: cambia la línea `estado` de un ítem o añade uno al final de la
sección de su área, con el siguiente número. No confirma nada: el cambio queda en el árbol de
trabajo para revisarlo con `git diff`.

No hace commit ni push. No arranca Windows: arma el comando y lo copia.

## Qué guarda

`build/console/` (fuera de git): `prefs.json` con el tema, la densidad, el acento, las recetas
fijadas, las tarjetas visibles y las escaleras; y `jobs/` con el registro y el resumen de cada tarea.

## Límites

- Escucha solo en 127.0.0.1 y comprueba la cabecera `Host`.
- Cada arranque genera una clave que la página lleva dentro; sin ella no responde ningún `/api/`.
- Quien pueda abrir la página en esta máquina puede lanzar cualquier receta de `just`: es una
  herramienta para una persona en su propio equipo, no un servicio.
