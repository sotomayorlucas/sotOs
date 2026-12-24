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
| Turno nocturno | `build/night/<fecha>/report.md` y el temporizador de systemd |
| Invitados | `~/.local/share/sotos-guest` (o `MEDIA=`): imágenes, ISO y `results/` |

## Qué lanza

Las recetas que lista `just --summary`, sin argumentos, y las acciones fijas de `ACTIONS` en
`server.py`. Sueltas, o en una **escalera**: varias en orden, y la primera que falla corta. Una
tarea a la vez. Antes de lanzar carga `tools/night/night.env` si existe.

No hace commit ni push. No arranca Windows: arma el comando y lo copia.

## Qué guarda

`build/console/` (fuera de git): `prefs.json` con el tema, la densidad, el acento, las recetas
fijadas, las tarjetas visibles y las escaleras; y `jobs/` con el registro y el resumen de cada tarea.

## Límites

- Escucha solo en 127.0.0.1 y comprueba la cabecera `Host`.
- Cada arranque genera una clave que la página lleva dentro; sin ella no responde ningún `/api/`.
- Quien pueda abrir la página en esta máquina puede lanzar cualquier receta de `just`: es una
  herramienta para una persona en su propio equipo, no un servicio.
