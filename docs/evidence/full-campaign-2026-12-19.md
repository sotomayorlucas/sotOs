# M-FULL · campañas de arranques independientes bajo FULL · 2026-12-18 y 2026-12-19

Estado de M-FULL después de estas corridas: **abierto, a decisión del propietario**. El fallo
histórico de arranque de fixtures no se reprodujo; eso no es lo mismo que tener su causa.

## Qué se corrió

`python3 tools/full-boot-campaign.py --boots N --out evidence/full-campaign-<fecha>`. Cada
intento es un QEMU propio (`tools/fixture-startup-gate.py --pairs 1`, `-snapshot`, 4096 MiB,
KVM, `-cpu host`), sin reintentos y sin descartar intentos. Un intento pasa si arrancan los dos
fixtures, el canal enmarcado queda íntegro y `tools/serial-absent.py` prueba la ausencia de
`Invocation of invalid cap`, `CapFault`, `VMFault`, `code=139` y `spawn failed`.

| Campaña | Imagen | Intentos | Pasaron | Fixtures (`ransomware-demo`, `udp-send`) | Tramas | Fallos buscados | Duración por intento |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12-18, 12:13–12:30 UTC | perfil FULL, `c76daae1` + árbol sin confirmar (dirty=25), construida 2026-12-18T03:56:20Z | 36 | 36 | 36 y 36 | INTACT en 36 | ABSENT en 36 | 29,8 s |
| 2026-12-19, 13:23–14:13 UTC | perfil FULL, `c76daae1` + árbol sin confirmar (dirty=79), construida 2026-12-19T13:12:48Z | 100 | 100 | 100 y 100 | INTACT en 100 | ABSENT en 100 | 29,5 a 29,8 s |

Anfitrión: Intel, 22 CPU, KVM. Evidencia cruda por intento (serial, tramas, comando, salida del
gate) en `evidence/full-campaign-2026-12-18/` y `evidence/full-campaign-2026-12-19/`, con
`config.json` (hashes de las imágenes) y `attempts.json`. Esa carpeta no está en git.

## Qué se puede decir y qué no

- Con 136 intentos seguidos sin fallo, y sin suponer nada más, una tasa de fallo por arranque
  del 2,2 % o mayor habría dado al menos un fallo con probabilidad del 95 % (regla de tres:
  3/136). Tasas más bajas no quedan descartadas.
- Las dos imágenes **no son la del fallo histórico**: incluyen cambios posteriores, varios en
  el camino de arranque de fixtures. Que hoy no falle no dice cuál de esos cambios lo arregló,
  ni si el fallo dependía de una condición del host que hoy no se da.
- Una sola máquina, en reposo salvo la campaña. No hay intentos con el host cargado, ni con
  menos memoria, ni en AMD, ni en hardware real, ni sin KVM.
- Una primera tanda del 2026-12-19 (100 filas con `gate_rc=1` en 0,1 s) no fue una medición:
  el gate se negó a arrancar porque había otro QEMU vivo (`BLOCKED: another QEMU is running`).
  Se descartó entera y no cuenta en la tabla.

## Qué decide el propietario

La condición de cierre escrita es una «campaña de arranques independientes con configuración,
intervalos y resultado de cada intento». Eso existe. Si además se quiere la causa del fallo
original, hace falta la imagen o el commit de aquel día para correr la misma campaña sobre él.
