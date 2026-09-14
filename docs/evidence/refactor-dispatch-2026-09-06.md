# Refactor de ejecución de líneas y comandos de servicios

Fecha: 2026-09-06. Continuación de R6 sobre el árbol local de la
[entrega de consola/editor](refactor-console-tree-2026-09-06.md). Se conservaron
los cambios y renombres pendientes de Git de las entregas anteriores.

## Resultado

`main.c` pasa de 5.164 a **4.766 líneas**. `execute.c` (209 líneas) posee la
preparación de líneas, ejecución de las redirecciones soportadas y reentrada
acotada al despacho. Recibe un callback; no necesita exportar todos los handlers.
El almacenamiento del parser vive hasta que retorna ese callback.

`commands_services.c` (177 líneas) reúne el registro de `systemctl`/`cron`,
el parseo de argumentos antes duplicado y los endpoints prestados de los dos
servicios. Distingue reconocimiento del comando y resultado del handler.
El endpoint usado por glob también pasa a ser privado, configurado mediante
`sotshell_parser_init()`, y se elimina su `extern` improvisado.

Los demás dominios siguen despachándose en `main.c`. El siguiente grupo
coherente es filesystem/rutas, incluida la propiedad del directorio actual.

## Contratos preservados

- Nombres de comandos, códigos de retorno y literales de resultados.
- Los diez registros de mensaje del protocolo de servicios, sus endpoints
  y el badge de cron. No se reemplaza el frame por un memcpy de structs C.
- El orden de validación distinto de cada servicio, la truncación existente
  de acción/nombre y el tratamiento de espacios.
- La vida del almacenamiento del parser y los dos guards de reentrada.
- Las limitaciones existentes: primer comando del pipeline, redirección por
  CAT/INSTALL, reemplazo también con `>>`, truncación del payload, pérdida de
  comillas al reconstruir y fallback a la línea original ante error de parseo.

Una comparación de tokens contra el snapshot confirma los cuerpos de ambos
handlers, ejecución de pipeline y reconstrucción de argv: 310, 271, 805 y
158 tokens respectivamente. Sólo se normalizaron los nombres privados y las
llamadas que ahora reciben el callback. Esta comparación complementa las
pruebas de comportamiento; no sustituye la compilación ni un arranque.

## Verificación

- Build seL4 con Ninja aprobado, default LEAN.
- **50/50 suites host**; sotShell tiene ahora ocho pruebas. Las dos nuevas
  compilan servicios y el conjunto executor/parser/glob con ASan/UBSan,
  reemplazando únicamente IPC y el callback final del despacho.
- Formato: 19 archivos, cero diferencias. Inventario: cero problemas.
- Ensayo QEMU/KVM: **23/23 comandos aprobados con cada binario**, con igualdad
  de las 23 observaciones seleccionadas. Incluye start/stop/status/list, cron
  list/now, acciones inválidas, archivos/redirecciones, comillas, glob y errores.
  Cada caso espera un nuevo prompt y comprueba la respuesta dentro de su tramo
  del serial crudo. Las observaciones no incluyen timestamps; los logs completos
  se conservan por separado y sus bytes son distintos.

El primer intento con el binario anterior esperaba que glob encontrara un
archivo nuevo dentro de `/tmp`. El reply LS sólo mostró 16 entradas y dejó
ese archivo fuera; el intento falló y se conserva. El ensayo final usa un
directorio propio pequeño para medir glob con una entrada observable. La
limitación del listado permanece abierta; no se cambió la implementación.

Las dos corridas finales usaron copias privadas del disco y el empaquetador
productivo. El disco original mantuvo el hash
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
El scan no encontró `Invocation of invalid cap`, `CapFault` ni `code=139`.
No quedó QEMU ejecutándose. Este ensayo es de consola nativa: no revalida el
combo SSH/LIVE, framing serial, framebuffer, ni una campaña FULL.

## Evidencia local

Bundle: `evidence/refactor-dispatch-20260906T054927Z/`.
Snapshot `source.zip`: 1.994 archivos; SHA-256
`e57e4d28f8d44d7f3e51d9978e6706e2500df09dcb159f4f5d3299c1bb0de74a`.

| Artefacto | SHA-256 |
| --- | --- |
| Binario anterior | `a4c67446fc00893ce8667ca818fcd5679b9e7b11b675b18ca711287a85220b38` |
| Binario actual | `69a5368b3e25754cb16e5d3d900771a0405ec393b1a0c84ca8eabb36082cb443` |
| Serial anterior, ensayo final | `4605e77add06537378c8501355e147cf621414bd90af9e0fc8a5c4fd10a29076` |
| Serial actual, ensayo final | `2eb145231e43f224b81d230c7aab7bda2e1b54cb5bf7f5f35b3d33db09b3e245` |

`guest-before/` retiene el intento inicial; `guest-before-final/` y
`guest-after-final/` conservan las corridas comparadas. `guest-comparison.json`
registra la igualdad observada; `body-equivalence.json`, la comparación C.
Se retienen logs de build/tests/checks, el driver ejecutado, el estado Git
inicial, fuentes de ejecución y `lot.zip`/`lot-manifest.json` contra el snapshot.
