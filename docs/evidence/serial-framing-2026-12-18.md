# M-SERIAL: canal enmarcado de la consola

Corte: **2026-12-18**. Base `c76daae1a76a9e8f3196df9338466277bdf7f0c8` más el
árbol de trabajo de este cambio (sin commit al momento de medir). Host: Intel
Core Ultra 7 155H, Debian nativo, KVM, QEMU con 4096 MiB.

## Qué estaba abierto

COM1 es un flujo de bytes que comparten todos los escritores. Una línea no
dice quién la imprimió, la línea de un escritor puede caer dentro de la de otro,
y una línea que falta no se distingue de una que nunca se imprimió. El pendiente
pedía un canal o registro inequívoco, con pruebas de intercalado, pérdida,
truncado y escritores, conservando el crudo y sin promover reconstrucciones a
PASS.

## Cambio

**Kernel** (`sotkernel/core/arch/x86_64/serial.c`, +78 líneas de TCB; total
7.194 de 10.000, módulo «Arranque, CPU, memoria, E/S» 1.615 de 1.700). Cada
escritura a consola sale además como un registro por el debugcon de QEMU
(puerto 0xE9), que el kernel estampa:

    SOH seq:8hex SP slot:4hex '.' gen:4hex SP len:2hex STX payload ETX sum:2hex LF

`seq` es un contador único del arranque; un registro que no se pudo emitir
consume igual su número, así que la pérdida es un hueco. El escritor es el hilo
(ranura y generación); `ffff.0000` es el propio kernel y `fffe.0000` un programa
de arranque sin hilo. El canal se activa sólo si el puerto responde 0xE9.

**Escritores.** `printf`/`puts` de sotcrt, `sot_printf` de sotlibc y el volcado
de líneas de guests de LucAs juntan la línea y la escriben en una llamada
(`sot_linebuf`, `sot/io.h`); el `writev` del runtime junta sus vectores (stdio
entregaba el texto y el salto de línea como dos escrituras). Antes cada carácter
era un punto donde podía entrar otro escritor.

**Herramientas.** `tools/serial-frames.py` lee el canal: pérdida (huecos de
secuencia), truncado y corrupción (longitud, checksum, delimitadores),
escritores, y las líneas de cada escritor rearmadas desde sus propios registros.
`--raw` comprueba que el log de COM1 es esos mismos registros byte a byte.
`tools/serial-absent.py` usa el canal sólo cuando está íntegro y reproduce el
log que le pasaron; si no, su veredicto queda como estaba. El lanzador común
graba `frames.log` en cada arranque, y `tools/run/with-frames.sh <gate>` lo
graba para los gates que arrancan QEMU por su cuenta (99 de 103).

## Pruebas host

`just test-serial-frames`: **45 comprobaciones**. El flujo lo produce el emisor
real del kernel, compilado para el host con el puerto reemplazado por un
archivo; el formato no se reimplementa en la prueba.

- Escritores: identidad por ranura y generación; una ranura reutilizada es otro
  escritor; el kernel es su propio escritor.
- Intercalado: dos escritores que alternan dentro de sus líneas vuelven enteros;
  las líneas desgarradas en el crudo se cuentan de forma exacta.
- Pérdida: registro quitado del medio y del principio; registros fuera de orden.
- Truncado: corte dentro del encabezado y dentro del payload.
- Corrupción: byte cambiado, bytes sueltos entre registros, cola mal formada.
- Registro que el kernel no pudo emitir: gasta su número. El mutante
  `MUT_FRAME_SILENT_LOSS` lo pierde en silencio y la prueba lo detecta.
- Veredictos: `--absent` sólo da PASS con el canal íntegro; con daño da
  INCONCLUSIVE, y FAIL si el daño igual lo muestra.
- Herramienta de ausencia: una cadena partida por otro escritor dentro de la
  misma línea, que el crudo solo da por ausente, sale PRESENT con el canal;
  canal dañado, de otro arranque o `SOTOS_FRAMES=none` no cambian nada.

Self-tests del kernel en QEMU (`just test-sotkernel-boot`, TCG y KVM): 72 OK,
0 FAIL, 4 SKIP (uno pide un bzImage, tres el módulo Python PIL), igual que
antes del cambio.

## Arranques reales

Once arranques de gates con el canal grabado. En todos el canal quedó
**INTACT**: secuencia densa desde 0, sin registros dañados.

| Gate | Resultado del gate | Registros | Líneas | Desgarradas en el crudo |
| --- | --- | ---: | ---: | ---: |
| ls-churn-oom | PASS | 9.480 | 9.177 | 1 |
| orch-vspace-leak | PASS | 18.120 | 18.076 | 1 |
| io-authority | PASS | 2.886 | 2.841 | 1 |
| procfs-live | FAIL (previo) | 10.422 | 8.366 | 4 |
| ssh-input-routing | PASS | 7.639 | 5.497 | 3 |
| dave | PASS | 6.960 | 4.925 | 3 |
| apk-install | PASS | 10.505 | 8.370 | 2 |
| agent-cadence | FAIL (previo) | 3.360 | 2.203 | 2 |
| ssh-disconnect | PASS | 5.938 | 3.934 | 4 |
| tls13 | PASS | 7.427 | 5.392 | 3 |
| lateral-pivot | PASS | 3.704 | 3.676 | 1 |

Total: **72.457 líneas, 25 desgarradas en el crudo (0,03 %)**, todas rearmadas
por escritor en el canal. Con los escritores carácter a carácter, el mismo árbol
medía 43 líneas dañadas de 6.407 (0,67 %) en un arranque de `bbsh`, según la
estimación de `serial-log-integrity.sh`; el 4,5 % histórico es de otra base y
otra máquina y no se vuelve a medir aquí.

Concordancia con el crudo, comprobada en seis de los once: `ls-churn-oom`
(625.311 bytes), `orch-vspace-leak` (1.356.167), `procfs-live` (559.367),
`agent-cadence` (136.187) y `apk-install` (596.401) son idénticos byte a byte.
`tls13` es idéntico en 354.820 bytes y el crudo tiene 18 más: QEMU fue detenido
después de que una escritura llegara a COM1 y antes de su registro. Ese caso
queda modelado (el crudo puede adelantarse a lo sumo una escritura; la cola se
devuelve aparte y la prueba de ausencia también la revisa). En los otros cinco
no se comparó el crudo.

`procfs-live` y `agent-cadence` fallan con las mismas aserciones sobre el árbol
sin este cambio (`evidence/serial-framing-2026-12-18/baseline/`); `bbsh`
también. No son regresiones de este trabajo y quedan sin diagnosticar.

- Crudos locales (ignorados por Git): `evidence/serial-framing-2026-12-18/`,
  y `evidence/gates/ls-churn-20261218T021408Z-ik0rqn74/`.
- SHA-256 de `tls13/frames-1.log`:
  `4385892bd9ea7a028acaa8f0290c07bae020a0f574fbe4bcf56b2659b1dca8d7`.
- SHA-256 de `apk-install/frames-1.log`:
  `baeda0876b5439d3b1ee40ab8195c9f7d868490a63ce8d6dc21da16a8bde5411`.

## Límites

- **Sólo bajo QEMU con debugcon.** En hardware real el puerto no responde y el
  canal no existe; COM1 queda como antes.
- **El escritor es un hilo del kernel, no un nombre.** Qué programa es cada
  hilo lo dicen root y orch en líneas ordinarias. La salida de un guest la
  escribe el hilo de orch que lo atiende: el canal no separa guests entre sí.
- **Lo que no pasa por el kernel no está.** En modo operador con UART
  auxiliares, orch redirige su stdout a COM3 por puertos de E/S; eso no queda
  en el canal. COM2 (sottrace LIVE) tampoco.
- **Un registro entero ausente al final no se ve en la secuencia.** Lo detecta
  la comparación con el crudo, no el canal solo.
- **Las líneas del kernel impresas a la vez desde dos CPU** pueden mezclarse
  dentro del escritor `ffff.0000`.
- **Los logs históricos no se recuperan**: no tienen canal. El corpus anterior
  conserva sus veredictos.
- Los 99 gates que arrancan QEMU directamente sólo graban el canal si se
  corren con `tools/run/with-frames.sh`; sus aserciones siguen leyendo el crudo.
