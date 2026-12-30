# Estado actual

Último corte de ejecución: **2026-09-14** (refactor de orch; resultados
funcionales anteriores conservan su fecha y hash). Base funcional
`3422f6fbdb15f15cb26f55f1c10e341eaee61a4f` con las correcciones locales descritas
en la [nota de mantenimiento](../evidence/maintenance-closure-2026-09-05.md).
Este documento es la entrada de estado; las cifras detalladas viven en sus
reportes y no se convierten en resultados de commits posteriores por copiarse.

## Validado en este corte

- Reclaim: 50 ciclos, entrega única de cada salida y ventana MMAP estable;
  [reporte y hash](../evidence/reap-resource-single-operation.md).
- Canary y pledge: contadores separados por arranque/proceso y observación
  de hijos reiniciada; [alcance de las pruebas](../evidence/maintenance-closure-2026-09-05.md).
- Fixtures: 24 comandos completados en un mismo arranque operador.
- Combo: cliente SSH, sesión, escritura aislada y evento LIVE correlacionados,
  con **PASS en la PC del viaje** y legibilidad confirmada por el usuario.
- Correcciones de finalización virtio, memoria y PID de zombies, con regresiones
  host específicas. El alcance de esos tests no equivale a toda la semántica Linux.

El [paper reconciliado](../papers/overview/sotos-paper.md) distingue resultados
actuales e históricos. El [catálogo](../papers/README.md) conserva los artículos
de componentes y verificación como publicaciones diferentes.

## Pendientes abiertos

| ID | Pendiente | Condición de cierre |
| --- | --- | --- |
| M-BLK | Causa exacta del timeout de escritura histórico | Reproducción que discrimine la causa; los arreglos del contrato de completion no prueban retroactivamente ese incidente  Al 2026-12-19 el diagnóstico distingue dispositivo lento de invitado detenido cuando se provocan (`docs/evidence/blk-wait-2026-12-19.md`); la causa de aquel día sigue sin poder clasificarse y el cierre o la reformulación es decisión del propietario |
| M-FULL | Fallo histórico de arranque de fixtures bajo FULL | Campaña de arranques independientes con configuración, intervalos y resultado de cada intento  Hechas el 2026-12-18 (36 de 36) y el 2026-12-19 (100 de 100) sobre la imagen actual, sin reproducir el fallo (`docs/evidence/full-campaign-2026-12-19.md`); no son la imagen de aquel día. Cerrar o pedir la campaña sobre el commit original es decisión del propietario |
| M-TAGS | Tags que se publicarán en origin | Selección del propietario. En GitHub ya hay 121; esta tarea no publicó ninguno |

**M-SERIAL cerrado el 2026-12-18** para arranques bajo QEMU: el kernel emite
cada escritura de consola como registro estampado (secuencia, hilo escritor,
longitud, checksum) por un canal aparte, con 45 comprobaciones host de
intercalado, pérdida, truncado, corrupción y escritores, y once arranques
reales con el canal íntegro. El crudo se conserva y un canal dañado da
INCONCLUSIVE. Sigue sin canal el hardware real, la salida de orch por COM3 en
modo operador y los logs históricos; ver el
[reporte](../evidence/serial-framing-2026-12-18.md).

**Auditoría del 2026-12-19.** Corregidos: los temporizadores (`alarm`,
`setitimer`) no vencían en las ranuras 8..15 por una copia vieja de
`SOTBOX_MAX_SLOTS`; la recepción de virtio-net pasa a consumir el anillo `used`
(orden, longitud y reciclado, con prueba de host y mutante); `just repo-check`
y `just tidy` vuelven a verde; `just demo-ssh` autónomo esperaba una línea que
orch ya no imprime. Build completo, batería host y un arranque QEMU/KVM con
sesión SSH (PASS) sobre el árbol resultante; no se repitieron oráculos,
campañas ni hardware. M-BLK, M-FULL y M-TAGS siguen abiertos. Detalle en el
apéndice de la [arquitectura](../architecture/sotos-arquitectura.pdf).

Wait por grupos, el límite de la cola de salidas, una medición vfork guest
independiente y los demás límites de compatibilidad conservan su alcance en
la nota de mantenimiento y [known-gaps](../known-gaps.md). Esta tabla identifica
los pendientes inmediatos, no reemplaza el catálogo completo de limitaciones.

## Trabajo de organización

Último tramo C: [eventos de procd y registro de anomalías](../evidence/refactor-orch-events-2026-09-14.md).
El consumidor tiene estado privado y dependencias explícitas; la respuesta IPC
y sotctl comparten el snapshot cronológico. Main queda en 3.461 líneas.
Build completo, 51/51 suites, 171 referencias nuevas, 94 archivos con formato
y cinco intercambios QEMU por imagen aprobados. El serial conserva intercalados;
la comparación guest no acredita equivalencia del flujo completo.
Pausa solicitada tras commit y push. Quedan sesiones SSH, bombas de red,
reserva de staging y rechazo uniforme de argumentos.

El [combo del tramo anterior](../evidence/refactor-orch-demos-2026-09-06.md)
conserva su PASS y verifica la aceptación LEAN del piloto C con sus binarios
registrados. No se repitió el combo en este corte; no cierra M-SERIAL ni M-FULL.

La organización host agrupa 37 pruebas Python bajo `tests/host/`, con nombres
de recetas `just` conservados y un mapa de rutas anteriores. Se archivan los
temporales de refactors cerrados antes de retirarlos. La comparación de las
pruebas trasladadas conserva 35 aprobadas y dos fallos previos fuera de la
batería general: el preflight KVM espera un launcher anterior y el test del
corpus T3 espera un conteo viejo. No son nuevos fallos del guest ni se ocultan
como pruebas pasadas. [Reporte de organización](../evidence/organize-tree-2026-09-06.md).

El tramo vigente separa el núcleo de sotnano en buffer, edición y terminal,
con sesión IPC propia y contratos de límites/undo. Corrige el overflow de
parámetros ANSI largos. Build y **50/50 suites host** pasan, incluidas 17 pruebas
de sotShell y 202 referencias del editor. En QEMU hay 32 intercambios por
binario con observaciones iguales. Los 43 archivos C/headers de sotShell tienen
estilo adoptado. El combo de ese lote fue **INCONCLUSIVE** por cadena cruda y
LIVE incompletos; la aceptación LEAN se verifica en el tramo R7 señalado
arriba. [Reporte del editor](../evidence/refactor-editor-2026-09-06.md).

El tramo de entrada refactoriza parser, glob y readline en C: reconocimiento y
expansión compartidos, matcher sin recursión y edición con estado local. Build
y 50/50 suites host pasan, incluidas 16 pruebas de sotShell; 548 trazas
conservadas y 28 comandos por binario
con observaciones iguales. El combo nuevo queda INCONCLUSIVE por evidencia
serial incompleta; no se extiende el PASS anterior.
[Reporte de entrada](../evidence/refactor-input-2026-09-06.md).

El nuevo tramo unifica 116 nombres y alias en un catálogo usado por despacho,
ayuda y Tab. `main.c` queda en 316 líneas. Compila y pasa 50/50 suites host,
incluidas 15 pruebas de sotShell; los 44 comandos por binario conservan las observaciones y el ensayo
de ayuda/Tab pasa 14 casos. El combo del nuevo ELF da **PASS** con cadena cruda
y LIVE; la atribución del emisor y el framing general siguen abiertos.
[Reporte del catálogo](../evidence/refactor-catalog-2026-09-06.md).

El tramo de comandos separa procesos, fixtures, red, observación y sistema,
con transporte común de spawn y tablas de lanzamientos. `main.c` queda en
416 líneas. El [reporte del lote](../evidence/refactor-shell-2026-09-06.md)
registra 50/50 suites host, 276 casos de referencia y 44 comandos QEMU por
binario. El combo nuevo y su contraste anterior siguen INCONCLUSIVE: cliente
SSH rc=0, pero sin cadena cruda ni LIVE íntegros. No se extiende el PASS histórico.

El tramo previo separó comandos de archivos y la propiedad del directorio
actual en C: `main.c` quedó en 4.304 líneas. Build y **50/50 suites host**
aprobados en la corrida final, con **30/30 comandos nativos** en cada binario
y observaciones iguales antes/después. El reporte conserva el primer fallo
intermitente de un test de campañas y las dos comprobaciones posteriores.
[Reporte de archivos y rutas](../evidence/refactor-files-2026-09-06.md).

El tramo anterior separó ejecución de líneas y comandos de servicios en C:
build y **50/50 suites host** aprobados, más **23/23 comandos de consola nativa**
en dos arranques comparados, con observaciones iguales antes/después.
[Reporte del despacho y servicios](../evidence/refactor-dispatch-2026-09-06.md).

La extracción previa separó el transporte y la sesión del editor en C, y
trasladó 32 archivos de guías, capturas y paper a sus carpetas por función.
Compila y pasa **50/50 suites host**. Las dos corridas del combo con el C nuevo
y el contraste con el binario anterior quedaron INCONCLUSIVE por empalmes
serial; prompt, watch y cliente SSH funcionaron, con scan de faults en cero.
El PASS histórico de la entrega anterior conserva su fecha y alcance.
[Detalle, hashes y evidencia de este tramo](../evidence/refactor-console-tree-2026-09-06.md).

El [plan](../plans/repository-cleanup.md) está aceptado para ejecución. Se
implementaron inventario, recuperación y navegación documental. El piloto de
sotShell separa el catálogo headless y fija estilo/pruebas para catálogo e
historial. Siete gates seleccionan ahora escenarios de build sin editar
fuentes; se comprobó su equivalencia en LEAN/FULL y un arranque real de bbsh
sobre copia privada del disco. El ejecutable quedó restaurado a default LEAN.
Ocho gates comparten ahora supervisor y evidencia por ejecución; el último lote
pasó **50/50 suites host**, incluyendo 28 pruebas del runtime. Endurance
retiene cada arranque; fidelity conserva referencias; bare metal mantiene
afinidad y comparte el bloqueo con su soak interno. El ensayo bbsh anterior
pasó sobre imágenes preparadas en un árbol aislado; el nuevo ensayo corto
comprobó tres arranques/cierres de QEMU y conservó el FAIL esperado de endurance
al truncar el soak. El runtime temporal usa `/tmp` de Linux para que los FIFOs
funcionen cuando la evidencia se guarda en el disco Windows de WSL. Combo se
incorporó sobre el commit `89d950f`: el ensayo real del 2026-09-06 pasó con
prompt, watch, SSH y correlación del evento LIVE, sobre otra copia privada del
disco. Sus logs en vivo siguen disponibles y cada ejecución tiene un bundle
exclusivo. La legibilidad física conserva la confirmación del usuario del día
anterior; esta tanda no repitió esa comprobación visual.
Estos lotes mantienen abiertos los pendientes funcionales bajo el tratamiento
acotado de R0 registrado en el plan; no equivalen a una campaña FULL.
El progreso se registra en [estado de la limpieza](repository-cleanup.md).
