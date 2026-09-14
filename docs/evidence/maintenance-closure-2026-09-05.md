# Mantenimiento de sotOs — 2026-09-05

Esta nota distingue correcciones de código, regresiones host y ejecución real.
La base es `3422f6fbdb15f15cb26f55f1c10e341eaee61a4f` más cambios del árbol
de trabajo; no es una atestación de un commit limpio. El usuario confirmó que
esta PC es la que viajará.

## Entorno

Samsung 960QGK, Intel Core Ultra 7 155H, 16 cores/22 procesadores lógicos,
15,6 GiB de RAM; Windows 11 Pro. Invitado de desarrollo Fedora Linux 44 en
WSL2, KVM anidado, QEMU con 4096 MiB. `KernelSupportPCID=OFF` y
`SOTOS_DEMO_FULL=OFF`. Inventario local: `evidence/report-host-2026-09-05.json`.
La imagen actual no incluye el subset Wine: los hitos Wine del informe son
evidencia histórica, no resultados revalidados en esta tanda.

## Qué cambió

| Punto | Cambio y límite |
| --- | --- |
| 1. Evidencia reclaim | El gate comprueba finalización de las 50 vueltas, identidad de cada entrega y ventana virtual además de frames. Restaura exactamente el archivo de shell previo, incluyendo cambios locales. El reporte detallado está en [reap-resource-single-operation.md](reap-resource-single-operation.md). |
| 2. `wait4` | Registrar antes de despertar; el despertar consume la salida. Ownership exige la identidad estable del padre; un zombie de bootstrap no es hijo de cualquier shell. La comprobación de hijos respeta el PID solicitado. El anuncio a procd usa el PID de procd guardado al morir. |
| 3. Canary | `count` es secuencia del arranque del operador; `process_count` cuenta lecturas del proceso y `proc_id` distingue reutilización de ranuras. |
| 4. Pledge census | Fork/vfork heredan política, pero comienzan su observación en cero. Exec conserva el censo de la misma identidad. La medición guest retenida ejercita fork, no un ensayo independiente de vfork. |
| 5. Serial | Un resultado que aparece sólo tras reconstrucción y una precondición ausente producen INCONCLUSIVE. No se recuperó de forma general el 4,5% histórico; framing y atribución autenticada siguen abiertos. |
| 6. `mmap_high_water` | Recorte conservador de cola, preservando reservas, regiones lazy, guardas y frames copiados sin reserva. Trabajo acotado a 4096 páginas por munmap. |
| 7. Virtio-blk | Completar por used ring, validar descriptor/estado y wrap. Un timeout deshabilita la cola y `ready`, evitando reutilizar DMA que puede seguir en vuelo. La causa puntual del timeout histórico no está demostrada. |
| 8. PID de zombie | La identidad publicada se conserva por ranura de procd y encarnación, separada de la cola limitada de wait. La reutilización de procd no hereda el PID anterior. |
| 9. Fixtures | Spawn fallido devuelve error; UDP informa dos envíos completados o sale con error. Las pruebas repetidas se describen abajo; no equivalen a doce arranques FULL. |
| 10. Combo | La presencia del UART auxiliar selecciona el arranque operador; consola y `watch` quedan en COM1 y el prompt se vacía explícitamente. Ensayo final **PASS en la PC del viaje**, con sesión, ruta y LIVE correlacionados. El usuario confirmó ambas vistas legibles. El resultado del cliente por sí solo no prueba contención. |
| 11. Paper | [Fuente canónica reconciliada](../papers/overview/sotos-paper.md) y [registro de reconciliación](../papers/overview/RECONCILIATION.md); cuerpos anteriores preservados con aviso de archivo. |
| 12. Tags | Consulta real a origin: 118 tags locales, un tag remoto (`v1.5.0-24h-real-KVM`). No se publicó ninguno durante esta tarea. Los tags a publicar requieren selección del propietario. |

La semántica de wait por grupos (`pid=0`/`pid<-1`) no queda implementada por
esta corrección. La cola de salidas conserva su límite de 32; la caché de PID
visible sí es independiente de esa cola. No se afirma semántica Linux completa.

## Regresiones host

```sh
just test-wait4-reap test-ls-churn-workload test-mmap-watermark
just test-virtio-blk-completion test-udp-fixture
just test-serial-normalize test-serial-positive test-demo-ssh-evidence
just test-serial-absent test-pledge-unit test-canary-shadow-classification
just test-gate-markers test-doc-gate-refs
```

Los tests de wait4, watermark y finalización virtio ejecutan funciones C de
producción con transporte/VM/DMA simulados. Las pruebas UDP inyectan syscalls
en el ELF real: no enviaron datagramas host. El test del demo exige que no se
envíe stdin antes del prompt, distingue los espacios de PID y rechaza ecos
sin ejecución. Los tests de serial incluyen una unión que fabrica `ALL PASS`
y comprueban que no consigue un PASS del gate.

Los 11 tests del demo también comprueban registros crudos contiguos precedidos
por un encabezado de red sin cuerpo (`route`, `tcp-data`, `virtio-net`). Se
rechazan ecos, prefijos guest, cuerpos adicionales, CR interiores y registros
sin LF final. Esta excepción acotada no reconstruye bytes ni autentica emisores.

## SSH real

Comando de instrumentación local: `bash evidence/closure-ssh.sh`.
Cliente rc=0; shell `17528`, hijos `17530`/`17531`, códigos `7`/`9` y
`WAIT_PROBE_DONE`. Cuatro WAKEUP completos, sin reap inmediato contiguo del
zombie de bootstrap. Las cuatro muestras MMAP muestran ventana de 14 páginas
y 4 páginas copiadas.

El arranque intercaló emisores: una de las cuatro cabeceras fork y parte de
los eventos canary no quedaron intactos. Esta captura **no certifica** por sí
sola cardinalidad completa ni monotonía global del canary. Esas propiedades
requieren el gate de churn con serial completo.

- Crudo: `evidence/closure-ssh/serial.log`, 107851 bytes, 1718 LF.
- SHA-256: `c5cff7edf6d1274084e3111d0cb00c1cc2fbc7e87785b110a0145c1302b2bd63`.
- Cliente: `evidence/closure-ssh/client.log`.

## Reclaim y contadores: 50 ciclos reales

`bash tools/ls-churn-oom-gate.sh` terminó `LS-CHURN OOM: PASS` con la imagen
reconstruida para esta prueba. 50 identidades creadas, 50 WAKEUP, cero reaps
inmediatos; 50 destroy/revoke, 711 munmaps, max reused=13 y residual-critical=0.
Las páginas copiadas fueron 4 en cada fork y la ventana virtual se mantuvo en
32 páginas (primera=última=máxima). Las 103 lecturas canary conservan secuencia
1..103; 51 procesos comienzan su `process_count` en 1. Los 50 hijos `ls`
publican censo `0x1363`.

- Crudo: `evidence/closure-reclaim-serial.log`, 496291 bytes, 7430 LF.
- SHA-256: `999c41216df7f7167e47edbc1207380e942fa9c9d8a5fc8d63fc9b7366eefba4`.
- Resultado: `evidence/closure-reclaim-report.log`.
- Cadena y reproducción: [reap-resource-single-operation.md](reap-resource-single-operation.md).

## Fixtures reales

```sh
python3 tools/fixture-startup-gate.py --pairs 12
```

24/24 comandos en **un arranque operador** con snapshot descartable de QEMU:
doce ransomware-demo con ocho documentos, candidato de ransomware y
`ok=3 contained=5`; doce UDP con `sent=2`. Los intervalos de cada comando
están registrados por offsets; salidas posteriores a esos intervalos no se
cuentan como repeticiones adicionales.

- Reporte: `evidence/maintenance-fixtures-run3/report.json`.
- Crudo: `evidence/maintenance-fixtures-run3/serial.log`.
- SHA-256: `7b872a0e4d6d823ad51eb7559d773c7ec293036af5e56eab5200361eb34f9cdf`.

Los primeros intentos corrigieron el instrumento: lectura activa ENODATA en
DrvFS y espera de un prompt aún bufferizado. La captura final activa se hizo
en el filesystem Linux y se copió al terminar. No se atribuyen esos errores
del instrumento al invitado. El flush del prompt se añadió al código para
el build siguiente.

## Corpus serial histórico

Ocho logs, 121846 líneas físicas, hashes conservados. Resumen local:
`evidence/serial-replay-summary.json`. Entre 6 y 16 precondiciones por replay
que antes podían convertirse en skips benignos ahora impiden PASS global.
El corpus no mide recuperación del porcentaje histórico ni reemplaza una
ejecución actual. Un marcador crudo tampoco autentica quién lo imprimió.

## Combo en la máquina del viaje

```sh
python3 tools/demo-combo-gate.py --out evidence/closure-combo-run5 \
  --live-dir /tmp/sotos-closure-combo-run5 --hold-seconds 0
```

**DEMO COMBO: PASS**, del 2026-09-05 05:15:51 al 05:16:16 UTC. La imagen
actual ejecutó `just run-demo`, mostró el prompt operador, activó `watch` y
atendió SSH real en `127.0.0.1:18022`. Cliente, operador y escáner de faults
terminaron con rc=0. La sesión `conn=1` se vincula con `procd_slot=5`, la
creación aislada de `/etc/cron.d/persist` en `sess=1`, y un evento ACCEPT
íntegro del mismo conn en COM1 después de activar watch. El cliente imprimió
los tokens exactos WRITE y DONE del nonce `4130d7a67e6d19cb` tras escritura y
lectura posterior; los tokens completos no aparecen en el comando enviado.

La credencial de este ensayo quedó en una línea íntegra, sin prefijo de otro
emisor: su PASS tampoco depende de la excepción de encabezados del parser.
La ausencia de `Invocation of invalid cap`, `CapFault` y `code=139` está
limitada al modelo de `serial-absent`; la cadena serial no autentica al emisor.

El usuario identificó esta PC como la que viajará y confirmó que las vistas
Windows Terminal «sotOs-Operador» y «sotOs-Atacante» se ven y son legibles.
Esta confirmación humana completa la comprobación visual; no se infiere de
un log. Se ejercitaron KVM anidado y 4096 MiB en este equipo.

- Resultado: `evidence/closure-combo-run5/report.json`.
- Snapshot verificado: `evidence/closure-combo-run5/operator-at-check.log`.
- SHA-256 del snapshot: `c64994d3eb4378f9fb753a8e7e06f0b2dee9b08dd67451f39d6cb34495f6bda0`.
- Serial final: `evidence/closure-combo-run5/operator.log`.
- SHA-256 serial: `d1832c9e079c3540e3b9e676ec19403e6873080a8ed11d5b9ca0143a84b6bd3a`.
- Cliente: `evidence/closure-combo-run5/client.log`.
- SHA-256 cliente: `ae605e2d3c02d969f8c98b11d39bb4daeabfc760e518c6763530f4c35b169bc9`.

Los intentos anteriores se conservan con sus veredictos originales:
`closure-combo` detectó la espera de prompt incompatible con CSI; `run2`
expuso la ruta relativa en el log de creación, corregida con `wal_qualify`;
`run3` y `run4` completaron cliente pero quedaron INCONCLUSIVE porque la
credencial estaba precedida por un encabezado de red interrumpido. No se
reetiquetan como PASS. Estos ensayos mezclan cambios de instrumentación e
imagen, por lo que no constituyen una tasa estadística de fallos. El PASS
final verifica este escenario y equipo; **no cierra el framing serial**.

## Conservación

Los crudos y archivos de instrumentación en `evidence/` son locales e ignorados
por Git. Los hashes permiten identificar las capturas conservadas; esta nota
y los lints documentales no reemplazan los logs ni prueban una nueva ejecución.
El informe LaTeX/PDF se entrega en `output/pdf/estado-sotos-2026-09-05.{tex,pdf}`.
