# R7: peticiones diferidas del orquestador

Corte: **2026-09-13**. Base `7d6aeaf00ee35484b3dd5a7207dd4da42d448dcb`.
El objetivo es que cada petición tenga dueño, snapshot y punto de consumo,
y que sus llamadores dejen de coordinar flags y metadatos globales.

## Cambio y contratos

`deferred_launch.c/.h` posee las peticiones de Doom, Python, apt, APK y
heavy-exec. `execve.c` entrega los argumentos y metadatos en una llamada;
`orch_launch_image_t` reúne la imagen prestada, argv, envp, sesión y UID.
El fault loop llama a `orch_launch_poll()` en el mismo punto idle y orden
anterior. El estado pendiente y doce helpers pasan a ser privados.
`main.c` baja de 4.129 a 3.745 líneas. El módulo nuevo tiene 505 líneas con
estilo explícito; se prioriza la frontera de responsabilidad sobre reducir
el total de líneas del repositorio.

Se copian los strings, no los bytes de imagen. Los snapshots estáticos no se
mueven porque sus vectores apuntan a sus propios arrays. Se conserva el
consumo previo al spawn y el reencolado específico de APK/heavy. La política
de confianza se entrega al consumir. No se cambia recepción IPC, teardown,
capabilities, registro de procesos ni el tratamiento posterior de exit_group.
Los comentarios describen contratos y límites actuales, sin la afirmación
incorrecta de que nadie puede sobrescribir el staging antes del reintento.

El [mapa del módulo](../../src/orch/README.md#peticiones-diferidas) detalla
capacidades y errores. Continúan pendientes: reserva de staging, rechazo
uniforme de vectores, contador heavy acumulativo y correlación de errores
SSH que todavía usan slot 0. El refactor no presenta esos comportamientos
como arreglados. La separación siguiente corresponde a sesiones y eventos.

## Validación

- Build completo: `ninja -C build sotOs-shell rootserver_image`, aprobado.
- `just test`: **51/51 suites**. Orch suma **996 referencias en 25 grupos**,
  incluidas 150 nuevas bajo ASan/UBSan y warnings tratados como errores.
- Las 150 trazas nuevas proceden de los cuerpos anteriores con adaptadores
  de entrada equivalentes. Se comparan bytes de argumentos/entornos, orden,
  foco, sesión/UID, límites, FIFO, reemplazo, falta de recursos y errores.
  El fixture enlaza el módulo, el pool y los entornos productivos; los
  servicios sustituidos no ejecutan programas huéspedes ni tráfico.
- Auditoría de tokens: los doce cuerpos conservan exactamente su lógica
  tras sustituir nombres de estado, argumentos de política y declaraciones.
  Los call sites se revisan por separado. Cinco archivos dueños de recursos
  permanecen iguales, incluidos spawn, fork y tabla de procesos.
- QEMU/KVM: tres intercambios en cada imagen con disco privado y sotShell
  idéntico. `shell --trusted` y `python3 --version` muestran Tier-0e, spawn
  exitoso y **Python 3.12.13**, sin los faults inesperados buscados. Es un
  ensayo de lanzamiento, no una campaña de reap, APK, heavy-exec o SSH.
- Formato: **89 archivos, cero diferencias**, clang-format 18.1.8.
  `just repo-check` y `git diff --check` aprobados. Un primer intento invocó
  una receta de inventario inexistente; se corrigió a `repo-check`.

Se usó la imagen previa validada, cotejando fuentes y cuatro hashes de
binarios. La nueva imagen se reconstruyó. El disco original de 528 MiB
conserva su hash y no queda QEMU del ensayo. El combo PASS del 6 de septiembre
sigue asociado a su imagen anterior; **no se ejecutó otro combo en este corte**.
M-SERIAL, M-BLK y M-FULL mantienen su estado.

## Evidencia reproducible

Directorio: [refactor-orch-launch-20260913T044100Z](../../evidence/refactor-orch-launch-20260913T044100Z/).
Contiene baseline de fuentes y binarios, extracción anterior, generador del
corpus, logs de ambas versiones, auditoría de cuerpos, build, pruebas host,
runner QEMU y serial crudo. Los tests mantenidos viven en
[tests/host/orch](../../tests/host/orch/README.md#lanzamientos-diferidos).

| Artefacto | SHA-256 |
| --- | --- |
| Fuentes base ZIP | `d057d74e906f1ca0497ebae00a31367a7f000c3b998694f264e6fbac2c2b039c` |
| Delta de código ZIP | `5ea9e206e3298f63d84931f5babf03b1d8224b02d2012f23aa8500e0b3562ad6` |
| Rootserver anterior | `7f470fff7e81842aa6900324b9e9540a0b121f412a0a49fc3b8f66bda9d52d2d` |
| Rootserver nuevo | `ecf98835a571b8458c2a868f75d642afa74d6bfb1b6ffa054f7211f4c1ccf4dd` |
| Orch nuevo | `f74f45aaf3c91ee7fb80805b14d6ef34b20afcb9efc20cf25eb1abe15bafd79d` |
| Serial anterior | `7c8564db3673376888617ed227a232d945d0dab8b15b39c1b55e860a86c1e187` |
| Serial nuevo | `ed0a086da647dfac7f3e1247610ae7533f3f75716f37bfca95cb64e3c82fb89e` |
| Disco original antes/después | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |
