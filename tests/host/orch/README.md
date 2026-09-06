# Pruebas del orquestador

`python3 tests/host/orch/run_tests.py` compila `src/orch/operator_fs.c` con C11,
warnings como errores, optimización, AddressSanitizer y UndefinedBehaviorSanitizer.
Se puede invocar por ruta absoluta desde otro directorio. La receta
`just test-orch-unit` forma parte de `just test`.

`operator_fs_test.c` modela únicamente los message registers, la respuesta de
seL4, los accesores de los backends y la emisión de trazas. Las estructuras
de petición y respuesta proceden de los headers de producción. El fixture
verifica una única respuesta por operación reconocida, lectura acotada de
MRs, orden de escrituras, trazas después del reply y ausencia de efectos para
operaciones ajenas.

`legacy-operator-fs.json` conserva 295 resultados del código anterior a la
extracción, agrupados en ocho pruebas. Cada hash cubre todos los bytes del
reply, argumentos y contenido entregados a los backends, trazas y mensajes.
Se capturaron las ramas y helpers sin cambios desde `src/orch/main.c` en
`01402d5bb81770b9581ffb8c1eb69e0bdce4a199`; el manifiesto incluye hashes del
original y de la extracción usada para generar la referencia. Scripts, logs
y binario de referencia quedan en el bundle de evidencia del lote.

Los casos de `WRITE_AT` con `len > 256` observan el valor reenviado, pero el
stub sólo lee el buffer disponible. No prueban que esa entrada sea segura en
el backend real. Las peculiaridades de rutas y errores están documentadas en
[el módulo](../../../src/orch/README.md#frontera-de-archivos-del-operador).

Una corrección funcional futura debe explicar qué referencias cambia y añadir
una comprobación del comportamiento deseado. No regenerar los hashes desde
el código nuevo para hacer pasar una regresión.

## Carga e instalación de programas

`ProgramImagesTest` compila `program_image.c` con los mismos flags y sanitizers.
`program_image_test.c` sustituye los almacenes, la reserva de staging y la
búsqueda CPIO. Registra orden, capacidad, cantidad leída, procedencia del buffer
y digest del contenido. No reemplaza los parsers ni la validación ELF para
atribuirles un resultado; éstos se ejercitan en el build y el ensayo guest.

`legacy-program-image.json` contiene 158 referencias obtenidas del resolver
y el cuerpo de instalación de `main.c` en
`b6ae306261baaae049405e1c81f13b80be4225dc`. Los cinco grupos comprueban rutas,
prioridad, límites, instalación y préstamos. Incluyen 2 MiB, 28 MiB, un byte
a cada lado, fallos de staging, CPIO vacío, outputs intactos al fallar y
lecturas cortas con las dos políticas diferentes de carga e instalación.

Los casos de reutilización conservan un puntero y comprueban que una carga
posterior cambia los bytes del buffer, mientras que el préstamo CPIO permanece
inmutable. Otro caso escribe mediante un usuario externo del staging: hace
visible la propiedad compartida, sin afirmar aislamiento entre consumidores.
