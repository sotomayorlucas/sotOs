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
