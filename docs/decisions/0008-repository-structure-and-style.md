# 0008 · Estructura del repositorio y estilo del código propio

**Status:** accepted; implementation in progress
**Date:** 2026-09-05
**Deciders:** propietario de sotOs; ejecución autorizada en esta sesión el 2026-09-05.
**Implementation:** [plan de limpieza y refactorización](../plans/repository-cleanup.md).

## Context

El propietario quiere que todo el repositorio, su documentación y sus papers
alcancen la legibilidad y el orden que aprecia en MINIX y NetBSD. El árbol
actual mezcla pruebas guest, ports, binarios de entrada, herramientas y demos;
dos archivos `main.c` superan las 5.000 líneas y la documentación conserva
relatos históricos dentro de las instrucciones vigentes.

La integración seL4 usa un layout materializado por bootstrap. Algunas piezas
con nombre de servicio son bibliotecas enlazadas en el orquestador. Hay código
importado y evidencia que debe conservar identidad aunque cambien las rutas.
El frente de mantenimiento conserva su seguimiento. La continuación solicitada
el 2026-09-05 permite un piloto independiente del catálogo y estilo de sotShell,
con comparación exacta y consumidores adaptados; las fronteras funcionales
afectadas por pendientes esperan su diagnóstico y validación propios.

## Decision

Adoptar una estructura gradual por responsabilidad: arranque, servidores
ejecutables, bibliotecas, comandos, drivers, tests, ports y herramientas.
Documentar por separado ubicación del código y despliegue/autoridad en tiempo
de ejecución. Mantener los contratos externos durante la reorganización.

Definir una variante acotada de estilo C inspirada en la
[guía de NetBSD](https://raw.githubusercontent.com/NetBSD/src/trunk/share/misc/style),
con herramientas fijadas y excepciones para imports y código generado. Separar
movimientos, formato, documentación y cambios internos en entregas revisables.
Establecer un índice documental y una fuente editable por publicación.

## Options considered

| Opción | Ventaja | Coste o límite |
| --- | --- | --- |
| Sólo formatear el árbol existente | Cambio mecánico sencillo de revisar | Mantiene responsabilidades mezcladas y documentos duplicados |
| Reorganizar y reescribir todo en una entrega | El destino visual aparece rápidamente | Mezcla causas de regresión, rompe referencias y dificulta revertir |
| Migración gradual con piloto y contratos estables | Permite revisar comportamiento, aprender un patrón y conservar evidencia | Conviven temporalmente rutas nuevas y wrappers antiguos |

Se adopta la tercera opción. Las convenciones de
[MINIX sobre componentes](https://wiki.minix3.org/doku.php?id=developersguide:overviewofminixarchitecture)
son una referencia para explicar responsabilidades, no una declaración de que
sotOs ya posee sus mismas fronteras de procesos.

## Consequences

Será más fácil encontrar implementación, interfaz, prueba y documento de cada
operación. La limpieza exigirá inventariar referencias y adaptar algunos tests
que hoy dependen del texto literal de una función. El build y el empaquetado
deben desacoplar rutas fuente de nombres visibles al guest antes de las mudanzas.

No se promete reducir la TCB ni ampliar una prueba formal con movimientos de
archivos. Tampoco se cambia una licencia, se reformatea criptografía importada
o se elimina evidencia para lograr un árbol visualmente uniforme.

## Action items

1. Mantener R0 con sus condiciones de cierre y conservar un baseline por lote;
   aplicar el tratamiento acotado descrito en el plan para el piloto independiente.
2. Ejecutar R1–R2: inventario, convenciones y pruebas estables frente a formato.
3. Usar sotShell como piloto completo antes de intervenir orch y LucAs.
4. Ejecutar la secuencia restante y sus gates según el plan enlazado.
5. Adopción registrada. Registrar la implementación completa sólo al cumplir
   los criterios de finalización del plan.
