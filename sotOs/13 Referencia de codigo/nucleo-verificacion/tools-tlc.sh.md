---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/tlc.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/tlc.sh

**Propósito del archivo:** lanza TLC (verificador de modelos de TLA+) sobre los modelos de `sotkernel/spec`. Resuelve JRE y jar como el `tools/tlc.sh` del repositorio, pero SIN `-deadlock`: aquí un deadlock es lo que se modela (el protocolo BKL/IPI).

**Argumentos:** `tlc.sh <config.cfg> <spec.tla>` (ambos obligatorios; sin ellos imprime `uso: tlc.sh <config.cfg> <spec.tla>`). Entorno: `TLA2TOOLS` (por defecto `$HOME/.local/share/tla2tools.jar`).
**Qué hace:** busca `java` en el PATH o en `$HOME/.local/opt/jre-*/bin/java`; si falta java o el jar, imprime `sin java o tla2tools.jar` por stderr y sale 1; se mueve a `spec/` y ejecuta (`exec`) `java -XX:+UseParallelGC -Xmx2g -jar <jar> -nowarning -workers 4 -config <cfg> <spec>`.
**Qué comprueba:** lo que diga el modelo; el código de salida es el de TLC. Lo usa [[tools-check_tla.sh]].
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
