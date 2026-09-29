# Modelos y verificación formal

Este árbol contiene modelos y especificaciones de STO. Su alcance es distinto
de una prueba del sistema sotOs completo o de sus cambios sobre seL4.

## TLA+

[`tla/STO.tla`](tla/STO.tla) modela el protocolo STO. El
[registro TLC](tla/TLC-STATUS.md) distingue la exploración completada de v2 de
la exploración parcial de v3; no se reinterpretan esas corridas como una
validación de modificaciones posteriores.

```sh
just verify
```

`CSpaceLifecycle.tla` modela el ciclo de vida de los cslots de reply dentro de
una sotBox (Teorema 1): quién los pide a `vka`, quién los nombra y quién los
libera. Cada acción transcribe un sitio del C y lo cita con archivo:línea.

```bash
just verify-cspace              # Teorema 1a-1f · exhaustivo
just verify-cspace-regression   # prueba de que los invariantes tienen filo
```

El segundo corre el mismo modelo con `WakeGuardIsPerThread = FALSE`, que
reconstruye el mecanismo anterior, y **exige** que TLC encuentre el
contraejemplo. Un invariante vacío también se verifica; esto es lo que
distingue "verificado" de "no encontró nada".

Tiene espejo ejecutable en `include/orch/cap_invariants.h`: los mismos
invariantes como chequeos en `orch`, pegados al `seL4_Send` que vigilan. Ver
`formal/tla/TLC-STATUS.md` para qué se verifica y qué no.

`ThreadFacts.tla` modela la **familia** de defectos en vez de un subsistema: el
patrón "un hecho de un nivel guardado en un campo de otro", que apareció cinco
veces en un día. Las dos primeras instancias las encontró TLC en segundos; las
tres siguientes costaron corridas de oráculo de ~50 minutos cada una.

```bash
just verify-threadfacts       # 33 estados · y falla en 3 con el campo compartido
```

`tools/tlc.sh` resuelve el JRE sin root (PATH, si no `~/.local/opt/jre-*`).

## Isabelle/HOL

La sesión está declarada en [`isabelle/ROOT`](isabelle/ROOT). Contiene
`STO_Abstract`, `STO_Impl` y `STO_Refinement`; el
[roadmap](isabelle/Roadmap.md) describe los resultados reducidos y las
generalizaciones pendientes. Las especificaciones manuales no constituyen una
traducción automática ni una prueba integral del C.

Las decisiones correspondientes son [ADR-0005](../docs/decisions/0005-isabelle-not-coq.md)
y [ADR-0007](../docs/decisions/0007-isabelle-manual-specs.md). La composición con
las pruebas de seL4 continúa fuera del alcance demostrado aquí. No se ha
recompilado la sesión Isabelle como parte de esta limpieza documental.
