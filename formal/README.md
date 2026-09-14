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

Consultar la configuración y alcance que usa esa receta antes de citar su
resultado. La organización documental de esta fecha no volvió a ejecutar TLC.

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
