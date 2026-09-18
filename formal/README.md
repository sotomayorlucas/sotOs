# Formal verification

## TLA+

`STO.tla` modela el protocolo STO en abstracción. Verificable con TLC.

```bash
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

Pendiente. Extiende los proofs de seL4. Decisión documentada en ADR-0004 (próxima iteración).
