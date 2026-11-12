---
tipo: referencia
area: validacion
tags: [validacion, gate]
estado: completo
---

# Gates · inventario de validación

Los *gates* son los scripts de prueba que aseguran que sotOs no retrocede. El inventario completo está en `docs/gate-inventory.md`.

## Los gates principales

| Gate | Qué asegura |
|---|---|
| `tools/dave-gate.sh` | el oráculo de Wine sobre daVE (fallos ≤ tope, syscalls ≥ piso, alcance) |
| `scripts/smoke-l1-l8.sh` | smoke de los niveles L1–L8 |
| `scripts/validate.sh` | validación del laberinto |
| `just verify` | TLA+ (`STO.tla`) |
| `just verify-cspace` | TLA+ Teorema 1 (cslots de reply) |
| `just verify-threadfacts` | TLA+ la familia de defectos |

## El principio del gate

> Un tope que **baja** puede ser estado que se filtró; un piso que **no** sube puede ser una mejora que rompió el alcance. Los dos van juntos — *cero fallos es ≤ tope*, pero el piso de syscalls premia que la suite **corrió de verdad** hasta el final.

## El oráculo de daVE

`tools/dave-gate.sh` corre la suite `ntdll` de Wine sobre daVE. Ver [[08 daVE/oracle|oráculo]].

## Las pruebas del kernel

Aparte de los gates de sotOs, `sotkernel/` tiene su propia batería (nivel L0 salvo donde se indica): `sotkernel/tools/qemu_test.sh` (arranca el kernel en QEMU, 60 comprobaciones, con kernels rotos a propósito (mutantes) que deben detectarse —incluidos los que reintroducen un `panic` del kernel—, y arranques UEFI que leen el resultado de la pantalla, también con una CPU sin x2APIC y sin reloj calibrable, ver [[Hardware real]]), `check_core.sh`, `spec/difftest.py`, el modelo TLA+ del protocolo BKL/IPI, y CBMC (L1): el paso inductivo (`check_cbmc.sh`) más el harness dirigido de `k_delete` (`check_cbmc_delete.sh`). Detalle en [[sotKernel y libsot]].

## El inventario

Para la lista completa de gates, fixtures y binarios del oráculo: `docs/gate-inventory.md`.

Ver [[09 Validacion/TLA+ e Isabelle|TLA+]], [[09 Validacion/ADRs|ADRs]], [[09 Validacion/Certificados de validacion|Certificados]].

**El código de las pruebas del kernel:** [[tools-qemu_test.sh]] (la batería y sus mutantes), [[tools-check_cbmc.sh]] y [[tools-check_cbmc_delete.sh]] (L1), [[tools-baremetal_boot_test.sh]] (el arranque UEFI leído de la pantalla), [[spec-difftest.py]] (el fuzz diferencial) · [[Referencia de codigo|referencia de código]].
