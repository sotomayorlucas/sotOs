---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/bench_guest_syscall.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/bench_guest_syscall.sh

**Propósito del archivo:** mide el costo de una syscall de guest con tres respuestas en un mismo arranque (`root/root_bench.c`), repetido varias veces: A original (`REGS_WRITE` + `Reply`), B `SOT_REPLY_SYSRET`, C SYSRET + página de falla compartida.

**Argumentos:** `bench_guest_syscall.sh [corridas] [cpu-host] [args de aceleración de qemu...]`. Por defecto 10 corridas, QEMU/KVM fijado a la CPU 3 con `taskset` (conviene un núcleo P con el hermano SMT libre) y `-enable-kvm -cpu host`.
**Qué hace:** construye el kernel ([[tools-build_kernel.sh]] → `/tmp/sotk-bk.elf`) y el benchmark ([[tools-build_bench.sh]] → `/tmp/sotk-bb.elf`) (sale 2 si falla); por corrida ejecuta `qemu-system-x86_64 -kernel -initrd -smp 1 -display none -serial stdio -device isa-debug-exit ... -m 256` con `timeout 120`, filtra las líneas `^[ABC] ` y les antepone `run<i>`. Imprime una línea con gobernador, `no_turbo`, CPU, corridas y aceleración y un resumen por modo: mínimo de los mínimos, mediana de p50 con su rango y el porcentaje frente a A (TSC ticks).
**Qué comprueba:** nada pass/fail: es una medición. NO cambia gobernador, turbo ni SMT (reportarlos con los números; el protocolo completo de aislamiento está en `tools/eval/t5-syscall/RESULTS.md`).
**Qué defecto detecta:** una regresión de rendimiento de las rutas de respuesta (comparando B y C contra A).
**Notas:** el análisis Python está embebido; las líneas se interpretan con la regex `^run\d+ ([ABC]) .*?min (\d+)\s+p50 (\d+)\s+p90 (\d+)\s+p99 (\d+)`. Una clave sin datos imprime `<modo> no data`.
**Funciones:** ninguna (shell); el bloque Python no define funciones.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
