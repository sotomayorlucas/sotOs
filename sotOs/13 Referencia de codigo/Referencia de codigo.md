---
tipo: indice
area: referencia-codigo
tags: [indice, referencia, codigo]
estado: completo
---

# Referencia de código · sotKernel
**122 notas** en total.

Una nota por archivo fuente de `sotkernel/`, con **una sección por función** (qué hace, parámetros, retorno, estado que toca, precondiciones, quién la usa). Generadas leyendo el código y verificadas con `sotkernel/tools/doc_coverage.py` (cada función definida debe tener su sección); una revisión independiente comparó una muestra de secciones contra el código.

> **Sobre la fiabilidad:** describe lo que el código hace, no lo que debería hacer. Lo que no se pudo confirmar leyendo está marcado «(no verificado)». Las rarezas halladas al documentar están en [[Hallazgos de la documentación]].

Los números de línea (`archivo.c:NN`) los mantiene `sotkernel/tools/doc_lines.py`: en modo informe dice cuántos quedaron
desfasados y con `--fix` los reescribe resolviendo cada nombre contra su archivo. Un test del repo
(`tests/host/repository/test_doc_code_lines.py`) falla si alguno apunta a otra función, que es peor que no llevar número.

Esta sección es el **nivel de detalle** de lo que las secciones 01–12 cuentan en prosa: cada archivo de `sotkernel/`, función por función.
Para el panorama conceptual, entrá por [[sotKernel y libsot]] (el kernel y su biblioteca), [[Hardware real]] (el arranque en una máquina),
[[Modelo de capacidades]] (arenas y capacidades), [[Gates]] (cómo se prueba) y [[11 Formal/Indice|Formal]] (qué está verificado y en qué nivel).
Vuelta al mapa: [[Home]] · [[10 Referencias/Indice de codigo|Índice de código del vault]].

## Núcleo genérico: capacidades, arenas, asignador de arranque, impresión, aritmética con overflow

- [[arena.c]] — `sotkernel/core/arena.c` · 10 secciones
- [[arena.h]] — `sotkernel/core/arena.h` · 2 secciones
- [[arena_proofs.c]] — `sotkernel/core/arena_proofs.c` · 5 secciones
- [[bootalloc.c]] — `sotkernel/core/bootalloc.c` · 5 secciones
- [[bootalloc.h]] — `sotkernel/core/bootalloc.h` · 0 secciones
- [[kassert.h]] — `sotkernel/core/kassert.h` · 2 secciones
- [[kern.c]] — `sotkernel/core/kern.c` · 24 secciones
- [[kern.h]] — `sotkernel/core/kern.h` · 1 secciones
- [[kprintf.c]] — `sotkernel/core/kprintf.c` · 3 secciones
- [[kprintf.h]] — `sotkernel/core/kprintf.h` · 0 secciones
- [[kstring.h]] — `sotkernel/core/kstring.h` · 0 secciones
- [[overflow.h]] — `sotkernel/core/overflow.h` · 3 secciones
- [[string.c]] — `sotkernel/core/string.c` · 3 secciones

## Objetos del kernel y la syscall `SOT_SYS_OBJ` (`objs.c`)

- [[x86_64-objs.c]] — `sotkernel/core/arch/x86_64/objs.c` · 40 secciones
- [[x86_64-objs.h]] — `sotkernel/core/arch/x86_64/objs.h` · 0 secciones

## IPC, notificaciones, faltas como IPC, portales y planificador

- [[x86_64-ipc.c]] — `sotkernel/core/arch/x86_64/ipc.c` · 24 secciones
- [[x86_64-ipc.h]] — `sotkernel/core/arch/x86_64/ipc.h` · 0 secciones
- [[x86_64-portal.c]] — `sotkernel/core/arch/x86_64/portal.c` · 6 secciones
- [[x86_64-portal.h]] — `sotkernel/core/arch/x86_64/portal.h` · 0 secciones
- [[x86_64-sched.c]] — `sotkernel/core/arch/x86_64/sched.c` · 29 secciones
- [[x86_64-sched.h]] — `sotkernel/core/arch/x86_64/sched.h` · 0 secciones
- [[x86_64-test_ipc.c]] — `sotkernel/core/arch/x86_64/test_ipc.c` · 9 secciones
- [[x86_64-test_portal.c]] — `sotkernel/core/arch/x86_64/test_portal.c` · 7 secciones
- [[x86_64-test_sched.c]] — `sotkernel/core/arch/x86_64/test_sched.c` · 3 secciones

## Arranque (PVH y Multiboot2), tablas, paginación, mapa de memoria, consola de framebuffer y serie

- [[x86_64-entry.S]] — `sotkernel/core/arch/x86_64/entry.S` · 17 secciones
- [[x86_64-fbcon.c]] — `sotkernel/core/arch/x86_64/fbcon.c` · 6 secciones
- [[x86_64-fbcon.h]] — `sotkernel/core/arch/x86_64/fbcon.h` · 0 secciones
- [[x86_64-font8x16.h]] — `sotkernel/core/arch/x86_64/font8x16.h` · 0 secciones
- [[x86_64-idt.c]] — `sotkernel/core/arch/x86_64/idt.c` · 6 secciones
- [[x86_64-idt.h]] — `sotkernel/core/arch/x86_64/idt.h` · 0 secciones
- [[x86_64-isr.S]] — `sotkernel/core/arch/x86_64/isr.S` · 10 secciones
- [[x86_64-main.c]] — `sotkernel/core/arch/x86_64/main.c` · 6 secciones
- [[x86_64-mem.h]] — `sotkernel/core/arch/x86_64/mem.h` · 3 secciones
- [[x86_64-memmap.c]] — `sotkernel/core/arch/x86_64/memmap.c` · 5 secciones
- [[x86_64-memmap.h]] — `sotkernel/core/arch/x86_64/memmap.h` · 0 secciones
- [[x86_64-paging.c]] — `sotkernel/core/arch/x86_64/paging.c` · 8 secciones
- [[x86_64-paging.h]] — `sotkernel/core/arch/x86_64/paging.h` · 0 secciones
- [[x86_64-panic.c]] — `sotkernel/core/arch/x86_64/panic.c` · 1 secciones
- [[x86_64-serial.c]] — `sotkernel/core/arch/x86_64/serial.c` · 5 secciones
- [[x86_64-trampoline.S]] — `sotkernel/core/arch/x86_64/trampoline.S` · 8 secciones

## CPU: ACPI, APIC, TSC, SMP, BKL, IRQ, espacios de usuario, syscall de entrada, programas de prueba

- [[x86_64-acpi.c]] — `sotkernel/core/arch/x86_64/acpi.c` · 4 secciones
- [[x86_64-acpi.h]] — `sotkernel/core/arch/x86_64/acpi.h` · 0 secciones
- [[x86_64-apic.c]] — `sotkernel/core/arch/x86_64/apic.c` · 5 secciones
- [[x86_64-apic.h]] — `sotkernel/core/arch/x86_64/apic.h` · 0 secciones
- [[x86_64-bkl.c]] — `sotkernel/core/arch/x86_64/bkl.c` · 5 secciones
- [[x86_64-cpu.c]] — `sotkernel/core/arch/x86_64/cpu.c` · 1 secciones
- [[x86_64-cpu.h]] — `sotkernel/core/arch/x86_64/cpu.h` · 11 secciones
- [[x86_64-cpuid.c]] — `sotkernel/core/arch/x86_64/cpuid.c` · 3 secciones
- [[x86_64-irq.c]] — `sotkernel/core/arch/x86_64/irq.c` · 9 secciones
- [[x86_64-irq.h]] — `sotkernel/core/arch/x86_64/irq.h` · 0 secciones
- [[x86_64-percpu.h]] — `sotkernel/core/arch/x86_64/percpu.h` · 1 secciones
- [[x86_64-root.c]] — `sotkernel/core/arch/x86_64/root.c` · 2 secciones
- [[x86_64-smp.c]] — `sotkernel/core/arch/x86_64/smp.c` · 4 secciones
- [[x86_64-smp.h]] — `sotkernel/core/arch/x86_64/smp.h` · 0 secciones
- [[x86_64-smp_stress.c]] — `sotkernel/core/arch/x86_64/smp_stress.c` · 4 secciones
- [[x86_64-sync.h]] — `sotkernel/core/arch/x86_64/sync.h` · 3 secciones
- [[x86_64-syscall.c]] — `sotkernel/core/arch/x86_64/syscall.c` · 8 secciones
- [[x86_64-syscall.h]] — `sotkernel/core/arch/x86_64/syscall.h` · 1 secciones
- [[x86_64-tsc.c]] — `sotkernel/core/arch/x86_64/tsc.c` · 4 secciones
- [[x86_64-user_prog.S]] — `sotkernel/core/arch/x86_64/user_prog.S` · 76 secciones
- [[x86_64-uspace.c]] — `sotkernel/core/arch/x86_64/uspace.c` · 14 secciones
- [[x86_64-uspace.h]] — `sotkernel/core/arch/x86_64/uspace.h` · 0 secciones
- [[x86_64-vtsc.c]] — `sotkernel/core/arch/x86_64/vtsc.c` · 6 secciones

## Biblioteca de usuario (`libsot`, solo cabeceras) y el ABI (`abi.h`)

- [[include-sot-cpio.h]] — `sotkernel/include/sot/cpio.h` · 1 secciones
- [[include-sot-cspace.h]] — `sotkernel/include/sot/cspace.h` · 3 secciones
- [[include-sot-elf.h]] — `sotkernel/include/sot/elf.h` · 5 secciones
- [[include-sot-guest.h]] — `sotkernel/include/sot/guest.h` · 13 secciones
- [[include-sot-host_ipc.h]] — `sotkernel/include/sot/host_ipc.h` · 2 secciones
- [[include-sot-io.h]] — `sotkernel/include/sot/io.h` · 12 secciones
- [[include-sot-ipc.h]] — `sotkernel/include/sot/ipc.h` · 18 secciones
- [[include-sot-load.h]] — `sotkernel/include/sot/load.h` · 4 secciones
- [[include-sot-mem.h]] — `sotkernel/include/sot/mem.h` · 8 secciones
- [[include-sot-proc.h]] — `sotkernel/include/sot/proc.h` · 10 secciones
- [[include-sot-slots.h]] — `sotkernel/include/sot/slots.h` · 4 secciones
- [[include-sot-space.h]] — `sotkernel/include/sot/space.h` · 9 secciones
- [[include-sot-spawn.h]] — `sotkernel/include/sot/spawn.h` · 2 secciones
- [[include-sot-stack.h]] — `sotkernel/include/sot/stack.h` · 2 secciones
- [[include-sot-types.h]] — `sotkernel/include/sot/types.h` · 3 secciones
- [[include-sot-vareserve.h]] — `sotkernel/include/sot/vareserve.h` · 7 secciones
- [[include-sotk-abi.h]] — `sotkernel/include/sotk/abi.h` · 4 secciones
- [[libsot-sot.h]] — `sotkernel/libsot/sot.h` · 18 secciones

## Runtime `sotrt`, gancho de musl y tarea raíz de pruebas/benchmark

- [[root-root.ld]] — `sotkernel/root/root.ld` · 0 secciones
- [[root-root_bench.c]] — `sotkernel/root/root_bench.c` · 9 secciones
- [[root-root_main.c]] — `sotkernel/root/root_main.c` · 60 secciones
- [[root-start.S]] — `sotkernel/root/start.S` · 1 secciones
- [[rt-include-sot-rt.h]] — `sotkernel/rt/include/sot/rt.h` · 0 secciones
- [[rt-musl-syscall_arch.h]] — `sotkernel/rt/musl/syscall_arch.h` · 10 secciones
- [[rt-src-crt0.S]] — `sotkernel/rt/src/crt0.S` · 1 secciones
- [[rt-src-crti.S]] — `sotkernel/rt/src/crti.S` · 2 secciones
- [[rt-src-crtn.S]] — `sotkernel/rt/src/crtn.S` · 0 secciones
- [[rt-src-rt.h]] — `sotkernel/rt/src/rt.h` · 0 secciones
- [[rt-src-start.c]] — `sotkernel/rt/src/start.c` · 16 secciones
- [[rt-src-sys.c]] — `sotkernel/rt/src/sys.c` · 11 secciones

## Verificación: CBMC, pruebas hosted, especificación ejecutable (spec/) y scripts (tools/)

- [[cbmc_delete.c]] — `sotkernel/core/cbmc_delete.c` · 2 secciones
- [[cbmc_step.c]] — `sotkernel/core/cbmc_step.c` · 6 secciones
- [[spec-arena_spec.py]] — `sotkernel/spec/arena_spec.py` · 29 secciones
- [[spec-difftest.py]] — `sotkernel/spec/difftest.py` · 4 secciones
- [[spec-test_arena_spec.py]] — `sotkernel/spec/test_arena_spec.py` · 10 secciones
- [[test_arena.c]] — `sotkernel/core/test_arena.c` · 8 secciones
- [[test_harness.c]] — `sotkernel/core/test_harness.c` · 11 secciones
- [[tools-baremetal_boot_test.sh]] — `sotkernel/tools/baremetal_boot_test.sh` · 1 secciones
- [[tools-bench_guest_syscall.sh]] — `sotkernel/tools/bench_guest_syscall.sh` · 0 secciones
- [[tools-build_bench.sh]] — `sotkernel/tools/build_bench.sh` · 0 secciones
- [[tools-build_kernel.sh]] — `sotkernel/tools/build_kernel.sh` · 0 secciones
- [[tools-build_root.sh]] — `sotkernel/tools/build_root.sh` · 0 secciones
- [[tools-check_cbmc.sh]] — `sotkernel/tools/check_cbmc.sh` · 0 secciones
- [[tools-check_cbmc_delete.sh]] — `sotkernel/tools/check_cbmc_delete.sh` · 1 secciones
- [[tools-check_core.sh]] — `sotkernel/tools/check_core.sh` · 0 secciones
- [[tools-check_tla.sh]] — `sotkernel/tools/check_tla.sh` · 1 secciones
- [[tools-doc_coverage.py]] — `sotkernel/tools/doc_coverage.py` · 7 secciones
- [[tools-gen_font.py]] — `sotkernel/tools/gen_font.py` · 0 secciones
- [[tools-loc.py]] — `sotkernel/tools/loc.py` · 1 secciones
- [[tools-make_bad_elfs.py]] — `sotkernel/tools/make_bad_elfs.py` · 3 secciones
- [[tools-make_baremetal_iso.sh]] — `sotkernel/tools/make_baremetal_iso.sh` · 0 secciones
- [[tools-prove_l2.sh]] — `sotkernel/tools/prove_l2.sh` · 2 secciones
- [[tools-qemu_test.sh]] — `sotkernel/tools/qemu_test.sh` · 3 secciones
- [[tools-run_cbmc_step.sh]] — `sotkernel/tools/run_cbmc_step.sh` · 4 secciones
- [[tools-run_gate_sotk.sh]] — `sotkernel/tools/run_gate_sotk.sh` · 0 secciones
- [[tools-run_gates_parallel.sh]] — `sotkernel/tools/run_gates_parallel.sh` · 2 secciones
- [[tools-sotk_image.sh]] — `sotkernel/tools/sotk_image.sh` · 0 secciones
- [[tools-syntax_check.py]] — `sotkernel/tools/syntax_check.py` · 0 secciones
- [[tools-tlc.sh]] — `sotkernel/tools/tlc.sh` · 0 secciones

