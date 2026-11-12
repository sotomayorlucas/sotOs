---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/qemu_test.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/qemu_test.sh

**Propósito del archivo:** arranca el kernel bajo QEMU y comprueba lo que imprimió Y cómo salió. Es la batería de arranque de sotKernel (F1 en adelante): kernel correcto, kernels deliberadamente rotos, estrés SMP, root task y módulos ELF hostiles, mutantes de objetos y el ensayo UEFI. Corre bajo TCG por defecto.

**Argumentos:** ninguno. Entorno: `QEMU_KVM=1` (también corre bajo KVM con `-cpu host` y las guardas de rendimiento), `SOAK=1` (soak de 10^7 ciclos kill/create, ~1 min, 8 CPUs, `timeout 900`). Salida en `/tmp/sotk-*.elf` y `/tmp/sotk-bad`.
**Convención de salida de QEMU:** con `isa-debug-exit` (puerto `0xf4`, tamaño 4) el código de proceso es `(valor << 1) | 1`: el kernel sano escribe `0x10` y sale con **33**; un `panic` sale con **35**.
**Qué comprueba, por bloque:**
1. Kernel correcto (`-cpu max`): sale 33 e imprime las líneas esperadas (modo largo, mapa de memoria, `#BP and #UD` entregados, tablas de arranque con W+X y tablas del kernel con 0 W+X, SMEP, TSC, el programa de usuario `hello`, fallas de usuario por vector, cinco programas hostiles terminados, tres punteros hostiles rechazados, `Yield` y `Sleep` respondidos antes de que exista el planificador (programa `prog_nosched`), portal, planificador, IPC, niveles de mitigación, `allocator frozen`, `F1 boot ok`).
2. SMP con `-smp 1`, `4`, `8`: `ACPI MADT lists N CPU`, `smp: N of N CPUs online`, y cada CPU `c` imprime `cpu c: online`.
3. (Con `QEMU_KVM=1`) SMP `-smp 4` bajo KVM; y el kernel bajo KVM con guardas: `p50` del round trip de portal < 3000 ciclos y round trip de IPC call+reply < 5000.
3b. (Con `QEMU_KVM=1`, bloque propio en `qemu_test.sh:52-63`) **CPUID faulting**, que es una función de KVM y no existe bajo TCG; de ahí que todo este bloque viva detrás de `QEMU_KVM=1`. Cuatro comprobaciones, todas con `-cpu host -smp 2`:
   - el kernel correcto SIN raíz: sale 33 e imprime `cpuid: ring 3 no longer sees the hypervisor` y `user: CPUID from ring 3 shows no hypervisor` (lo dice el autotest de anillo 3 del arranque, cuando todavía no hay planificador y el ocultamiento vale para todo el anillo 3), más `F1 boot ok`.
   - `-DMUT_CPUID_NOHIDE`: el ocultamiento se quita de `cpuid_emulate` ([[x86_64-cpuid.c]]); el programa de usuario ve el hipervisor, sale con un código distinto de 77 y el kernel debe SALIR 35 con `PANIC: kassert failed: rc == 77` («broken kernel (MUT_CPUID_NOHIDE) shows the hypervisor: caught»).
   - **el perfil de CPU es por hilo** (el añadido nuevo): el kernel correcto CON la raíz (`-initrd /tmp/sotk-root.elf`) debe salir 33 e imprimir exactamente `CPUID hypervisor bit: the machine as it is 0x0000000000000001, a thread with the virtual profile 0x0000000000000000`. Lo imprime `vtsc_test` ([[root-root_main.c]]) comparando `hv_bit()` desde la propia raíz (sin el flag `SOT_TCB_VTSC`: ve el hipervisor del huésped KVM) y desde un hilo con el flag (no lo ve). Es la única comprobación de la batería que necesita a la vez KVM y la raíz cargada.
   - `-DMUT_CPUID_ALWAYS_HIDE` (el mutante nuevo): el ocultamiento vuelve a ser de la máquina y no del hilo; se arranca también con `-initrd` y debe salir **33** (no 35: la raíz no falla ningún `eq`, el defecto se ve en lo impreso) con `the machine as it is 0x0000000000000000` — el hilo que pidió ver la máquina como es tampoco ve el hipervisor («broken kernel (MUT_CPUID_ALWAYS_HIDE) hides the hypervisor from every thread: caught»).
4. Dos kernels rotos: `-DSELFTEST_PANIC` (`boot_alloc()` tras `boot_handoff()`) debe salir 35 con `PANIC: kassert failed: !ba_frozen`; `-DSELFTEST_WX_BUG` (.text W+X) debe salir 35 con `PANIC: kassert failed: now.leaves > 0 && now.writable_exec == 0` (la auditoría W^X salta).
5. Estrés SMP (`-DSELFTEST_SMP`, `-smp 4`; CPU 0 vigilante, CPU 1 mata/crea arenas, el resto entra y sale del kernel con el BKL): los diseños correctos pasan (`smp-stress: ok`): async kill + sondeo, kill espera + sondeo (`-DSELFTEST_KILL_WAITS`), espera ciega + kill asíncrono (`-DSELFTEST_BLIND_SPIN`); y los prohibidos FALLAN: kill espera + espera ciega → `PANIC: deadlock: cpu N made no progress` (35); sin chequeo de época al entrar (`-DSELFTEST_NO_EPOCH_CHECK`) → `PANIC: use-after-free`; reap ignora acks (`-DMUT_REAP_NO_ACK`) → `PANIC: use-after-free`; reap conserva las capacidades (`-DMUT_REAP_KEEP_CAPS`) → `kassert failed: k_retype` (la tabla se llena). Con `QEMU_KVM=1`, soak de 10^6 kills/reaps en 6 CPUs; con `SOAK=1`, 10^7 en 8.
6. Root task ([[tools-build_root.sh]]): cargado desde el módulo de arranque (`-initrd`), ve la información de arranque, imprime `0x...2 CPU(s)`, `root: kernel objects ok`, `io: bytes written through an IOPort capability`, `irq: I/O APIC at fec00000`, `root: exited`.
7. Módulos ELF hostiles ([[tools-make_bad_elfs.py]]): cada `/tmp/sotk-bad/*.elf` debe ser rechazado con `root: the boot module is not a loadable ELF64 executable: refused` y el kernel debe seguir (`F1 boot ok`, sale 33).
8. Mutantes de objetos: para cada `MUT_*` de la lista (`MUT_OBJ_NO_ZERO`, `MUT_OBJ_NO_SWEEP`, `MUT_OBJ_NO_SPLICE`, `MUT_OBJ_NO_WAKE`, `MUT_OBJ_NO_TCBKILL`, `MUT_OBJ_NO_RIPCHECK`, `MUT_FAULT_REPLY_CLOBBER`, `MUT_SYSRET_NO_ADVANCE`, `MUT_VTSC_NO_COMPENSATE`, `MUT_UT_RESET_FORGETS`, `MUT_TCB_START_KEEPS_REGS`, `MUT_RECV_KEEPS_REPLY`, `MUT_SYSRET_ANY_LABEL`, `MUT_FF_NO_WRITE_CHECK`, `MUT_FF_STALE_USE`, `MUT_OBJ_KEEP_CNODE_CAPS`, `MUT_IPC_NO_GRANT_CHECK`, `MUT_IO_NO_RANGE`, `MUT_DEV_ALLOW_RAM`, `MUT_SUSPEND_NO_RESTART`) se construye el kernel con `-D<MUT>` y el root task debe imprimir `CHECK FAILED: <texto del defecto>` (sale 33: el root task detecta el defecto y el kernel termina normal). `MUT_VTSC_NO_COMPENSATE` -> "two RDTSC in a row show native cost" (lo detecta `vtsc_test` de [[root-root_main.c]]; el bucle corre bajo TCG con `-cpu max -smp 2`). Los tres que se agregaron antes esperan: `MUT_UT_RESET_FORGETS` -> "...and was told the budget could not be emptied", `MUT_TCB_START_KEEPS_REGS` -> "...at the entry TCB_START gave", `MUT_RECV_KEEPS_REPLY` -> "caller A was told its call failed".
8b. Mutantes que terminan en PANIC (defectos que antes detenían el kernel; la raíz no llega a comprobar nada): para `MUT_WQ_NO_COMPACT` (`PANIC: kassert failed: w->len < MAX_THREADS`, escenario `wq_stale`) y `MUT_SETPRIO_STALE` (`PANIC: kassert failed: rq_len\[t->prio\] < MAX_THREADS`, escenario `setprio`) se construye el kernel con `-D<MUT>`, se arranca con la raíz (`-cpu max -smp 2`) y debe SALIR 35 con ese texto ("broken kernel (...) stops with the old panic"). Además `-DMUT_NOSCHED_YIELD` se arranca SIN raíz (`-smp 1`): `SYS_YIELD` sin planificador ejecuta `sched_switch` y debe salir 35 con `PANIC: exception 14 \(page fault\)` (falta de página en anillo 0, como antes de la guarda).
9. `-DSELFTEST_BAD_SIPI`: vector SIPI equivocado, la AP no arranca; debe salir 35 con `PANIC: kassert failed: cpus_online >= want`.
10. Ensayo UEFI: `bash ./baremetal_boot_test.sh 2` y luego, con 1 CPU, los modos `nox2apic` y `notsc` (`for m in nox2apic notsc`): las formas en que una máquina real puede diferir de QEMU; el kernel debe decir qué anda mal, en pantalla ([[tools-baremetal_boot_test.sh]]).
**Código de salida:** 0 si `fail == 0`.
**Qué defecto detecta:** regresiones del arranque, de la auditoría W^X, del protocolo BKL/IPI (deadlock, use-after-free por reap prematuro o falta de chequeo de época), del cargador ELF y de las syscalls de objeto, y pruebas sin dientes (un mutante no detectado falla).
**Observación (leída del código):** en el bloque KVM, el cálculo de `p50` del portal fija `RC=33`/`RC=1` y a continuación el de `ip50` vuelve a fijar `RC=33` antes de las dos llamadas a `expect`; ambas usan el `RC` final, que solo refleja la guarda del IPC. La guarda del portal (< 3000 ciclos) no puede hacer fallar el script, aunque su valor se imprime en el mensaje.

## Funciones

### `boot`
`boot() { # elf [extra qemu args] }`  ·  `qemu_test.sh:11`

**Qué hace:** ejecuta `timeout 30 qemu-system-x86_64 -kernel <elf> -display none -serial stdio -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -m 256 <extra>` con stderr a stdout.
**Parámetros:** `$1` — imagen del kernel; el resto, argumentos extra (`-cpu`, `-smp`, `-initrd`, `-enable-kvm`).
**Devuelve:** la salida; el código de salida lo toma el llamador (`RC=$?`).

### `expect`
`expect() { # desc rc-wanted output pattern... }`  ·  `qemu_test.sh:16`

**Qué hace:** si el global `RC` es distinto de `rc-wanted` imprime `FAIL · <desc>: exit RC, wanted N`; si no, comprueba cada patrón con `grep -qE` y a la primera ausencia imprime `FAIL · <desc>: missing /pat/`; si todo está, `OK   · <desc>`. En fallo pone `fail=1`.
**Parámetros:** `$1` descripción, `$2` código esperado, `$3` salida, el resto patrones (regex extendidas).
**Estado que toca:** lee `RC`; escribe `fail`.

### `stress`
`stress() { # desc rc-wanted pattern extra-flags... }`  ·  `qemu_test.sh:301`

**Qué hace:** construye el kernel con `-DSELFTEST_SMP` más los flags extra a `/tmp/sotk-st.elf` (si no compila: `FAIL · build for: <desc>`), lo arranca con `-cpu max -smp 4` y llama a `expect` con el código y el patrón dados.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
