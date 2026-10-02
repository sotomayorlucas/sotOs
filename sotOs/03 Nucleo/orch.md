---
tipo: componente
area: nucleo
tags: [componente, nucleo, orch]
estado: completo
---

# orch · orquestador

**orch** (`src/orch/`, binario `sotOs-lucas-orch`) es el corazón de sotOs. Es hijo de `root` (no el root task) y posee el **loop de IPC principal** y el **loop de faults compartido**.

## Responsabilidad

- Hospedar la maquinaria de **sotBoxes**: recibe de root sus untypeds y una parte nativa de memoria (libsot), reparte arenas a las sotBoxes, lanza ELF (Linux) o PE (daVE), y atiende sus syscalls vía el fault EP badgeado.
- Ser el **dispatcher** de la API del orquestador: `BOOTSTRAP`, `SPAWN`, `SHUTDOWN` + opcodes de WAL, persistencia, audit, anomaly, sotabi.
- Albergar **sotfs** (VFS transaccional) y **sotnet** (red).

## Archivos clave

| Archivo | Qué hace | Detalle |
|---|---|---|
| `main.c` | bucle de despacho sobre el EP escuchado | `sot_msg_recv`, desempaqueta la etiqueta → handler |
| `bootstrap.c` | recibe el BOOTSTRAP de root, arma el pool de arenas y el pool de arenas pesadas | las untypeds sobrantes alimentan las arenas pesadas (se reutilizan con `UT_RESET`) |
| `dave_box.c` | caja ABI NT (daVE) | misma ranura de sotbox; `ms_abi`, despacho `Nt*` |
| `execve.c` | `execve()` | reemplaza imagen, mismo TCB/CSpace/pid |
| `fault_loop.c` | loop compartido | `sot_msg_nbrecv` + badge → `lucas_handle_one_fault` |
| `spawn.c` / `fork.c` | lanzar / clonar sotBox | fork copia vspace eager |
| `sotbox_table.c` | `g_slots[]` (badge → `lucas_state_t`) | badge = slot_index + 1 |
| `arena.c` | vka por sotBox | slots de CNode, LIFO |
| `shm_pool.c` | SHM compositor (Wayland L13) | cap-copy RO, cero copias |
| `canary_screenshot.c` | captura canaria (L14a) | frame GNOME horneado, RO en el cliente |
| `console_fb.c` + `virtio_*` | E/S gráfica y de entrada | teclado/ratón/GPU |
| `sotguard_pump.c` | poll del anillo de sotguard | ventana de poll 16 |
| `procd_client.c` | cliente RPC hacia procd | `orch_procd_spawn/fork/exit/wait/exec` |
| `tpm.c` | driver TPM 2.0 | `tpm_pcr_extend`, `tpm-quote` |
| `vdso_map.c` | inyecta vDSO/vvar | `AT_SYSINFO_EHDR` |
| `cap_invariants.c` | espejo de `CSpaceLifecycle.tla` | `sotos_cap_alloc/release/check` |
| `serial_aux.c` | UARTs COM2/COM3 | COM2 = audit, COM3 = firehose |
| `lwip_egress.c` | glue de salida lwIP | apk/apt/pip |

## La división orch/procd

> orch hace la **mecánica** del kernel (spawn, fork, mapeo, faults); procd hace el **accounting** (slot, pid, tier, functor, pledge). Un hecho, un dueño.

## El fault loop

`orch_fault_loop` recibe faults de **todos** los sotBoxes por el fault EP badgeado; `badge = slot_index + 1` identifica cuál falló. `orch_fault_loop_set_owner_pid` — la sesión termina al salir su "owner pid".

**Camino de una syscall de guest.** Al entrar, `orch_fault_loop` registra una página compartida (`SOT_OBJ_SET_FAULTFRAME`, en `0x6e0000000000`): el kernel escribe ahí el marco de registros de la falta y `sot__xfer` lo devuelve como el mensaje de siempre. Las syscalls triviales de un guest de un solo hilo se contestan con una única respuesta `SOT_REPLY_SYSRET` (resultado en `rax`, `rip` adelantado), sin `ReadRegisters` ni `WriteRegisters`. El resto de syscalls sigue por el camino completo. Detalle y mediciones en [[sotKernel y libsot]].

Ver [[root]], [[procd]], [[04 LucAs/LucAs|LucAs]], [[09 Validacion/TLA+ e Isabelle|TLA+]].

**El código del lado del kernel:** las faltas que este bucle recibe se construyen en [[x86_64-ipc.c]] (`ipc_fault`, `do_reply`, `SOT_REPLY_SYSRET`) y el hilo que las produce se conmuta en [[x86_64-sched.c]] · [[Referencia de codigo|referencia de código]].
