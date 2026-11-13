# Vigilar y contener un sistema operativo entero (VMI sobre el módulo de hipervisor)

Estado: diseño + fase 1 implementada en SVM (2026-11-12).  Autor de la propuesta: Lucas, con Claude.

## Por qué

sotOs vigila porque está en el camino: un proceso que corre sobre lucAs o daVE le pide todo a orch, y cada syscall, archivo y
conexión pasa por nosotros por construcción.  Un Windows o un Linux **reales** sobre el módulo de hipervisor (K3) no le piden
nada a nadie: su kernel atiende sus syscalls sin salir de la VM.  Lo que el VMM ve sin más es la E/S de dispositivos (disco,
puertos, MMIO) y unas pocas instrucciones (CPUID, MSR, HLT).  Para traer al invitado real a la misma vigilancia hay que
**provocar salidas donde ocurren los eventos** y **reconstruir su significado desde afuera** (introspección, VMI).

## Reglas

1. **El kernel convierte eventos en salidas; el sentido se arma en ring 3.**  En sotKernel solo entra el mecanismo mínimo (un bit
   de intercepción, una emulación de instrucción de pocas líneas); decodificar instrucciones, recorrer estructuras del invitado,
   nombrar syscalls y escribir la traza es del VMM (`root/vmm_trace.c`), fuera del TCB.
2. **Cada salida nueva es un delator nuevo.**  Lo que se intercepta tiene que ser invisible al invitado: el bit que se apaga para
   provocar la salida se muestra encendido (como `EFER.SVME`), y el costo de la salida se trata como el de CPUID (`docs/threat-model.md`).
3. **Opt-in y por corrida.**  La traza la pide el monitor en cada `SOT_OBJ_VM_RUN` (`trace_sys`); un invitado sin traza no paga nada.
4. **El mismo contrato en Intel y en AMD.**  El monitor no sabe qué extensión corre.

## Fases

| # | Qué | Mecanismo | Dónde |
|---|---|---|---|
| 1 | **Syscalls de un Linux invitado** (número, argumentos, retorno, CR3) | `EFER.SCE` apagado en el EFER real, mostrado encendido; `SYSCALL` y `SYSRET` dan `#UD`, que se intercepta; el monitor decodifica y el kernel emula la instrucción | SVM: hecho.  VMX: pendiente (EFER tiene que dejar de pasar sin salida) |
| 2 | **Quién**: proceso e hilo de cada evento | lectura de `task_struct` (Linux, con el BTF del propio kernel) y `EPROCESS`/`ETHREAD` (Windows) | VMM |
| 3 | **Windows**: syscalls con nombre | los números de `Nt*` de la build, leídos del `ntdll.dll` del propio invitado (daVE ya los conoce) | VMM |
| 4 | **Integridad**: código nuevo en el kernel, páginas escritas y ejecutadas | permisos en NPT/EPT (salida al ejecutar o escribir páginas vigiladas) | kernel (bits) + VMM (política) |
| 5 | **Contención**: red del invitado por el fabric de sotOs, pausa, recorte, políticas por proceso | un dispositivo de red en el VMM detrás del egress de sotOs; las decisiones de fases 1-4 como entradas de la política | VMM + orch |
| 6 | **sottrace**: la misma salida que el resto de sotOs | el VMM emite en el formato de sottrace | VMM |

## Fase 1 en detalle (SVM)

**ABI** (`include/sotk/abi.h`): `struct sot_vm_run` gana `trace_sys` (entrada: 1 = interceptar syscalls) y `ud_action` (entrada:
cómo completar el `#UD` devuelto); `SOT_VMEXIT_UD` (7) devuelve el estado del invitado como un `SOT_VMEXIT_EPT` (rip, CR3, CS,
registros).  `ud_action`: 1 = fue `SYSCALL`, emularla; 2 = fue `SYSRETQ`, emularla; 3 = no era ninguna, entregar el `#UD`.

**Kernel** (`svm_vm.c`): con `trace_sys`, el EFER real del invitado lleva `SCE = 0` y se interceptan `#UD`; el EFER que el
invitado lee (y escribe) es el suyo (`guest_sce`).  La emulación de `SYSCALL` (RCX, R11, CS/SS de STAR, RIP de LSTAR, RFLAGS con
SFMASK, CPL 0) y de `SYSRETQ` (al revés, CPL 3) usa STAR/LSTAR/SFMASK del VMCB: el invitado los escribió sin salida y VMSAVE los
dejó ahí.

**VMM** (`vmm_trace.c`): lee los bytes en RIP (`0F 05` en CPL 3 es `SYSCALL`; `48 0F 07` en CPL 0 es `SYSRETQ`), anota la entrada
(número en RAX, argumentos en RDI RSI RDX R10 R8 R9), empareja el retorno por (CR3, dirección de retorno) e imprime
`sys: <cr3> <nombre>(args) = ret`.

**Costo**: dos salidas a ring 3 por syscall (entrada y retorno).  Es instrumentación, no producción; la fase 4 de la tabla del
modelo de amenazas (ocultar el costo) aplica igual que a CPUID.

**Límites conocidos de la fase 1**: (1) syscalls de 32 bits (`int 0x80`, `SYSCALL` en modo compatible) no se ven; (2) un retorno
que no sale por `SYSRETQ` (execve, señales, `IRET`) queda sin `= ret`; (3) un `ud2` en ring 3 se entrega como `#UD` (el
monitor mira los bytes); (4) con KPTI el CR3 de usuario y el de kernel difieren (el cmdline del VMM usa `mitigations=off` y en
AMD Linux no activa KPTI); (5) VMX: hecho el 2026-11-12 con el mismo contrato (ver abajo).

## Fase 1 en VMX (2026-11-12)

Mismo contrato que en SVM (`trace_sys`, `ud_action`, `SOT_VMEXIT_UD`), distinto mecanismo de bajo nivel (`core/arch/x86_64/vmx_vm.c`):
con `trace_sys` el EFER del VMCS lleva `SCE = 0` y el bitmap de excepciones intercepta #UD (bit 6); como en VMX el EFER no tiene sombra, las
lecturas y escrituras de EFER (MSR 0xC0000080) dejan de ser de paso y salen, y `efer_access` le devuelve al invitado el `SCE` que escribió.
`SYSCALL`/`SYSRETQ` se emulan con STAR/LSTAR/SFMASK de la lista de MSR de entrada/salida (el invitado los escribe sin salir; la salida
los guarda) y los segmentos del VMCS (CS `0xA09B`/`0xA0FB`, SS `0xC093`/`0xC0F3`; el CPL sale del DPL de SS).  Fuera de la traza, EFER vuelve a
ser de paso y no cuesta nada.

Medido con `TRACE=1 build_vmm.sh <bzImage>` sobre un Linux 6.18 (Alpine `virt`), KVM: el init imprime `open("/dev/kmsg")`, `write(...)`,
`uname`, `mount`, `read("/proc/cpuinfo")` con sus retornos, y sigue viendo `hypervisor=0`; `qemu_test.sh` con `LINUX_BZIMAGE`: 90 OK. De las
dos pasadas, cada una tuvo un FAIL distinto e intermitente (el costo de la salida 416 > 300 ticks; un log sin «Linux version 6.»); 6 arranques
seguidos del invitado dan lo mismo, así que es ruido del entorno.  En AMD no se pudo probar aquí (no hay hardware): lo de SVM es de la otra rama.

## Fase 2 en Linux: quién hace cada syscall (2026-11-12)

Hecha entera en el VMM (`vmm_trace.c`), sin tocar el kernel de sotKernel.  Cada línea de la traza sale con el proceso y su pid: `sys: systemd-udevd[120] openat(...)`.

**Cómo**, sin agente en el invitado ni archivo de símbolos:
1. Al primer retorno de syscall el VMM busca en la memoria del invitado el **BTF** del kernel (la cabecera `0xEB9F`, en una ventana alrededor de
   la instrucción `SYSRET`, que está en la imagen) e indexa sus tipos.  De `task_struct` y `mm_struct` salen, con miembros dentro de structs
   anónimos, los offsets de `pid`, `tgid`, `comm`, `tasks`, `mm` y `pgd`.
2. Busca la tarea de arranque, la que se llama `swapper/0` (pid 0, sin `mm`): su lista `tasks` apunta a la primera tarea de usuario, y de ese puntero
   sale la **base del mapa directo** (aleatoria, múltiplo de 1 GiB: `0xffff888000000000` en Alpine, `0xffff88b340000000` en Ubuntu).
3. Para cada espacio de direcciones nuevo recorre la lista de tareas y toma la que tiene `mm->pgd` igual al CR3 (con PTI, la raíz de usuario es la
   segunda mitad del par de 8 KiB).  El resultado queda por CR3; un `execve` crea un CR3 nuevo y por tanto una entrada nueva.

**Medido**: Alpine 6.18 (14 de 14 syscalls nombradas: `init[1]`) y **Ubuntu Server 26.04 (kernel 7.0, PTI, systemd)** desde OVMF: 279 mil syscalls en
los primeros minutos, ninguna sin nombre (`init[1]`, `udevadm[119]`, `systemd-udevd[120..134]`), y los pids que devuelve `clone` (69, 70, ...) son
los de los procesos que aparecen después.

**Lo que no se pudo y por qué**: la primera idea fue leer `current` por CPU (`KERNEL_GS_BASE` + el offset de `current_task`).  En Alpine el
`KERNEL_GS_BASE` no es una dirección del mapa directo (es el área por-CPU menos el inicio de la sección por-CPU) y en Ubuntu 7.0 el BTF no trae
`current_task` ni `this_cpu_off` (solo 442 variables por-CPU).  Recorrer la lista de tareas no depende de nada por-CPU.

**Límites**: un proceso con varios hilos se ve con el pid de su líder (los hilos comparten CR3); un kernel sin BTF (`CONFIG_DEBUG_INFO_BTF=n`)
cae al nombre por `execve` y el CR3 de antes; SMP: la lista es global, vale para cualquier CPU.  El código es el mismo en Intel y en AMD (no toca
nada de la extensión), pero solo se probó en Intel.  Windows (`EPROCESS`) queda para la fase 3.

## Fase 6 (adelantada): la traza en el formato de sottrace (2026-11-12)

`TRACE=json tools/build_vmm.sh <bzImage>` (o `TRACE=json` para `run_windows.sh`) hace que el VMM escriba cada syscall del invitado como **un objeto
OCSF 1.3.0 por línea**, con el mismo sobre que `src/sottrace/trace.c` (`metadata` con `product.feature.sottrace`, `actor.process.{pid,name}`,
`device.os.type_id`, `unmapped.tsc`; sin `time`, por la misma razón que sottrace).  Clases, como las de sottrace: File System Activity 1001
(`Open` 14 con `file.path`, `Delete` 4, `Rename` 5), Network Activity 4001 (`connect`/`accept` → `Open` con `dst_endpoint`/`src_endpoint`,
`sendto` → `Traffic` con `traffic.bytes`), Process Activity 1007 (`Launch` en `clone`/`fork`/`vfork` con `process.pid` = el hijo y en `execve` con
`process.file.path`; `Terminate` en `exit`) y todo lo demás como `Other` con `syscall.{nr,name,args,ret}`.  Una syscall que falla lleva `status_id` 2.

**Un hallazgo de paso**: la escritura de consola del kernel (`SYS_WRITE`) rechaza todo lo que pase de 128 bytes y devuelve `-EFAULT`; el VMM
escribía líneas más largas y se perdían enteras sin aviso (también las de la traza humana).  Ahora las parte en trozos de 128.  No se tocó el kernel.

Probado con un test en `qemu_test.sh` (con `LINUX_BZIMAGE`): todas las líneas son JSON válido, cada llamada se nombra `init[1]` y el `open` de
`/dev/kmsg` sale con su ruta.  
### Descriptores, sockets y la hora (2026-11-12)

- **Descriptores**: el VMM lleva una tabla por espacio de direcciones (`open`/`openat`/`creat`/`openat2` → archivo con su ruta; `socket`, `accept` → socket;
  `connect` guarda el destino; `dup`, `dup2`, `dup3` copian; `close` borra).  Con ella `read`/`pread64`/`readv` salen como File System Activity `Read` y
  `write`/`pwrite64`/`writev` como `Update`, con la ruta y los bytes en `unmapped.bytes` (OCSF no tiene un campo de bytes en esa clase); en un
  socket salen como Network Activity `Traffic` con `traffic.bytes` y el extremo conocido.  `sendto`, `sendmsg`, `recvfrom`, `recvmsg` igual.
- **Sockets**: AF_INET (`ip`, `port`), AF_INET6 (`ip` en grupos hexadecimales, `port`) y AF_UNIX (`name`, con `@` delante si es abstracto).
- **La hora**: cada dos segundos el VMM escribe un evento `Clock Anchor` (clase 0, actividad 3) como el de sottrace, y
  `tools/sottrace_ocsf.py` le pone `time` y `time_dt` a cada evento con el reloj del host:
  `tools/run_windows.sh 2>&1 | tools/sottrace_ocsf.py --stats` (o, sin anclas suficientes, `--tsc-hz <Hz>`).

**Medido en Ubuntu Server 26.04** (3 minutos de arranque, sin red): 77.936 objetos, todos JSON válido y todos con `time` (104 anclas); `Open` 20.242,
`Read` 851, `Update` 331, `Launch` 85, `Terminate` 44, `Delete` 5, `Rename` 1, un `connect` AF_UNIX a `/dev/log` de `modprobe`; 8 procesos con nombre.

**Límites**: tras un `fork` el hijo tiene un CR3 nuevo y la tabla no sabe los descriptores que heredó (sus `read`/`write` salen como `Other` hasta que abra
algo); un registro de más de 128 bytes se escribe en varios trozos y puede intercalarse con otra salida de la consola (7 de 78 mil líneas llegaron cortadas;
la herramienta del host las descarta); falta `epoll`/`io_uring` y los sockets de netlink.

## Fase 5, primera mitad: una red sintética para el invitado (2026-11-12)

El invitado necesita una tarjeta de red para tener qué contener.  `NET=1` en `build_vmm.sh` (y por tanto en `run_windows.sh`) le da un **virtio-net
legacy** en 00:03.0 (`root/vmm_net.c`): registros en un BAR de E/S, dos colas, interrupción INTA enrutada a la GSI 11 por un `_PRT` que se añade al
DSDT (`vmm_acpi.c`).  Linux ya trae el controlador (`virtio_net virtio0 enp0s3`); Windows no (haría falta un e1000).

Detrás no hay cable: una **red que el monitor posee**.  Responde ARP por todas las direcciones salvo la del invitado (y no a las sondas de
dirección, o el cliente DHCP rechazaría el préstamo), da una concesión DHCP (10.0.2.15, router 10.0.2.2, DNS 10.0.2.3), resuelve **todo nombre
a 10.0.2.100**, responde pings y **acepta una conexión TCP a cualquier dirección y puerto** (un sumidero: reconoce los datos, no contesta).
Nada sale de la máquina: nada de lo que haga el invitado puede alcanzar a un tercero.  Cada flujo es un evento de sottrace: DHCP Activity 4004,
DNS Activity 4003 (nombre, tipo, respuesta), Network Activity 4001 (`Open`, `Traffic` con los primeros bytes en `unmapped.preview`, `Close`), y del
`ClientHello` TLS o de la cabecera `Host` sale **el nombre al que iba** (`dst_endpoint.hostname`), que es lo que de otro modo se perdería: todos los
nombres apuntan a la misma dirección.

**Medido con Ubuntu Server 26.04**, dos minutos y medio tras GRUB y sin ninguna intervención: el kernel detecta la tarjeta, recibe la concesión, y se
ven 62 consultas DNS (`*.ntp.ubuntu.com`, `api.snapcraft.io`, `geoip.ubuntu.com`), 21 conexiones al sumidero (TLS al 443 y NTS-KE al 4460) y su cierre.
`tools/net_selftest.sh` ejercita lo mismo en el host (27 comprobaciones, con ASan y UBSan, y todos los eventos como JSON válido); está en `qemu_test.sh`.

**Lo que sigue en esta fase**: la política `guarded` (dejar pasar a la red real solo lo permitido, con DNS y lista de destinos) y `on`.

### La política: qué hace la red con cada destino (2026-11-12)

`NET_POLICY=<archivo>` en `build_vmm.sh` (ejemplo: `tools/net_policy.example`) embebe una política en el VMM.  Una regla por línea, gana la primera
que coincide, sin coincidencia es `sink`: `<acción> <host> [<puerto>|*] [<perfil>]`.

| Acción | Qué ve el invitado |
|---|---|
| `sink` | la conexión se acepta y se lee lo que manda (por defecto) |
| `serve` + perfil | un servicio falso: `http` contesta a un `GET`/`POST`/`HEAD` con una página 200 de «Apache/2.4.58 (Ubuntu)» y cierra; `ssh`, `smtp` y `ftp` dicen su banner (`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, `220 mail.example.com ESMTP Postfix`, `220 (vsFTPd 3.0.5)`) al terminar el saludo |
| `refuse` | un RST: «conexión rehusada» |
| `drop` | silencio: el cliente agota el tiempo |
| `nxdomain` | el nombre no existe (rcode 3, sin respuesta) |
| `pause` | la conexión se acepta y **la VM se detiene**; el operador la reanuda con el byte `0x14` por la consola |

`host` es `*`, `*.sufijo` o un nombre exacto.  Para poder decidir **antes** del primer byte, cada nombre que el invitado resuelve recibe una dirección
propia (10.1.x.y, en vez de una sola para todos): al llegar el SYN, la dirección dice el nombre.  Un destino alcanzado por una dirección «pelada» no tiene
nombre y solo casa con `*`.  Cada evento lleva `unmapped.policy` con lo que se hizo (`serve:http`, `refuse`, ...); `refuse` sale como `Refuse` (5) y
`drop` como `Fail` (4) de Network Activity, y `pause` como un Detection Finding (2004) con el nombre y el puerto.

`tools/net_selftest.sh` ejercita cada acción en el host (45 comprobaciones, con ASan y UBSan).  **Límites**: al reanudar, el invitado ve que el reloj
saltó (el TSC siguió); el servicio `http` no habla TLS (a un 443 con perfil `http` el `ClientHello` queda sin respuesta); no hay IPv6.

### Una tarjeta Intel para el invitado (2026-11-13)

`NET=e1000` en `build_vmm.sh` cambia la tarjeta virtio por un **Intel 82540EM** (`8086:100e`, «PRO/1000 MT Desktop», `root/vmm_e1000.c`): la tarjeta para la
que Windows trae controlador y que el `e1000` de Linux conoce, y que no dice «virtio» a quien mire el PCI.  El invitado ve un archivo de registros de 128 KiB en un BAR
de memoria, un **EEPROM microwire** leído bit a bit por `EECD` (de él saca la MAC y la configuración, y comprueba que sus 64 palabras sumen `0xBABA`), un **PHY**
Marvell 88E1011 tras `MDIC` (enlace arriba, 1000 Mb/s full duplex, autonegociación hecha), los anillos de recepción y transmisión, el **offload de checksum** y la
**segmentación TCP** (TSO) que el controlador de Linux activa, y las causas de interrupción en `ICR`/`IMS`; su interrupción es INTA, a la GSI 11 por el mismo `_PRT`.

Para compartir la red sintética, `vmm_net.c` quedó como el **backend** (ARP, DHCP, DNS, ICMP, el sumidero TCP, la política y los eventos), con una interfaz de tres
llamadas (`net_backend_tx`, `net_rx_peek`/`net_rx_drop`), y cada tarjeta es una **cara** distinta: `vmm_vnet.c` (virtio-net) y `vmm_e1000.c`.

`tools/net_selftest.sh` ejercita la e1000 en el host con un controlador escrito como el de Linux (`net_selftest_e1000.c`: EEPROM por `EECD`, PHY por `MDIC`, reset,
anillos, interrupciones, offload, TSO contra el backend real; 28 comprobaciones, con ASan y UBSan).  **Límites**: no hay filtro de recepción (llega todo lo que el
backend envía), ni moderación de interrupciones, ni VLAN, ni PHY para otros modos; las estadísticas leen cero.

### Pendiente y a decidir: dejar pasar a la red real (`guarded` y `on`)

Hoy todo lo que el invitado manda lo contesta el monitor (modo `off`: nada sale de la máquina).  Para `guarded` (pasa solo lo permitido, con DNS y lista) y `on`
(todo pasa, para laboratorio) hay que sacar tráfico por una tarjeta del **anfitrión**.  Esto publica tráfico del invitado en una red real: la regla de sotOs es que la contención
va arriba (firewall, VLAN) y el sensor solo declara su modo (`egress-config`), así que **no se activa sin que tú lo pidas**.  El diseño que propongo:

- **Un puente filtrante transparente**, no un NAT.  El VMM maneja una segunda tarjeta (un virtio-net del anfitrión, como ya maneja el virtio-blk del disco; ~250 líneas de
  controlador) y reenvía las tramas del invitado sin reescribirlas.  Con la red de usuario de QEMU detrás (`-netdev user`), esa red hace de router, DHCP y DNS y no hace falta una pila IP
  en el VMM para el camino real.
- **La política decide por flujo**, con las mismas reglas de hoy (`NET_POLICY`): ARP y DHCP pasan; las respuestas DNS que vuelven se leen para aprender nombre↔dirección (así la regla
  por nombre sigue valiendo aunque ahora resuelva la red real); al SYN, `pass` reenvía y recuerda el flujo, y `sink`/`serve`/`refuse`/`drop`/`pause` lo siguen contestando el monitor
  (la dirección de destino real ya no es el sumidero, pero el flujo se desvía a él).  Las tramas de vuelta solo llegan al invitado si su flujo pasa.
- **Modos**: `off` (hoy), `guarded` (`pass` solo para lo que la política lista, el resto al sumidero), `on` (todo `pass`); el modo lo elige el despliegue, como en lucAs.
- **Lo que hace falta para probarlo**: una máquina cuya salida a internet puedas permitir (el anfitrión de pruebas tiene la suya), y que confirmes que quieres tráfico real desde un invitado
  con Windows o Ubuntu sin parchear.  Un invitado hostil con salida real es un riesgo para terceros: `guarded` con lista corta de destinos es el modo con el que empezaría.

### La e1000 con Windows 10 (2026-11-13)

Windows 10 LTSC trae el controlador de esta tarjeta: `nete1g3e.inf` de la ISO lista `PCI\VEN_8086&DEV_100E&SUBSYS_001E8086`, el id exacto que presenta el VMM.  La primera vez la
página de red del OOBE salió vacía y Windows **no mandó ni un DHCP**: el controlador cargaba pero no activaba la tarjeta.  Lo que faltaba, y que la tarjeta real tiene, eran dos cosas
de la configuración PCI: un **BAR de E/S** de 64 bytes (BAR2, el acceso indirecto IOADDR/IODATA) y la **capacidad de gestión de energía** (cap. 0x01 en 0xDC, con PMCSR en D0).  Con
ellas el controlador de Windows arranca la tarjeta en la primera vuelta (se vio un bucle de unas mil lecturas de los registros 10 y 21 del PHY, que termina) y el VMM registra, solo con
llegar al OOBE: la concesión DHCP, las difusiones NBNS (`10.0.2.255:137`), mDNS (`224.0.0.251:5353`) y LLMNR (`224.0.0.252:5355`) que Windows lanza al iniciar la red, y su
comprobación de conectividad (DNS de `www.msftconnecttest.com` y una petición HTTP al puerto 80 que el sumidero no contesta).

Cómo depurarlo otra vez: `ISO=<archivo vacío> DISK=media/premade.img DISK_SNAPSHOT=1 NET=e1000 DEBUG=1 AHCI=only RAM_MIB=2000 tools/run_windows.sh` arranca el Windows ya instalado hasta el OOBE
en un minuto y medio sin tocar la imagen; el informe que el VMM imprime cada 30 s incluye `e1000: reads/writes/io` y las últimas 32 escrituras a registros.  El teclado por la consola
(`mouse.py key '\r'`) mueve el OOBE: Enter, Enter, Enter (Skip) llega a «Let's connect you to a network».

### Control a nivel de syscall: la política de llamadas (2026-11-13)

Cada syscall de un Linux invitado ya sale al VMM (el `#UD` de `SYSCALL` con `EFER.SCE` apagado), así que el monitor puede **contestarla él** sin que el kernel invitado se entere:
`SOT_VM_UD_SKIP` (`ud_action` 4, con `ud_ret`) hace que el invitado vea `SYSCALL` volver al instante con `RAX = ud_ret` (y `RCX`/`R11` como los deja la instrucción).  Son 12 líneas en
el kernel, repartidas entre los dos módulos (VMX y SVM).  Una política (`SYS_POLICY=<archivo>` en `build_vmm.sh`; ejemplo `tools/sys_policy.example`) decide qué se hace con cada llamada:

    <acción> <syscall|*> [<errno>] [<glob>]       deny | pause | allow; gana la primera regla que casa

`deny` devuelve `-errno` (EPERM por defecto), `pause` detiene al invitado (0x14 por la consola lo reanuda) y la llamada sigue, `allow` corta la búsqueda.  El glob se compara con la ruta que
nombra la llamada (`open`, `openat`, `execve`, `unlink`, `rename`, `stat`...).  Una llamada denegada sale en la traza con `status_code` `-errno` y `disposition` **Blocked** (OCSF); sin
`TRACE` solo se escriben las denegadas.  Probado con Alpine: negar el `open` de `/proc/cpuinfo` hace que el `init` no vea nada y siga (test en `qemu_test.sh`).

**Límites**: solo llamadas de 64 bits por `SYSCALL`; los argumentos que no son rutas (un `connect` a una dirección) no se pueden filtrar todavía (para la red está la política de red); un
`execve` denegado devuelve el error al programa que lo llamó, no mata al proceso.  Con una política activa el costo de dos salidas por syscall es el mismo que el de la traza.

### Perfiles de conectividad: que el invitado crea que tiene internet (2026-11-13)

`serve <host> 80 ncsi` contesta lo que la comprobación de conectividad de Windows quiere leer (`GET /connecttest.txt` → `200 OK`, `Microsoft-IIS/10.0`, cuerpo exacto `Microsoft Connect Test`),
y `serve <host> 80 204` lo que esperan las de Ubuntu, Android y Chrome (un `204 No Content` vacío).  Con `serve www.msftconnecttest.com 80 ncsi` Windows 10 (21H2, OOBE) **cambia de
comportamiento**: sin el perfil la página «Let's connect you to a network» se queda; con él Windows se da por conectado, salta esa página sola y pasa a «Now we have some important setup
to do», y empieza a llamar a Microsoft.  Lo que se ve en el OOBE de un Windows recién instalado, dos minutos después de llegar a él, todo por TLS al sumidero y con su SNI:
`www.msftconnecttest.com` (la comprobación), `settings-win.data.microsoft.com` (telemetría), `login.live.com` (cuenta Microsoft), `fs.microsoft.com` y `slscr.update.microsoft.com`
(Windows Update); más las difusiones NBNS, mDNS, LLMNR y SSDP de arranque.  Es la huella de red de un Windows 10 «en línea» sin haberle dejado salir.

Para reproducirlo: `NET=e1000 NET_POLICY=<archivo con esas reglas> ISO=<vacío> DISK=media/premade.img DISK_SNAPSHOT=1 DEBUG=1 AHCI=only RAM_MIB=2000 tools/run_windows.sh`, y Enter tres veces por la
consola (`mouse.py key '\r'`) desde la página de la región.

## Windows: traza de syscalls con proceso (nivel: medido en una corrida, Windows 10 LTSC 19044, VMX)

`GUEST_OS=windows TRACE=json`: los números de servicio se nombran con `root/vmm_ntnames.h` (generado por `tools/gen_ntnames.py ntdll.dll win32u.dll`; 5412 entradas, incluye NtUser*/NtGdi*), y el proceso sale de la lista EPROCESS: con KVA shadow el CR3 de usuario no mapea el kernel, así que el monitor recuerda el último CR3 visto en modo kernel (salidas de E/S, EPT), busca ntoskrnl.exe en memoria (imagen PE con directorio de exportación «ntoskrnl.exe»), lee `PsInitialSystemProcess` y recorre `ActiveProcessLinks` comparando DirectoryTableBase/UserDirectoryTableBase con el CR3 de la syscall. Offsets de builds 19041-19045. Medido en una segunda corrida: 59 138 eventos y 0 con pid 0 (en la primera, con el campo equivocado, eran el 17 %). Dos correcciones salieron de ahí: `UserDirectoryTableBase` está en 0x388 de KPROCESS (no 0x280; los procesos con KVA shadow entran por ese CR3, que es el DirectoryTableBase menos 0x1000 o similar), y el CR3 de kernel guardado se reemplaza sólo si por él se puede leer la imagen de ntoskrnl (el de un proceso que ya terminó, o el de la trampolina de entrada, no sirve). `ps` de la consola del operador recorre la misma lista. No probado en otras builds ni en AMD.

## La consola del operador (el paralelo de sotShell para un guest bajo el hipervisor)

Nivel: probada con un guest Linux (Alpine) bajo VMX en la suite (`tools/qemu_test.sh`, etapa «operator console»); no probada con Windows, ni con `fds` y `net`, ni en AMD.

`Ctrl-]` (byte `0x1D`) en la consola serie abre una línea de comando; Enter la ejecuta (`0x03` la descarta). El VMM contesta con líneas que empiezan con `op: `. Funciona con el guest corriendo y con el guest detenido (`pause`), y lo que dice del guest lo lee desde afuera, igual que la traza. Es un canal dentro de la misma serie, no un COM2: un segundo puerto necesitaría código en el kernel, que está cerca de su presupuesto.

| Comando | Qué hace |
|---|---|
| `status` | estado (corriendo / detenido), SO, si se encontraron las estructuras del kernel, contadores de la traza, líneas no escritas, reglas de red |
| `ps` | procesos del guest: Linux por la lista de tareas del kernel (sin hilos del kernel); Windows por la lista EPROCESS |
| `fds <pid>` | descriptores que el monitor conoce de ese proceso (necesita `TRACE=json`; sólo procesos que hicieron alguna syscall que el monitor vio) |
| `pause`, `resume` | lo mismo que `0x15` y `0x14` |
| `sys list`, `sys clear`, `sys <deny\|allow\|pause> <syscall\|*> [errno] [glob]` | reglas de syscalls en caliente, delante de las demás (la primera que coincide gana); necesita `TRACE=` |
| `net list`, `net clear`, `net <acción> <host> [puerto\|*] [perfil]` | reglas de la red sintética en caliente; necesita `NET=` |
| `quiet list`, `quiet add <nombre>`, `quiet del <nombre>` | procesos cuyas líneas de la traza JSON no se escriben (hasta 8; se suman a `TRACE_QUIET=` de compilación) |
| `trace on`, `trace off`, `trace status`, `trace on-name <host>` | arma o apaga la intercepción de syscalls con el guest corriendo; `on-name` la arma la primera vez que el guest resuelve ese nombre (acepta `*.suffix`; necesita `NET=`). `trace off` también detiene las reglas `sys`, que dependen de la intercepción |

Para usarla de forma interactiva con Ubuntu, en una sola terminal: `ISO=<iso> tools/ubuntu_console.sh [log]` arranca la VM, muestra lo que dice el guest (`tools/guest_view.py`) y le manda tu teclado; `Ctrl-]` y un comando hablan con el monitor, `Ctrl-\` sale y apaga la VM. Las teclas se retienen hasta que la VM termina de escribir la línea de GRUB (cerca de un minuto). Probado con un terminal simulado (teclas retenidas y luego reenviadas, `op:` en pantalla, salida limpia); con Ubuntu real, pendiente. A mano, en dos terminales: `INTERACTIVE=1 tools/run_ubuntu.sh <log>` y `tools/guest_view.py <log>`.

Por qué un visor y no `grep`: la consola serie lleva dos flujos mezclados (lo que dice el guest, y lo que escribe el monitor: mensajes, eventos OCSF, respuestas `op:`), y el instalador de Ubuntu dibuja una pantalla completa con códigos de terminal (incluido el cambio de juego de caracteres de líneas, Shift-Out/Shift-In), que no está hecha de líneas: un filtro por líneas lo corta y deja el terminal en modo de dibujo de líneas (todo se ve como símbolos). Con `TAG=1` (lo pone `run_ubuntu.sh`), cada línea del monitor empieza con el byte 0x1E y la del guest no; `tools/guest_view.py` descarta de un 0x1E al fin de esa línea y pasa el resto sin tocarlo. `--events` muestra también los eventos, `--all` todo, `--legacy` es para logs sin marca (corta una pantalla completa). Medido con un guest Alpine y con datos sintéticos (Shift-Out/Shift-In y una línea del monitor en medio de una línea del guest); con Ubuntu, pendiente de que lo pruebes tú.

Límites: `ps` y `fds` en Linux dependen de que el monitor haya encontrado el BTF del kernel; `fds` no ve procesos que aún no hicieron syscalls; las reglas añadidas en caliente no se guardan; los comandos no tienen autenticación (quien tiene la serie del VMM tiene la consola).

Evaluación (costo por syscall, tamaño de la base de confianza, rastros que ve un guest, y qué se puede y qué no afirmar): `docs/vmi-evaluation.md`.

### Traza bajo demanda

`TRACE_START=off` arranca el monitor con la intercepción apagada: el guest arranca sin ninguna salida por syscall (el costo medido es el de QEMU/KVM sin monitor, 203 contra 202 ciclos por syscall: `docs/vmi-evaluation.md`), y se arma con `trace on` de la consola del operador, o sola la primera vez que el guest resuelve un nombre (`trace on-name`): la red sintética se ve sin interceptar ninguna syscall, así que esperar ese evento no cuesta nada. El kernel ya soportaba encender y apagar `trace_sys` en cada `VM_RUN` (VMX y SVM); el cambio es del VMM. Medido con un guest Alpine bajo VMX en la suite (etapa «trace on demand»): 0 líneas durante el arranque, líneas tras `trace on`, ninguna más tras `trace off`.

Límites: una syscall que ya había entrado cuando se arma puede devolver sin entrada pareada (cuenta como «never came back»); los nombres de proceso tardan unos segundos en aparecer hasta que el monitor encuentra el BTF; no está probado armar a mitad de camino con Ubuntu ni con Windows.
