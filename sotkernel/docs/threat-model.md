# sotKernel · modelo de amenazas (F0)

Qué puede hacer y medir el código que corre dentro de una celda, qué responde el kernel y qué
**no** se puede ocultar. Fuente: roadmap apéndice C, ordenado por vector. `[VERIFICAR]` = falta
contrastar con el SDM o medir en HW.

## Atacante

- Corre dentro de una **celda**: ring 3 (Modo N) o, si hay Modo V pleno, también ring 0 non-root.
- Quiere (a) **saber que está en un sandbox o un señuelo** y comportarse distinto, (b) **escapar**
  al host o a otra celda, (c) **degradar** el host (DoS), (d) **envenenar la telemetría**.
- Puede: leer relojes y contadores, ejecutar CPUID/MSR/instrucciones privilegiadas, medir latencias
  de memoria/TLB/caché, hablar por red, lanzar muchos hilos y celdas hijas.
- **No puede** (fuera de alcance de v1): ataques físicos, firmware/ME/SMM, DMA sin IOMMU (no hay
  dispositivos asignados), canales laterales entre celdas más allá de los listados abajo, y el
  operador (es de confianza).

## Vectores de detección y respuesta

| Vector | Respuesta del kernel | Residual |
|---|---|---|
| RDTSC / RDTSCP | **hecho (Modo N), solo para los hilos con `SOT_TCB_VTSC`** (los guests de LucAs): `CR4.TSD` por hilo y emulación sobre un reloj virtual que no avanza mientras trabaja el kernel; dos `RDTSC` seguidos dan ~24 ticks y `RDTSC`/`CPUID`/`RDTSC` ~180 bajo KVM, donde el real da ~10 000. Modo V: sin implementar | cada lectura es un trap; un bucle que solo lee `RDTSC` hace correr el reloj virtual más lento que el real; hay un único reloj para la máquina |
| Timing de CPUID | tabla `t_nativo` calibrada en metal por hoja | jitter |
| Contenido de CPUID | **hecho (Modo N, bajo KVM):** CPUID faulting; ring 3 no ve el bit de hipervisor (hoja 1, ECX 31) ni «KVMKVMKVM» (hoja 0x40000000, responde como una CPU Intel sin hipervisor: los datos de la última hoja básica). **Perfil POR CELDA, hecho:** cada hilo lleva su `struct sot_cpu_profile` (`SOT_CFG_CPUPROF`) y CPUID contesta desde él — la **firma** (hoja 1 EAX: familia/modelo/stepping) y la **marca** (hojas 0x80000002..4), que es la línea `model name` de `/proc/cpuinfo`. Los datos vienen de ARRIBA, de la misma identidad que alimenta cpuinfo y la tabla SMBIOS (`src/lucas/hw_identity.h`, `dave/deception/hw_persona.h`), no de una tabla duplicada en el kernel. Esconder el hipervisor y elegir el modelo son **dos ejes**: una caja NT esconde, una Linux admite ser invitado KVM, y las dos muestran el procesador que declara su persona. Un hilo **sin** perfil no paga nada: CPUID no le falla y ve el del anfitrión. Mutante `MUT_CPUID_HOST_MODEL`. **Y el sondeo QUEDA CONTADO:** cada hilo lleva cuantas veces le emularon `RDTSC`/`RDTSCP` y `CPUID` (`probe_rdtsc`/`probe_cpuid` en sched.h, leidos por `SOT_OBJ_TCB_PROBES`), orch los muestrea cada 256 faltas y emite `SG_EV_ENV_PROBE` -> hallazgo OCSF 2004 `sandbox-evasion` en el NDJSON. Antes el kernel atrapaba las dos instrucciones y las contestaba **en silencio**: la pregunta mas delatora que hace un atacante era la unica que no dejaba rastro. Mutante `MUT_NO_PROBE_COUNT`. Asimetria dicha: `CPUID` se cuenta para toda celda (todas tienen perfil), `RDTSC` solo para las cajas NT, porque sin `CR4.TSD` la instruccion no falla y el kernel no la ve -- trampearla solo para contar le cambiaria el tiempo a la celda, que es justo lo que no se puede hacer. Sin CPUID faulting (emulador TCG, CPU vieja) no se puede ocultar y el kernel lo dice al arrancar. `cpuid_raw=1` lo apaga | **los flags y la caché siguen siendo los del host** (hoja 1 ECX/EDX, hoja 4): un programa que cruce el modelo con el juego de flags o con el tamaño de caché ve la diferencia; `cpuevade.exe` lee la marca y el gate la compara con la tabla SMBIOS |
| Probes de MSR | `#GP(0)` como HW real; `IA32_VMX_*` dan `#GP` | — |
| `INVD` / `WBINVD` | `INVD` = NOP (como KVM/Xen); `WBINVD` = NOP mientras no haya dispositivos no coherentes | INVD solo lo ejecuta ring 0: favorece V-split |
| TSC-deadline | no se pasa el MSR: se intercepta y se emula con offset y multiplicador (aritmética de 128 bits) | jitter del timer emulado |
| `RDTSCP`/`RDPID`/`TSC_AUX` | control "Enable RDTSCP" coherente con el CPUID; `TSC_AUX` por vCPU, coherente con x2APIC ID, `getcpu` y `GetCurrentProcessorNumber` | codificación de Windows `[VERIFICAR]` |
| Semántica de instrucciones | perfil ⊆ host; fuzzing diferencial metal vs celda | instrucciones que el perfil oculta pero el HW ejecuta |
| Depuración (TF, DR, INT3) | comportamiento de HW real | — |
| `KUSER_SHARED_DATA` / vDSO | derivados de `vtsc` (un solo dominio de tiempo) | — |
| Hilo contador en memoria | **no mitigable** | **declarado** |
| RDPMC, APERF/MPERF, UMWAIT/TPAUSE | bloquear o virtualizar donde se pueda | **declarado** |
| Timing de TLB/caché con EPT (walk 2D) | no mitigable por completo | **declarado** |
| El plano de gestión (web + SIEM) | fuera del kernel. El **contrato de eventos, el modelo de amenaza propio, el catálogo de operaciones y el protocolo del canal de control** están en `docs/management-plane.md`. Lo que ya es ejecutable: el flujo de auditoría (COM2) es NDJSON **puro**, JSON y UTF-8 válidos siempre, líneas acotadas a 1024 B y validadas contra un esquema cerrado (`tools/sottrace_schema.py`). Cerrado al escribirlo: un nombre de archivo de bytes de control cortaba la línea y borraba `sot_kind`/`conn_id`/`parent_uid` del propio evento del atacante, y un byte `0xFF` producía UTF-8 inválido | **la invisibilidad del canal de control no está verificada por ningún test** (hoy es estructural: capacidades + tablas sintéticas fijas); el drenaje síncrono de COM2 es una señal de tiempo para una celda Linux y no está medida |
| Daemon del host del plano de gestión (`host/sothostd`) | fuera del kernel. **Hecho (Fase 1):** envuelve la VM por QMP; la VM **sobrevive al daemon** (grupo de procesos propio) y se readopta; disco = overlay qcow2 por instancia (habilita snapshots y no toca la imagen dorada; se niega a arrancar si la dorada cambió); escucha solo en loopback con `Host`/`Origin`/token anti-CSRF y CSP estricta; la consola al navegador pasa por una **lista blanca** de secuencias de escape (T1: una consulta del terminal hace que xterm.js escriba en la consola del operador); `console.input` nace apagada y se descarta en el servidor; `hostfwd` siempre en loopback salvo `expose = true`; log de auditoría con hash encadenado; QMP jamás por TCP ni reenviado crudo. Probado contra la VM real y en un Chrome real | **sin autenticación hasta la Fase 7**: el token anti-CSRF viaja en el HTML de `/`, así que frena a una página ajena pero **no a otro usuario del mismo host** (loopback no es un límite entre usuarios); el invitado de hoy **no atiende el apagado ACPI**, así que el único apagado limpio es teclear `poweroff` en la consola (`admin`); la cola truncada del log de auditoría no se detecta con la cadena sola |
| Procedencia de los eventos (¿qué causó qué?) | fuera del kernel: sottrace. **Hecho:** cada evento lleva `id` global y monótono y `parent` = **el último evento de su misma conexión** (`ring_publish`, el unico punto por donde pasan todos). La conexión es el hilo de la historia del atacante y un `fork` la hereda, así que la cadena sigue la conversación y no el hilo. La celda le presta su conexión a los 11 emisores que no la reciben por parámetro (`cow_session`), o la cadena solo tendría los eventos de red. Colisión de ranura en la tabla de últimos: la cadena se corta y **se cuenta** (`sottrace_conn_chain_breaks`), nunca en silencio. Medido: 159 enlaces de 160 eventos de sesión, 0 cruzando conexiones (`tools/causal-chain-gate.sh`) | un evento sin conexión no tiene padre, y eso se dice con 0 en vez de inventarle uno; el orden por TSC admite empates, así que el id es lo único que ordena |
| Artefactos de entorno (registro, WMI, procesos, MAC) | fuera del kernel: daVE y `synth-srv`. **Persona Linux, hecho:** la identidad de hardware vive en `src/lucas/hw_identity.h` (DMI, MAC, CPU, UUID) y ya no dice QEMU/OVMF/`52:54:00`; las superficies (DMI↔dmesg, MAC↔sysfs↔IPv6, disco↔diskstats↔partitions↔mounts, cmdline↔dmesg, buses PCI y virtio↔`/proc/modules`↔dmesg) coinciden, y la **tabla SMBIOS** de `/sys/firmware/dmi/tables` —la que lee `dmidecode`— sale del mismo constructor y de la misma identidad; comprobado por `tools/fidelity-vm-gate.sh`, que corre el `dmidecode` REAL del anfitrión sobre los bytes del guest. **Persona Windows, hecho:** la identidad de la máquina vive en `dave/deception/hw_persona.h` y la cuentan tres puertas coherentes entre sí: el registro (`SystemBiosVersion`, `Identifier` de `HARDWARE\DESCRIPTION\System` y el disco de `HARDWARE\DEVICEMAP\Scsi`, reescritos en sitio por la política «sandbox limpio»; la honey los deja), y la **tabla SMBIOS** que devuelve `NtQuerySystemInformation(SystemFirmwareTableInformation, 'RSMB')` — lo que leen `GetSystemFirmwareTable` y WMI (`Win32_BIOS`, `Win32_ComputerSystem`) —, construida por `dave/deception/smbios.c`. La **red** también: `Control\Class\{4d36e972-…}\0000` y `NetworkCards\1` existen (en Windows siempre existen; daVE no tenía ninguna clave de adaptador, y *eso* era la divergencia — no el OUI de QEMU, que no se filtraba por ningún sitio porque daVE no implementa `GetAdaptersInfo` ni `\Device\Nsi`), y la política limpia reescribe `DriverDesc`, `Description`, `ProviderName`, `ComponentId` y `NetworkAddress`: la placa que nombra la descripción es la que nombra el par VEN/DEV, y la MAC deja de llevar el OUI de QEMU. 20 comprobaciones en `tools/dave-hwident-gate.sh` | la MAC en el cable es la del lanzador; la MAC de la persona es de administración local, no un OUI de Intel, así que quien traduzca OUI→fabricante y lo compare con `DriverDesc` ve la diferencia (anotado en `hw_persona.h`); una muestra que llame a `GetAdaptersInfo` no encuentra `iphlpapi`, que es otra divergencia: falta la superficie, no miente; el perfil de CPU ya es coherente (ver la fila de CPUID): el procesador que ve CPUID es el que declara la tabla SMBIOS de la misma persona |
| Fuentes de tiempo externas (NTP) | `synth-srv` coherente con `vtsc` | — |

## Amenazas al kernel (no solo a la fidelidad)

| Amenaza | Defensa | Invariante / prueba |
|---|---|---|
| Un cap viejo resucita tras reutilizar una arena | epoch por arena, no se reinicia al reusar | I5 · `test_arena.c` (mutación: reset del epoch) |
| Retype fuera de la arena o con overflow de tamaño | aritmética con `__builtin_*_overflow` | I1, I2 · `test_arena.c` |
| Memoria sucia entre celdas | zero-on-retype | Z · spec (mutación `retype_no_zero`) |
| Un hilo de una arena muerta se reanuda | validar epoch en todo dequeue y retorno a user | I5 · spec + `BklIpi-noepoch` |
| Deadlock de BKL con IPI de shootdown | `arena_kill` publica y vuelve; el spin sondea el mailbox; la salida del kernel drena el mailbox | I6 · `BklIpi.tla` (defecto: deadlock) |
| Reap con una CPU con estado viejo | reap solo con todos los acks | I6 · `BklIpi-reap` |
| Listas intrusivas cruzando arenas | una lista guarda handles, no punteros; el dueño es quien duerme | I4 · spec (mutación `sleeper_cross_arena`) |
| SYSRET con RIP no canónico | verificar antes de `sysretq`, `iretq` si no | F5 |
| `WRPKRU` desde ring 3 | MPK **no** es frontera contra código hostil (D2); frontera = CR3+PCID | diseño |

## Residuales que el paper debe declarar (no eliminables)

1. Un hilo contador en memoria mide tiempo sin ninguna instrucción interceptable.
2. El costo de un VM exit deja una constante calibrada más jitter, detectable con muchas muestras.
3. Los walks EPT de 2 niveles cambian el timing de TLB/caché.
4. Estas tres se reducen (CPUs aisladas, SMT off, menos exits) pero no desaparecen.
