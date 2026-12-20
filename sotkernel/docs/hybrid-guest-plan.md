# sotHyper híbrido: Linux y Windows con control donde importa · plan para Claude Code

Estado al 2026-12-19. Escrito leyendo `sotomayorlucas/sotOs` en `2cb43ef` (main) y fuentes
públicas citadas al final. Destino sugerido en el repo: `sotkernel/docs/hybrid-guest-plan.md`.
Nada de esto se compiló ni se corrió: es diseño, y cada paso trae el criterio que lo valida.

---

## 0 · Respuesta corta a «¿y Windows?»

Con Windows perdés la palanca de compilar el kernel invitado, así que el control se arma en
tres planos que no necesitan tocar el código de Microsoft, ordenados de más a menos robusto:

1. **Debajo del SO (agnóstico).** Disco, red, firmware y CPU los sirve sotOs. El tier 2
   (escrituras efímeras por sesión + Internet sintético) sale de acá, igual para Linux y
   Windows, y es lo que menos se puede detectar o romper desde adentro.
2. **Introspección sin agente (VMI).** Trampas de EPT en un puñado de funciones de
   `ntoskrnl.exe`, ubicadas con los símbolos públicos (PDB) del build exacto. Es lo que hace
   DRAKVUF sobre Xen. No modifica la memoria del invitado, así que PatchGuard no tiene qué ver.
3. **Agente dentro del invitado (opcional, acotado).** Un minifilter + callbacks documentados
   (`PsSetCreateProcessNotifyRoutineEx`, `CmRegisterCallbackEx`, WFP) es el «LSM de Windows».
   Pero la firma lo limita: en Windows Server ≥2016 solo cargan drivers firmados vía HLK/WHQL,
   y la firma por attestation (que pide certificado EV) solo vale en Windows 10/11 de
   escritorio. No es el primer camino.

daVE queda para detonar muestras sueltas, donde querés decidir cada `Nt*` y la
compatibilidad que hace falta es chica. Para que un señuelo Windows «sea» un servidor, el
camino es una VM con Windows real.

Lo que propuso Gemini de deshuesar la PC legacy **no aplica a Windows**. Windows no arranca
por PVH, necesita UEFI, ACPI y un controlador de disco con driver inbox (AHCI o NVMe). Por eso
`vmm_pc.c`, `vmm_acpi.c` y `vmm_ahci.c` se quedan. La micro-VM PVH + virtio puede ser un
segundo perfil, solo para Linux.

---

## 1 · Lo que hay hoy (leído del código)

- sotHyper = módulo VMX/SVM en `sotkernel/core/arch/x86_64/{vm,vm_cpu,vmx,vmx_vm,svm,svm_vm}.c`
  (≈1935 líneas en esos seis archivos; `vm-integration-design.md` dice 2182 contando `.S`/`.h`,
  tope nominal 3000) más el VMM de anillo 3 `sotkernel/root/vmm_*.c` (≈4660 líneas).
- Ya resuelto: el invitado no ve el hipervisor (CPUID), el costo de las salidas está
  descontado del TSC, Intel y AMD comparten `struct sot_vm_run`, Linux llega a init.
- **Windows**: `tools/run_windows.sh` arranca Win10 LTSC 2021 por OVMF (UEFI) y Setup llega a
  particionar. No instala ni arranca un sistema instalado.
- La ABI de VM (`include/sotk/abi.h`, `SOT_OBJ_VM_*`) tiene una sola razón de salida de
  memoria: `SOT_VMEXIT_EPT` = «el invitado tocó una GPA sin mapear» (MMIO). **No hay permisos
  por página, ni salida por violación de permisos, ni single-step.** Sin eso no hay VMI.
- Una VM, una vCPU, estado estático, el VMM reemplaza a root (pasos V1–V7 del diseño vigente).
- No hay NIC emulada en el VMM.
- daVE tiene hitos hasta win32k, .NET/CoreCLR y Mach-O: es el mismo pozo de compatibilidad que
  LucAs, más hondo. El hallazgo F1 (`KUSER_SHARED_DATA`) muestra que hay engaño que ninguna
  `Nt*` puede cubrir.

---

## 2 · Arquitectura propuesta

```
            ┌─────────── política / engaño (sotguard, orch, net-synth, sotFS) ───────────┐
            │                                                                             │
   Linux propio (LSM sot) ── hypercall autenticada ─┐                                     │
   Windows real ─────────── trampas EPT + símbolos ─┼─> VMM (anillo 3): introspección ────┘
                                                    │        decodifica, decide, aplica
                    sotKernel (anillo 0): permisos EPT, salida por violación, single-step
   Debajo de ambos: disco (sotFS, CoW por sesión) · NIC → net-synth · ACPI/SMBIOS de la persona
```

Principio: **el anillo 0 gana mecanismo, nunca política ni parseo.** Toda la interpretación
del invitado (page walk de CR3, `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, tablas de offsets)
vive en el VMM, que es anillo 3 y no cuenta en el TCB. El PDB se parsea **offline en el host**
(Python propone) y el VMM solo consume una tabla chica y cerrada que valida contra la imagen
real del kernel invitado (verificador exacto).

### Linux
Kernel propio con un LSM mínimo (`security_file_open`, `security_bprm_check`,
`security_socket_connect`, `security_mmap_file`) que hace `VMCALL`/`VMMCALL`. Dos condiciones
que hoy no están:
- Una hypercall que no venga de la página de código del LSM tiene que recibir `#UD`, igual que
  en hierro. Si no, cualquier proceso detecta el hipervisor con un `VMCALL`. Esto choca con el
  invariante 1 y necesita su gate y su mutante.
- Las páginas del LSM quedan protegidas por EPT (solo ejecución o de solo lectura) contra un
  root hostil dentro del invitado.

Alternativa sin hypercall: la misma trampa EPT que para Windows, sobre los hooks LSM. Los
símbolos se conocen porque el kernel es tuyo. Conviene que Linux y Windows compartan el camino
de trampas y que la hypercall sea una optimización medida, no el diseño base.

### Windows
- Objetivos realistas: **Windows Server 2022/2025** (la doc de Microsoft dice que TPM y
  Secure Boot solo hacen falta para ciertas funciones) y **Win10 LTSC 2021** (ya probado en
  `run_windows.sh`). Windows 11 exige TPM 2.0 y Secure Boot: hace falta un vTPM en el VMM.
  Se posterga.
- VBS/HVCI: con VMX oculto, Windows no puede levantar su propio Hyper-V y VBS queda apagado.
  Es coherente con un servidor sin Secured-core, pero delata en un señuelo que diga ser
  Secured-core. Lo decide la persona.
- Puntos de trampa, todos en `ntoskrnl` y no en ntdll (el `syscall` directo saltea ntdll):
  creación de proceso (`PspInsertProcess` o el callback interno equivalente), carga de imagen,
  apertura de archivo (`IopCreateFile`/`IoCreateFileEx`), registro (`CmpCallCallBacks` o
  similar), red (`AFD`/`tcpip` es más difícil, porque son drivers aparte). **Los nombres
  internos cambian entre builds: la tabla por build es obligatoria y se elige midiendo.**
- El engaño activo vía VMI se limita a lo que se puede hacer en una frontera de función:
  forzar el valor de retorno (`STATUS_ACCESS_DENIED`, `STATUS_OBJECT_NAME_NOT_FOUND`), reescribir
  un argumento (redirigir una ruta) o registrar. El **contenido** falso (archivos señuelo,
  historial, credenciales trampa) se planta **offline** en la imagen de disco de la persona y
  se sirve por bloques con CoW por sesión.

---

## 3 · Lo que no se sostiene o hay que medir antes (abogado del diablo)

1. **AMD rompe el invariante 4 para VMI.** AMD RVI no separa lectura de ejecución (no hay
   páginas solo-ejecución), no tiene Monitor Trap Flag ni altp2m (Dangl, Sentanoe, Reiser,
   2023). El workaround es single-step con `RFLAGS.TF` + intercepción de `#DB`, con cuidado de
   PUSHF/POPF y DR6. Ese trabajo reporta overhead ≈2.6× mayor en AMD que en Intel en su
   microbenchmark. Hay parches de KVM para GMET/MBEC en 2026 que no revisé en detalle: verificar
   si cambian esto. **Decisión necesaria:** o VMI se hace con un mecanismo común a los dos
   (NX por página + single-step, sin breakpoints), o se escribe la excepción al invariante 4.
2. **Granularidad 4 KiB.** Una trampa en una página caliente de `ntoskrnl` dispara salidas por
   cualquier código vecino. En el mismo trabajo, `getpid` con un breakpoint VMI pasó de ≈17,8 M
   a ≈7,4 k llamadas/s (UnixBench, Intel). Ese es el orden de magnitud a temer. Hay que medirlo
   en sotHyper con carga real antes de elegir puntos.
3. **«Indetectable» no.** El TSC compensado cubre `rdtsc` local. No cubre el tiempo medido
   desde afuera (un atacante que cronometra respuestas por la red) ni el HPET/ACPI PM timer si
   no se compensan también. El NIC emulado y el controlador de disco tienen IDs PCI que hay que
   elegir para que coincidan con la persona. Lo honesto es medir con oráculos públicos (pafish,
   al-khaser) y hablar de «no detectado por X en N corridas».
4. **PatchGuard.** No ve trampas que no escriben memoria (NX o permisos de EPT). Si en Intel se
   pasa a breakpoints en página sombra, hay que garantizar que una lectura nunca vea el `int3`.
   No sé si PatchGuard mide timing o verifica MSRs como `LSTAR`: no tocar `LSTAR`.
5. **Instalar Windows bajo sotHyper es el cuello de botella real**, no la introspección. Atajo a
   probar: instalar bajo QEMU/KVM con **el mismo modelo de dispositivos** (OVMF, AHCI, la misma
   NIC) y arrancar la imagen instalada en sotHyper. Es una hipótesis: Windows suele tolerar el
   cambio de ACPI/SMBIOS, pero hay que comprobarlo.
6. **Una vCPU.** Un servidor Windows con 1 vCPU es raro y delata. Varias vCPU dependen de
   `smp-design.md` (V5b).
7. **Presupuesto de anillo 0.** 2182/3000 hoy. V4 suma ≈200. Permisos EPT, salida por violación
   y single-step en los dos fabricantes tienen que entrar en lo que queda. Se mide con
   `just sotkernel-loc`, no se estima.
8. **Estado del arte.** VMI sin agente sobre Windows ya existe (DRAKVUF, LibVMI). El aporte de
   sotOs no es la técnica, es la integración con tiers, sotFS y net-synth bajo un TCB medido.
   Antes de escribir el lector de PDB, evaluar reutilizar los perfiles ISF de volatility3 como
   formato de entrada.

---

## 4 · Fases

Se apoya en V1–V7 de `sotkernel/docs/vm-integration-design.md` (no se rehacen). Agrega tres
series: **I** (primitivas de introspección), **W** (Windows), **L** (Linux propio). Cada ítem es
de un commit o de una serie corta, con su gate y su mutante.

### F0 · Medir y decidir (sin código de anillo 0)
- F0.1 Escribir el ADR `docs/decisions/0009-hybrid-guests.md` con las decisiones de §5.
- F0.2 Línea base: tasa de salidas por razón con Linux invitado bajo carga (`exits_cpu` + las
  que llegan al VMM), en la PC de desarrollo (Intel, KVM anidado). Anotar la máquina.
- Hecho cuando: el ADR existe y tiene una tabla de salidas/s medida.

### V1 → V3 tal como están diseñados
Son prerequisito: módulo en la imagen apagado, VMM como programa de libsot, pruebas de host
del modelo de dispositivos (en particular AHCI, ACPI y HPET, porque Windows los usa).

### W1 · Un Windows instalado arranca en sotHyper
- W1.1 Probar el atajo de §3.5: imagen instalada bajo QEMU/KVM con OVMF + AHCI, arrancada
  con `run_windows.sh DISK=<img>`. Registrar dónde se cae (serie, `fbdecode.py`).
- W1.2 Arreglar dispositivo por dispositivo, un commit `K3 ·` por cada uno, con prueba de host.
- W1.3 NIC emulada con driver inbox de Windows (candidata: Intel e1000e/82574L; **verificar** que
  Server 2022/2025 la traiga inbox). Lógica pura en `vmm_net.c`, con prueba de host.
- Hecho cuando: Windows llega al login con red, y pafish y al-khaser corridos adentro no marcan
  hipervisor por CPUID ni por timing de `rdtsc`. Control negativo: con `-DMUT_VMX_NO_HIDE` los
  dos lo detectan. Si el control negativo no detecta nada, el gate no vale.
- Es manual (ISO local, interactivo), no un ítem de night-shift.
- Estado (2026-12-19): W1.1 hecho, la hipótesis del atajo se cumple en este caso.
  `sotkernel/tools/install_windows_kvm.sh` instala Windows 10 LTSC 2021 de evaluación bajo
  QEMU/KVM sin preguntas (OVMF, AHCI, PS/2, sin NIC; unos 9 minutos), y
  `DISK=<imagen> RAM_MIB=2560 DEBUG=1 run_windows.sh` la arranca en sotHyper: escritorio con
  sesión iniciada a los ~2 minutos, en Intel, una vez. Dónde se cayó antes: (1) el firmware no
  veía el disco porque el lanzador no activaba el AHCI; (2) `ACPI_BIOS_ERROR` (0xA5, parámetro
  2): con más de 2 GiB de RAM la ventana de memoria PCI del `_CRS` cubría RAM. Arreglados.
  El segundo se diagnosticó con I4: el monitor identificó el `ntoskrnl` en marcha con la tabla
  (`winsym_find`) y leyó `KiBugCheckData`; es la primera vez que la tabla se contrasta con un
  Windows real. **Sin comprobar:** si ese arranque fue en frío o una reanudación del apagado
  híbrido; apagado y segundo arranque; nada de W1.3 (NIC) ni pafish/al-khaser; uso con teclado
  y ratón; AMD. El `_CRS` no tiene prueba de host.
- Estado de W1.3 (2026-12-19): la tarjeta existe y Windows la usa. `sotkernel/root/vmm_net.c`
  modela una Intel 82574L (8086:10D3); el controlador de fábrica `e1i65x64.sys` está en la
  imagen de Windows 10 LTSC 2021 (comprobado en su `net1ic64.inf`; **sin comprobar** en Server
  2022/2025). Del otro lado, `vmm_netsyn.c`: una puerta de enlace sintética que contesta ARP,
  DHCP (10.77.0.15/24) y eco ICMP, y nada más; el extremo real es W3. `just test-vmm-net` con
  cuatro mutantes detectados. Visto una vez en Intel con `NET=1`: el controlador activa MSI,
  envía 303 tramas y recibe 21 respuestas sin descartes, y Windows muestra el aviso de red
  nueva. **No modelado:** descarga de sumas y segmentación (TSO), recepción partida, MSI-X,
  VLAN; no molestan a esta puerta de enlace, sí molestarán con TCP real. **Sin comprobar:**
  un ping desde dentro de Windows; pafish y al-khaser (no hay todavía por dónde meterlos);
  el control negativo `MUT_VMX_NO_HIDE`. W1 sigue abierto por eso.
- Gate de W1, primera pasada (2026-12-19, Intel anidado bajo KVM, una corrida). Las
  herramientas entran por un CD (`prepare_windows_tools.sh`, `winkvm/tools-cd/`), corren solas
  al iniciar sesión y dejan su salida en `C:\sot`, que se lee del disco con
  `winkvm/read_results.sh`. pafish v0.6 y al-khaser v1.1.0, de sus páginas de publicaciones.
  - **CPUID: pasa.** pafish: bit de hipervisor OK, fabricante OK. al-khaser: `cpuid(0x1)` GOOD,
    `cpuid(0x40000000)` GOOD.
  - **`rdtsc` simple: pasa** (pafish OK; al-khaser «Locky» GOOD).
  - **`rdtsc; cpuid; rdtsc`: FALLA en los dos** (pafish «traced», al-khaser BAD). pafish
    promedia 10 muestras con 500 ms de pausa entre cada una y exige 0 < media < 1000 ticks.
    La compensación actual resta el coste MÍNIMO observado de la salida; tras una pausa la
    salida es fría y aquí, anidado, cuesta decenas de miles de ticks con mucha variación.
    La etapa de arranque existente mide el mínimo, no la media: por eso no lo vio.
  - Otras marcas de al-khaser (29 BAD de 251 líneas) y de pafish que no son CPUID ni timing:
    un solo procesador, disco menor de 60 GB, sin SMBIOS ni sensores (WMI vacío), cadenas del
    disco y de las tablas ACPI, sin actividad de ratón, tiempo de encendido corto.
  - Red vista desde dentro: adaptador «Intel(R) Gigabit CT Desktop Adapter», 10.77.0.15 por
    DHCP, ping a 10.77.0.1 con 0 % de pérdida.
  - Defectos nuevos del modelo: Windows no ve ningún `COM1`; al apagar, el monitor no atiende
    el corte de energía (último puerto 0xB004) y el invitado queda con la pantalla en negro.
  - **Sin hacer:** el control negativo `MUT_VMX_NO_HIDE`. Sin él el «pasa» de CPUID todavía
    no vale como gate. En hardware real (sin anidar) no se ha corrido nada.
- Arreglo del `rdtsc; cpuid; rdtsc` (2026-12-19, solo Intel): el módulo hace que el procesador
  guarde el TSC del instante de cada salida, toma de ahí el reloj del invitado en ese
  instante (el ancla), atrapa el `rdtsc` siguiente y lo contesta ancla + 100 ticks, y fija el
  desplazamiento para que el reloj siga desde ahí. Reproducido antes en la prueba automática
  con un proceso Linux que mide como pafish. Anidado bajo KVM: mínimo 320–342 ticks (antes
  942–2118), mediana tras pausa 416–852 (antes 3 756–6 497). Lo que queda a la vista anidado
  es el retraso del hipervisor de abajo antes de que el sello se guarde, que este no puede
  conocer; en el metal ese retraso no existe, y **no está medido**. AMD sin tocar (H-015).
- Control negativo: `KDEFS=-DMUT_VMX_NO_HIDE run_windows.sh` no sirve tal cual con Windows:
  con el bit de hipervisor y el de VMX a la vista el kernel de Windows 10 se queda girando
  en el arranque (17 minutos, mismo `rip`, interrupciones apagadas) y no llega a correr
  nada. Hace falta un defecto más estrecho (solo el bit 31 de la hoja 1) para ese control.
- Segunda pasada con el ancla (2026-12-20, mismo Windows, Intel anidado, una corrida con
  pafish tres veces seguidas): `rdtsc; cpuid; rdtsc` «traced» en la primera y **OK en la
  segunda y la tercera**; antes, «traced» en 2 de 2. CPUID y `rdtsc` simple, OK en las tres.
  al-khaser sigue en BAD en esa prueba (diez muestras seguidas, sin pausa, media < 1000):
  una sola muestra con una interrupción del anfitrión dentro de la ventana basta, y anidado
  la ventana dura dos salidas de ~35 000 ticks en vez de las de ~1 000 del metal.
  **El gate de W1 no está cumplido:** el resultado es probabilístico aquí, no hay control
  negativo válido y no hay medida en hardware sin anidar.
- Control negativo estrecho (2026-12-20): `MUT_VMX_SHOW_HV` deja solo el bit 31 de la hoja 1
  y una hoja 0x40000000 con fabricante «KVMKVMKVM», sin el bit de VMX. Con
  `KDEFS=-DMUT_VMX_SHOW_HV` Windows 10 arranca y pafish marca «traced» los dos chequeos de
  CPUID (bit y fabricante) e imprime `Hypervisor: KVMKVMKVM`. Luego el «OK» de pafish en CPUID
  sin el defecto vale como gate. **Sin hacer:** el mismo control con al-khaser (sus chequeos
  de CPUID van en el grupo que tarda 22 minutos; el CD rápido solo corrió los de tiempo).
- **Primera medida en hardware sin anidar** (2026-12-20, Core Ultra 7 155H, ISO de
  `make_baremetal_iso.sh` con `GUEST_BZIMAGE`, un arranque, diez muestras): invitado Linux,
  `rdtsc; cpuid; rdtsc` mínimo 1442 y media 1605 ticks en caliente; tras pausa, mediana 1477,
  media 1477, peor 1480, 0 retrocesos. CPUID: sin bit de hipervisor ni VMX. Es decir: en el
  metal la medida es **estable** (el ruido de decenas de miles de ticks era del KVM de
  abajo) pero queda **por encima de 1000**, el umbral de pafish: el invariante 2 **no se
  cumple** todavía. Anidado el mínimo era 330: el sello de salida que da KVM y el que da el
  procesador no marcan el mismo instante. El núcleo iba a 1305 MHz efectivos con el TSC a
  2995 MHz (2,3 ticks por ciclo). Causa sin determinar; el cierre del kernel imprime ahora
  si los sellos se usaron y cómo se reparte el tiempo de la salida (`vm: exit stamps ...`).


### I1 · Permisos por página en EPT/NPT (anillo 0, cambia la ABI)
- `SOT_OBJ_VM_PROT(gpa, len, perms)` y razón de salida nueva `SOT_VMEXIT_EPT_PERM` con `gpa`,
  `gla` si existe, `rip`, tipo de acceso. Intel: bits R/W/X de EPT. AMD: NX y escritura de NPT
  (sin solo-ejecución).
- Hecho cuando: un invitado de prueba (`guest/init.c`) ejecuta en una página marcada NX y el
  VMM recibe la salida con la RIP exacta, en Intel. AMD queda «compila, sin ejecutar» si la
  máquina es Intel, y se dice así. Mutante: `MUT_VM_PROT_IGNORED` tiene que ser detectado.
- Necesita la decisión de §5.1.
- Estado (2026-12-19): hecho, en Intel. `SOT_OBJ_VM_PROT` (55) y `SOT_VMEXIT_EPT_PERM` (7) en
  `abi.h`; el recorrido es uno para EPT y NPT (`vm_tab_prot`, en `vm.c`). El invitado Linux
  ejecuta en una página sin permiso de ejecución y el VMM recibe una salida con la RIP y la GPA
  exactas; lo mismo con una escritura en una página de solo lectura. Etapa nueva en
  `just test-sotkernel-boot`, con `MUT_VM_PROT_IGNORED` detectado. Prueba de host
  `just test-vm-prot-unit` sobre los dos formatos de tabla. Módulo: 2282 de 3000 líneas.
  **AMD: compila, sin ejecutar**; de la rama NPT solo está probada en host la codificación de
  los bits, no la salida `NPF` ni el vaciado de TLB. El paso a paso (`step`,
  `SOT_VMEXIT_STEP`) está en la ABI y responde `-SOT_ENOSYS` hasta I2.

### I2 · Single-step invisible
- Intel: MTF. AMD: TF + intercepción de `#DB`, reinyectando si el invitado ya hacía single-step y
  limpiando DR6.BS cuando no (Dangl et al.).
- Hecho cuando: un invitado que se auto-depura con TF ve exactamente las mismas `#DB` que sin
  monitor (prueba diferencial), y el costo de un paso entra en la compensación de TSC
  (invariante 2), dentro de `SOTK_GUEST_HIDE_MAX` sin relajarlo.
- Estado (2026-12-19): hecho **solo en Intel** (bandera de trampa del monitor). La prueba usa
  I1 e I2 juntos, como lo haría la introspección: el VMM traza una página (sin ejecución; en
  cada búsqueda, ejecución para un paso; sin ejecución otra vez). Ve las 64 instrucciones de la
  página; un proceso que se autodepura con TF recibe las mismas 1900 trampas, en las mismas
  direcciones, trazado y sin trazar; y una instrucción trazada (dos salidas al VMM) le cuesta
  al proceso entre 1300 y 2400 ticks en diez arranques, bajo el tope de 4000 (KVM anidado,
  Core Ultra 7 155H). No es cero: un invitado que cronometre un bucle cerrado sobre código
  trazado lo nota. La prueba diferencial encontró un defecto antes de darse por buena: una
  interrupción inyectada en la misma entrada descartaba la trampa pendiente del invitado; ahora
  la trampa va primero. Mutantes detectados: `MUT_VMX_NO_TSC`, `MUT_VM_STEP_EATS_DB`,
  `MUT_VM_STEP_INTR_OVER_DB`. Módulo: 2330 de 3000 líneas.
  **AMD: sin implementar**; `step` responde `-SOT_ENOSYS` y el tiempo de una salida por
  permisos no se oculta allí. Es una diferencia Intel/AMD abierta contra el invariante 4 y la
  decisión 2 del ADR 0009: no se escribe a ciegas porque exige llevar bien el TF del invitado,
  PUSHF/POPF y DR6, y aquí no hay máquina donde ejecutarlo (ítem H-014).

### I3 · Biblioteca de introspección en el VMM (anillo 3, lógica pura)
- Page walk de 4 niveles desde CR3 del invitado, lectura acotada de memoria del invitado,
  decodificación de `UNICODE_STRING`/`OBJECT_ATTRIBUTES`/`EPROCESS` por offsets de tabla.
- Todo valida longitudes y direcciones (invariante 3). Fuzz en host con ASan/UBSan.
- Hecho cuando: `just test-vmm-introspect` corre con tablas de páginas sintéticas y un mutante
  que no chequea el bit Present es detectado.
- Estado (2026-12-19): hecho. `sotkernel/root/vmm_vmi.{c,h}`: recorrido de 4 niveles
  (dirección canónica, páginas de 2 MiB y 1 GiB, permisos acumulados; rechaza paginación
  apagada, heredada y de 5 niveles), lectura acotada que cruza páginas, `UNICODE_STRING`,
  `OBJECT_ATTRIBUTES` y `EPROCESS` por tabla de offsets. `just test-vmm-introspect`: invitado
  sintético, fuzz con ASan/UBSan y cuatro mutantes detectados (`MUT_VMI_NO_PRESENT`,
  `_NO_CANONICAL`, `_NO_PAGE_CROSS`, `_NO_LEN_CHECK`). Además, en la etapa de arranque el VMM
  lee con ella el código del proceso Linux a través de sus tablas reales (`vmi=1`).
  **Sin comprobar:** las tres estructuras de Windows contra un Windows real; sus disposiciones
  salen de la documentación pública de x64, y los offsets de `EPROCESS` de la prueba son
  inventados. Eso llega con I4 y W1.

### I4 · Tablas de símbolos por build (host, Python → JSON canónico)
- `tools/winsym/` descarga el PDB de `ntoskrnl.exe` por GUID+age (fuera del invitado y fuera del
  anillo 0) y emite una tabla mínima: RVA de cada función trampa y offsets de los campos usados,
  más `TimeDateStamp`/`SizeOfImage` del PE.
- El VMM ubica la base del kernel en el invitado, lee el encabezado PE y **se niega a armar
  trampas** si no coincide con una tabla conocida (falla cerrada, evento a anomaly).
- Hecho cuando: con dos builds distintos el VMM elige la tabla correcta, y con un PE alterado
  rechaza. Formato validado con las mismas reglas que PRISM: sin claves duplicadas ni campos
  desconocidos.
- Estado (2026-12-19): hecho en host, sin armar nada todavía. `tools/winsym/winsym.py`
  (`ident`, `fetch`, `table`, `emit-c`, `check`) y `sotkernel/root/vmm_winsym.{c,h}`
  (`winsym_match`, `winsym_find`). Hay una tabla real, la de Windows 10 Enterprise LTSC 2021
  de evaluación (19044.1288): `sotkernel/root/winsym/win10-ltsc2021-19044.1288.json`, 14
  funciones, 4 datos, 8 campos, armada dos veces con el mismo resultado byte a byte.
  `just test-vmm-winsym`: formato cerrado, C generado al día, dos builds, PE alterado campo por
  campo, fuzz; mutantes `MUT_WINSYM_STAMP_ONLY` y `MUT_WINSYM_FIND_ANY_BASE` detectados. Con
  `WINSYM_IMAGE=` la primera página del `ntoskrnl.exe` real coincide con la tabla generada.
  La identidad compara también `CheckSum`: mismo sello y tamaño con otra suma es otro binario.
  **Sin comprobar:** el segundo build de la prueba es sintético (una sola imagen real en la
  máquina); los RVA no se contrastaron con un Windows en marcha; el VMM todavía no llama a
  `winsym_find` ni emite el evento de rechazo, eso entra con la primera trampa (I5) y W1.
  La ISO, la imagen y el PDB son de Microsoft y quedan fuera del repositorio
  (`~/.local/share/sotos-guest/`); la tabla son números.

### I5 · Observación primero
- Trampas solo de lectura en 4–6 puntos, con eventos a sottrace/anomaly en el formato de daVE
  (evento fijo de 96 B).
- Oráculo: en una VM de laboratorio (no el señuelo), Sysmon dentro del invitado registra lo
  mismo. Se comparan conjuntos de eventos: todo `ProcessCreate` de Sysmon tiene su evento VMI.
- Hecho cuando: cobertura ≥ lo que fijes al medir por primera vez, y salidas/s medidas bajo una
  carga real (instalar un paquete, compilar algo, un escaneo SMB). Si una página caliente hunde
  el rendimiento, se mueve el punto, no se relaja el umbral.

### I6 · Engaño activo en frontera de función
- Política por tier: tier 0 observa; tier 1 hace que la escritura «funcione» contra la capa
  efímera (eso ya lo hace el disco, W2); tier 2 fuerza retornos o redirige rutas según sotguard.
- Hecho cuando: un programa que abre `C:\secreto.txt` recibe lo que la política diga, en N
  corridas, y el mismo programa con el monitor apagado ve el archivo real (control).

### W2 · Disco servido por sotOs (= V6 para Windows)
- Imagen base de la persona en sotFS, CoW por sesión. Contenido señuelo plantado offline con
  una herramienta de host (por ejemplo `ntfs-3g`/`wimlib`, fuera del TCB).
- Hecho cuando: tras una sesión que escribe y borra, el archivo base tiene el mismo hash.

### W3 · Red a net-synth (= V6)
- La NIC de W1.3 con el otro extremo en sotNet, con la política de egreso de la caja.

### L1–L3 · Linux propio
- L1 Perfil micro-VM: PVH + virtio-blk/virtio-net (o virtio-fs si querés granularidad por
  archivo en sotFS), sin PIC/PIT/IDE. Solo para Linux.
- L2 LSM `sot` en el kernel invitado, con los mismos eventos que I5.
- L3 Hypercall autenticada por página de código, con `#UD` para todo lo demás, y su mutante.

### V7 · Plano de gestión
Como está diseñado, más: la persona elige SO, build, IDs PCI, DMI y si hay VBS.

---

## 5 · Decisiones que necesita Lucas antes de I1

1. **Cambio de ABI** en `abi.h` (`VM_PROT`, `SOT_VMEXIT_EPT_PERM`, single-step). Las reglas del
   agente prohíben tocarla sin que el ítem lo diga explícitamente.
2. **Paridad Intel/AMD para VMI.** Mecanismo común (NX + single-step) o excepción escrita al
   invariante 4.
3. **Builds de Windows objetivo** (Server 2022/2025, Win10 LTSC 2021) y si Windows 11 entra
   (implica vTPM).
4. **Agente firmado sí o no.** Si sí: solo escritorio, con attestation (certificado EV de quién).
5. **Alcance de daVE.** Congelar en detonación de muestras y dejar de perseguir compatibilidad
   amplia (win32k, .NET), o no.

---

## 6 · Prompt de arranque para Claude Code

> Trabajás en `sotomayorlucas/sotOs`. Antes de nada leé `.claude/skills/sothyper/SKILL.md`,
> `.claude/agents/sothyper-dev.md`, `sotkernel/docs/vm-integration-design.md`,
> `sotkernel/docs/tcb-budget.md` y este plan (`sotkernel/docs/hybrid-guest-plan.md`).
> Tarea: F0 completa y después V1. No toques `sotkernel/include/sotk/abi.h` ni empieces I1
> hasta que el ADR 0009 tenga las cinco decisiones de §5 firmadas por Lucas. Un ítem por
> commit, con su gate y su mutante. Compilá con y sin `SOTK_VMX=1`. Informá con el formato de
> `sothyper-dev.md`, diciendo qué etapas dieron `SKIP` (un SKIP no es un OK). No uses las
> palabras «indetectable», «verificado» u «óptimo» sin la prueba que las respalde. No arranques
> Windows en un turno desatendido. No hagas push.

---

## Fuentes

- Repo `sotomayorlucas/sotOs` @ `2cb43ef`: `sotkernel/docs/vm-integration-design.md`,
  `.claude/skills/sothyper/SKILL.md`, `sotkernel/include/sotk/abi.h`,
  `sotkernel/tools/run_windows.sh`, `docs/dave-findings.md`, `docs/dave-lucAs-shared.md`.
- Microsoft, *Driver signing offerings*:
  https://learn.microsoft.com/windows-hardware/drivers/dashboard/driver-signing-offerings
  (attestation solo en Windows 10+ de escritorio, requiere EV; Server ≥2016 solo HLK).
- Microsoft, *Windows Server system requirements*:
  https://learn.microsoft.com/windows-server/get-started/System-Requirements
  (UEFI/Secure Boot y TPM solo para ciertas funciones).
- Microsoft Tech Community, *Removing trust for the cross-signed driver program*:
  https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-driver-security-removing-trust-for-the-cross-signed-driver-pro/4504818
  (solo pude leer el título y el resumen; verificar fechas).
- Xen Project, *Stealthy monitoring with Xen altp2m* (2016, puede estar desactualizado):
  https://xenproject.org/blog/stealthy-monitoring-with-xen-altp2m/
- T. Dangl, S. Sentanoe, H. P. Reiser, *Retrofitting AMD x86 processors with active virtual
  machine introspection capabilities*, DOI 10.1007/978-3-031-42785-5_12,
  https://hreiser.github.io/pdf/dangl2023retrofitting.pdf
- Parches KVM MBEC/GMET (2026, no revisados en detalle):
  https://patchew.org/linux/20260408154217.458420-1-pbonzini@redhat.com/
