# Guía de desarrollo de sotOs

**Fecha:** 2026-12-29, con la salida apagada ya cerrada: el puerto 53 (S-027) y el
loopback del host (S-032).
**Estado:** propuesta. Lo que dice del código está comprobado como se indica; el orden y las
recomendaciones esperan la firma del propietario.

Lleva sotOs desde lo que hay hoy hasta terminado: qué falta, en qué orden, cómo se sabe que cada
cosa quedó hecha y qué hay que decidir antes. No repite los diseños: los enlaza.

Cada afirmación sobre el estado lleva una de estas dos marcas cuando importa:

- **medido**: se arrancó y se vio.
- **leído**: sale de leer el código y nadie lo provocó todavía. El primer paso es medirlo.

## 1 · Qué es sotOs terminado

La meta la aprobó el propietario el 2026-06-29 en la [hoja de ruta de operabilidad](roadmap-operability.md)
y no cambia:

> Que un atacante pueda usar sotOs durante horas con red aparentemente funcional, mientras el
> operador puede observar todo, cortar todo, reproducir todo y demostrar que nada escapó.

El [ADR 0013](decisions/0013-everything-is-testimony.md) agregó cómo se miente: lo ya contestado
compromete a lo que sigue. Con las dos cosas, sotOs está terminado cuando estas seis frases son
ciertas y cada una tiene un gate que falla si dejan de serlo:

| # | sotOs… | Etapa |
| --- | --- | --- |
| 0 | se puede comprobar entero con una orden, y un gate rojo significa algo | 0 |
| 1 | no deja salir nada que el operador no haya permitido | 1 |
| 2 | no se contradice: lo que contestó una vez lo sostiene | 2 |
| 3 | parece la máquina que dice ser, también a las tres horas | 3 |
| 4 | aguanta 24 horas con carga mezclada, sobre el kernel que tiene hoy | 4 |
| 5 | lo instala y lo opera alguien que no lo escribió | 5 |

El kernel en varias CPU, el hipervisor dentro de sotOs, Windows y lo formal son **líneas largas**
(§5): suman capacidad, y ninguna hace falta para que esas seis frases sean ciertas.

## 2 · Dónde está hoy

| Área | Qué hay | Qué falta, en una línea |
| --- | --- | --- |
| Tiers y vistas (ADR 0013) | leyes 1 y 2 y registro previo en `procd`, con gate y mutantes | ley 3 (puertos locales), restos de la 1, decisión 3 |
| Contención | escapes negados; puertos de E/S acotados por proceso; con la salida apagada no sale nada a Internet por los puertos que se probaron, ni se llega al loopback del host (**medido** en la captura de red) | el loopback del host se alcanza con la salida encendida, también en `guarded`; la red vive dentro de orch; sin IOMMU |
| LucAs | 623 de 624 casos del oráculo de gVisor (cifra del 2026-09-21; su gate es uno de los ciegos de 0.1 y hoy no se puede repetir) | `MAP_SHARED` entre procesos, sftp, dueño y fechas de archivos |
| Personas | Alpine, Debian, Fedora y SUSE | profundidad: fecha, kernel, Internet que conteste, pruebas por hora |
| sotFS | WAL con compactación | bloques sucios prometidos, rutas cortadas a 63 bytes, bloques sin dueño |
| sotKernel | 7252 de 10000 líneas; API nativa completa; `arena.c` probado sobre el C | una sola CPU para hilos de usuario |
| sotHyper | arranca Linux y un Windows 10 instalado; el módulo ya va en la imagen, apagado | nada de sotOs pide una VM todavía; AMD casi sin ejecutar |
| daVE | 199 de 214 entradas de su tabla NT con handler; `kernel32` con DLL de Wine | cargar DLL en marcha, abrir otros procesos, red |
| Operación | panel, flota, SIEM y exportación a MISP | algo instalable, matar una caja, guía de exposición, pentest |
| Pruebas | 136 `tools/*-gate.sh`, 86 pruebas de anfitrión | 16 gates y 5 marcas del smoke esperan textos que ya no existen; ningún arranque en CI |

## 3 · El orden, y por qué

```
Etapa 0  medir ──► 1  contener ──► 2  sostener ──► 3  parecer ──► 4  aguantar ──► 5  entregar
                        │
                        └─ sacar la red de orch ──► broker de salida ──► Internet falsa (3)
                                               └──► IOMMU

Líneas largas, en paralelo:   K  varias CPU     S1 ─► S2 ─► S3 ─► S4
                              H  hipervisor     V4 ─► V5a ─► V6 ─► V7      (V5b espera S3)
                              W  Windows        daVE por su lado; W1 pide metal
                              F  formal         R  orden del repositorio
```

1. **Medir va primero.** Sin una línea base en verde no se distingue romper algo de encontrarlo
   roto. Siete gates de salida a red no prueban nada desde el 2026-09-29, y los que quedaban leían el
   registro: por eso el puerto 53 salía con la red apagada y nadie lo veía (S-027).
2. **Contener antes que parecer.** Un señuelo reconocido pierde una sesión. Uno que ataca a terceros
   es un problema legal del que lo despliega.
3. **Sostener antes que parecer.** Una respuesta que se contradice delata a cualquiera que verifique,
   por buena que sea la persona.
4. **Aguantar después de todo lo anterior,** porque 24 horas de una imagen que va a cambiar no son
   evidencia de la que la reemplace. Ya pasó: ver 4.6.

## 4 · Las etapas

Tamaño: **chico** es un cambio con su prueba; **mediano**, varios; **grande** pide un diseño escrito
antes. Los tamaños son una apreciación, no una medida. «D» seguido de un número remite a las
decisiones de §6.

### Etapa 0 · Volver a poder medir

| # | Qué | Terminado cuando | Tamaño |
| --- | --- | --- | --- |
| 0.1 | **Dieciséis gates ciegos** (S-023). Esperan `busybox canary shell`, que el código dejó de imprimir en `fdff05ab`: los siete `egress-*` de instalación, DNS, HTTP y Python, y `arena-churn`, `gtk3-demo-window`, `gvisor-oracle`, `py-e2e`, `python-repl`, `shell-trusted`, `tools-fs`, `wine`, `wine-crt`. No alcanza con cambiar el texto: el arranque interactivo abre ahora el login del operador. `tools/demo/stage.py` ya sabe pasarlo | los 16 llegan a su prueba y dan su propio veredicto | mediano |
| 0.2 | **Que no vuelva a pasar.** `test-gate-markers` solo mira marcas `[tag]` | la comprobación rechaza un gate que espera un texto que ninguna fuente imprime, con su mutante | chico |
| 0.3 | **El smoke.** 36 pasan, 6 fallan, 14 sin conclusión (**medido**). Cinco de los seis esperan textos que ya no existen: uno es de seL4, otro de una capa borrada y tres perdieron una letra griega en `00df31a1`. Los 14 no se ejercitan en ese arranque | 0 fallos, y cada marca sin conclusión se ejercita o se retira con su motivo | mediano |
| 0.4 | **Los que fallan de verdad** (S-023): `causal-chain`, `telemetry`, `sottrace-json`, `mgmt-invisibility`, `procfs-live`, `gtk`, y `python-canary`, que falla igual con `f26e61e9`. Y tres pruebas de `tests/host/repository/` que no están en `just test`: `test_decoys_sigma`, `test_doc_code_lines` y `test_siem` | pasan, o tienen un ítem propio con la causa | mediano |
| 0.5 | **Una orden para todo.** La línea base (53 gates) existe y no tiene receta; además saltea en silencio cualquier gate con un resultado viejo en `/tmp/sotk-par` | receta nueva `just gates`: corre la lista desde cero y termina con la cuenta de los cuatro veredictos | chico |
| 0.6 | **Arranques en CI** (D1) | un gate de arranque corre en cada pull request | mediano |
| 0.7 | **El entorno en el repositorio.** Hoy se compila en un contenedor que solo existe en una máquina. Sin mingw ni Wine los gates de daVE dan `SKIP`, y sin TLA+, CBMC y Frama-C no se repite ninguna prueba formal | un `Containerfile` versionado con el que pasan `just doctor`, `just test`, `just build` y `just test-sotkernel` completos | mediano |
| 0.8 | **La prueba del límite de escrituras** de sothostd (`host/sothostd/tests/fleet.rs:479`, y la gemela de `src/api.rs:1582`) cuenta fichas con el reloj real y falla si el servidor va lento (S-030). Cortó el CI del #298 una vez | tolera lo que se repone en el tiempo transcurrido y sigue detectando la guarda doble | chico |
| 0.9 | **Topes que no topan.** `dave-gate` acepta hasta 545 fallos en `virtual.c`; la última medida es 77 | cada tope queda cerca de su medida, con el margen explicado | chico |

### Etapa 1 · Que no salga nada

| # | Qué | Terminado cuando | Tamaño |
| --- | --- | --- | --- |
| 1.1 | **Lo que queda del puerto 53** (S-027 lo cerró con la salida apagada). En `guarded` se puede sacar datos por el resolvedor permitido, y `anomaly` no pone tope hacia 10.0.0.0/8. Los dos resolvedores están fijos en el código | un túnel DNS en `guarded` se corta al pasar un tope y se ve como tal; el operador elige el resolvedor (D2) | mediano |
| 1.2 | **La última caja no se puntúa** (**leído**, S-028). La ranura 15 lleva el pid 16 y las tablas de `src/anomaly/main.c` exigen `pid < 16`: ni puntos, ni tope de bytes, ni ascenso de tier | prueba de anfitrión con las 16 ranuras, y su mutante | chico |
| 1.3 | **Ley 3: dos sesiones se encuentran por `127.0.0.1`** (S-024, **medido**) | `gate-coherence` suma el caso y falla con el código de hoy. Antes, D3 | mediano |
| 1.4 | **El corte corta.** `sotctl policy net off` cambia una bandera y no toca lo ya abierto (**leído**). Tampoco hay límite de tasa, ni bloqueo de redes internas, ni forma de llenar la lista blanca de `guarded` | con una descarga en curso, el corte la termina en menos de un segundo y el gate lo ve en la captura | mediano |
| 1.5 | **El loopback del host con la salida encendida.** Apagada ya no se alcanza (S-032). En `guarded` y `on`, `10.0.2.2` es el `127.0.0.1` del host (medido en la fase 7 del [plano de gestión](management-plane.md)): el panel exige certificado; cualquier otro servicio local, no. Las cuatro plantillas de la flota nacen apagadas, pero tres con `restrict = false`: encenderles la salida abre también el host | las plantillas de la flota nacen cerradas (D4), y `mgmt-exposure-gate` lo comprueba sobre ellas | chico |
| 1.6 | **La red fuera de orch** (H10, paso 2, de [endurecimiento](hardening.md)). Un parser de red roto hoy mata a orch con todas sus sesiones, y la caída no deja rastro en la consola | la pila corre en su propio proceso sin las capacidades de orch; con `MUT_PKTFUZZ_ARP`, `pktfuzz-gate` ve morir ese proceso y la sesión sigue | grande |
| 1.7 | **Un solo dueño de la salida** (fase C de la hoja de ruta). La regla ya está en un solo módulo (`src/lucas/egress_policy.c`), pero dentro de orch | un servicio aparte decide cada flujo con su caja, tier, persona y sesión; orch no puede mandar una trama. Depende de 1.6 | grande |
| 1.8 | **IOMMU** (H6, S-022). Sin ella, un orch comprometido escribe la memoria de `procd` por DMA, y el testimonio vale lo que valga orch | un DMA fuera de sus buffers da un fallo y no una escritura. Conviene después de 1.6: toca los mismos drivers (D5) | grande |

### Etapa 2 · Sostener lo dicho

Es el [ADR 0013](decisions/0013-everything-is-testimony.md); sus «Límites» son la lista completa.

| # | Qué | Terminado cuando | Tamaño |
| --- | --- | --- | --- |
| 2.1 | **Dueño, fechas y permisos aceptados y no guardados** (S-025) | `gate-coherence` relee `chown`, `touch -d` y `chmod` sobre archivos propios y fijos | mediano |
| 2.2 | **Dos órdenes por SSH a la vez** (S-026): el cliente de una no termina, y la salida llega toda al final | las dos terminan, y la primera línea se ve antes de la última | mediano |
| 2.3 | **Terminar una caja a mano** (S-020). `kill` de sotShell contesta éxito y no hace nada | mata una caja detenida y se ve en `procd` | chico |
| 2.4 | **Experimento 1:** ¿se detecta antes de que se lea todo? Los umbrales los pone el propietario **antes** de mirar datos | hay un número contra un umbral escrito antes, y con eso se firma o se descarta la decisión 3 (D6) | mediano |
| 2.5 | **Experimento 2 con software malicioso real:** cuántas veces relee y cuántas contradicciones encuentra | conteo sobre un corpus con sus hashes, en una máquina sin salida (S-027) | mediano |
| 2.6 | **Experimento 4:** cuánto delata el reloj, en remoto y en local | distribución por tier, con umbral previo | mediano |
| 2.7 | **Experimento 5:** el testigo con un orch hostil | un orch modificado intenta callar, inventar y reescribir, y se anota qué ve el verificador. Pide 1.8 para la parte de memoria | mediano |

### Etapa 3 · Parecer la máquina que dice ser, durante horas

| # | Qué | Terminado cuando | Tamaño |
| --- | --- | --- | --- |
| 3.1 | **La fecha** (**medido**, S-029). Sin `opt/sotos/epoch` cada arranque empieza el 2026-09-15 a las 12:00. No lo pasan ni la flota ni `scripts/sotos-run.sh`. Por lo que dice el código, también se ve desde afuera, en la cabecera `Date:` | las dos vías pasan la hora real, y un gate compara el `date` del invitado con el del host | chico |
| 3.2 | **Internet que contesta.** Con la salida apagada o guardada, una conexión web a cualquier IP se acepta y queda muda (**medido** con `wget`). Es la primera prueba que hace un intruso | `wget` a un dominio y a una IP reciben algo que se sostiene al repetirlo, sin tramas afuera. Es el modo SimNet de la fase C; depende de 1.7 | grande |
| 3.3 | **SSH completo** (**leído**): `sftp` acepta y queda mudo, un segundo canal pisa al primero, el cambio de claves corta | un cliente real de `sftp` y `scp` copia ida y vuelta, y una sesión sobrevive a un cambio de claves | mediano |
| 3.4 | **Personas sin costuras.** Todas dicen `vmlinuz-lts` en `cmdline` y `dmesg`; `rpm`, `dnf` y `zypper` son fachada (**leído**). El `ping` de Debian imprime basura sin parar (**medido**, S-031) | `persona-coherence-gate` lo compara por distribución | mediano |
| 3.5 | **`MAP_SHARED` entre procesos** ([diseño](architecture/04-mmap-compartido.md), S-006). M1 está hecho y nadie lo usa | pasos M2 a M5 del diseño (D8) | grande |
| 3.6 | **Capacidad.** Caben 4 shells SSH y 16 procesos por máquina | cifra objetivo elegida, y un gate que la llena sin delatarse | mediano |
| 3.7 | **Pruebas por hora.** Existe el minuto 0, manual. Faltan los minutos 5 y 30, la hora 3 y el día 1 | cada persona pasa su tanda contra una máquina real capturada | grande |
| 3.8 | **Tres personas profundas,** no diez: Alpine, Debian y un aparato de red, que no existe | paquete reproducible por persona, con capturas, salidas y diferencias esperadas | grande |

### Etapa 4 · Aguantar

| # | Qué | Terminado cuando | Tamaño |
| --- | --- | --- | --- |
| 4.1 | **El WAL nombra bloques que todavía no llegaron al disco** (225 de 225 en la medida de [known-gaps](known-gaps.md) §9f) | cortar la máquina en cualquier punto no deja un registro que nombre datos que no llegaron | mediano |
| 4.2 | **Rutas de más de 63 bytes** (S-015) y **bloques sin dueño** (S-010, luego S-009; [diseño](architecture/05-sotfs-bloques-huerfanos.md)) | sus ítems del backlog; escribir en disco al arrancar pide D8 | mediano |
| 4.3 | **El disco del host lleno** borra el testimonio sin avisar (medido) | el operador recibe una alarma antes de perder la primera línea | chico |
| 4.4 | **Carga mezclada:** SSH, HTTP, subidas, bombas de procesos y sesiones ociosas, a la vez | receta propia con memoria, capacidades y latencia p95 en banda | mediano |
| 4.5 | **Caos:** matar la traza, reiniciar la red, llenar el disco, suspender una caja a mitad de una syscall | cada fallo tiene un comportamiento escrito y un gate | mediano |
| 4.6 | **24 horas sobre sotKernel.** La evidencia guardada es de **1 hora** y del 2026-06; sotOs cambió de kernel el 2026-09-30. La etiqueta `v1.5.0-24h-real-KVM` dice más que eso | `just v15-endurance` completo sobre la versión candidata, con su paquete de evidencia | mediano |
| 4.7 | **Un arranque de sotOs completo en hardware.** Hay medidas del kernel y de un invitado Linux en una máquina Intel; de sotOs entero, ninguna escrita | una sesión SSH atendida en metal, con su registro | mediano |

### Etapa 5 · Entregar

| # | Qué | Terminado cuando | Tamaño |
| --- | --- | --- | --- |
| 5.1 | **Algo que instalar.** Hoy hay que compilar. No hay ninguna versión publicada en GitHub | imágenes y binario con sus hashes, instalables sin compilador | mediano |
| 5.2 | **Una sola vía de despliegue** (D9). `deploy/sotos.service` publica 22, 80 y 443 con un usuario sin permiso para abrirlos, y no conecta la exportación (**leído**) | la otra vía se borra o queda marcada como laboratorio | chico |
| 5.3 | **Que el atacante llegue.** Los puertos de la flota quedan en `127.0.0.1`; `net.expose` existe y ninguna guía lo explica | alguien ajeno publica un señuelo siguiendo la guía | chico |
| 5.4 | **Lo básico de operar:** apagado limpio, renovar certificados, alarma de telemetría muda | cada uno con su orden y su gate | mediano |
| 5.5 | **Panel de investigación:** repetir la terminal, comandos, archivos, hashes, dominios | un caso se cuenta entero desde el panel, sin leer la salida serie | grande |
| 5.6 | **Documentos del sensor:** modelo de amenazas propio (el que hay describe STO sobre seL4) y qué hacer ante un abuso | los lee y corrige alguien ajeno | mediano |
| 5.7 | **Pentest independiente** (D10). El paquete está en [docs/pentest](pentest/management-plane-brief.md) | informe recibido y hallazgos cerrados o aceptados | — |
| 5.8 | **Versión** (D7): un solo número, en el código (`sotinfo` dice v0.4.3), el CHANGELOG (dos secciones «Unreleased») y la etiqueta | etapas 0 a 4 en verde sobre el mismo commit | chico |

## 5 · Las líneas largas

### K · sotKernel en varias CPU

[Diseño](../sotkernel/docs/smp-design.md), con criterio por paso. Nada empezado.

| Paso | Qué lo frena |
| --- | --- |
| S1, estado por CPU, sin cambio visible | D11. Al módulo del planificador le quedan 50 líneas de su tope (1250 de 1300): el tope se decide junto con el paso |
| S2, un hilo no corre en dos CPU | S1 |
| S3, las CPU secundarias planifican | S2 y TLA+ funcionando (0.7). Es el cambio de anillo 0 más grande desde el planificador |
| S4, afinidad y `nproc` coherente | S3 |
| S5, partir el hilo de orch | mediciones de S3; decisión aparte. 1.6 y 1.7 ya le quitan trabajo |

### H · sotHyper dentro de sotOs

[Integración](../sotkernel/docs/vm-integration-design.md) y [plan de invitados](../sotkernel/docs/hybrid-guest-plan.md).
V1 y V2 están hechos, y de V3 faltan IDE y `vmm_blk.c`.

1. **V3**, lo que falta. Nada lo frena.
2. **V4**, la VM como objeto del kernel (D12). Suma unas 200 líneas: al módulo de VM le quedan 408, y a la
   suma con el kernel, que hoy da 9844, 156 hasta 10000. El tope firmado las cuenta aparte; `PITCH.md` no lo aclara.
3. **V5a → V6 → V7:** el invitado cede la CPU, usa disco y red de sotOs, y aparece en el panel. La
   red de V6 conviene después de 1.6.
4. **W1**, cerrar Windows. En metal, `rdtsc; cpuid; rdtsc` da 1477 marcas y el umbral de los detectores es
   1000 (medido el 2026-12-20 con un invitado Linux). Pide metal y sesiones a mano (H-015 a H-018, H-028).
5. **I5 → I6**, observar y después engañar dentro de Windows. Piden W1; los eventos, V7.
6. **AMD** (H-007, H-014, H-024, H-032). Solo falta la máquina. Corrió una vez, el 2026-11-12, hasta el init
   de Linux; lo escrito después no se ejecutó.
7. **L1 a L3**, Linux propio con sotLinux. Con disco, espera D13.

### W · daVE

El ADR 0009 firmó compatibilidad amplia. Orden propuesto, por lo que le sirve al señuelo:

1. Volver a correr `dave-gate` completo (0.7): la última corrida registrada es del 2026-10-21 y el código cambió después.
2. **`NtOpenProcess` sobre otro proceso** contesta `NOT_IMPLEMENTED` mientras la lista muestra unos 80 (`dave/nt/proc.c:131`).
   Una muestra que mire lo nota.
3. **Cargar DLL en marcha**, y con eso **red**: sin `ws2_32` una muestra no llega a su servidor y no
   muestra lo que hace.
4. Que el proceso hijo ejecute; después, DLL de 32 bits.
5. .NET y Mach-O, que hoy solo se reconocen, y el resto del oráculo de Wine: completitud, al final.

Un atacante no puede lanzar un `.exe`: hoy solo lo hace el operador (D14). La línea vieja de Wine
quedó sin función desde que daVE usa sus DLL (D15).

### F · Lo formal

| Qué | Estado | Sigue |
| --- | --- | --- |
| `arena.c` | probado sobre el C real (Frama-C, 262 de 262) | repetirlo en 0.7 y en cada cambio |
| `kern.c` | inductivo con CBMC; cambió un día después | volver a correrlo entero |
| Objetos, IPC, planificador, módulo de VM | solo pruebas | elegir la próxima función, no el módulo |
| STO `wrap` e `invoke` | **simulado:** devuelve un número, no una capacidad (`src/sto/ipc.c`) | D16. El ADR 0006 y el paper lo describen como real |
| Isabelle | dos lemas de STO sin `sorry`; un `sorry` en sotFS | T2 general; T3, contra qué kernel |

### R · Orden del repositorio y documentos que mienten

El [plan de limpieza](plans/repository-cleanup.md) va por R7. `src/orch/main.c` volvió a crecer: 3.461
líneas al pausar, 7.803 hoy. 1.6 y 1.7 sacan buena parte; conviene retomar R7 después de ellos, no antes.

Lo que hay que corregir ya, porque lo lee gente de afuera o porque lleva a un error:

| Documento | Dice | Es |
| --- | --- | --- |
| [PITCH.md](PITCH.md) `:10`, `:62`, `:67` | sobre seL4, «machine-checked», contención «proven structurally» | el kernel es sotKernel, sin prueba completa. **Corregirlo antes de mandarlo a nadie** |
| [onboarding](development/onboarding.md) | solo Fedora; sin KVM no arranca; smoke 46/46; próximo ADR 009; sin `Co-Authored-By` | admite apt; cae a emulación; 56 marcas; van por el 0013; los commits recientes lo llevan |
| [Modelo de amenazas](architecture/01-threat-model.md) | STO sobre seL4 | no nombra al intruso de la caja (5.6) |
| [Resumen de arquitectura](architecture/00-overview.md) | sotHyper está fuera de la imagen | está dentro, apagado |
| [known-gaps](known-gaps.md) §3d | la regla de ráfagas mide mal, «OPEN» | arreglado (H5) |
| [estado-y-demo](estado-y-demo.md) y la bóveda `sotOs/` | daVE con 140 funciones y sin `kernel32` | 199, y lo tiene |
| [roadmap de sotKernel](../sotkernel/docs/roadmap.md) | queda la capa de compatibilidad con seL4 | se borró en `d9246ece` |
| [Estado actual](status/current.md) | ningún tag publicado | hay 121 en GitHub |

## 6 · Lo que hay que decidir

Son del propietario. La última columna dice qué espera a cada una.

| # | Decisión | Recomendación | Espera |
| --- | --- | --- | --- |
| D1 | Arranques en CI: servidor propio o los de GitHub | probar primero los de GitHub con un paso que mire `/dev/kvm`: hay reportes de que ya lo dan, sin soporte oficial. Un servidor propio en un repositorio **público** puede correr código de cualquier pull request; GitHub lo desaconseja | 0.6 |
| D2 | Resolvedor con la salida guardada. Apagada ya no sale nada; guardada, solo a 1.1.1.1 y 10.0.2.3 | que lo elija el operador al desplegar | 1.1 |
| D3 | ¿Una sesión puede hablar con un servicio que está en la verdad? | solo con los que su persona declara; con nada más, y nunca con otra sesión | 1.3 |
| D4 | Loopback del host: `restrict` o regla de firewall | `restrict` en toda plantilla sin salida real; firewall documentado para las que la tengan | 1.5 |
| D5 | IOMMU ahora o después | después de 1.6 y antes de las 24 horas de 4.6 | 1.8 |
| D6 | ADR 0013, decisión 3: el índice pasa a decidir | esperar al experimento 1, como ya dice el ADR | 2.4 |
| D7 | Número de versión | una sola línea; 3.0 para la primera sobre sotKernel, que ya conviven 1.5 y 2.4 | 5.8 |
| D8 | Cambios de formato y escritura en disco (S-005, S-006, S-009, S-010) | aceptar S-010, que solo informa; S-009 después de medirlo en imágenes reales | 3.5, 4.2 |
| D9 | `deploy/` o la flota | la flota; retirar `deploy/` | 5.2 |
| D10 | Quién hace el pentest | alguien que no haya visto el código | 5.7 |
| D11 | K-003, el diseño SMP | aprobar S1 y S2; S3 cuando TLA+ corra | K |
| D12 | H-011, la VM como objeto | aprobar después de la etapa 1, junto con el tope de líneas | H |
| D13 | H-018, quién dice ser la VM · H-042, eventos ACPI y PCI de un Linux directo | la misma identidad que use la persona; guardar los bits y mostrar el PCI, que es lo que hace un PC | H, L |
| D14 | ¿Un atacante puede llegar a daVE? | no por ahora: el Windows interactivo es la VM | W |
| D15 | Línea vieja de Wine | retirar sus gates y documentos de lo vigente | 0.1, W |
| D16 | STO `wrap` | retirar la afirmación ya; implementarlo solo si algo lo va a usar | F |
| D17 | M-BLK y M-FULL ([estado](status/current.md)) | M-FULL, cerrarlo como no reproducido: 136 arranques sin verlo. M-BLK, reformularlo: hoy el diagnóstico distingue las causas y la de aquel día ya no se puede saber | — |
| D18 | clang-format 18.1.8 (E-002) | dentro del contenedor de 0.7 | 0.7 |

## 7 · Cómo se hace un cambio

**Preparar.** `just doctor`, `just bootstrap`, `just configure`, `just build`. Lo que falte, `doctor` lo dice.

**El ciclo**, igual para una persona o para un agente:

1. **Medir primero.** Provocar el defecto y guardar lo que se ve. Un «leído» no se arregla hasta verlo.
2. **Escribir el gate, y que falle** con el código de hoy.
3. **Arreglar en el lugar donde vive el hecho.** Un hecho, un dueño. Si dos archivos hacen la misma pregunta,
   la pregunta va a uno: `lucas_beyond_view` es el ejemplo.
4. **Ver pasar el gate, y quitar el arreglo para verlo fallar.** Sin ese mutante no se sabe qué prueba.
5. **Correr el escalón que toca** y comparar los fallos previos contra la misma imagen sin el cambio.
6. **Escribir lo que no se probó** en el commit y en el pull request.

**Los escalones** están en [sotos-verify](../.claude/skills/sotos-verify/SKILL.md), con lo que exige cada carpeta:

| Escalón | Qué corre | Cuándo |
| --- | --- | --- |
| T0 | las recetas `test-…` de lo tocado, `just tidy`, `just repo-check` | siempre |
| T1 | `just test`, `just test-sotkernel` | lógica pura |
| T2 | `just build`, `just test-sotkernel-boot` y el gate de la zona | todo lo que entra en la imagen |
| T3 | CBMC, Frama-C, TLA+, oráculos, campañas | kernel, y antes de una versión |

**Reglas que ya costaron caro:**

- `PASS`, `FAIL`, `INCONCLUSIVE` y `BLOCKED` son cuatro cosas. Un `SKIP` no es un aprobado.
- **El texto que espera un gate es parte del contrato.** Cambiar un mensaje es cambiar quién lo lee.
- Para afirmar que algo **no** salió, se mira la captura de red. El registro dice lo que el código cree:
  en S-027 decía «no real wire» mientras salía.
- No se afloja un tope, un plazo ni una exclusión para que pase.
- **`just run`, `just smoke` y otras cuatro recetas matan todo QEMU del usuario**, también las máquinas de la
  flota. No correrlas en un host que atiende señuelos. `just run-demo` escucha en todas las interfaces.
- Una decisión de arquitectura va en un ADR en `docs/decisions/`, y la firma el propietario.
- Una sola cosa por pull request; se mezclan como un commit.

**Quién hace qué.** El [turno nocturno](../tools/night/README.md) toma ítems `todo` del
[backlog](../tools/night/backlog.md) que quepan en un cambio y tengan un comando que los dé por hechos. De esta
guía le sirven los chicos: 0.2, 0.5, 0.8, 0.9, 1.2, 2.3, 3.1. Los medianos y grandes son de sesiones de día. Las decisiones,
el metal, AMD, Windows a mano y el software malicioso, de una persona.

## 8 · Qué documento manda

| Pregunta | Documento |
| --- | --- |
| Qué sigue y en qué orden | esta guía |
| Para qué, con qué criterios y métricas | [hoja de ruta de operabilidad](roadmap-operability.md) |
| Qué ítem concreto está abierto | [backlog](../tools/night/backlog.md) |
| Por qué se decidió algo | [decisiones](decisions/README.md) |
| Qué prueba cada gate | [inventario de gates](gate-inventory.md) |
| Qué respalda una afirmación pública | [mapa de evidencia](evidence-map.md) |
| Cómo está hecho | el código, y la [arquitectura](architecture/00-overview.md) |

Al cerrar un punto se borra de acá y queda en el CHANGELOG y en su gate. Si esta guía y el código difieren,
vale el código y se corrige la guía.

## 9 · Lo que esta guía no sabe

- Los puntos marcados **leído** pueden no ser como parecen. Uno ya se achicó al medirlo: se temía que con la red
  apagada saliera cualquier puerto, y es solo el 53.
- S-027 se midió con la red de QEMU cerrada: se vieron las tramas salir de la máquina virtual, no llegar a Internet.
- Los 16 gates de 0.1 se detectaron por texto; se corrieron dos (`py-e2e` y `wine`). Al arreglarlos pueden aparecer fallos
  reales.
- No hay corrida de `dave-gate` desde el 2026-10-21, ni prueba formal repetida desde que faltan las herramientas.
- No hay plazos. Hace falta terminar la etapa 0 para saber a qué ritmo se cierran las demás.
- El plan original de sotKernel (fases F0 a F10) no está en el repositorio; acá se usó lo que dice el código.
