# Plano de gestión · contratos de la Fase 0

> **Estado:** borrador para revisión. La Fase 0 del roadmap pide que lo revise alguien más del equipo antes de dar
> por cerrados los tres contratos (eventos, amenaza, operaciones) y el protocolo del canal.
>
> **Regla de este documento:** cada afirmación sobre lo que *existe* está medida en el árbol, y cada una sobre lo que
> *falta* lo dice. Donde hay una decisión que no es técnica, está en §5 con una recomendación y no escondida en el texto.
> El contrato de eventos (§1) es **ejecutable**: `tools/sottrace_schema.py` lo genera, lo sincroniza con `event.h` y lo
> valida contra el flujo real; no se puede desactualizar sin que un test falle.

## 0. Qué había y qué falta

| Entregable de la Fase 0 | Estado | Dónde |
|---|---|---|
| Esquema de eventos v1, versionado | **hecho** | `docs/schemas/sottrace-event-v1.schema.json` (generado) · §1 |
| Campos mínimos: id, id del padre, tipo, payload, timestamp del guest | **hecho** | `metadata.uid`, `unmapped.parent_uid`, `unmapped.sot_kind`, cuerpo OCSF, `unmapped.tsc` |
| Timestamp del host, instancia | **contrato hecho, sin productor** | los pone el daemon (Fase 1/3): §1.5 |
| **Personalidad** (lucAs / daVE) | **hecho (esquema 1.1)**: `device.os.type_id`, 100 Windows (daVE) · 200 Linux (lucAs) | §1.6 · decisión §5.2 |
| Evento de sondeo del entorno (RDTSC/CPUID) | **hecho** | `sot_kind` 30, OCSF 2004 |
| OCSF vs ECS | **ya decidido por el código: OCSF 1.3.0** | §1.6 |
| Modelo de amenaza del plano de gestión | **escrito** | §2 |
| Catálogo de operaciones | **escrito** | §3 |
| Protocolo del canal de control | **implementado (Fase 2)**: C, Rust y Python, mismos vectores | §4 · §7 |

**Fase 1 (daemon del host + QMP + consola web): hecha.** Estado, hallazgos y límites en §6.

**Fase 2 (canal de control + `mgmtd` de solo lectura): hecha.** Estado, hallazgos y límites en §7.

**La pregunta abierta de la Fase 0** («¿sottrace conservó la semántica causal tras la migración?») tiene respuesta:
*nunca la tuvo.* El evento (`sotguard_event_t`) tenía cuatro campos (`pid`, `type`, `conn_id`, `timestamp`); la migración a
sotKernel tocó sottrace en tres commits, todos de comentarios, un include y un `target_link_libraries`. La causalidad se
agregó después (`9063ce20`): el padre de un evento es el último evento de su misma conexión.

## 1. Contrato de eventos

### 1.1 Dos vistas del mismo registro

- **Línea del invitado** — lo que sottrace emite por COM2 con `sottrace json on`. Una línea, un objeto JSON, sin `time`.
- **Registro del host** — la línea del invitado **más** `time` y `unmapped.sotos`, que agrega el daemon. Es lo que se
  persiste, se muestra en la UI y se envía al SIEM.

El invitado no puede escribir `time` ni `unmapped.sotos`: el esquema los prohíbe en la vista del invitado, y un
autotest (`sottrace_schema.py selftest`) comprueba que cada campo del sobre del host es obligatorio en la del host.

### 1.2 Reglas del flujo (lo que un consumidor puede asumir)

1. **El canal de auditoría (COM2) es NDJSON puro.** Toda línea es un evento o un aviso del canal. No hay texto plano.
   Esto era falso hasta este documento: el aviso de pérdida salía como `[sottrace] (lost N events…)` y el ancla de reloj
   ni siquiera salía por COM2 (medido: 0 anclas en COM2, 2 en COM1). Los dos son ahora eventos.
2. **Toda línea es JSON válido y UTF-8 válido, siempre, sea lo que sea que el atacante haya puesto en un nombre de
   archivo.** Comillas, barras y bytes de control se escapan; UTF-8 bien formado pasa tal cual; un byte que no forma UTF-8
   sale como U+FFFD (se pierde el valor del byte, la línea no se rompe). Antes un `0xFF` en un nombre de archivo producía
   una línea que los parsers estrictos rechazan.
3. **Ninguna línea pasa de 1024 bytes y ninguna se trunca.** El peor caso medido (30 tipos × 5 contenidos hostiles, todos
   los campos al máximo) es **946 B** (914 hasta que se agregó `device.os`); el test falla si pasa de 960. Con el buffer anterior (512 B) un nombre de archivo de
   bytes de control cortaba la línea y se llevaba el bloque `unmapped` del final —`sot_kind`, `conn_id`, `parent_uid`—, o
   sea que el atacante podía borrar los atributos forenses de su propio evento con un `touch`.
4. **`sot_kind` 0 no es un evento del invitado: es un aviso del canal.** Hay dos, distinguidos por `activity_id`:
   *Events Lost* (2) y *Clock Anchor* (3).
5. **Un consumidor DEBE ignorar los campos y los `sot_kind` que no conozca** (compatibilidad hacia adelante, §1.7).
6. **Una línea que no parsea se descarta y se cuenta; no se «arregla».** El sumidero de COM2 puede cortar una línea a mitad
   si el UART deja de drenar (`serial_aux.c`, `COM2_STALL_GIVEUP`), y entonces dos eventos se funden en una línea.

### 1.3 Identidad y causalidad

- `metadata.uid` — id propio del evento. **Global y monótono** (contador atómico); el 0 nunca es un id válido.
- `unmapped.parent_uid` — el id del **último evento de la misma conexión** (`unmapped.conn_id`); 0 = sin padre.
- La conexión es el hilo de la historia de un atacante, y un `fork` la hereda: la cadena sigue la conversación, no el hilo
  ni el pid. Un evento sin conexión (arranque, servicios) **no tiene padre**; no se le inventa uno.
- Solo 8 de los 19 emisores reciben `conn_id`; la celda le presta el suyo a los demás (`cow_session`, que *es* el `conn_id`
  de su sesión SSH). Medido en una sesión real: 159 enlaces para los 160 eventos de la sesión (todos menos el primero).
- **Límites, dichos:** la tabla de últimos tiene 64 ranuras de mapeo directo; si dos conexiones vivas colisionan, la
  cadena se corta y se cuenta (`sottrace_conn_chain_breaks`, visible en el pie forense), nunca se cruza. La tabla supone
  **un solo hilo emisor por conexión**: no se pudo demostrar que orch emita desde un solo hilo, así que el *id* es atómico
  pero un `parent` podría perderse (no cruzarse) bajo emisión concurrente sobre la misma conexión.
- **El orden por TSC admite empates**; el id es lo único que ordena. No hay orden total entre conexiones distintas.

### 1.4 Tiempo: tres relojes, y qué significa cada uno

| Campo | Quién | Qué es |
|---|---|---|
| `unmapped.tsc` | invitado (orch) | TSC **real** de la máquina. No es el reloj falsificado que ve el atacante: `trace_emit_*` corre en el hilo de orch, que no lleva `SOT_TCB_VTSC`. Bajo semilla de determinismo es un reloj lógico. |
| `unmapped.sotos.received_ms` | host | Reloj del host al recibir la línea. **La verdad autoritativa.** |
| `time` | host | Estimación de *cuándo pasó* el evento: ajuste lineal de las anclas (`tsc`, hora del host); si todavía no hay ajuste, igual a `received_ms`. `unmapped.sotos.time_source` dice cuál (`tsc-fit` \| `receive`). |

El ancla sale ahora por COM2 (evento *Clock Anchor*) al encender el export y cada 2³⁵ ticks (~11 s a 3 GHz), unos 330 B por ancla (~30 B/s). El intervalo es medido: con 2³³ (~3 s) eran 49 anclas, ~12% de las líneas de un escenario casi ocioso, sin mejorar el ajuste, porque el TSC es lineal e invariante y lo que lo mejora es la longitud de la línea de base.
Antes eran dos `printf` por boot a COM1, que el archivo de auditoría no traía. El `printf` de COM1 se mantiene porque
`tools/sottrace_correlate.py` lo lee de ahí.

### 1.5 Lo que agrega el host (`unmapped.sotos`, todos obligatorios en la vista del host)

| Campo | Significado |
|---|---|
| `schema` | versión **mayor** del contrato (hoy `1`) |
| `instance` | qué VM; lo sabe el daemon porque la lanzó |
| `seq` | secuencia de recepción **por instancia**, desde 1; un hueco es pérdida del lado host |
| `received_ms` | ver §1.4 |
| `time_source` | ver §1.4 |
| `image` | build de la imagen (commit corto de `build/images/PROVENANCE`), para atar el evento a lo que corría |

Pérdida, en tres sitios y siempre contada: el invitado (aviso *Events Lost*, `sottrace_ring_integrity`), el canal (línea que
no parsea) y el host (hueco en `seq`).

### 1.6 Mapeo a OCSF 1.3.0

OCSF ya estaba decidido por el código (`src/sottrace/trace.c`, `sottrace_format_json`); la Fase 0 lo documenta y lo hace
cumplir. Tabla **generada** desde la tabla del contrato:

<!-- kinds:begin (generado por tools/sottrace_schema.py · no editar) -->
| `sot_kind` | tipo | clase OCSF | actividad | severidad | cuerpo | campos extra en `unmapped` |
|---:|---|---|---|---|---|---|
| 0 | `LOSS_NOTICE` | 0 Base Event | 2 Events Lost | 3 | — | `lost`, `ring` |
| 0 | `CLOCK_ANCHOR` | 0 Base Event | 3 Clock Anchor | 1 | — | — |
| 1 | `FS_READ` | 1001 File System Activity | 2 Read | 1 | file | — |
| 2 | `FS_WRITE` | 1001 File System Activity | 3 Update | 1 | file | — |
| 3 | `FS_OPEN` | 1001 File System Activity | 14 Open | 1 | file | — |
| 4 | `NET_CONNECT` | 4001 Network Activity | 1 Open | 2 | net_out | — |
| 5 | `NET_SEND` | 4001 Network Activity | 6 Traffic | 1 | net_out | — |
| 6 | `NET_RECV` | 4001 Network Activity | 6 Traffic | 1 | net_out | — |
| 7 | `DNS_LOOKUP` | 4003 DNS Activity | 1 Query | 2 | dns | — |
| 8 | `PLEDGE_VIOL` | 1007 Process Activity | 6 Other | 1 | — | — |
| 9 | `FAULT_SYSCALL` | 1007 Process Activity | 6 Other | 1 | — | — |
| 10 | `GRAPH_CURVATURE_RANSOM` | 1007 Process Activity | 6 Other | 1 | — | — |
| 11 | `GRAPH_CURVATURE_LATERAL` | 1007 Process Activity | 6 Other | 1 | — | — |
| 12 | `CANARY_READ` | 1001 File System Activity | 2 Read | 4 | file | `honeytoken` |
| 13 | `SYSCALL_ENTER` | 1007 Process Activity | 6 Other | 1 | sys_enter | — |
| 14 | `SYSCALL_EXIT` | 1007 Process Activity | 6 Other | 1 | sys_exit | — |
| 15 | `TIER_ASSIGN` | 2004 Detection Finding | 1 Create | 2/4 | finding · deception-tier | `old`, `new` |
| 16 | `INBOUND_ACCEPT` | 4001 Network Activity | 1 Open | 2 | net_in | — |
| 17 | `CONN_CLOSE` | 4001 Network Activity | 2 Close | 1 | net_close | — |
| 18 | `ISOLATED_WRITE_DROP` | 1001 File System Activity | 3 Update | 3 | file · denied | — |
| 19 | `RESPONSE_PROFILE_SERVED` | 4001 Network Activity | 6 Traffic | 1 | — | — |
| 20 | `CANARY_SCREENSHOT` | 4001 Network Activity | 6 Traffic | 1 | — | — |
| 21 | `INPUT_INJECT` | 4001 Network Activity | 6 Traffic | 1 | — | — |
| 22 | `FORKBOMB_QUARANTINED` | 2004 Detection Finding | 1 Create | 4 | finding · resource-abuse | — |
| 23 | `PERSISTENCE_INSTALL` | 1001 File System Activity | 3 Update | 4 | file | `contained` |
| 24 | `PACKAGE_INSTALL` | 1001 File System Activity | 3 Update | 1 | file | — |
| 25 | `LIFECYCLE_STATE` | 1007 Process Activity | 6 Other | 1 | — | `old`, `new` |
| 26 | `INPUT_CADENCE` | 0 Base Event | 1 Input Line | 1 | cadence | — |
| 27 | `LATERAL_PIVOT` | 2004 Detection Finding | 1 Create | 4 | finding · lateral-movement | `target`, `landed` |
| 28 | `PRIVOP_ATTEMPT` | 1007 Process Activity | 6 Other | 1 | — | — |
| 29 | `CRED_CHANGE` | 1007 Process Activity | 6 Other | 1 | — | — |
| 30 | `ENV_PROBE` | 2004 Detection Finding | 1 Create | 4 | finding · sandbox-evasion | `probe_rdtsc`, `probe_cpuid` |
<!-- kinds:end -->

Cada evento (salvo los avisos del canal) lleva además `device.os.type_id` —la **personalidad**: 100 Windows (daVE), 200 Linux (lucAs), 300 macOS— en el campo
estándar de OCSF; la tabla de arriba es la misma para las dos. Cuesta 33 B por línea: el peor caso medido pasó de 914 a **946 B** (el test falla pasando de 960).

Tres cosas que esta tabla obliga a decir:

- Los tres tipos de 4001/Traffic **sin cuerpo** (`RESPONSE_PROFILE_SERVED`, `CANARY_SCREENSHOT`, `INPUT_INJECT`) son
  **indistinguibles por los campos OCSF**; solo se separan por `unmapped.sot_kind`. Quien escriba reglas (Sigma, Fase 4)
  debe usar ese campo, no la clase.
- `parent_uid` va en `unmapped` y no en una clave OCSF porque OCSF no tiene causalidad evento-a-evento; forzarla en un campo
  que significa otra cosa describiría mal el dato. `metadata.uid` sí es estándar.
- Los tipos 28 y 29 están en el contrato pero **hoy nunca llegan**: se emiten por `sotguard_emit`, que rechaza todo lo que
  pase de `SOTGUARD_EMIT_MAX_KIND` (12) y el retorno se descarta (`src/lucas/handlers_abi.c`).

### 1.7 Versionado

- **Menor** (`1.x`): campo o `sot_kind` **aditivo**. Los consumidores deben ignorar lo que no conozcan. El productor
  actualiza la tabla y regenera el esquema, o el test falla.
- **Mayor** (`2`): renombrar, quitar, cambiar el tipo o el sentido de algo. Cambia `unmapped.sotos.schema`.
- El esquema es **cerrado** (`additionalProperties: false` por tipo): un campo nuevo en el serializador sin declararlo
  rompe `sottrace_unit`. Es la forma de que el contrato diga la verdad; el precio es tocar dos sitios.

### 1.8 Deuda conocida (candidatos a v2, no se arreglan antes de congelar)

1. `cadence` y `syscall` son objetos de fabricante de **primer nivel**, no de `unmapped`. `cadence` lo leen
   `tools/agent_classify.py` y `tools/dataset-build.py` (el clasificador medido), así que se congela tal cual. (Las dos
   claves sueltas de `lateral_pivot` sí se movieron a `unmapped` antes de congelar: no las leía nadie.)
2. ~~**Personalidad.**~~ **Resuelto en 1.1 (decisión de Lucas, 2026-10-03): daVE entra como una personalidad de Windows.** Cada evento de una celda trae
   `device.os.type_id` (el campo estándar de OCSF: 100 Windows, 200 Linux, 300 macOS), sellado por sottrace al publicar según el ABI de la celda
   (`sottrace_set_slot_os`, desde el bucle de faltas y desde la creación de la caja NT): el emisor no tiene que acordarse. Los avisos del canal no lo llevan (no los
   origina ninguna celda). **Lo que NO hace todavía:** daVE tiene su propio plano de procedencia (`dave_prov_event_t`: sujeto-predicado-objeto, `seq`, `capset` con
   generación, anillo de 512) que sigue sin salir como NDJSON; hoy el pipe lleva de daVE solo lo que sottrace ya veía de sus celdas (p. ej. el sondeo CPUID/RDTSC
   de un PE, que antes habría salido sin decir de quién era). Adaptar ese plano al mismo sobre —con tipos `sot_kind` nuevos— es trabajo de la Fase 3.
3. Un byte que no es UTF-8 se reemplaza por U+FFFD: se pierde su valor.
4. `path` y `hostname` tienen 63 caracteres (los `char[64]` del evento); más largo se corta.
5. Solo IPv4.
6. El `id` no sobrevive a un reinicio: dos boots distintos reusan ids. El daemon debe incluir el boot en `instance` (o sellar
   `seq` por boot) para que (`instance`, id) identifique un evento.

## 2. Modelo de amenaza del plano de gestión

### 2.1 Actores

| | Actor | Qué controla |
|---|---|---|
| **A1** | Operador | su navegador y sus credenciales. Confiable, pero **su navegador es una superficie**. |
| **A2** | Atacante dentro del guest | cada byte que el guest produce: nombres de archivo y de dominio, lo que teclea, la salida de la consola, cuántos eventos genera, y tiempo de CPU para **medir**. |
| **A3** | Atacante en la red del host | cualquier puerto del host alcanzable; páginas web que el operador abre (CSRF, DNS rebinding contra `127.0.0.1`). |

### 2.2 Activos

1. **El secreto del engaño**: que es engaño. Cualquier rastro del plano de gestión visible desde lucAs o daVE es un *tell*.
2. **La integridad de la evidencia**: lo que el atacante hizo, tal cual, sin poder editarlo.
3. **El control del host.** QMP es equivalente a root sobre la VM, y desde ahí al host (acceso a discos, `human-monitor-command`).
4. **Los snapshots**: contienen la memoria del guest, secretos incluidos.
5. **Las credenciales del operador.**

### 2.3 Superficies

| Superficie | Quién la toca | Riesgo principal |
|---|---|---|
| Web UI + API del daemon | A1, A3 | CSRF, DNS rebinding, XSS por datos del guest |
| Socket QMP | el daemon | control total; tiene que ser `0600` en un directorio `0700` propio |
| Consola serie → WebSocket → xterm.js | A2 → A1 | **la salida del guest llega al navegador del operador** |
| Canal de control (§4) | host ↔ mgmtd | un parser en cada extremo |
| **Parser del host sobre el NDJSON** | **A2** | alimentado por bytes que el atacante eligió |
| `mgmtd` dentro del guest | A2 (si lo alcanza) | privilegio ganado por el guest |
| Snapshots y NDJSON en disco | A3 si el host se compromete | secretos en claro |

### 2.4 Reglas (R) y amenazas (T)

- **R1 · El plano de gestión no existe para el engaño.** Ni dispositivo, ni puerto, ni entrada en `/dev`, `/proc`, `/sys`,
  PCI o el registro de daVE. *Estado (Fase 2):* **probado de punta a punta**, y la prueba encontró un defecto real (§7.3):
  `tools/mgmt-invisibility-gate.sh` arranca la VM dos veces, con y sin la UART de control, y las sondas de lucAs (por el SSH
  señuelo, en dos personas) y de daVE (`mgmtprobe.exe`) tienen que dar la **misma** respuesta. Lo que **no** prueba está dicho
  en §7.4: las personas son delgadas (casi todas esas rutas ni existen), así que la afirmación fuerte es la diferencial.
- **R2 · Todo byte que viene del guest es dato hostil; nunca se interpreta.** Nunca como HTML, ANSI, SQL, ruta, ni comando.
  - **T1 · inyección por strings.** Una ruta `<img onerror=…>` en el stream de eventos es XSS en la UI; una secuencia ANSI/OSC
    en la consola de A2 llega a xterm.js (título, hiperenlaces, **OSC 52 escribe el portapapeles del operador**). *Mitigación:*
    `textContent` y nunca `innerHTML`, CSP estricta, xterm.js sin OSC 52 ni enlaces automáticos, y la consola que se muestra
    por la web es **de solo lectura y filtrada**. *Estado:* diseño; el contrato ya garantiza JSON/UTF-8 válido.
  - **T2 · manipulación de la evidencia por contenido.** *Estado:* **cerrado y probado** (§1.2 reglas 2 y 3, mutación en
    `sottrace_unit`).
- **R3 · Lectura por capacidad, no por promesa.** El `mgmtd` de la Fase 2 no tiene capacidades de escritura: aunque el daemon
  (o quien le robe el socket) mande una operación de escritura, el guest **no puede** ejecutarla. La verificación de roles del
  daemon es defensa en profundidad, no la barrera. *Estado (Fase 2):* implementado y probado en la VM real con un alcance que
  hay que decir con exactitud (§7.2): `mgmtd` tiene **tres** capacidades (su UART de 8 puertos, un endpoint a orch, un endpoint
  de observador al servidor STO) y el kernel niega los puertos ajenos; del otro lado del endpoint hay un despachador sin ramas
  de escritura. La separación **dentro de orch** es por estructura del código, no por espacio de direcciones.
- **R4 · El daemon escucha en `127.0.0.1`, y comprueba `Host` y `Origin`.** Un servicio en loopback sin esa comprobación es
  alcanzable desde cualquier página que el operador abra.
  - **T3 · CSRF / DNS rebinding contra localhost.** *Mitigación:* validar `Host`, `Origin`, token anti-CSRF en toda operación de
    escritura; WebSocket con comprobación de `Origin`. *Estado:* diseño.
- **R5 · El reloj del host es la verdad** (`received_ms`, §1.4).
- **R6 · Falla cerrada y nunca silenciosa.** Toda pérdida o corte se cuenta y se expone: eventos perdidos, líneas que no
  parsean, huecos de `seq`, cadenas causales cortadas.
  - **T4 · denegación de servicio por inundación de eventos.** A2 puede generar eventos más rápido de lo que el canal los
    drena. *Estado:* el anillo desaloja y lo cuenta; **el techo de COM2 no está medido** (§4.1) y es lo que decide si vsock hace falta.
- **R7 · Una falla del plano de gestión no puede cambiar lo que ve el atacante.**
  - **T5 · el drenaje es una señal de tiempo.** El sumidero de COM2 hace polling síncrono dentro de orch
    (`UART_THRE_SPINS` × `COM2_STALL_GIVEUP` iteraciones antes de rendirse), así que un canal lento roba tiempo al hilo que
    atiende las faltas de las celdas, y A2 puede *medir* esa latencia. **Riesgo residual real**; para las cajas NT el reloj
    virtual lo oculta, para las Linux no. No está medido: tarea de la Fase 3. (El costo del *canal de control* sí se midió, §7.3: indistinguible del ruido una vez arreglado un defecto del planificador.)
  - **T6 · la caída del canal degrada el engaño.** Si COM2 deja de drenar, el export cae a COM1 (la consola compartida) y las
    líneas JSON se parten. Se anuncia, pero ocurre.
- **T7 · QMP expuesto.** *Mitigación:* socket unix, `0600`, directorio propio `0700`; **nunca** TCP; el daemon no reenvía
  comandos QMP crudos del cliente (lista cerrada de operaciones, §3).
- **T8 · snapshots con secretos.** Se guardan en un directorio `0700` del daemon; borrar es operación de `admin`.
- **T9 · cadena de suministro del daemon** (crates). *Mitigación:* `Cargo.lock` commiteado, `cargo audit` en CI.
- **T10 · el decodificador CBOR es una superficie en los dos extremos** (§4.3): se fuzzea.

## 3. Catálogo de operaciones

**Roles:** `viewer` (solo lectura) · `operator` (+ ciclo de vida de la VM) · `admin` (+ lo destructivo y lo que cambia el engaño).

### 3.1 Host (las atiende el daemon, no pasan por el guest)

| Operación | Tipo | Rol mínimo | Nota |
|---|---|---|---|
| `vm.status` | R | viewer | estado de QEMU por QMP |
| `events.stream` / `events.query` | R | viewer | desde el almacén del daemon |
| `console.view` | R | viewer | **la sotShell** (decisión 2026-10-03: más simple para una persona y para un agente de IA que sumar un visor de eventos), **filtrada** por una lista blanca (§6.2), sin entrada. Para una persona, xterm.js; para un agente, `GET /api/v1/console/text?lines=N` (texto plano, ver abajo) |
| `audit.read` | R | admin | el log de auditoría del plano de gestión |
| `vm.start` | W | operator | arranca QEMU sobre un overlay qcow2 por instancia; se niega si la imagen dorada cambió |
| `vm.start{fresh}` | W | **admin** | destructivo: recrea el overlay y **borra el disco y todos los snapshots** |
| `vm.pause` / `vm.resume` | W | operator | |
| `vm.reset` | W | operator | confirmación explícita |
| `vm.poweroff` | W | operator | ACPI; **el invitado de hoy no lo atiende** (§6.3): responde `stopped:false` y sugiere `kill`; no se fuerza |
| `vm.kill` | W | operator | SIGKILL: el freno de emergencia. **No toma el candado de operaciones**: un snapshot colgado o un apagado esperando al invitado no pueden impedir matar la VM |
| `vm.snapshot.save` | W | operator | `snapshot-save` de QMP (QEMU 10.2.1 lo ofrece, junto con `-load` y `-delete`) |
| `vm.snapshot.load` | W | **admin** | destructivo: descarta el estado vivo y la evidencia en curso |
| `vm.snapshot.delete` | W | admin | |
| **`console.input`** | **W** | **admin** | **la consola de operador no tiene roles internos**: hay *un* login y 131 entradas de catálogo (42 de sistema, 41 fixtures de demo), y todo es escribible. Quien teclea ahí puede todo. |
| `export.config` | W | admin | destino del shipper, retención |

**`console.view` como texto (para agentes).** `GET /api/v1/console/text?lines=N` (1–500, por defecto 80) devuelve las últimas N líneas de la sotShell reducidas a un
modelo de líneas (`\r` sobreescribe, `\b` retrocede, `ESC[K` borra; el color se descarta). Sirve para la consola de órdenes, **no** para las pantallas completas (la TUI de
armado de sesión direcciona el cursor: esa se ve en el navegador). La respuesta lleva `"untrusted": true` **a propósito**: la consola mezcla lo que el atacante eligió (nombres
de archivo, comandos, dominios) con la salida del sistema, y es el mismo canal por el que ya se intentó una inyección de prompt contra agentes. **Un agente que la lea debe
tratarla como un dato, nunca como instrucciones.** Es de solo lectura: no hay entrada por esa ruta (`console.input` sigue siendo `admin` y apagada por defecto).

### 3.2 Guest (las atiende `mgmtd` por el canal de control)

**Fase 2, solo lectura.** Los números de operación 2–7 son los de `SOTABI_OP_*` (`include/sotabi/proto.h`): un número, una cosa.
Las operaciones 9–16 son las CONTROL de sotabi, las que **mutan** al honeypot, y este canal no las tiene.

| Operación | Op | Estado | Qué devuelve (claves enteras del `body`, §4.3) |
|---|---:|---|---|
| `guest.ping` | 0 | **hecho** | `{0 boot_id, 1 atendidas, 2 tramas malas, 3 resincronizaciones, 4 bytes descartados, 5 overruns UART, 6 errores de línea, 7 bytes TX perdidos, 8 DENIED contados}` |
| `guest.health` | 1 | **hecho** | `{0 RAM total, 1 en uso, 2 comprometida, 3 arenas libres, 4 sotboxes, 5 uptime_ms, 6 eventos emitidos, 7 retenidos, 8 cadenas cortadas, 9 WAL seq, 10 sesiones}` |
| `guest.sessions` | 2 | **hecho** | página `{0 total, 1 cursor, 2 [{0 id, 1 tier, 2 overlay_bytes, 3 persona, 4 shell, 5 [pids]}]}` |
| `guest.processes` | 3 | **hecho** | página `{…, 2 [{0 pid, 1 ppid, 2 estado, 3 tier, 4 sesión, 5 comm}]}` |
| `guest.overlay` / `.anomaly` / `.trace` / `.wal` | 4–7 | **sin implementar → `BADOP`** | sotabi las rinde como **texto** (con bytes del atacante en las filas); exponerlas pide lectores estructurados (§7.4) |
| `guest.stos` | 32 | **hecho** | `{0 {estadísticas del servidor STO}, 1 total, 2 cursor, 3 [{0 tx, 1 dueño, 2 fase, 3 lee, 4 escribe, 5 envueltas}]}` |
| `guest.chain` | 33 | **hecho** | página `{…, 2 [{0 slot, 1 pid, 2 pid visible, 3 estado, 4 tier de lucAs, 5 escrituras silenciadas, 6 canarios, 7 anomalías, 8 violaciones de pledge, 9 alertas de curvatura}]}` — el **functor** F₀/F₁/F₂/F₀ₑ de cada sotbox vivo |
| `guest.chain.dave` | 34 | **hecho** | página `{…, 2 [{0 caja (65535 = acumulado desde el arranque), 1 política (o cajas terminadas), 2 funtores, 3 overflow, 4 [aplicada ×7], 5 [mintió ×7]}]}` por categoría de hook de daVE |

OJO con los nombres: el **tier 3 de lucAs** es F₀ₑ («egreso real»); el tier 3 de **procd** significa «revocado». `guest.chain` muestra el de
lucAs. No existe `F₃` como tal en ninguno de los dos.

**Fase 6, escritura.** `sotabi` ya separa las operaciones de *contenido* (2–8) de las marcadas *CONTROL — these MUTATE the
deception host* (9–16), pero **nada hace cumplir la separación**. Esa lista es el punto de partida, no la clasificación:

| Operación | Op sotabi | Rol propuesto | Cuidado |
|---|---|---|---|
| reap de un overlay de sesión | `REAP` (9) | operator | |
| política de egress | `POLICY_NET` (10) | **admin** | abre tráfico real; es una decisión de despliegue, nunca un valor por defecto |
| subir de nivel / poner en cuarentena un sotbox | `PROMOTE` (11), `QUARANTINE` (12) | operator | |
| exportar el replay del WAL | `REPLAY` (13) | viewer | *marcada CONTROL pero por su comentario solo exporta* |
| inventario de canarios | `CANARY` (14) | viewer | *idem: parece lectura* |
| persona (listar / cambiar) | `PERSONA` (15) | admin | cambiar es escritura; listar es lectura |
| volcado / reset del centinela | `SENTINEL` (16) | viewer / admin | `dump` lee, `reset` escribe |

**Clasificar op por op al implementar la Fase 6, leyendo el código de cada una**, no por pertenecer a la lista CONTROL.

## 4. Protocolo del canal de control

### 4.1 Elección del canal — recomendación

**Un UART nuevo, bidireccional, dedicado al control (COM4, `0x2E8`), separado de COM2.** Telemetría y control no se mezclan:

1. COM2 es hoy un contrato de líneas NDJSON de solo salida con consumidores existentes (`just sensor`, gates, el enricher);
   enmarcarlo rompería a todos.
2. **Un canal saturado no puede bloquear la orden de parar.** Si la telemetría llena el UART, el operador no puede mandar `stop`.
3. Distinto nivel de confianza: telemetría es *datos del guest* (hostiles), control es *autoridad del host*. Dos parsers mínimos.
4. Se mantiene la regla «un solo pipe de **telemetría**»: control no es telemetría.

Lo que ya existe y lo que falta, medido: **el driver de COM2 solo transmite** (16550 por polling, sin camino de recepción);
hay que agregar RX. 0x2E8 cae en el mismo fragmento de capacidades que 0x2F8 (`lo`, 0x0000–0x03F7), que root da solo a orch.
La presencia se detecta por el *scratch register*, y **no debe tocar `imode`** (hoy `imode = kbd ? 1 : (com2 ? 2 : 0)`; un
canal de control invisible no puede cambiar el modo de arranque). `fw_cfg` ya transporta configuración host→guest en el boot
(`opt/sotos/egress`) y sirve para parámetros estáticos del canal.

*Implementado (Fase 2):* QEMU lo recibe como `-chardev socket,id=ctl0,path=…/control.sock,server=on,wait=off -device isa-serial,chardev=ctl0,iobase=0x2e8,irq=3`
(sin `-serial`: no ocupa un lugar en el orden COM1/COM2 y **no crea un COM3**). El perfil lo enciende con `[control] enabled = true`; sin esa
sección la línea de QEMU es idéntica a la de antes (hay una prueba). Medido: con la UART presente y sin COM2 el arranque sigue siendo la demo con
guion (`imode` no cambia). `orch` la detecta por el registro scratch y, si no está, **no lanza a `mgmtd`** y el guest arranca como siempre.

**Pendiente de medir antes de pensar en vsock:** el techo real de COM2 (eventos/s sostenidos) y su costo en latencia de
faltas (T5). vsock solo se justifica si ese número lo exige; hoy no hay código de vsock y el núcleo virtio moderno
(`src/sotfs/virtio_pci_modern.c`) solo hace una petición síncrona en vuelo.

### 4.2 Trama

```
 0      2        4                      4+N           8+N
 +------+--------+----------------------+-------------+
 | SYNC |  LEN   |   PAYLOAD (CBOR)     |   CRC32C    |
 | 5EA7 | u16 BE |   N = LEN bytes      |  u32 BE     |
 +------+--------+----------------------+-------------+
```

- Prefijo de longitud (`LEN` ≤ 8192). El CRC32C cubre `LEN ‖ PAYLOAD`.
- **Resincronización:** ante un CRC malo o un `LEN` fuera de rango, se descarta hasta el próximo `SYNC` y se cuenta
  (`bad_frames`). Un UART real puede corromper; el emulado no, pero el canal tiene que sobrevivir al metal.
- v1: **una petición en vuelo** (lockstep). Sin pipelining hasta que haga falta.

### 4.3 Carga útil: CBOR (RFC 8949), subconjunto estricto

Codificación determinista (§4.2.1), longitudes definidas, **sin** tags, floats ni indefinidos. El decodificador **rechaza**:
claves duplicadas, longitudes indefinidas, bytes sobrantes, anidamiento > 8, strings > 4 KiB. Las claves de los mapas son
enteros chicos:

| Clave | Campo |
|---:|---|
| 0 | `ver` · versión del protocolo (uint, 1..65535) |
| 1 | `type` · 0 hello · 1 hello-ack · 2 req · 3 rsp · 4 err |
| 2 | `id` · id de petición (uint), el mismo en la respuesta |
| 3 | `op` · número de operación (§3); solo en `req` y `rsp` |
| 4 | `status` · solo en `rsp` y `err`: 0 ok · 1 BADVER · 2 BADOP · 3 DENIED (falta capacidad) · 4 BADARGS · 5 BUSY · 6 INTERNAL · 7 TOO_LARGE · 8 NOHELLO · 9 BADMSG |
| 5 | `body` · argumentos / resultado (va **último**: un constructor lo escribe en streaming) |

El `ping` no es un tipo de mensaje sino la operación 0. `err` es el error **de protocolo** (no se pudo ni leer el mensaje, falta el saludo,
versión rara): lleva `id` 0 si ni el `id` se pudo leer. Un error **de operación** (BADOP, DENIED…) viaja como `rsp` con ese `status`.

La codificación es canónica: cada valor tiene **una sola** representación en bytes, así que `decodificar → recodificar` devuelve exactamente la
entrada. Eso hace fuzzeable el protocolo con un invariante fuerte (biyección) en lugar de «no se cayó».

### 4.4 Handshake y versión

El host abre con `hello {0 ver_min, 1 ver_max, 2 client, 3 features[]}`; el guest contesta `hello-ack {0 ver, 1 build, 2 features, 3 caps, 4 boot_id,
5 autoridad {0 sondas, 1 negadas}}` con la **mayor versión común**. Sin versión común → `err(BADVER)` y no se abre la sesión. Antes del saludo
toda petición vuelve `err(NOHELLO)`. `caps` anuncia lo que el guest *puede* hacer: en la Fase 2, `["ro"]`; el cliente del host **se niega a usar**
un guest que no anuncie `ro`.

Dos desvíos del diseño original, dichos: (1) en lugar de un `nonce` que «debe coincidir con el id de instancia» —el guest no tiene cómo conocer ese id
sin otro canal— el ack trae un `boot_id` (el TSC al lanzar a `mgmtd`), que cambia en cada arranque del guest y le permite al daemon **notar que el guest
es otro**; (2) `autoridad` es nueva: `mgmtd` lee —nunca escribe— 12 puertos fuera de `0x2E8–0x2EF` al arrancar y cuenta cuántos negó el kernel; que
`sondas == negadas` es la afirmación «solo tiene su UART» **medida**, no declarada.

### 4.5 Semántica

- Solo el host inicia. El guest **nunca** manda datos no solicitados por este canal (eso es COM2): el parser del host recibe
  únicamente respuestas a lo que preguntó.
- Respuestas grandes se **paginan** (la misma idea que `OP_RENDER_PULL` de sotabi); el límite de trama es 8 KiB.
- Plazo por petición: 2 s; tres plazos vencidos seguidos marcan al guest como *no responde* y se deja de preguntar.
- **Sin criptografía**: el canal es punto a punto y su autenticidad es la **posesión del socket del host** (`0600`). No es un
  canal de red y no se trata como tal.

### 4.6 Qué se prueba (criterio de salida de la Fase 2)

1. **Invisibilidad** (R1), automatizada: `tools/mgmt-invisibility-gate.sh` (§7.3).
2. **Fuzzing** del decodificador CBOR y del reensamblado de tramas: en C con libFuzzer + ASan/UBSan (`tools/mgmt-fuzz-gate.sh`) y, en Rust, una
   prueba de propiedades con semilla fija. Las tres implementaciones (C, Rust, Python) consumen los **mismos vectores**.
3. **Capacidad**: una operación CONTROL de sotabi (9–16) vuelve `DENIED` —*porque el despachador del otro lado no tiene rama para ella*, no porque
   `mgmtd` la compare contra una lista—. Probado en la VM real, las ocho (`tools/mgmt-gate.sh`).

## 5. Decisiones abiertas

Con mi recomendación; la que cambia lo que se construye es la 2.

1. ~~**Canal de control.**~~ **Decidido: UART nuevo (COM4), implementado en la Fase 2** (§4.1, §7). *Alternativas descartadas:* multiplexar COM2 (rompe
   consumidores y mezcla confianzas) o esperar vsock (no hay código, y todavía no hay un número que lo pida).
2. ~~**¿Cómo entra daVE al pipe?**~~ **Decidido (Lucas, 2026-10-03): como una personalidad de Windows**, con el mismo sobre OCSF y un solo pipe. Hecho en el esquema 1.1
   (`device.os.type_id`, §1.8); falta adaptar el plano de procedencia de daVE a tipos `sot_kind` nuevos (Fase 3).
3. **Daemon del host.** Implementado en Rust + axum (la roadmap lo sugiere por consistencia con Graph Hunter) con el
   nombre provisional `sothostd`, en `host/sothostd/`. Cambiar el nombre es renombrar un directorio y el `name` del crate.
4. ~~**Contenido de `console.view`.**~~ **Decidido (Lucas, 2026-10-03): la sotShell**, por simplicidad para la persona y para los agentes (§3.1). Mi recomendación era eventos por
   defecto; la dejé de lado a pedido. Lo que se pierde es la separación «eventos = datos estructurados, consola = superficie de T1»: la consola sigue pasando por el filtro (§6.2) y
   el texto plano va rotulado como no confiable.
5. **El `printf` de ancla en COM1** (lo lee `sottrace_correlate.py`): recomiendo mantenerlo hasta migrar ese consumidor.
6. **Destino de los tipos 28 y 29** (`PRIVOP_ATTEMPT`, `CRED_CHANGE`): anillo de sottrace con su mapeo OCSF, o subir el tope
   de `sotguard_emit`. Ahora que existe la cadena causal son justo los eventos que uno querría ver colgando de una sesión.
7. **Infraestructura del lab:** si el host de sotOs y el stack OpenSearch comparten máquina o no. Cambia el shipper (Fase 4).

## 6. Fase 1 · estado de la implementación

El daemon está en `host/sothostd/` (README allí). Cumple el criterio de salida de la Fase 1 —*bootear, ver la consola,
resetear y restaurar un snapshot desde el navegador sin abrir una terminal*— y lo prueba tres veces, cada una cubriendo lo
que la anterior no puede:

| Prueba | Qué cubre | Qué NO cubre |
|---|---|---|
| `just test-sothostd` (88) | unidades + ciclo de vida contra un QEMU de mentira que habla QMP y abre los sockets de verdad | QEMU real |
| `tools/sothostd-gate.sh` (52) | el daemon contra la **VM real** (KVM): snapshot que restaura de verdad, readopción, auditoría, imagen dorada intacta | que la página ande |
| `tools/sothostd-ui-gate.sh` (26) | la **página** en Chrome headless: clic en Iniciar, teclear en xterm.js, restaurar un snapshot, sin terminal | otros navegadores |

### 6.1 Lo que se midió, no se supuso

- **Los snapshots restauran de verdad.** No basta con que `snapshot-load` diga OK: se guarda con N asteriscos en el campo de
  contraseña del login, se teclean M más, se restaura, se teclea 1 y se cuenta. N+1 = restaurado; N+M+1 = el comando mintió.
  Dio **4, no 9**, tanto por la API como desde la página.
- **QEMU solo hace snapshots sobre qcow2**, y `sotfs.img` es raw. De ahí el overlay por instancia con nodos con nombre
  (`disk0`) —los trabajos `snapshot-save`/`-load`/`-delete` los direccionan por nombre—. El efecto secundario es bueno: los
  gates escriben directo en `build/images/sotfs.img`; la VM del daemon no la toca (comprobado: tamaño y mtime idénticos).
- **El nested-virt del roadmap no aplica**: sotKernel no usa VT-x (cero instrucciones VMX). Lo que necesita de KVM es CPUID
  faulting, que es KVM normal; por eso el perfil exige `accel = "kvm"` para el engaño de CPU.
- **R7 funciona:** matar el daemon deja la VM viva, y el daemon nuevo la readopta (mismo pid). Con una excepción dicha en §6.4.

### 6.2 El filtro de la consola (T1) y el defecto que encontró un test de propiedad

La salida del guest llega al navegador del operador (A2 → A1), así que pasa por una **lista blanca** de secuencias de
escape (`src/sanitize.rs`): SGR, movimiento de cursor, borrado y desplazamiento pasan; OSC/DCS/APC/PM/SOS, las consultas del
terminal (`CSI c`, `CSI 5n`/`6n`, `ESC Z`, ENQ) y los modos de ratón se descartan. Lo grave no es OSC 52 (portapapeles): es
que, con la entrada habilitada, **una consulta del terminal hace que xterm.js escriba la respuesta en la consola del
operador**, o sea que un guest hostil teclea en ella sin que nadie toque nada.

El primer filtro miraba solo el prefijo `C2` de los controles C1 en UTF-8, y un test de propiedad con entrada aleatoria lo
rompió: `C2` (legítimo) + `ESC` + `C2` + `9B` dejaba `C2 9B` en la salida —U+009B, un CSI de 8 bits—, porque el `ESC` se
traga al segundo `C2` y deja al `9B` pegado al primero. **Descartar bytes puede agrupar otros en algo peligroso.** El filtro
ahora decodifica UTF-8 de verdad: una secuencia sale entera y validada, o no sale. 900 000 flujos aleatorios sobre tres
semillas, cero violaciones.

### 6.3 Hallazgo: el invitado no atiende el apagado ACPI

`vm.poweroff` manda `system_powerdown` y espera. Medido contra la VM real: **no se apaga** en 20 s. Consecuencia: el único
apagado limpio (el que hace `checkpoint + flush` del WAL) es escribir `poweroff` en la consola de operador, y eso es
`console.input`, o sea `admin`. Hoy la web ofrece el apagado ACPI, que no funciona con este invitado, y `kill`, que pierde lo
que no esté en disco. **Pendiente:** atender el botón de encendido ACPI en el invitado (sotKernel/orch) y llevarlo por el
mismo camino que `poweroff`. No es un defecto del daemon: el daemon dice la verdad (`stopped:false` + nota) y no fuerza.

### 6.4 Límites, dichos

- **Sin autenticación (Fase 7).** `Host`, `Origin` y el token anti-CSRF frenan a una **página web ajena** (DNS rebinding,
  CSRF); **no frenan a otro usuario del mismo host**: el token viaja en el HTML de `/`, y cualquier proceso que pueda hacer
  una petición a loopback lo lee. Loopback no es un límite entre usuarios. En una laptop de un solo usuario no importa; en un
  host compartido, sí.
- Una VM readoptada pierde la consola que QEMU descartó mientras el daemon estaba caído (un `chardev` sin cliente tira lo que
  recibe), y QEMU admite **un solo cliente** de consola: no se puede mirar con `socat` a la vez que el daemon.
- Una instancia por daemon (la flota es la Fase 8).
- La cadena del log de auditoría no detecta una cola truncada (§ del módulo `audit.rs`); `status` expone `audit.head` para
  anclarlo afuera.
- `kill` es SIGKILL: no hay apagado intermedio entre ACPI (que hoy no funciona, §6.3) y matar.
- Probado en Chrome 154. No en Firefox ni Safari.

## 7. Fase 2 · estado de la implementación

El canal de control está de punta a punta: el daemon del host (`host/sothostd/src/ctl.rs`) habla por un socket que QEMU expone como una **UART nueva en
COM4 (`0x2E8`)** con `mgmtd` (`src/mgmtd/`), un proceso nativo dentro del guest, que **pide** el estado a quienes ya lo tienen y lo devuelve en CBOR canónico.

```
 navegador ──HTTP── sothostd ──socket unix── QEMU isa-serial 0x2E8 ──UART── mgmtd ──IPC solo-lectura──┬── orch  (src/orch/mgmt_ro.c: 5 lecturas, default = DENIED/BADOP)
   /api/v1/guest/*   ctl.rs     control.sock     (no es un -serial)      (8 puertos)  (3 capacidades)  └── sto   (observador: 2 ramas; no puede abrir ni confirmar una tx)
```

### 7.1 Qué hay

| Pieza | Dónde | Qué es |
|---|---|---|
| Protocolo | `include/mgmt/mgmt.h`, `src/mgmtd/mgmt_core.c` | C puro, sin libc ni asignación: trama (SYNC·LEN·CBOR·CRC32C), CBOR **canónico** (una sola codificación por valor), mensajes. 618 líneas. |
| Vectores | `tools/mgmt_vectors.py` → `tests/vectors/*.tsv` | una **tercera** implementación independiente (Python) que genera 42 vectores válidos, 58 inválidos y 9 tramas. C y Rust los consumen. |
| Cliente del host | `host/sothostd/src/{ctl_proto,ctl}.rs` | decodificador estricto propio (Rust), lockstep, plazo de 2 s, tres plazos ⇒ *no responde* (con un `PING` de recuperación cada 10 s), reconexión y nuevo saludo al cambiar el estado del guest. **Sin métodos de escritura.** |
| API | `GET /api/v1/guest[/health\|sessions\|processes\|chain\|dave\|stos\|ping]` y `/guest/overview` | solo `GET`; el resumen del panel responde **siempre 200** (que el guest no esté es un dato, no un 504 en la consola del navegador). |
| Agente | `src/mgmtd/{main.c,uart.h}` | el único parser de bytes del host dentro del guest. UART 16550 por sondeo, 64 KiB de pila, nada de `malloc`. |
| Despachador | `src/orch/mgmt_ro.c`, `src/orch/spawn_native.c` (`orch_spawn_mgmtd`) | lo que contesta del lado de orch, y el lanzamiento con la autoridad mínima. |
| Observador STO | `src/sto/ipc.c` | un badge propio (`0xA011`) que llega a *dos* ramas (estadísticas y lista) antes del `switch` de transacciones. |
| Sonda de daVE | `src/test/dave-pe/mgmtprobe-src/` | un PE real de mingw-w64 (`mgmtprobe.exe`) que pregunta por todo lo que Windows tiene para enterarse de un puerto serie. |

### 7.2 «Lectura por capacidad»: qué es y qué NO es

`mgmtd` se lanza con **tres** capacidades y ninguna otra (no hereda lo que `orch_spawn_native` le da a cualquier binario: ni el endpoint de sotinit, ni el de
sotcron, ni la UART del shell). Por eso `orch_spawn_mgmtd` existe aparte en vez de ser una rama de `wants_uart`:

| Capacidad | Qué alcanza |
|---|---|
| IOPort `0x2E8–0x2EF` | **exactamente** 8 puertos, estrechado desde el fragmento `lo` con `SOT_OBJ_IOPORT_MINT`; el kernel valida el rango en *cada* acceso y no deja ensancharlo. Al arrancar `mgmtd` lee 12 puertos ajenos (`0x2E7 0x2F0 0x2F8 0x3F8 0x3FD 0x3E8 0xCF8 0xCFC 0x604 0x92 0x70 0x60`) y **el kernel negó 12/12**; el saludo lo anuncia. `io-authority-gate` ahora exige `ports=8` para `mgmtd` y `0` para todo lo demás. |
| Endpoint a orch, badge `0xA010` | un despachador (`orch_mgmt_poll`) cuyo `switch` tiene cinco ramas de lectura y un `default`: las operaciones CONTROL de sotabi (9–16) vuelven `DENIED`, cualquier otra, `BADOP`. |
| Endpoint al servidor STO, badge `0xA011` | un observador: estadísticas y lista de transacciones. |

`mgmtd` **no compara** el `op` contra una lista de permitidos: reenvía a orch lo que no conoce, y es orch quien contesta `DENIED`. Probado en la VM real con
las ocho (9..16).

Lo que esto **no** es: el despachador vive *dentro de orch*, el mismo proceso que tiene las funciones que mutan. La separación es por estructura del código
(esa función solo llama funciones de lectura) y por revisión, no por espacio de direcciones. Nivel de verificación: **L1** (probado en la VM real), sin
verificación formal. Lo fuerte —que `mgmtd` no puede ascender— lo da el kernel (un cap ya con badge no se re-acuña); lo débil es que un defecto en el
resto de orch no lo frena este diseño.

### 7.3 Lo que se midió

- **Tres implementaciones, un mismo conjunto de vectores.** El decodificador de Rust y el de C coincidieron con el generador de Python **a la primera**: 394
  comprobaciones en C bajo ASan+UBSan, 7 pruebas del módulo de protocolo en Rust, y el invariante de biyección (`decodificar → recodificar` devuelve la entrada).
- **Mutación del parser de C** (7 defectos reintroducidos a mano): 6 los atrapan los vectores directamente (enteros no mínimos, claves desordenadas, UTF-8 sin
  validar, CRC ignorado, sin límite de profundidad, longitud indefinida). El séptimo (aceptar *tags*) sobrevivía por una barrera redundante; un mutante fiel,
  que acepta tags de verdad, lo atrapan tres vectores de tags.
- **Fuzzing (libFuzzer + ASan/UBSan): 3 307 804 ejecuciones en 10 min, 0 fallas.** A los 4 minutos de la primera corrida encontró un defecto: el constructor
  `mgmt_msg_begin` escribía siempre `ver = 1` mientras el parser acepta 1..65535, así que *parsear y re-codificar* no devolvía la entrada. La entrada quedó como
  regresión (`tests/fuzz/mgmt/regress/`).
- **El tiempo del guest es el del host.** Dos lecturas de `HEALTH` separadas por 3 s dieron un avance de **3001 ms en el host y 3001 ms en el guest**.
  (`uptime_ms` es desde que orch inicializó su reloj, no desde el encendido.)
- **Ida y vuelta de `HEALTH`: 1,0 ms** (media de 20). La UART emulada por QEMU con un chardev de socket **no modela el baudio**; en un 16550 real a 115 200 un
  cuerpo de 8 KiB tardaría ~0,7 s. No está medido en metal.
- **T5 (¿se nota el sondeo como tiempo?) — medido, y la medición encontró un defecto del KERNEL.** Una carga de un syscall por vuelta dentro de la persona
  (60 000 × `[ -e /etc/passwd ]` por el SSH señuelo; cada syscall es una falta que atiende orch) se cronometró con el reloj del host, **6 arranques con el canal y 6 sin él,
  alternados** (`tools/mgmt-t5-experiment.py`; entre dos arranques iguales la carga varía 3–4 %, así que con uno por variante no se resuelve nada). Con el canal tardaba
  **+4,5 %** (1,546 s contra 1,479 s; p = 0,13 por permutación, pero 5 de 6 pares a favor) ≈ 1,1 µs por syscall; la carga de CPU pura, **+0,1 %**. No era el sondeo de orch (se
  redujo a una de cada 64 pasadas) ni los despertares de `mgmtd` (retroceso hasta 16 ms; con 1000 ms el efecto seguía): era `schedule()`, que **recorría los 64 bloques de
  control en cada cambio de contexto mientras CUALQUIER hilo estuviera dormido** (`sotkernel/core/arch/x86_64/sched.c`). Un costo que aparece cuando un hilo duerme es una señal que
  el guest puede medir. Ahora se guarda una cota inferior del primer despertar (`next_wake`) y se recorre solo cuando vence. Medido de nuevo: **1,437 s con el canal contra
  1,454 s sin él, cociente 0,989 (p = 0,58)**: indistinguible. (El arreglo también acelera el arranque *sin* canal: 1,479 → 1,454 s.) Suite del kernel (`just test-sotkernel`, boot en QEMU
  con 2 CPUs, 18 mutantes) en verde.
- **El canal sobrevive a basura**, a una trama con el CRC roto y a una trama cortada seguida de una buena, y **lo cuenta** (`bad_frames`, `resyncs`,
  `junk_bytes`, overruns de la UART, bytes de TX perdidos): nada se pierde en silencio (R6).
- **Con un atacante vivo.** Con una sesión SSH abierta en el señuelo, `orch` está en su bucle de faltas y no en el principal; `mgmtd` siguió contestando
  (10 de 10 `HEALTH` seguidos) porque `orch_mgmt_poll` está en **los tres** lugares donde orch espera sin bloquear. `SESSIONS` devolvió la sesión real
  (`alpine-edge`, shell `busybox`, su pid), `CHAIN` el functor de su sotbox (F₂) y `PROCESSES` las filas con sesión ≠ 0.
- **El saludo sobrevive a todo lo que le pasa a la VM:** readopción tras matar el daemon (mismo `boot_id`), restauración de un snapshot (el *mismo* `mgmtd`: estaba
  en el snapshot) y reinicio del guest (otro `boot_id`, y el daemon lo anota: `boots_seen = 2`).
- **Invisibilidad (R1), 58 comprobaciones, dos arranques.** Absolutas: `ttyS3` contesta como `ttyS9` (que no existe), `\??\COM4` como `\??\COM9`,
  `\Device\Serial3` como `Serial9`, `sotOs-mgmtd` como `sotOs-fantasma`, y ninguna salida nombra al agente ni a `0x2E8`. Diferenciales: 29 sondas de lucAs
  × 2 personas (Alpine y, tras el pivote lateral, Debian 13) y las 16 líneas de daVE son **idénticas** con y sin la UART.
- **Y la prueba encontró un defecto real, no uno de la Fase 2: un oráculo de existencia.** `execve` y `stat`/`access`/`which` de las personas glibc resolvían el
  nombre contra *todo* el binstore, así que `/bin/sotOs-mgmtd` (y `sotOs-shell`, `sotOs-sto`, desde siempre) hacía **aparecer un archivo con tamaño real** y,
  con `execve`, **cargaba el ELF nativo como un proceso Linux** (que moría con `rc=139`, a diferencia del `applet not found` de un nombre inventado). Ahora
  `lucas_binstore_name_is_internal` (`include/lucas/internal_names.h`) los esconde en las dos rutas. Se vio *en rojo* antes del arreglo y en verde después.

### 7.4 Límites, dichos

- **Las personas son delgadas, y eso debilita las sondas absolutas.** `/proc/ioports`, `/proc/interrupts`, `/sys/class/tty`, `/dev` en Debian… ni existen en
  la persona (la respuesta es «No such file»), así que «no aparece COM4» es cierto casi por vacuidad. La afirmación fuerte es la **diferencial** (con y sin UART, mismas
  respuestas), y solo vale para lo que se sondeó. Si algún día la persona gana un `/proc/ioports`, hay que agregarle a este gate la sonda de que no lista `02e8`.
- **Una observación fuera de alcance que salió en el camino:** el señuelo tiene archivos llamados `/etc/.sotos-integrity` y `/etc/apt/apt.conf.d/99sotos` que cualquier
  atacante ve. No tiene que ver con este canal (están igual con y sin él), pero nombran al proyecto.
- **Sin implementar (→ `BADOP`): `OVERLAY`, `ANOMALY`, `TRACE`, `WAL`.** sotabi las rinde como *texto*, con bytes del atacante dentro de las filas (rutas, `comm`):
  parsear ese texto en `mgmtd` sería tratar datos hostiles como estructura (R2). Hay que escribir lectores estructurados, como se hizo con las cinco que sí están.
- **Si orch no sondea, `mgmtd` espera.** `sot_msg_call` no tiene plazo: durante una operación larga y bloqueante de orch `mgmtd` queda parado y el host ve *no responde* (el
  plazo y los tres golpes están del lado del host). No se midió bajo carga. Y un **`mgmtd` que muere lo hace en silencio**: nadie escucha su endpoint de faltas.
- **T5, medido y casi cerrado (§7.3).** Queda sin separar el costo de las lecturas de LSR de `mgmtd` (un VM-exit cada 1–16 ms): está por debajo de lo que el experimento resuelve
  (±3 % entre arranques). Solo se midió la persona Linux por el SSH; el reloj virtual de las cajas NT lo oculta por construcción, pero **no se midió** con un PE.
- **`mgmtd` figura en `sotctl process`** (decisión de Lucas, 2026-10-03): `orch_spawn_mgmtd` lo anuncia a procd con `comm = mgmtd` y sesión 0. Probado de punta a punta: el operador
  escribe `sotctl process` en la sotShell y ve la fila, con el **mismo pid** que informa el canal. El atacante sigue sin verlo (su `ps` filtra por sesión; `sotctl` no existe en su
  shell; daVE contesta con UN proceso). La fila es contabilidad: si `mgmtd` muere en silencio, queda como `S` en la tabla.
- **daVE:** `CHAIN_DAVE` muestra la cadena por caja viva y el **acumulado** de las que terminaron (una caja vive segundos), pero el hook de daVE sigue siendo un
  global (`g_hook/g_policy`): con dos cajas concurrentes se pisan. Y la máscara que arma el operador no llega a la caja (`install-en-box: pendiente`). No está resuelto
  cómo entra daVE al pipe de telemetría (§5.2).
- **STO:** las estadísticas son las del servidor real (ranuras por fase, log de confirmaciones, caps envueltas) y no se inventa nada. En un arranque normal el contador
  `next_tx_id` llega a ~190 mientras las ranuras activas están en 0: algo abre y cierra transacciones, y **no se rastreó qué**. El observador cuenta lo que hay; qué lo genera
  es una pregunta abierta.
- **Un solo `mgmtd` por guest, una petición en vuelo, sin autenticación** (la autenticidad del canal es poseer el socket `0600`; la del panel es la Fase 7).
- El número de operación **34 (`CHAIN_DAVE`)** salió después del primer diseño; las operaciones 35 en adelante están libres.
