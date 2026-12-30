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
| Timestamp del host, instancia | **hecho (Fase 3)** | los pone el daemon al ingerir: `unmapped.sotos` (§1.5) · §8 |
| **Personalidad** (lucAs / daVE) | **hecho (esquema 1.1)**: `device.os.type_id`, 100 Windows (daVE) · 200 Linux (lucAs) | §1.6 · decisión §5.2 |
| Evento de sondeo del entorno (RDTSC/CPUID) | **hecho** | `sot_kind` 30, OCSF 2004 |
| OCSF vs ECS | **ya decidido por el código: OCSF 1.3.0** | §1.6 |
| Modelo de amenaza del plano de gestión | **escrito** | §2 |
| Catálogo de operaciones | **escrito** | §3 |
| Protocolo del canal de control | **implementado (Fase 2)**: C, Rust y Python, mismos vectores | §4 · §7 |

**Fase 1 (daemon del host + QMP + consola web): hecha.** Estado, hallazgos y límites en §6.

**Fase 2 (canal de control + `mgmtd` de solo lectura): hecha.** Estado, hallazgos y límites en §7.

**Fase 3 (telemetría en vivo y exportador): hecha, con límites dichos.** Estado, medidas y lo que NO se probó en §8.

**Fase 4 (SIEM open source: OpenSearch + Security Analytics): hecha, con límites dichos.** Estado, mediciones, defectos encontrados y lo que NO cubren las reglas en §9.

**Fase 5 (ciclo engaño → inteligencia → detección: STIX 2.1, MISP, ATT&CK, reglas Sigma generadas, Graph Hunter): hecha, con límites dichos.** Alcance (sólo IP), mediciones y defectos en §10.

**Fase 6 (escritura transaccional: el STO se hizo real, un motor de transacciones con plazo y deshacer, persistencia en el WAL, API, escenarios y panel): hecha, con límites dichos.** Alcance, mediciones, desvíos del roadmap y defectos en §11.

**Fase 7 (endurecimiento: mTLS con certificado de cliente, roles que se hacen cumplir, el engaño ya no alcanza el panel, secretos fuera del repositorio): hecha en su parte de código, con el pentest independiente PENDIENTE.** Hallazgo, decisiones, mediciones y lo que falta en §12.

**Fase 8 (flota del lab: varias instancias por host desde plantillas, clonado desde snapshot, panel de inventario y salud, instalador y guía de operación; libvirt evaluado): hecha, con límites dichos.** Alcance, mediciones y lo que no se probó en §13.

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
| `boot` | número de arranque de la VM (1, 2, …): el `metadata.uid` del invitado se reinicia en cada arranque, así que `(instance, boot, uid)` es la identidad de un evento (§1.8.6) |
| `seq` | secuencia de recepción **por instancia** (a través de los arranques), desde 1; un hueco es pérdida del lado host |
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
| 31 | `PROC_SPAWN` | 1007 Process Activity | 1 Launch | 1 | proc_launch | `synth` |
| 32 | `DAVE_PROV` | 0 Base Event | 4 Provenance | 1 | — | `dseq`, `nt`, `pred`, `objk`, `status`, `object`, `capset`, `extra`, `npid`, `tid`, `plost` |
| 33 | `SSH_CLIENT` | 0 Base Event | 5 SSH Client | 1 | ssh_client | — |
| 34 | `DNS_TUNNEL` | 2004 Detection Finding | 1 Create | 4 | finding · data-exfiltration | `dns_queries`, `dns_bytes` |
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
   origina ninguna celda). **Fase 3 (esquema 1.2):** el plano de procedencia propio de daVE (`dave_prov_event_t`: sujeto-predicado-objeto, `seq`, `capset` con generación, anillo de 512) ya sale por el mismo
   pipe como `sot_kind` 32 (OCSF clase 0, actividad 4 «Provenance»), y el lanzamiento de procesos de lucAs como `sot_kind` 31 (clase 1007, «Launch»). Detalle y límites en §8.
3. Un byte que no es UTF-8 se reemplaza por U+FFFD: se pierde su valor.
4. `path` y `hostname` tienen 63 caracteres (los `char[64]` del evento); más largo se corta.
5. Solo IPv4.
6. ~~El `id` no sobrevive a un reinicio.~~ **Resuelto en la Fase 3:** el daemon sella `unmapped.sotos.boot` y la clave única es `(instance, boot, uid)`; `seq` es por instancia y sigue a través de los arranques.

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
- **R3 · Lectura por capacidad, no por promesa.** *(Actualizado en la Fase 6, §11: la escritura existe, pero es **otra capacidad** —otro badge del mismo endpoint, `MGMT_BADGE_ORCH_W`— que el despliegue tiene que pedir (`fw_cfg opt/sotos/mgmt_write`) y que, sin pedirla, `mgmtd` ni siquiera recibe. Con la escritura apagada, que es el valor por defecto, todo lo que sigue vale tal cual.)* El `mgmtd` de la Fase 2 no tiene capacidades de escritura: aunque el daemon
  (o quien le robe el socket) mande una operación de escritura, el guest **no puede** ejecutarla. La verificación de roles del
  daemon es defensa en profundidad, no la barrera. *Estado (Fase 2):* implementado y probado en la VM real con un alcance que
  hay que decir con exactitud (§7.2): `mgmtd` tiene **tres** capacidades (su UART de 8 puertos, un endpoint a orch, un endpoint
  de observador al servidor STO) y el kernel niega los puertos ajenos; del otro lado del endpoint hay un despachador sin ramas
  de escritura. La separación **dentro de orch** es por estructura del código, no por espacio de direcciones.
- **R4 · El daemon escucha en `127.0.0.1`, comprueba `Host` y `Origin`, y (desde la Fase 7) exige certificado de cliente.** Un servicio en loopback sin esa comprobación es
  alcanzable desde cualquier página que el operador abra; y **sin autenticación lo es también desde el engaño** (`10.0.2.2` es el 127.0.0.1 del host, §12.1).
  - **T3 · CSRF / DNS rebinding contra localhost.** *Mitigación:* validar `Host`, `Origin`, token anti-CSRF en toda operación de
    escritura; WebSocket con comprobación de `Origin`. *Estado:* diseño.
- **R5 · El reloj del host es la verdad** (`received_ms`, §1.4).
- **R6 · Falla cerrada y nunca silenciosa.** Toda pérdida o corte se cuenta y se expone: eventos perdidos, líneas que no
  parsean, huecos de `seq`, cadenas causales cortadas.
  - **T4 · denegación de servicio por inundación de eventos.** A2 puede generar eventos más rápido de lo que el canal los
    drena. *Estado:* el anillo desaloja y lo cuenta (aviso *Events Lost* → métrica `sotos_guest_lost_events`, §8). **Medido en la Fase 3 (§8.4): 229 eventos/s sostenidos y 0 perdidos, pero ese ritmo es el techo del
    *invitado*, no el del canal: el techo de COM2 no se alcanzó**, y el camino de pérdida no se provocó nunca en un arranque real. Sigue sin haber un número que pida vsock.
- **R7 · Una falla del plano de gestión no puede cambiar lo que ve el atacante.**
  - **T5 · el drenaje es una señal de tiempo.** El sumidero de COM2 hace polling síncrono dentro de orch
    (`UART_THRE_SPINS` × `COM2_STALL_GIVEUP` iteraciones antes de rendirse), así que un canal lento roba tiempo al hilo que
    atiende las faltas de las celdas, y A2 puede *medir* esa latencia. **Riesgo residual real**; para las cajas NT el reloj
    virtual lo oculta, para las Linux no. **Medido en la Fase 3 (§8.4):** con el drenaje encendido, la misma carga tarda **×0,99** (53,0 s apagado, 52,5 s encendido, 4 sesiones de atacante en paralelo): por debajo de lo que el experimento resuelve (~3 %). Solo se midió la persona
    Linux por el SSH, a ≤ 229 eventos/s, y las syscalls (`ENTER`/`EXIT`) **no se exportan nunca** (el drenaje en vivo las descarta a propósito). Las cajas NT no se midieron. (El costo del *canal de control* se midió aparte, §7.3.)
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
| `fleet.list` | R | viewer | **Fase 8.** El inventario de la flota (estado, plantilla, puertos, persona, salud del enlace de cada instancia) y las plantillas |
| `fleet.create` | W | operator | **Fase 8.** Crear una instancia —o varias de una vez— desde una **plantilla**. El operador elige plantilla y nombre; `write`, `egress` y `restrict` salen de la plantilla (la cura un admin en disco): no se pueden pedir desde la API |
| `fleet.clone` | W | operator | **Fase 8.** Clonar una instancia **detenida**, opcionalmente desde uno de sus snapshots (copia el overlay y restaura el snapshot en el primer arranque) |
| `fleet.destroy` | W | **admin** | **Fase 8.** Destruir una instancia detenida: **borra su overlay, sus snapshots y su telemetría**. Exige repetir el nombre |
| `design.read` | R | viewer | **Diseñador.** Las personas diseñadas, el catálogo (distros, tipos de señuelo, características de engaño, topes) y la validación sin guardar (`POST /designer/validate`) |
| `design.write` | W | operator | **Diseñador.** Guardar una persona (`PUT /designer/personas/{n}`): se completa (el contenido de los señuelos se genera una vez y queda guardado) y se valida con las invariantes del invitado. Lanzar con ella es `fleet.create` con `design` (y opcionalmente `dave_policy`): viaja por fw_cfg y el invitado la vuelve a validar al arrancar |
| `design.delete` | W | **admin** | **Diseñador.** Borrar una persona diseñada (las instancias ya lanzadas conservan su copia) |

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

**Fase 6, escritura (implementada, §11).** `sotabi` separa las operaciones de *contenido* (2–8) de las marcadas *CONTROL — these MUTATE the deception host* (9–16), pero **nada hacía cumplir la separación**; ahora sí:
las 9–16 siguen volviendo `DENIED` por este canal, y lo que el plano de gestión escribe son **cuatro operaciones de configuración** (48–51) sobre **tres parámetros**, no los comandos de sotabi. Se clasificó op por op leyendo el código de cada una
(los comandos de sotabi imprimen texto a la consola, no devuelven estado, no validan y no se pueden revertir; por eso no se reusaron):

| Operación del catálogo | Cómo quedó | Rol | Cuidado |
|---|---|---|---|
| persona (listar / cambiar) `PERSONA` (15) | `persona` en `CFG_PREPARE`: fija el pin Y los hechos con la **misma** función que `sotctl persona set` (`sot_persona_apply`, una sola definición). Leer = `CFG_GET` | operator | cambia los **hechos globales** al instante (`/etc/hosts`, el reloj…): con sesiones de atacante vivas pide confirmación |
| política de egress `POLICY_NET` (10) | `egress` ∈ {`off`, `guarded`}; **`open` no se puede fijar desde acá** (se decide al desplegar) | **admin** | `guarded` deja salir **DNS real** (puerto 53, solo a los resolvedores de sotOs): confirmación |
| subir / bajar el nivel de un sotbox `PROMOTE` (11) / `QUARANTINE` (12) | `tier` (por pid) ∈ {0, 1, 2}; **sí puede bajar** (es una decisión del operador y se registra y revierte); nunca 3 (egreso real de esa caja) ni sobre shells del operador | operator | bajar la contención pide confirmación |
| reap de un overlay de sesión `REAP` (9) | **no expuesta**: destruye evidencia y no se puede revertir | — | |
| exportar el replay del WAL `REPLAY` (13), inventario de canarios `CANARY` (14) | **no expuestas**: solo leen, pero sotabi las rinde como texto con bytes del atacante (R2); necesitan lectores estructurados | — | |
| centinela `SENTINEL` (16) | **no expuesta**: `reset` descarta contadores y no se puede revertir | — | |
| lanzar / matar phantom forks | **no implementado** (§11.5) | — | |

*(Hecho en la Fase 6: la clasificación salió de leer el código de cada operación, no de pertenecer a la lista CONTROL.)*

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

**Medido en la Fase 3 (§8.4), sin llegar al techo:** 229 eventos/s sostenidos (~650 B cada uno) sin pérdida y con costo no resoluble (×0,99) para el atacante; el límite que apareció es el del propio
invitado, no el de COM2. vsock solo se justificaría si un número futuro lo exigiera; hoy no hay código de vsock y el núcleo virtio moderno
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
   (`device.os.type_id`, §1.8) y, en la Fase 3 (1.2), el plano de procedencia de daVE sale por el mismo pipe como `sot_kind` 32 (§8).
3. **Daemon del host.** Implementado en Rust + axum (la roadmap lo sugiere por consistencia con Graph Hunter) con el
   nombre provisional `sothostd`, en `host/sothostd/`. Cambiar el nombre es renombrar un directorio y el `name` del crate.
4. ~~**Contenido de `console.view`.**~~ **Decidido (Lucas, 2026-10-03): la sotShell**, por simplicidad para la persona y para los agentes (§3.1). Mi recomendación era eventos por
   defecto; la dejé de lado a pedido. Lo que se pierde es la separación «eventos = datos estructurados, consola = superficie de T1»: la consola sigue pasando por el filtro (§6.2) y
   el texto plano va rotulado como no confiable.
5. **El `printf` de ancla en COM1** (lo lee `sottrace_correlate.py`): recomiendo mantenerlo hasta migrar ese consumidor.
6. **Destino de los tipos 28 y 29** (`PRIVOP_ATTEMPT`, `CRED_CHANGE`): anillo de sottrace con su mapeo OCSF, o subir el tope
   de `sotguard_emit`. Ahora que existe la cadena causal son justo los eventos que uno querría ver colgando de una sesión.
7. **Infraestructura del lab:** si el host de sotOs y el stack OpenSearch comparten máquina o no. Cambia el shipper (Fase 4). *Provisional en la Fase 4:* contenedores en la misma máquina, solo loopback (§9.2.6); queda abierta.
8. ~~**Plataforma de inteligencia (MISP u OpenCTI).**~~ **Decidido (Lucas, 2026-10-03): MISP**, con la demo reescrita sobre lo que un atacante SSH produce (§10.2).
9. ~~**Cómo se hace «validar → aplicar → commit o rollback» si STO y WAL no pueden deshacer configuración.**~~ **Decidido (Lucas, 2026-10-03): hacer real el STO** (contenido en etapa, versiones, `UNDO`) con un motor de transacciones en orch encima y persistencia en un registro nuevo del WAL (§11.2).
10. ~~**OIDC o mTLS** (roadmap, Fase 7).~~ **Decidido por mí, sin consultar, y revertible: mTLS** con una CA propia del laboratorio y un roster local (§12.3). OIDC exigiría mantener un proveedor de identidad más, que es justo el riesgo «mantener cuatro sistemas» del roadmap; si más adelante hay un IdP, el roster es el único lugar que cambia (la autorización no depende de cómo se autenticó).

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

- ~~**Sin autenticación.**~~ **Resuelto en la Fase 7 (§12).** `Host`, `Origin` y el token anti-CSRF frenaban a una página web ajena pero no a otro usuario del mismo host ni —se midió— al atacante
  del señuelo: el token viajaba en el HTML de `/` y cualquier proceso que alcanzara el loopback lo leía. Desde la Fase 7 el listener es TLS 1.3 con certificado de cliente obligatorio.
- Una VM readoptada pierde la consola que QEMU descartó mientras el daemon estaba caído (un `chardev` sin cliente tira lo que
  recibe), y QEMU admite **un solo cliente** de consola: no se puede mirar con `socat` a la vez que el daemon.
- Una instancia por daemon (la flota se hizo en la Fase 8: §13).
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
  global (`g_hook/g_policy`): con dos cajas concurrentes se pisan. Y la máscara que arma el operador no llega a la caja (`install-en-box: pendiente`). La
  procedencia de daVE entra al pipe de telemetría desde la Fase 3 (§8).
- **STO:** las estadísticas son las del servidor real (ranuras por fase, log de confirmaciones, caps envueltas) y no se inventa nada. En un arranque normal el contador
  `next_tx_id` llega a ~190 mientras las ranuras activas están en 0: algo abre y cierra transacciones, y **no se rastreó qué**. El observador cuenta lo que hay; qué lo genera
  es una pregunta abierta.
- **Un solo `mgmtd` por guest, una petición en vuelo, sin autenticación propia** (la autenticidad del canal es poseer el socket `0600`; la del panel es mTLS desde la Fase 7, §12).
- El número de operación **34 (`CHAIN_DAVE`)** salió después del primer diseño; las operaciones 35 en adelante están libres.

## 8. Fase 3 · estado de la implementación

**Un solo flujo —lo que sottrace escribe por COM2— alimenta a la vez la UI y el SIEM.** El daemon del host lo sigue, lo sella con su reloj, lo guarda en SQLite y desde esa única copia lo exporta, lo
consulta y lo transmite en vivo.

```
 guest: sottrace ──COM2── QEMU ──> audit-NNNN.ndjson ──tail──> ingesta ──> SQLite (WAL) ─┬─> exportador ──> events-<inst>-<fecha>-NNNN.ndjson (rotado) [+ syslog RFC 5424]
        (anillos de 1024)        (un archivo por arranque)  (desplazamiento   (sello)    ├─> /api/v1/telemetry/{stats,metrics,events}
                                                             en la MISMA tx)             └─> /api/v1/telemetry/ws  (se publica DESPUÉS del commit) ──> navegador
```

### 8.1 Qué hay

| Pieza | Dónde | Qué es |
|---|---|---|
| Contrato 1.2 | `tools/sottrace_schema.py`, `include/sotguard/event.h`, `docs/schemas/` | `sot_kind` 31 (`PROC_SPAWN`, OCSF 1007/«Launch») y 32 (`DAVE_PROV`, clase 0/actividad 4 «Provenance»); `unmapped.sotos.boot` obligatorio en la vista del host; `device.os.type_id` sigue como en 1.1. Sigue siendo ejecutable: si el serializador y la tabla discrepan, falla `sottrace_unit`. |
| Emisores | `src/sottrace/trace.c`, `src/orch/{fork.c,dave_box.c,fault_loop.c}` | `trace_emit_proc_spawn` (fork sintético, fork real y vfork) y `trace_emit_dave_prov`; `dave_box_prov_export` copia el anillo de procedencia de daVE con un cursor y cuenta lo que el anillo ya había desalojado (`plost`). |
| Seguimiento | `host/sothostd/src/telemetry/tail.rs` | lee `audit-NNNN.ndjson` por trozos; el desplazamiento vive en la base. |
| Ingesta | `…/telemetry/ingest.rs` | valida la **estructura** de cada línea contra el contrato; una que no lo cumple se descarta **con su razón** y se cuenta (`rejects`), nunca se «arregla». Sella por **empalme de texto**: `{"time":N,<cuerpo del invitado>,"sotos":{…}}` no re-serializa el JSON, así que el cuerpo del invitado llega byte a byte. |
| Reloj | `ingest.rs` (`ClockFit`) | ajuste del `tsc` del invitado contra el reloj del host: la envolvente convexa inferior de las anclas vivas (la latencia nunca es negativa), robusta a una ancla tardía. `time_source` = `tsc-fit` o `receive`. |
| Base | `…/telemetry/store.rs` | SQLite en modo WAL. `events(instance,boot,uid)` único (`ON CONFLICT DO NOTHING`; el duplicado se cuenta); `ingest` (desplazamiento), `anchors`, `rejects`, `counters`, `export_state`. |
| Exportador | `…/telemetry/export.rs` | un cursor por destino (`ndjson`, `syslog`) sobre `seq`; archivo rotado `events-<instancia>-<UTC>-NNNN.ndjson` (`rotate_mib`, `export_keep`); syslog `udp://` · `tcp://` · `unix://`, opcional. |
| API | `host/sothostd/src/api.rs` | `GET /api/v1/telemetry/stats` · `/metrics` (Prometheus) · `/events?since=&limit=&kind=&personality=&conn=&boot=&uid=&order=` · `/ws` (historia desde `since`, luego en vivo; aviso `lagged` si el navegador se queda atrás). |
| UI | `host/sothostd/web/telemetry.js` | panel con tres vistas: **Eventos** (en vivo; filtros de personalidad, tipo y conexión; los sondeos del entorno RDTSC/CPUID con su propio color), **Árbol de procesos** (SVG) y **Cadena causal**. Todo texto del invitado entra con `textContent`/`createElementNS` (T1; un test prohíbe `innerHTML` en `app.js` y `telemetry.js`). |
| Casos | `host/sothostd/web/case.js` | una fila por conexión: de dónde vino, con qué cliente SSH, cuánto duró, cuántas líneas tecleó, qué señuelos leyó, qué escribió, si dejó persistencia y a dónde quiso salir. Al abrirla, la historia en palabras y sus eventos en NDJSON. Se arma en el navegador con `/api/v1/telemetry/events?conn=`, así que sirve con el invitado apagado. No repite la terminal ni muestra lo que tecleó: el contrato no lleva el texto (§1). Pruebas: `just test-case-view`, contra las sesiones grabadas, y `tools/sothostd-ui-gate.sh`, con un atacante real |
| Perfil | `host/profiles/lab.toml` `[telemetry]` | `enabled`, `rotate_mib`, `export_keep`, `syslog`, `retain_events`. Exige `serial.audit = "file"`. |
| Pruebas | `just test-sothostd` (163: 150 + 13), `just test-telemetry`, `tools/sothostd-ui-gate.sh`, `just telemetry-flood` | ver §8.4. |

### 8.2 Decisiones y desvíos del roadmap (dichos)

1. **El roadmap dice «sottrace → canal de control → daemon»; la implementación usa COM2, no el canal de control (COM4).** Es lo que ya decidía §4.1 (razones 1–4): COM2 es un contrato NDJSON de solo salida con
   consumidores existentes, un canal de control saturado no puede quedarse sin poder pararse, y «control no es telemetría». El canal de control sigue siendo de solo lectura y de una petición en vuelo
   (§7); empujarle un flujo habría roto las dos cosas. La única consecuencia visible es el nombre: la «ruta» del evento al daemon es COM2 → archivo, no COM4.
2. **El anillo con descarte contado ya existía** (1024 entradas por celda, aviso *Events Lost* con `lost` y `ring`, `sottrace_ring_integrity`). Lo nuevo en la Fase 3 es que ese aviso llega al host y se cuenta:
   `sotos_guest_lost_events`.
3. **El grafo de procedencia es propio (SVG), no se reutilizó Graph Hunter.** El roadmap decía «reutilizando Graph Hunter si el frontend lo permite»; no lo intenté, y por tanto no sé si lo permitía. Lo que hay
   es un árbol de **encarnaciones** de proceso: el pid es `ranura + 1` y se reutiliza, así que un nodo por pid fusionaba procesos distintos (el árbol no crecía en una escalera de forks por SSH hasta que se modeló así).
4. **Un archivo de auditoría por arranque** (`audit-0001.ndjson`, …), no uno que se trunca. Así el desplazamiento persistido nunca apunta a otro contenido.
5. **`seq` es por instancia, a través de los arranques.** Un duplicado `(instance, boot, uid)` se descarta y se cuenta, pero **gasta un `seq`**: un hueco en `seq` puede significar «pérdida» o «duplicado descartado», y el segundo se distingue por `sotos_duplicate_events`.

### 8.3 Cómo se hacen cumplir las reglas

- **R5, el reloj del host es la verdad.** Cada evento trae `received_ms` (cuándo lo vio el host) y `time` (cuándo pasó, estimado con las anclas); el `unmapped.tsc` del invitado se conserva **aparte**, como dato.
  Las anclas solo cuentan si el trozo llegó en vivo: al ponerse al día con un archivo viejo, `received_ms` es la hora de la lectura y no la del suceso, y no se usa para ajustar.
- **Ni pérdida ni repetición en la ingesta.** El desplazamiento del archivo se confirma en la **misma transacción** que los eventos que produjo: matar al daemon a mitad de un trozo no pierde ni duplica nada.
- **R6, nada se pierde en silencio.** Tres sitios, tres contadores: el invitado (`sotos_guest_lost_events`), el canal (`sotos_rejected_lines`, con la razón de cada una) y el host (`sotos_duplicate_events`, `sotos_ingest_lag_bytes`).
- **La UI ve lo que ya está guardado.** Se publica después del commit, así que un evento en el navegador siempre está en la base y, a su tiempo, en el archivo exportado, con el mismo `seq` y el mismo `metadata.uid`.
- **Exportación al menos una vez.** Si el daemon muere entre escribir y mover el cursor, esa tanda sale dos veces con el mismo `(instance, seq)`; quien consuma debe deduplicar por esa clave. Los archivos la llevan por eso.

### 8.4 Lo que se midió

Contra la VM real (KVM), no contra un guest de mentira.

**`tools/telemetry-gate.sh` (27 comprobaciones, todas en verde).** Con el daemon muerto y readoptado a mitad del flujo:
- 602 eventos; `seq` consecutivo 1..602 en la base, sin un hueco ni un repetido; **0 líneas rechazadas, 0 perdidos en el invitado, 0 duplicados**.
- **El criterio de salida, literalmente:** el WebSocket (los dos daemons juntos), la base, el archivo NDJSON exportado y syslog UDP entregaron **exactamente los mismos eventos**, y el texto de un evento es **idéntico byte a byte** en el
  WebSocket y en el archivo (mismo `metadata.uid`, mismo `seq`).
- Todas las líneas exportadas cumplen el esquema JSON (vista del host) y entre ellas hay anclas, sondeos del entorno, procesos y procedencia de daVE (`plost` = 0).
- Retraso del evento hasta el navegador (con la hora estimada por el TSC): **p50 307 ms, p95 821 ms** (n = 504). El ajuste del reloj queda listo con 7 anclas; `time` nunca es posterior a la recepción (+500 ms de tolerancia).

**`tools/sothostd-ui-gate.sh` (46 comprobaciones, 32 antes de esta fase), en Chrome headless:** el panel se ve; tras un reinicio y el login del operador, un PE de daVE (`cpuevade.exe`) produce la fila del sondeo y filas de procedencia;
**un phantom/fork-bomb hace crecer el árbol en vivo** (también una escalera de forks por una sesión SSH real, paso a paso); la cadena causal se dibuja; el filtro de personalidad funciona; y **el mismo evento aparece en la página y en el archivo
NDJSON con idéntico `seq` y `metadata.uid`.**

**Carga e inundación (`just telemetry-flood`, ~6 min; no entra en la línea de base).** Primero se calibra cuántos eventos *exportables* produce una iteración (pendiente entre dos corridas chicas) y luego se exige que `guardado + perdido avisado = pendiente × iteraciones`.
(Una primera versión usaba `trace_emitted` de mgmtd como verdad y falló: ese contador incluye `SYSCALL_ENTER/EXIT`, que el drenaje en vivo **descarta a propósito**. El error era del experimento, no del canal.)

| Carga | Iteraciones | Esperado | Guardado | Perdido avisado | Rechazadas | Ritmo | Costo para el atacante |
|---|---|---|---|---|---|---|---|
| `cat /etc/shadow` (un `exec` por vuelta, 7 eventos) | 3 × 400 | 8 430 | **8 430** | 0 | 0 | 102 ev/s | ×0,98 |
| `: < /etc/shadow` (1 evento) | 3 × 5 000 | 15 030 | **15 030** | 0 | 0 | 222 ev/s | ×1,00 |
| ídem, **4 sesiones SSH en paralelo** | 3 × 4 × 3 000 | 36 120 | **36 120** | 0 | 0 | 229 ev/s | **×0,99** (53,0 s apagado · 52,5 s encendido) |

Al terminar la carga quedaban **0** eventos en el tubo. El archivo exportado de la última corrida (72 946 eventos incluida la calibración) pesó 47 MB, unos 650 B por evento.

### 8.5 Límites, dichos

- **No se alcanzó el techo de COM2.** Las cuatro sesiones tardan cuatro veces más cada una (el ritmo total no sube de ~229 iteraciones/s), y es igual con el drenaje **apagado**: el límite es que el invitado atiende las syscalls de todas las sesiones en un solo hilo
  (y el señuelo admite como máximo `BYTEPIPE_SHELL_SLOTS = 4` shells SSH). Lo que se puede afirmar es «≥ 229 eventos/s sin pérdida», no cuál es el techo.
- **El camino de pérdida del invitado no se provocó nunca en un arranque real.** Está cubierto en sus dos extremos por pruebas unitarias (`sottrace_unit`: el anillo se desborda y emite el aviso JSON; el módulo `ingest`: el aviso se cuenta y se expone), pero que
  el aviso viaje de punta a punta con pérdida *real* no se vio, porque nada que un atacante pueda hacer desde el shell supera al drenaje. No agregué un gancho de inyección al invitado solo para esto.
- **El costo medido (×0,99) no resuelve diferencias de ~3 %.** Son tres repeticiones por variante, dentro de un mismo arranque y no alternadas entre arranques como en §7.3 (donde entre dos arranques iguales la carga varía 3–4 %). Solo la persona Linux por el SSH; **las cajas NT no se midieron**.
  Y el drenaje exporta solo eventos forenses: las syscalls nunca salen.
- **Silencio ≠ calma.** Si el operador ejecuta `sottrace off`, el drenaje se detiene y el host no ve nada, ni anclas. Desde el host eso solo se distingue de una VM tranquila por la **ausencia de anclas**; no hay hoy una métrica «segundos desde la última ancla».
- ~~**El fork sintético («phantom», `FPROC_SYNTH_FORK`, sin TCB) no se observó en un arranque real.**~~ **Se observó en la Fase 4 (§9.4)** con un fixture nuevo, `fork-synth`. La sesión SSH hace forks reales
  (excepción `canary_shell_real_fork`), así que ese camino solo lo alcanza una caja de nivel 2 que no sea SSH; el árbol de la UI de la Fase 3 se probó con forks reales y con el fork-bomb, no con el sintético.
- **Exportación al menos una vez**; syslog por UDP es con pérdida por naturaleza (el gate lo midió sin pérdida en loopback, y eso es todo lo que prueba); la base **no se acota** salvo que se fije `retain_events`; los duplicados gastan un `seq` (§8.2.5).
- **La procedencia de daVE sale por trozos:** `dave_box_prov_export` copia hasta 8 eventos por falta y vacía el resto al reciclar la caja. Lo que el anillo de 512 desaloja antes se cuenta en `plost`, no se recupera.
- **Sigue sin implementar:** `OVERLAY`/`ANOMALY`/`TRACE`/`WAL` de mgmtd (→ `BADOP`), T5 para las cajas NT y un `mgmtd` que muere en silencio, como en §7.4.


## 9. Fase 4 · estado de la implementación

**La actividad del engaño aparece como hallazgo en OpenSearch, y las reglas pasan su suite en Zircolite.** Lo que `sothostd` ya exporta (§8) lo toma un shipper, lo indexa OpenSearch con un mapping estricto
que sale del mismo contrato, y un detector de Security Analytics con reglas Sigma propias lo convierte en hallazgos que un dashboard dibuja. El lado open source vive en `host/siem/` (README propio).

```
 sothostd ──export/events-*.ndjson──> Fluent Bit ──_bulk create, _id=<instancia>-<seq>──> OpenSearch ──detector (reglas Sigma)──> hallazgo ──> Dashboards
   (§8)         (solo lectura)         (Lua + tail)        (plantilla strict + pipeline Painless)        (Security Analytics 3.9)
                                                                   ▲
                                          tools/sottrace_schema.py: plantilla, pipeline y alias de reglas SALEN del contrato
```

### 9.1 Qué hay

| Pieza | Dónde | Qué es |
|---|---|---|
| Stack | `host/siem/docker-compose.yml`, `siemctl.py` | OpenSearch 1 nodo + Dashboards **3.9.0** (versión vigente al implementarlo; fijada), seguridad activada, contraseña de admin generada (0600, fuera del repositorio), usuarios de demostración borrados, solo `127.0.0.1`. |
| Shipper | `host/siem/fluent-bit/` | Fluent Bit 5.1.3: `tail` del archivo exportado → `_id` determinista `<instancia>-<seq>` (Lua) → `_bulk create`. Usuario propio `sotos-shipper`, que solo escribe `sotos-events*`. |
| Mapping | `index-template.json`, `ingest-pipeline.json`, `rule-fields.json` (**generados**) | `dynamic: strict` (R6: un campo sin declarar se rechaza, no se pierde), generado desde `KINDS`/`defs()`; el pipeline renombra `query` → `dns_query`, calcula los campos derivados y sella `ingested_at`. `sottrace_schema.py check --mapped` comprueba contra el flujo real que cada campo tiene mapping. |
| Tipo de log | `siemctl.py setup` | `sotos` (propio, categoría Other). Los alias regla → campo viajan en la plantilla. |
| Reglas | `host/siem/rules/*.yml` | `sotos-phantom-fork` (alta) y `sotos-env-probe-timing` (alta); en la Fase 5 se sumaron las cuatro de comportamiento de un atacante (§10.1). Ver §9.2 para el alcance de las dos primeras. |
| Oráculo | `host/siem/oracle.py` | la semántica de cada regla, escrita aparte; Zircolite **y** Security Analytics se comparan contra él, evento por evento. |
| CI de reglas | `tools/siem-rules-gate.sh` (**línea de base**) | Zircolite v4.2.0 (sha256 fijado) sobre sesiones grabadas: lint, oráculo, no-vacuidad, casos de borde. Sin VM ni Docker; ~7 s. |
| Sesiones | `host/siem/fixtures/`, `tools/siem-record.py` | grabadas de la VM real (vista del host). `fondo`, `fantasma`, `benigno`, `sondeo`, `ssh`. |
| Gate en vivo | `tools/siem-gate.sh` | VM real → hallazgo en OpenSearch, con la latencia medida (§9.5). VM + Docker + Chrome; ~20 min; **no** entra en el barrido paralelo (corre en un sandbox sin socket de Docker). |
| Dashboard | `host/siem/dashboards.py`, `tools/siem-dashboard-check.py` | instancias, hallazgos por tipo, eventos por personalidad y línea de tiempo por sesión; **como código**, verificado en un Chrome real. |
| Fixture del guest | `src/test/sotOs-synth-fork/` | `fork-synth`: un proceso de nivel 2 que hace `fork()`: el phantom fork real (§9.4). |

### 9.2 Decisiones y desvíos del roadmap (dichos)

1. **«Toda actividad dentro de un phantom fork» no es observable hoy; la regla cubre la creación del fantasma.** El hijo de un fork sintético no tiene TCB: lo que el atacante hace después con ese pid (`kill`, `wait4`)
   solo escribe en la consola del invitado y no emite ningún evento. Además, una **sesión SSH nunca produce un fork fantasma**: orch hace fork *real* en la shell del canario (`canary_shell_real_fork`, con la
   contención del nivel 2 igual). La regla marca el evento de creación (`PROC_SPAWN` con `synth = true`); para cubrir «toda la actividad» el guest tendría que emitir eventos por las operaciones sobre pids sintéticos.
2. **El sondeo (RDTSC/CPUID) se detecta por temporización, y solo donde el kernel cuenta RDTSC.** El kernel cuenta `RDTSC` únicamente en celdas con reloj virtual (las cajas NT, la personalidad Windows); en una celda Linux
   solo cuenta `CPUID`, y un runtime benigno hace más `CPUID` al arrancar (CPython: 5) que un fixture evasivo (`sandbox-tells`: 3). **Por Linux no hay un umbral que separe sondeo de arranque**; el roadmap espera
   «indicador fuerte» y eso solo se cumple para la personalidad Windows. Calibrado con programas reales: los PEs benignos (`banner`, `hello_syscall`, `ntdll_*`) no producen el evento; `cpuevade.exe` produce 256 RDTSC y 69 CPUID.
3. **No hay regla sobre `CANARY_READ`.** Parecía la señal obvia para una sesión SSH, pero la shell del señuelo lee `/etc/passwd` en **cada** comando (`echo hola` produce una lectura del canario; un `id`, 14): una regla
   «leyó el señuelo» sería ruido puro. Las dos reglas que hay son las que pidió el roadmap.
4. **Los umbrales se calculan en el pipeline, no en la regla.** Security Analytics solo compara por igualdad (§9.3). El sensor sigue reportando hechos (las cuentas) y la interpretación (`probe_rdtsc >= 2` → `probe_timing`)
   queda del lado del SIEM, con su espejo en Python que el gate compara contra el pipeline real con `_ingest/pipeline/_simulate`.
5. **Fluent Bit, no Data Prepper.** El roadmap deja la elección; Fluent Bit hace `tail` de un archivo y `_bulk` con `_id` propio sin otro servicio.
6. **El SIEM va en contenedores, en la misma máquina.** El roadmap acepta «máquina o contenedores separados» y deja abierto si comparten host (§5.7). Separarlo cambia el host en `fluent-bit.yaml`, la publicación de puertos y los certificados.
7. **El detector corre cada 10 s, no cada minuto.** La documentación de Security Analytics da el minuto como unidad; el plugin **acepta segundos** (comprobado, y el intervalo se cumple: §9.5), pero es un comportamiento no documentado y puede cambiar.
8. **Un solo disparador, sin notificaciones.** Los hallazgos son lo que pide el roadmap; las alertas existen (el plugin las crea) pero no hay canal de notificación configurado.

### 9.3 Lo que se descubrió midiendo

Cada punto tiene una prueba (`tests/host/repository/test_siem.py`, el gate, o ambos):

- **Un campo `query` de tipo objeto cuelga la creación del detector.** Los detectores son monitores a nivel de documento; su índice interno de consultas reserva `query`, `index` y `monitor_id` y copia el mapping del
  índice de origen. OCSF define `query` como **objeto** en la actividad DNS (`query.hostname`). La creación del detector no le contesta al cliente y el nodo queda en un bucle de reintentos (`can't merge a non object mapping [query]`,
  más de 10 000 errores, 150 % de CPU) que sobrevive a que el cliente corte la conexión: hubo que reiniciar el contenedor. El pipeline renombra `query` → `dns_query` (el archivo, la UI y syslog siguen llevando `query`).
- **Una regla con un modificador numérico se acepta sin error y nunca coincide.** `probe_rdtsc|gte: 2` se convierte en la consulta de texto libre `("probe_rdtsc" "gte" 2)`. El lint del CI prohíbe todo modificador.
- **Dos disparadores en un detector duplican cada hallazgo**, aunque el segundo no coincida con ninguna regla (4 eventos → 8 hallazgos con dos; 4 con uno).
- **Reindexar el mismo `_id` vuelve a disparar el monitor.** Con `write_operation index` los documentos eran idempotentes pero **los hallazgos pasaban de 4 a 8** al reenviar todo (nuevo `seq_no`). Con `create`, el
  duplicado recibe un 409 que Fluent Bit cuenta como aceptado y el documento no se toca: reenviar todo deja 562 documentos y 4 hallazgos. La exportación es «al menos una vez» (§8.3); el SIEM es **efectivamente una vez**.
- **`queries` es `nested` en los hallazgos**, y una agregación `terms` común devuelve vacío: «hallazgos por tipo» es un gráfico Vega con agregación anidada.
- **Dashboards:** la multi-tenencia hace que los objetos importados por API no los vea la sesión del navegador (se apaga: un laboratorio de un administrador); un patrón de índice creado por API necesita su lista de campos
  (sale del mapping) o «no encuentra el campo de tiempo»; el Vega se dibuja en `canvas` salvo que se pida `svg`.
- **Zircolite aplana por el nombre de la hoja** (`unmapped.sot_kind` → `sotkind`, `actor.process.pid` y `process.pid` serían ambos `pid`). Sus `mappings` aceptan rutas completas con puntos: la configuración de Zircolite
  sale de la misma tabla `SIGMA_FIELDS` que los alias de Security Analytics, así que una regla significa lo mismo en el CI y en el SIEM.

### 9.4 Defectos del invitado que encontró esta fase

1. **Cuentas de sondeo heredadas entre hilos (kernel, arreglado).** `alloc_tcb()` reinicializa una larga lista de campos al reciclar un hilo, pero no `probe_rdtsc` ni `probe_cpuid`. Tras correr `cpuevade.exe`, **todo programa
   posterior** salía como «hypervisor probing: 256 rdtsc, 69 cpuid»: un `hello-dyn` de Linux (que el propio kernel dice que no puede tener cuentas de RDTSC) y hasta `banner.exe`, un PE benigno. Es la señal que el roadmap llama
   «indicador fuerte», envenenada: tras un único sondeo, cada proceso siguiente parecía sondear. Arreglo en `sotkernel/core/arch/x86_64/sched.c`; prueba nueva en el kernel (`recycled_probe_test`) y mutante `MUT_PROBE_STALE`,
   que el arnés de KVM detecta. Confirmado de punta a punta: tras el arreglo, solo el PE que sondea produce el evento.
2. **El phantom fork se observó por primera vez en un arranque real** (cierra el hueco que §8.5 dejó dicho): `fork-synth` (nivel 2, no SSH, no interactivo) hace tres `fork()` y orch registra tres `PROC_SPAWN` con
   `synth = true` (hijos sin TCB), exportados por `sothostd`. Antes solo estaba cubierto por pruebas unitarias.
3. **Abierto, sin investigar: tras una sesión SSH, los fixtures lanzados desde la consola del operador fallan** (`spawn failed · rc=1`) aunque la sesión ya cerró; el hueco primario del invitado no parece liberarse.
   Por eso el gate y el grabador corren la sesión SSH **al final**.

### 9.5 Lo que se midió

**CI de reglas (Zircolite v4.2.0, `tools/siem-rules-gate.sh`):** para cada regla, Zircolite detecta *exactamente* lo que dice el oráculo sobre las 562 líneas de las 5 sesiones (3 forks fantasma, 1 sondeo), y hay
casi-aciertos que no debe detectar (6 forks reales de la sesión SSH; el arranque de CPython, 0 rdtsc / 5 cpuid). **Se probó con mutantes:** una regla que pierde `synth` (los 6 forks reales aparecen como falsos positivos),
una con `|gte` (la frena el lint) y una con el umbral al revés (se pierde el positivo y entra el casi-acierto) fallan con diagnóstico exacto.

**Gate en vivo (`tools/siem-gate.sh`, VM real):** 8 `fork-synth` y 2 `cpuevade.exe` del operador, más controles negativos (programas benignos de las dos personalidades y una sesión SSH con 6 forks reales),
sobre 433 eventos exportados.
- **SIEM = oráculo:** 24 forks fantasma y 2 sondeos → **26 hallazgos, exactamente esos**, uno por (evento, regla), ninguno de más tras la sesión SSH.
- **Cero pérdidas y cero duplicados:** documentos en OpenSearch = líneas del archivo de exportación; el archivo exportado en vivo cumple el contrato y el mapping estricto; el pipeline (Painless) calcula lo mismo que su espejo
  en Python sobre los 433 eventos; el shipper no registró errores.
- **Efectivamente una vez:** reenviar todo (el shipper relee los archivos) no agrega documentos ni hallazgos.
- **El dashboard** dibuja sus cuatro paneles con datos en un Chrome real.

**Latencia evento → hallazgo** (reloj del host; `recibido` = `received_ms`, `indexado` = `ingested_at`):

| Detector | recibido → indexado (shipper) | indexado → hallazgo (detector) | **recibido → hallazgo** | muestras |
|---|---|---|---|---|
| cada **10 s** | p50 0,4 s · p95 0,9 s | p50 7,1 s · p95 10,1 s | **p50 7,3 s · p95 10,9 s · máx 10,9 s** | 26 (8 fases del ciclo) |
| cada **60 s** | p50 0,2 s · p95 0,8 s | p50 34,6 s · p95 52,1 s | **p50 34,9 s · p95 52,9 s · máx 53,0 s** | 30 (10 fases del ciclo) |

La latencia es la del **ciclo del detector** más menos de un segundo de shipper e indexado: el hallazgo llega entre 0 y un ciclo después. «Suceso → hallazgo» (con la hora estimada con el TSC) da lo mismo: la diferencia con
el sello del host es de decenas de milisegundos. Las muestras de un mismo `fork-synth` (tres eventos en milisegundos) comparten fase; por eso se cuentan las fases independientes.

### 9.6 Límites, dichos

- **«Actividad dentro del engaño» en este gate es actividad real del invitado lanzada por el operador** (`fork-synth`, `cpuevade.exe`), no un atacante remoto. Un atacante por SSH, con estas reglas, **no produce hallazgos**
  (es el control negativo): hace forks reales, y su sondeo (si lo hace por CPUID en Linux) no se distingue de un arranque (§9.2).
- Las reglas cubren **la personalidad Windows** (sondeo) y **la creación de un fantasma** (nivel 2 no SSH). No había cobertura de comportamiento de un atacante por SSH: la Fase 5 la agregó (§10: salida, persistencia, pivote y lectura de credenciales; reglas generadas a partir de los IoC).
- **Usuario `kibanaserver` con la contraseña de demostración.** Es un usuario *reservado* de la configuración de demostración: la API no deja cambiarle la contraseña ni borrarlo (403). Queda alcanzable solo desde esta máquina;
  reemplazar la configuración de seguridad (certificados propios, hashes, `securityadmin`) era la Fase 7: **`kibanaserver` ya no tiene la contraseña de demostración (§12.2)**; los certificados siguen siendo los de demostración. El shipper tampoco verifica el certificado (autofirmado, dentro de la red del compose).
- Una instancia, un índice, sin retención ni rollover (ISM). Los topes del stack suman 4,5 GB de RAM (OpenSearch 3 GB, Dashboards 1,5 GB; en uso, ~2,6 GB): en esta máquina compite con el barrido de gates, y por eso `siemctl down` antes de uno.
- El intervalo del detector en segundos es un comportamiento no documentado del plugin (§9.2.7). Los hallazgos de un detector borrado se purgan con `siemctl reset`; un `reset` olvidado deja hallazgos viejos en el índice del plugin.
- Las sesiones de `fixtures/` son grabaciones: se regraban con `just siem-record`, y las reglas se revalidan con `just test-siem-rules`. Contienen la marca de build (`image`) y el nombre de la instancia.
- Sigue abierto lo de §9.4.3 (fixtures del operador tras una sesión SSH) y, de §8.5, que el camino de pérdida del invitado nunca se provocó en un arranque real.

## 10. Fase 5 · estado de la implementación

**Un atacante entra al engaño; salta el hallazgo en OpenSearch; el IoC y las técnicas quedan en MISP; sale una regla Sigma que cierra el ciclo; Graph Hunter muestra el grafo.** Todo medido de punta a punta
contra la VM real (`tools/intel-live-gate.sh`, 40 comprobaciones) y, sin VM, contra sesiones grabadas (`tools/intel-gate.sh`, 40). El lado open source vive en `host/intel/` (README propio).

```
 atacante ─SSH─> VM ──> sothostd ──export──> Fluent Bit ──> OpenSearch ──detector (6 reglas escritas + 1 generada)──> HALLAZGO        (§9)
                          │
                          └─export/events-*.ndjson─> intelctl.py ─┬─ observaciones + IoC ──> STIX 2.1 (validado) ──> MISP (to_ids, ATT&CK nativo, correlación)
                                                                  ├─ reglas Sigma GENERADAS ──> lint + Zircolite ──> Security Analytics ──┐  cierra el ciclo:
                                                                  │     (sotos-gen-ioc-destino · sotos-gen-ioc-red)                        └─ el IoC vuelve → hallazgo
                                                                  └─ grafo de procedencia ──> Graph Hunter (hunting; retroactivo)
```

### 10.1 Qué hay

| Entregable del roadmap | Estado | Dónde |
|---|---|---|
| Extractor de IoC desde sottrace, como STIX 2.1 | **hecho, con alcance dicho: sólo IP** (§10.5) | `host/intel/extract.py`, `stix_export.py` |
| Plataforma de inteligencia: una sola | **hecho: MISP** (decisión de Lucas, §10.2) | `host/intel/docker-compose.yml`, `mispctl.py` |
| Reglas Sigma generadas, cargadas en Security Analytics | **hecho**: dos reglas con id y título estables | `host/intel/sigmagen.py`, `siemctl.py setup --extra-rules` |
| Cada regla nueva pasa por Zircolite | **hecho**: lint + exacto contra el oráculo + casos de borde, offline y sobre la sesión en vivo | `tools/intel-gate.py`, `tools/intel-live-gate.py` |
| Mapeo a ATT&CK | **hecho**, validado contra los datos **oficiales** (v19.2, sha256 fijado) | `host/intel/attack.py`, `attack.lock` |
| Graph Hunter ingiere el grafo exportado | **hecho** sin tocar su código | `host/intel/gh_export.py`, `gh_client.py`, `gh_hunt.rs` |
| Sesiones etiquetadas como dataset (opcional) | **no hecho como entregable propio**: cada sesión deja `observations.json` (comportamiento y técnica por evento) y `fixtures/` guarda las grabadas | `intelctl.py` |
| Orquestador | `intelctl.py process --export <dir> --out <dir> [--misp]` | `host/intel/intelctl.py` |
| Comportamientos nuevos como reglas del SIEM | cuatro reglas altas: `sotos-egress-attempt`, `sotos-persistence-install`, `sotos-lateral-pivot`, `sotos-honeytoken-credential-read` | `host/siem/rules/`, `oracle.py` |
| Sesión de atacante grabada | `atacante` (233 eventos: id, credenciales, `nslookup`, descarga de una carga útil, persistencia en cron, pivote) | `host/siem/fixtures/`, `tools/siem-record.py` |

**Comportamiento vs. indicador** (la distinción que ordena todo): un *comportamiento* es lo que el atacante **hizo** dentro de la sesión (salió a una IP, escribió en cron, leyó una credencial, pivoteó): sirve para
entender y detectar y se mapea a ATT&CK, pero **no** es un IoC (`/etc/crontab` está en cualquier Linux). Un *indicador* identifica su **infraestructura** y se puede buscar en otra red: hoy, las direcciones IP
públicas (o de documentación RFC 5737) a las que la sesión intentó llegar. El plan de direcciones del propio señuelo (los resolvedores, el segundo host) no es infraestructura de atacante.

### 10.2 Decisiones y desvíos del roadmap (dichos)

1. **Se reescribió la demo sobre lo que un atacante SSH produce, no sobre un phantom fork.** El criterio de salida decía «entra al engaño, salta en OpenSearch, …»; la Fase 4 ya había dicho (§9.2.1) que una sesión SSH
   **nunca** crea un fork fantasma. Lucas eligió la opción A: el atacante hace lo que un atacante hace (credenciales, descarga, persistencia, pivote) y los hallazgos salen de eso. El fork fantasma sigue cubierto (§9).
2. **MISP, no OpenCTI** (Lucas, 2026-10-03; el roadmap pedía elegir una). MISP importa STIX 2.1 y es el que resuelve el IoC como atributo `to_ids` con correlación entre eventos, que es lo que esta cadena necesita; OpenCTI
   es un grafo de conocimiento más pesado (Elasticsearch + RabbitMQ + MinIO). Contenedores en la misma máquina, sólo loopback, versiones fijadas (misp-core v2.5.48), credenciales generadas fuera del repositorio.
3. **Las reglas se cargan directo en Security Analytics** (como pedía el roadmap); `pySigma`/`sigma-cli` no hacen falta mientras el único destino sea Security Analytics. Si un día hay otro destino, es una dependencia nueva.
4. **Cada regla pasa antes por Zircolite y por un oráculo escrito aparte** (el mismo que usa el CI de la Fase 4): una regla generada se evalúa EXACTAMENTE como el oráculo dice, en las sesiones grabadas y en la sesión en vivo.
5. **Un evento de MISP por sesión de atacante; las reglas salen de la unión de los IoC de todas.** El uuid del evento es determinista (instancia, arranque, conexión): reimportar la misma sesión es idempotente.
6. **Graph Hunter se usa sin tocar su código.** Su parser genérico no genera aristas Proceso → IP; el de Sysmon (EventID 3) sí. El export entrega dos conjuntos de datos con las mismas etiquetas de proceso y se ingieren en una sola
   sesión. `gh_hunt.rs` (un binario de hunting) se compila en `~/.cache/sotos-intel` contra el repositorio de Graph Hunter, sin escribir en su árbol.
7. **ATT&CK sólo con datos oficiales y mapeo por ruta/puerto**, no por tipo de evento: `/etc/shadow` es T1003.008, `~/.aws/credentials` T1552.001, una clave privada SSH T1552.004, cron T1053.003, el pivote T1021.004, web
   T1071.001 y el resto T1095. La escritura de `authorized_keys` es T1098.004 desde el 2026-12-30 (S-048).

### 10.3 Lo que se descubrió midiendo

Cada punto tiene una prueba (`tests/host/repository/test_intel.py`, `tools/intel-gate.py`, `tools/intel-live-gate.py`, o varias):

- **Un título de regla con el conteo de destinos crea una regla nueva por cada IoC.** Security Analytics busca la regla por **título**; el id estable no alcanza. El título pasó a ser fijo y el conteo a la descripción.
  Medido en vivo: al sumar un IoC la regla se **actualiza** (sigue habiendo una sola de cada tipo) y la IP nueva empieza a disparar.
- **MISP bloquea el uuid de todo evento que se borra.** El uuid de una sesión es determinista y, en una VM nueva, las conexiones numeran 1, 2, 3: la sesión 2 de una corrida cae en el uuid de un evento borrado en otra y el
  import da `403 Blocked by blocklist` (el primer intento del gate en vivo se cayó con un `KeyError`). `mispctl.py delete` borra y quita la entrada automática; `import_stix` ahora falla con un mensaje que lo dice.
- **El tipo de log `network` de Security Analytics necesita alias ECS creados por la API de mappings** (`mappings/view` propone `destination.ip → dst_ip`; `POST mappings` los crea). Sin ellos el detector compila la regla y
  **no encuentra el campo**: cero hallazgos y sin error visible (sólo el log de OpenSearch: `No field mapping can be found for the field with name [destination.ip]`).
- **Cargar una regla no produce hallazgos retroactivos**: el detector evalúa los documentos nuevos. La descarga de la sesión 1 ya había pasado y no se re-alerta; el retro-hunting es de Graph Hunter, no del SIEM (medido: 35 s tras la carga, 0 hallazgos nuevos).
- **MISP fusiona el indicador con el observable que coincide**: el IoC queda como un atributo `ip-dst` con `to_ids = true` dentro del objeto `network-traffic`, no como un indicador aparte.
- **Un paquete STIX con ids de objeto repetidos hace que el conversor de MISP devuelva «una versión alterada» y pierda el indicador** (dos observaciones del mismo directorio producían el mismo ciberobservable determinista): el paquete
  deduplica por id y el gate lo comprueba.
- **El validador de STIX de PyPI no trae los esquemas JSON de 2.1** (en su repositorio son un submódulo): se bajan al commit al que apunta su tag y se verifican por el **hash del árbol** extraído (los archivos de GitHub no garantizan
  bytes idénticos entre descargas). Las advertencias 103 (ids UUIDv5, deliberados: hacen idempotente la importación) y 301 (sin puerto de origen: el evento no lo trae) se declaran; las `x_mitre_*` son de los objetos de MITRE.
- **La primera lista de nombres de ATT&CK de memoria estaba mal** (T1497.003 se llamaba «Time Based Evasion»; en la v19 es «Time Based Checks»): la validación contra los datos oficiales lo atrapó, y por eso existe.
- **El pid se reutiliza**: cada comando de la shell del señuelo nace con el mismo pid. El grafo modela *encarnaciones* (`imagen[pid.generación]`); sin eso, `cat` y `wget` serían el mismo proceso. La imagen se infiere de la primera
  apertura de un archivo bajo `/bin`, `/usr/bin`… (el sensor no emite la ruta del ejecutable) y, si no hay, el proceso queda como `pid:N` (la shell).
- **La shell del señuelo lee `/etc/passwd`, `/etc/group` y su historial en cada comando**: el export de procedencia los descarta (si no, todo el grafo cuelga de ruido).

### 10.4 Lo que se midió

**Gate en vivo (`tools/intel-live-gate.sh`, VM real, tres sesiones de atacante SSH contra la misma VM, 384 s):**
- **Sesión 1 (playbook completo):** 5 hallazgos en Security Analytics (1 salida, 1 persistencia, 1 pivote, 2 lecturas de credenciales) = **oráculo, ninguno de más**, sobre 571 eventos exportados; documentos en OpenSearch = líneas del archivo.
  Latencia recibido → hallazgo: p50 3,8 s · máx 4,3 s (detector a 10 s; los cinco comparten la misma fase del ciclo: es **una** muestra de fase).
- **Inteligencia:** IoC = exactamente `203.0.113.50:80` (ni los resolvedores, ni el pivote a un host privado); paquete STIX 2.1 válido con el validador oficial; evento de MISP con 11 atributos, el IoC con `to_ids`, las cinco técnicas
  (T1003.008, T1552.001, T1053.003, T1021.004, T1071.001) etiquetadas con la **galaxia nativa**, sin publicar (TLP:AMBER); un analista que busca la IP la encuentra; reimportar es idempotente. STIX + MISP + reglas + grafo: **12,6 s**.
- **Reglas generadas:** pasan el lint y Zircolite las evalúa **exactamente** como el oráculo sobre la sesión en vivo; se cargan en Security Analytics en **1,6 s**.
- **Lazo cerrado (sesión 2):** el atacante vuelve a su infraestructura (y va a una IP pública nueva): **la regla generada salta sola** sobre el `wget` al IoC y sólo ahí; la IP nueva dispara el intento de salida pero **no** la regla generada
  (todavía no era IoC). Recibido → hallazgo **10,0 s** (n = 1: es el ciclo del detector, §9.5).
- **Actualización (sesión 3):** MISP **correlaciona** las dos sesiones por la IP compartida; la regla regenerada tiene el mismo id y título y la lista más larga, se **actualiza** (no se crea otra) y ahora **saltan ambos destinos**: en total
  3 hallazgos de la regla generada (sesión 2: 1; sesión 3: 2) y ninguno sobre la sesión 1.
- **Regla de red real:** 9 `NET_CONNECT` de las tres sesiones indexados en un índice de red con un detector de **tipo `network`** de Security Analytics: salta en exactamente los 5 hacia destinos IoC y no en los resolvedores.
- **Graph Hunter** (CLI real, sobre el export EN VIVO): `Spawn → Connect` llega a las IP que el extractor vio (`wget` → `203.0.113.50`; en la sesión 2, además `198.51.100.99`); lecturas de credenciales, escritura en `/etc/crontab` y pivote a
  `10.0.4.12` aparecen en el grafo.

**Gate offline (`tools/intel-gate.sh`, 40 comprobaciones, sin VM ni Docker):** la extracción coincide evento por evento con el oráculo de cada regla; ATT&CK contra los datos oficiales; STIX determinista y válido; la conversión de MISP
(misp-stix, la que MISP usa por dentro); reglas generadas estables y exactas; ingesta y hunts de Graph Hunter. **CI de reglas (Zircolite, 6 reglas × 795 eventos de 6 sesiones):** exacto contra el oráculo, con positivos y casi-aciertos
por regla; **mutantes cazados** (cada uno con diagnóstico exacto): egress sin el filtro de DNS (las dos consultas DNS aparecen como falsos positivos), egress sin el filtro de sesión, persistencia y pivote con el `sot_kind` equivocado, y
una lista de credenciales a la que le falta `/etc/shadow` (se pierden dos positivos).

### 10.5 Límites, dichos

- **Sólo direcciones IP.** `sottrace` no emite **dominios** (el DNS de una shell Linux no pasa por el emisor de `DNS_LOOKUP`: el `nslookup evil-c2.example.net` del atacante sólo deja conexiones a los resolvedores), **líneas de comandos** ni
  **hashes** de lo descargado. El extractor no inventa lo que el sensor no ve; las reglas generadas sólo vigilan destinos. Si se quieren dominios, comandos o hashes, el guest tiene que emitirlos (§10.6).
- **Una IP es un IoC débil y toda IP pública cuenta.** Si el atacante baja algo de un servicio legítimo (un CDN, un repositorio de código), esa IP queda como IoC y la regla de red generada la marcaría en una red real. La regla lo dice
  (`falsepositives`: revisar antes de bloquear) y el evento de MISP lleva confianza 60 (media), observado en un solo punto; **no hay lista de exclusión ni reputación**.
- **La regla `network` se probó con un índice sintético de campos de red** armado desde los `NET_CONNECT` en vivo (`dst_ip`, `dst_port`, `src_ip`): demuestra que la regla y los alias funcionan en un detector real de tipo `network`, **no**
  que el Zeek o el NetFlow de una red real mapeen sus campos así (habrá que crear los alias para el índice de cada fuente).
- **Los hallazgos de las reglas generadas no son retroactivos** (§10.3): cubren lo que pase después de cargarlas. La latencia del lazo es la del ciclo del detector (≤ 10 s con la configuración actual; una muestra en vivo).
- **La persistencia es la de una lista** (`sotos_path_is_foothold`): cron, systemd, arranque, archivos de cada login, `ld.so.preload` y, desde el 2026-12-30, `authorized_keys`. Crear una cuenta no se avisa.
- **El oráculo y el extractor los escribió el mismo autor** (las comparaciones prueban que las reglas dicen lo que el oráculo dice, no que el oráculo sea la verdad); lo que sí es independiente son Zircolite (otro motor) y el validador de STIX.
- **Graph Hunter se compila contra el árbol de trabajo de `~/Graph-Hunter`, no contra un commit fijado** (no es un proyecto de este repositorio): si su código cambia, el binario de hunting cambia. SKIP sin el repositorio o sin `cargo`.
- **Defecto abierto desde la Fase 4, sin investigar:** tras una sesión SSH, los fixtures del operador fallan (`spawn failed · rc=1`). El gate en vivo hace **todo lo del operador antes** de la primera sesión SSH, y deja 9 s entre sesiones
  (el señuelo sirve un shell por vez).
- **Una observación sin investigar:** en una exploración, un `ping` del atacante produjo 2 918 eventos en una sesión (el canal los aguantó); no se midió el costo ni se sabe si conviene un tope en el extractor.
- **El guard de «otro QEMU vivo»** de los gates (`ps -C qemu-system-x86`) no ve las VM que lanza `sothostd` (el proceso se llama `sothostd-<instancia>`): lo hereda este gate y los de la Fase 3-4.
- Credenciales de laboratorio: MISP en loopback con TLS autofirmado y clave de API en `~/.local/state/sotos-intel` (0600); la clave de API de MISP la genera `mispctl.py` (nunca hubo una por omisión). El stack de MISP suma ~2,5 GB de RAM
  (el del SIEM, 4,5): para correr el barrido de gates hay que bajar los dos.

### 10.6 Lo que sigue (propuesta, sin decidir)

- **Fase 5b: que el guest emita lo que falta.** Un evento por línea de comandos (`execve` con argv), uno por nombre resuelto y uno por hash de lo escrito en `/tmp` darían dominios, comandos y hashes como IoC de verdad y mucha más
  cobertura ATT&CK. Es trabajo en el guest (kernel/orch), con el costo de señal y de tamaño de evento que eso trae (§1.2, tope de 1 024 B por línea).
- Una lista de exclusión (servicios legítimos frecuentes) antes de publicar un IoC en una regla de red.
- Decisión 7 (§5) sigue abierta: SIEM y MISP en la misma máquina que el host de sotOs.

## 11. Fase 6 · estado de la implementación

**Se puede cambiar un parámetro del engaño en caliente, revertirlo —desde la API o desde la página— y ver las dos acciones en la auditoría.** Y para que «transacción reversible sobre STOs» fuera verdad y no una frase, hubo que **hacer
real el servidor STO**: hoy no guardaba datos y no podía deshacer nada (decisión de Lucas, §11.2).

```
 navegador ──HTTP──> sothostd ── PREPARE ──> mgmtd ──cap de ESCRITURA (badge 0xA012)──> orch: motor de transacciones ──IPC──> servidor STO (put/get/commit/UNDO, con versiones)
  panel «Engaño»   cfgtx.rs       │            (solo si el despliegue la pidió)        │ valida · captura · aplica lo vivo · RELEE · confirma en el STO
  (confirmar,      ├ verifica por OTRA via (CFG_GET / CHAIN)                             │ queda PENDIENTE de la confirmación del host, con un plazo
   revertir)       ├ COMMIT ── journalea ──> registro CONFIG del WAL de sotfs            └ sin confirmar a tiempo: se revierte SOLA (commit-confirmed)
                   └ auditoría con hash encadenado (cfg.prepare · cfg.commit · cfg.revert · scenario.*)
```

### 11.1 Qué hay

| Entregable del roadmap | Estado | Dónde |
|---|---|---|
| Ampliar las capacidades de `mgmtd` solo para escritura | **hecho**: un **segundo badge** del mismo endpoint de orch (`0xA012`); existe **solo** si el despliegue lo pide, y sin él `mgmtd` no recibe el cap | `include/mgmt/cfg_wire.h`, `src/orch/spawn_native.c`, `src/orch/mgmt_ro.c` |
| Configurar personalidades | **hecho (lucAs)**: persona de las sesiones nuevas + hechos. La Windows (daVE) **no es seleccionable en el guest** hoy (la fija la ABI de la imagen) | `src/orch/mgmt_cfg.c`, `src/libsot/sot_session.c` (`sot_persona_apply`) |
| Ajustar la cadena de functores | **hecho**: nivel de contención (0–2) de un proceso del atacante, con confirmación si baja | `src/orch/main.c` (`orch_tier_set_operator`) |
| Lanzar o matar phantom forks | **no implementado** (§11.5) | — |
| Inyectar escenarios / guardarlos como snapshot | **hecho**: un escenario es un conjunto con nombre de cambios que se aplica como **una** transacción (todo o nada); «guardar como snapshot» = snapshot de la VM + la configuración viva anotada al lado | `host/sothostd/src/cfgtx.rs` |
| Ciclo validar → aplicar → commit o rollback, apoyado en el WAL | **hecho, con otro apoyo** (§11.2): el STO real hace de registro y de deshacer; el WAL **persiste** el estado, no deshace | `src/sto/`, `src/orch/mgmt_cfg_core.c`, `src/sotfs/wal.c` |
| Auditoría append-only con hash encadenado | **hecha en la Fase 1**; ahora cada transacción deja `cfg.prepare` / `cfg.commit` / `cfg.revert` con lo que cambió (de qué valor a cuál), y hay lectura (`GET /api/v1/audit`) | `host/sothostd/src/audit.rs` |
| Confirmación explícita en la UI | **hecha** y **exigida por la API y por el guest** (no es una cortesía de la página) | `host/sothostd/web/deception.js` |

| Pieza | Dónde | Qué es |
|---|---|---|
| STO v4 (plano de datos) | `src/sto/registry.[ch]`, `ipc.c`, `include/sto/` | almacén de objetos con **contenido y versión**, escrituras **en etapa** (privadas de la tx), instalación **todo o nada** al confirmar, historial con imagen anterior y posterior, y `STO_OP_UNDO` (compara versiones). Aditivo: lo de v3 (OCC, caps derivadas) no cambió |
| Modelo formal | `formal/tla/STOData.tla` | el plano de datos; `UndoRestores` y compañía; con dos defectos reintroducibles (`UseCAS`, `RestoreVersion`) para comprobar que las invariantes tienen filo |
| Motor de transacciones | `src/orch/mgmt_cfg_core.[ch]` | **C puro**, sin libc ni IPC: validar → capturar → alinear el STO con lo vivo → aplicar → releer → confirmar en el STO → plazo → confirmar del host / rollback / revert |
| Pegamento de orch | `src/orch/mgmt_cfg.c` | el backend REAL (persona, egreso, nivel), el cliente del STO por IPC, el despachador `CFG_*`, el journal y la restauración al arrancar |
| Persistencia | `include/sotfs/wal.h`, `src/sotfs/wal.c` | registro `CONFIG` (`0x40`) con el estado persistente **entero**; la compactación lo conserva aparte del presupuesto de la historia |
| Cable y agente | `include/mgmt/{mgmt,cfg_wire}.h`, `src/mgmtd/main.c`, `src/mgmtd/cfg_parse.[ch]` | operaciones 40–42 (lectura) y 48–51 (escritura); estados nuevos `CONFLICT`, `REFUSED`, `NOTFOUND`, `STATE`; cuerpos CBOR estrictos (un campo desconocido es `BADARGS`). El paso de CBOR a las palabras del cable es **C puro** (`cfg_parse`), aparte de `main.c`, para poder probarlo y fuzzearlo en el host: son bytes que manda el host y se interpretan dentro del guest |
| Orquestación del host | `host/sothostd/src/cfgtx.rs`, `ctl.rs`, `api.rs` | `/api/v1/config{,/history,/txn/{id},/apply,/revert}`, `/api/v1/scenarios…`, `/api/v1/audit`; `call_cfg` (la única puerta de escritura, exige `rw`, sin reintentos) |
| Panel | `host/sothostd/web/deception.js` | persona, egreso, niveles, escenarios, historial con «Revertir» y la auditoría |
| Despliegue | `host/sothostd/src/config.rs` | `[control] write = true` (apagado por defecto) → `-fw_cfg name=opt/sotos/mgmt_write,string=1` |

### 11.2 Decisiones y desvíos del roadmap (dichos)

1. **«Apoyado en el WAL de sotfs» no era posible tal cual, y se decidió hacer real el STO.** Se verificó en el código: el servidor STO solo llevaba ids de objeto (`STAGE` era un TODO y no guardaba contenido), no podía deshacer una transacción
   confirmada, y las llamadas reales solo usaban `BEGIN/COMMIT/ROLLBACK`; el WAL es *redo-only* y registra datos de archivos, nunca configuración; y toda la configuración del engaño vivía en RAM de orch. Lucas eligió hacer real el STO
   (frente a un motor solo en orch o a usar el snapshot como único deshacer). El WAL **persiste** el estado; **deshacer** lo hace el STO.
2. **No se tocó la validación OCC existente.** El plano de datos es aditivo: `READ/STAGE` sin contenido y el `commit_log` siguen igual (su modelo TLA+ y los benchmarks dependen de ellos). Un `UNDO` entra al `commit_log` como una escritura más.
3. **`PREPARE` confirma en el STO; el rollback es un `UNDO`.** La primera idea era dejar la transacción STO *abierta* durante el plazo. Se descartó **leyendo el código**: una transacción activa impide vaciar el `commit_log` del STO y
   sotfs (que comparte el servidor y confirma una transacción por operación de archivos del señuelo) lo llenaría en segundos: `STO_QUOTA` para *todas* las confirmaciones.
4. **«Commit confirmed».** `PREPARE` aplica y queda pendiente con un plazo (15 s por defecto, 1–60); si el host no confirma, orch lo **revierte solo**. Un daemon que cae a mitad de un cambio no deja el engaño a medias, y como lo no confirmado nunca se journalea,
   un reinicio tampoco lo recuerda.
5. **La escritura es una capacidad que se pide al desplegar.** No es un valor por defecto: sin `[control] write = true`, `mgmtd` no recibe el cap, las operaciones 48–63 vuelven `DENIED` (probado) y la API contesta `write_disabled`.
6. **El egreso total (`open`) nunca se fija desde el plano de gestión** (solo `off` y `guarded`); el nivel 3 de un proceso (su egreso real) tampoco; las shells del operador y los procesos de sistema no se tocan. Devolver un valor que **ya estaba**
   (un revert de un cambio que partió de `open`) sí se permite.
7. **Persistir no cambia el egreso en silencio.** Al arrancar con la escritura habilitada se **restaura la persona** confirmada; el **egreso no**: manda el despliegue (`fw_cfg`) y, si el WAL decía otra cosa, se avisa (`boot_drift`).
   Con la escritura deshabilitada lo persistido se ignora.
8. **Revertir es `UNDO` con comparar-y-cambiar por versión**, no «poner el valor viejo»: si hubo un cambio **más nuevo** sobre el mismo parámetro, no se toca nada aunque el valor vivo coincida (el caso ABA, probado). Además el deshacer **restaura la
   versión**, así que deshacer *en orden* (la 2 y después la 1) funciona; la primera versión del código no lo hacía y lo encontró el modelo de referencia.
9. **Una transacción a la vez** (`BUSY` si hay otra pendiente): no hay entrelazados que razonar.
10. ~~**Los roles del catálogo (§3) se registran en la auditoría pero no se hacen cumplir.**~~ **Se hacen cumplir desde la Fase 7** (§12): el gestor de configuración exige el rol de lo que se cambia, y cada entrada de auditoría lleva a quién lo hizo.

### 11.3 Lo que se descubrió

Cada punto tiene una prueba (`tests/host/repository/test_mgmt_write.py`, los gates o ambos):

- **El STO era hueco** (arriba). Además: `sto_local_commit` ignora la respuesta del servidor (un `STO_CONFLICT` se pierde) y un `STO_QUOTA` en `COMMIT` deja la transacción abierta (una ranura filtrada por cada confirmación rechazada que nadie revierte). **No se arreglaron**
  (no son de esta fase y el flujo de sotfs depende de ellos); quedan dichos.
- **El WAL de sotfs no está inicializado al arrancar:** se inicializa **perezosamente**, en el primer acceso al sistema de archivos del señuelo (`REPLAY · WAL not initialised`, `records=0`). Con la escritura habilitada, orch lo levanta al empezar
  (`backends_sotfs_ensure_init`); sin eso el primer journal falla —y el motor, con razón, deshace el cambio— y no hay nada que restaurar. Lo mostró el gate en vivo (6 fallas con una sola causa).
- **La compactación del WAL perdería la configuración.** Conserva los registros no-FS «más nuevos que quepan en la mitad del espacio»; una persona fijada hace días es la más **vieja** y caería. El registro `CONFIG` se lleva aparte (los últimos 4), porque cada uno
  lleva el estado entero. La prueba lo reintroduce como mutante y falla.
- **El asistente de armado de sesión del operador deja el egreso en `guarded` por defecto** (`dave/deception/console.c`): aceptarlo con Enter —como hacen **todos** los gates con VM— aplica `policy net guarded`, es decir, **DNS real** hacia cualquier IP para el
  atacante. Estaba así desde antes de la Fase 6; el gate de escritura lo normaliza por la API (queda auditado) antes de medir.
- **Un cliente SSH que muere no termina la shell del guest:** sigue contando como sesión de atacante viva (decenas de segundos después, medido). Por eso cambiar la persona después de que «se fue el atacante» igual pide confirmación.
- **Cambiar la persona mueve los hechos globales al instante** (`persona_select`): `/etc/hosts` y el desfase de reloj de una sesión viva cambian bajo sus pies. Es lo que la confirmación avisa.
- **Los comandos de sotabi no sirven para escribir desde el canal:** imprimen a la consola de orch (visible, y medible por el atacante como tiempo), no devuelven estado, no validan, y `PROMOTE` imprime «escalated» aunque no haya cambiado nada. El motor llama a las
  funciones de abajo y no imprime en el camino de atención (los cambios de nivel sí, como cualquier cambio de nivel).
- **`sotctl persona set` y `sot_persona_apply` eran lo mismo copiado:** quedó una sola definición.

### 11.4 Lo que se midió

**Gate en vivo (`tools/mgmt-write-gate.sh`, VM real + daemon + sesiones SSH reales, 60 comprobaciones, ~70 s):**
- **El criterio de salida:** persona Alpine → Debian en caliente (`PREPARE` + verificación independiente + `COMMIT` + dos entradas de auditoría: **~2–6 ms** de punta a punta); una sesión SSH **nueva** ve Debian; se revierte (`UNDO`, **~3–15 ms**) y otra sesión nueva vuelve a ver Alpine;
  la auditoría tiene `cfg.prepare`, `cfg.commit` y `cfg.revert` en orden y la cadena de hashes verifica. Revertir dos veces es `409`.
- **Confirmación:** con una sesión de atacante viva, el cambio sin `confirm` es `428` con las razones y **no deja rastro**; con `confirm` se aplica y la sesión sigue viva. `guarded` pide confirmación, `open` es `403` siempre, un pid inexistente es `404`.
- **Nivel de un proceso del atacante:** se baja (con confirmación), `CHAIN` lo ve, se revierte; la sesión sigue respondiendo.
- **Escenarios:** un escenario que cambia la persona con sesiones vivas pide confirmación y **no aplica nada**, ni la parte inocua; con confirmación se aplica como **una** transacción de dos cambios; se guarda como snapshot de la VM; restaurar ese snapshot (el deshacer *grande*)
  devuelve la configuración que tenía.
- **Persistencia:** persona y egreso confirmados → reinicio de la VM → la persona **vuelve sola** (restaurada del WAL), el egreso **no** y el guest avisa la diferencia; el ledger arranca de cero (lo persistente es el estado, no las transacciones).
- **Plazo (commit-confirmed):** con el daemon caído se habla DIRECTO por la UART con un cliente Python independiente: `PREPARE` con plazo de 2 s aplica la persona 2; sin confirmar, el guest la revierte **solo**, la transacción queda `EXPIRED` y un `COMMIT` tardío es `STATE`.
  Un campo desconocido en un item es `BADARGS`. El daemon nuevo re-adopta la VM y la auditoría de todo el recorrido verifica.

**Sin VM:**
- **STO v4** (`tools/sto-data-gate.sh`): **2 092 869 comprobaciones** (dirigidas y una aleatoria de 40 semillas contra un **modelo de referencia escrito aparte**) bajo ASan+UBSan; **9 mutantes** del registro, todos cazados por la prueba dirigida pensada para ellos.
  **TLC sobre `STOData.tla`: 2 763 877 estados distintos, exhaustivo en sus cotas, 0 violaciones**; reintroduciendo `UseCAS = FALSE` o `RestoreVersion = FALSE` en el modelo, TLC **encuentra** la violación de `UndoRestores`.
- **Motor** (`tools/mgmt-cfg-gate.sh`): **468 621 comprobaciones** contra el **registro STO real** enlazado tal cual, con fallas inyectadas (apply, journal, escritor ajeno) e invariantes tras cada operación; **10 mutantes** cazados.
- **WAL:** `sotfs_wal_config_unit` (la última configuración gana, un registro con CRC malo no se restaura, **la compactación la conserva** aunque la historia no entre en el presupuesto) y su mutante.
- **Daemon:** 169 pruebas de la librería (+19) y 13 de integración, entre ellas 18 de orquestación contra un guest con estado (verificación independiente, fallar cerrado sin constancia en la auditoría, resultado desconocido ante un guest mudo, conflicto por cambio más nuevo, escenarios todo-o-nada).
  **Repositorio:** 12 pruebas nuevas (constantes del protocolo iguales en C, Rust y Python; la escritura nace apagada; los mutantes de los gates son los ganchos del código).
- **Parser de las operaciones de escritura** (`src/mgmtd/cfg_parse.c`, dentro de `tools/mgmt-fuzz-gate.sh`): 29 comprobaciones bajo ASan+UBSan (lo válido, y cada forma inválida: cero cambios, más de 8, `flags` con un bit que no existe, un campo desconocido arriba o en un item, falta `param` o `value`,
  tipos equivocados, el cuerpo no es un mapa); un fuzzer de libFuzzer con invariantes (salida acotada de 1 o 3+5n palabras con 1≤n≤8 y **vacía si rechaza**; lo aceptado se vuelve a codificar en su forma completa y reparsear da **las mismas palabras**; un cuerpo nunca es a la vez un `PREPARE` y un id);
  **5 mutantes** (`MUT_UNKNOWN_KEYS`, `MUT_NO_MAX_ITEMS`, `MUT_FLAGS_ANY`, `MUT_KEEP_ON_FAIL`, `MUT_EMPTY_OK`), cada uno de los cuales tiene que hacer fallar la prueba **y** el fuzzer; ~10 M ejecuciones sin hallazgos.
- **Regresión:** `mgmt-gate` 47/47 (con las comprobaciones nuevas: sin la capacidad, 48–63 son `DENIED` y las lecturas de configuración contestan), el gate de invisibilidad (**95/95**) con una variante nueva **con** la capacidad de escritura —las sondas de lucAs y daVE no distinguen nada—, y el de la página con clics reales: **57** comprobaciones con la escritura habilitada y **48** en solo lectura.

### 11.5 Límites, dichos

- **Lanzar o matar phantom forks no está.** Se miró: un `kill` sobre un fantasma devuelve éxito falso, no hay operación de operador que lo libere, y *lanzar* uno es correr el fixture `fork-synth` por el camino de spawn, que falla tras una sesión SSH
  (defecto abierto desde la Fase 4: «spawn failed rc=1»); además, por la lectura del código, las ranuras NASCENT de procd no se reciclan. Es una **inferencia de leer el código, no probada**. Hace falta una operación de procd que libere las ranuras sintéticas
  y entender el defecto del spawn.
- **No es una prueba de seguridad de la separación** entre lectura y escritura dentro de orch: el motor y las lecturas viven en el mismo proceso; la separación es por **badge** (lo estampa el kernel), nivel de verificación **L1** (probado en la VM real), sin verificación formal.
- **El modelo TLA+ no prueba que `registry.c` lo implemente**: eso lo cubren las pruebas de C y los mutantes. Y el modelo está acotado (2 objetos, 2 valores, 3 transacciones, 4 confirmaciones); dentro de esas cotas es exhaustivo.
- **El oráculo y el código los escribió el mismo autor** (la prueba aleatoria compara contra un modelo hecho a lo bruto, no contra una verdad independiente).
- **Solo persona y egreso se persisten.** Los niveles son estado de procesos vivos; no sobreviven ni se guardan en escenarios. Un escenario solo guarda persona y egreso.
- **El historial de deshacer del STO es de 32 transacciones** y el ledger del guest de 16; una transacción de un arranque anterior no se puede revertir con `UNDO` (el guest no la recuerda): hay que aplicar un cambio nuevo.
- **El STO tiene 64 objetos:** cada pid distinto al que se le toca el nivel ocupa uno (sin borrado); con muchos pids distintos se agota y las transacciones de nivel fallan con un error claro.
- **Persiste en el WAL de sotfs, que tiene 4 MiB y se llena con las escrituras de archivos** (§ de `wal.h`): si el WAL no acepta el registro, el motor **deshace** el cambio en lugar de dejarlo confirmado sin rastro.
- ~~**Sin autenticación hasta la Fase 7.**~~ Resuelto en §12: con mTLS, un proceso local sin certificado ya no obtiene ni el HTML.
- **El costo en reposo de tener la escritura habilitada se midió solo con la sonda T5 del gate de invisibilidad** (§2.4), y esa sonda es ruidosa: sola, la variante con escritura dio cocientes de **0,964** (syscalls) y **0,973** (CPU) respecto del arranque sin canal, y la de solo lectura **1,000** y **0,946**, muy por debajo del tope de 1,25. En el barrido paralelo (tres gates a la vez) la variante de solo lectura dio **1,395** con corridas muy irregulares (1,81–2,06 s contra 1,40 s) y el gate falló; repetido solo, 95/95. Es un tope de catástrofe, no una medida fina, y **no se investigó** qué lo hace saltar bajo carga: se descartó como ruido porque la variante con el código nuevo dio 1,001 en esa misma corrida y la de solo lectura (que no ejecuta código de la Fase 6) dio 1,000 sola. El motor solo corre cuando llega una operación, pero cada pasada de orch ahora revisa si hay un pendiente.
- **Un cambio de persona con una sesión viva sigue siendo observable por esa sesión** (los hechos globales cambian); por eso pide confirmación, no porque sea invisible.

### 11.6 Regresión y lo que sigue

Los gates de esta fase están en `docs/gate-inventory.md` y en la lista de la línea base (`sotkernel/tools/baseline-gates.txt`): `sto-data-gate` y `mgmt-cfg-gate` (solo host), `mgmt-write-gate` (VM real), el parser de escritura dentro de `mgmt-fuzz-gate`, y la variante con escritura de `mgmt-invisibility-gate` (que va en la línea base). `sothostd-ui-gate --write` (la página con clics reales y la escritura habilitada) se corre aparte; la línea base corre la página en solo lectura. En `just`: `test-sto-data`, `test-mgmt-cfg`, `test-mgmt-write`, `test-mgmt-write-ui`.

Lo que sigue (propuesta, sin decidir): la operación de procd para liberar fantasmas y entender el defecto del spawn tras SSH; lectores estructurados para `REPLAY`/`CANARY`; y la Fase 7 (autenticación y roles que se hagan cumplir, **hecha: §12**).

## 12. Fase 7 · endurecimiento: autenticación, roles y lo que el engaño puede alcanzar

**Otra persona puede operar el plano con un rol de solo lectura sin acceso al host, y el atacante del señuelo ya no obtiene nada del panel.** Pero la parte de la fase que más pesó no estaba en el roadmap: al medir qué
ve el engaño *desde adentro*, apareció que **el panel de las Fases 1–6 era alcanzable por el atacante** (§12.1). Lo que falta es lo que el criterio de salida pide y yo no puedo dar: el pentest hecho por alguien que no
escribió el código (§12.6).

```
 atacante del señuelo ──10.0.2.2:8480──┐                                    ┌─ Host · Origin ──────── DNS rebinding / páginas ajenas
 (shell dentro de la VM)               ▼                                    │  identidad (roster) ──── quién es esta huella, AHORA (se relee en cada petición)
                                  127.0.0.1:8480 ── TLS 1.3 + certificado ──┤  rol (catálogo) ──────── viewer < operator < admin; lo que no está en la tabla es 404
 usuario ─ túnel SSH / VPN ───────────▲   de cliente OBLIGATORIO (CA del lab)│  CSRF · ritmo ────────── token en toda escritura; cubeta por identidad
 (con su certificado)                  │   sin certificado: ni una línea HTTP  └─ handler ── actor ──> auditoría con hash encadenado (QUIÉN lo hizo)
```

### 12.1 El hallazgo (medido, no supuesto)

La red `user` de QEMU hace que `10.0.2.2` sea **el `127.0.0.1` del host**. Se corrió una sonda real —VM arrancada, un atacante SSH dentro del señuelo, el egreso en `guarded` (el valor por defecto del asistente del operador)—
y un `wget http://10.0.2.2:<puerto del panel>/` **devolvió el HTML del panel con su token anti-CSRF**. Con ese token, un atacante dentro del engaño podía mandar `vm.kill`, cargar snapshots o, con la escritura habilitada, cambiar la
configuración del engaño: **el plano de gestión «invisible desde el engaño» (regla R1) era alcanzable**, y las Fases 1–6 lo declaraban «sin autenticación hasta la Fase 7» sin haberlo medido.

No es solo el panel: **todo servicio de loopback del host queda alcanzable desde el señuelo** (OpenSearch, MISP, una base de datos de desarrollo…). Se midió con un servicio canario: alcanzable por omisión. Y el SIEM tenía además la
contraseña de demostración del usuario `kibanaserver` (§12.2): con eso, un atacante dentro del engaño podía entrar a OpenSearch si el SIEM estaba arriba.

QEMU no ofrece cómo bloquear *solo* el loopback del host: `restrict=on` corta **todo** lo que el invitado ve del host y de afuera (también el egreso real). Por eso hay dos controles y no uno: **(1)** el panel exige mTLS, así que lo único que el
atacante alcanza ahí es un apretón de manos TLS que termina sin certificado válido (y queda contado en la auditoría); **(2)** `[net] restrict = true` aísla al invitado del host a costa del egreso real, y se mide.

### 12.2 Qué hay

| Entregable del roadmap | Estado | Dónde |
|---|---|---|
| Autenticación por OIDC o mTLS | **hecho: mTLS** (§12.3): TLS 1.3, certificado de cliente obligatorio, CA propia, huella → identidad en un roster | `host/sothostd/src/auth.rs`, `tools/sothostd-pki.py` |
| Roles lectura / operador / admin alineados con el catálogo | **hecho y comprobado contra el documento**: `rbac.rs` es el catálogo (§3) hecho código y una prueba lee las tablas de este documento y falla si difieren | `host/sothostd/src/rbac.rs`, `cfgtx.rs` |
| Exposición solo por localhost + túnel o VPN, nunca en la red que ve el engaño | **hecho y medido**: el listener sigue siendo SOLO loopback (sin bandera para saltearlo); desde el señuelo el panel no entrega nada; `[net] restrict` cierra el resto del loopback del host | `main.rs`, `config.rs`, `tools/mgmt-exposure-gate.py` |
| CSP estricta, CSRF y rate limiting en las escrituras | **hecho**: `wss://`, HSTS, `Permissions-Policy`, `X-Frame-Options`; CSRF en toda escritura; cubeta de fichas por identidad (ráfaga 20, 2/s); topes **antes** de autenticar (16 apretones simultáneos, plazo de 5 s) | `api.rs`, `auth.rs` |
| Secretos fuera del repositorio | **hecho en lo versionado**: escáner con autoprueba y lista de excepciones justificada; `kibanaserver` rotada con `securityadmin` (§12.4); permisos de las claves comprobados al arrancar | `tools/secrets-gate.py`, `host/siem/siemctl.py` |
| Pentest por alguien que no lo haya escrito | **NO hecho** (§12.6): paquete listo + una revisión adversarial previa que no lo reemplaza | `docs/pentest/management-plane-brief.md` |

| Pieza | Qué hace |
|---|---|
| `auth.rs` | `Role`, `Ident`; el roster (`auth/roster.toml`, huella SHA-256 → nombre y rol, **relee en cada petición**, falla **cerrado** si está roto); la configuración TLS; el bucle de aceptación con topes y plazos; la cubeta de fichas |
| `rbac.rs` | `CATALOG` (operación → rol) y `rule_for` (ruta+método → operación). **Lo que no está en la tabla no existe (404)**; el rol de una ruta sale del catálogo, no se escribe aparte |
| `api.rs::guard/check` | `Host` → `Origin` → identidad → operación y rol → CSRF → ritmo → handler (con el nombre en `ACTOR`, que lee `Vm::audit`) |
| `cfgtx.rs` | el rol lo exige **el gestor**, según *qué* se cambia: persona y nivel = operator, **egreso = admin**, parámetro desconocido = admin; revertir exige el rol de lo que se deshace; un escenario, el de lo que contiene |
| `web/*.js` | `wss://`; `GET /api/v1/whoami` para **no ofrecer** lo que el servidor va a negar (la negativa real es del servidor); la consola sin teclado para quien no es admin |
| `tools/sothostd-pki.py` | `init` (CA + certificado del servidor + roster), `issue` (certificado de cliente con rol, `.p12` para el navegador), `revoke`, `list`, `check` |
| `tools/secrets-gate.py` | reglas `private-key`, `token`, `assign`, `secret-file`, `known-default`; los almacenes locales (`0600`/`0700`, fuera de un árbol git) |
| `[net] restrict`, `[server] extra_hosts` | el aislamiento del invitado respecto del host; el `host:puerto` del túnel cuando el puerto local difiere |

### 12.3 Decisiones y desvíos del roadmap (dichos)

1. **mTLS, no OIDC, y lo decidí yo.** El roadmap dejaba la elección abierta. OIDC exige mantener un proveedor de identidad más (el riesgo «mantener cuatro sistemas» del roadmap) y aquí no hay uno; mTLS funciona offline y encaja con túnel/VPN. El roster es el único lugar
   que mira la identidad: agregar OIDC después no toca la autorización.
2. **El certificado autentica; el roster autoriza.** El rol **no viaja en el certificado**: un certificado válido ante la CA que no está en el roster recibe 403 `unknown_identity`, y revocar es sacar una línea (sin CRL). Que la CA sola no alcance es a propósito.
3. **No hay modo sin autenticación.** Un panel HTTP en loopback era exactamente el agujero del §12.1. Sin PKI utilizable el daemon **se niega a arrancar** y dice cómo crearla; también si la clave privada la pueden leer otros usuarios. Costo: los gates y la página
   necesitan una identidad (§12.5).
4. **El certificado de cliente no es una defensa CSRF.** Un navegador lo adjunta solo a *cualquier* petición a ese host, incluidas las que dispara una página ajena. Por eso `Host`/`Origin`/token siguen y el orden de la guarda los aplica **antes** de mirar quién es.
5. **Las sesiones largas se revalidan.** Un WebSocket de consola, eventos o telemetría vuelve a mirar el roster cada 2 s: revocar o bajar de rol corta la sesión y, en la consola, el teclado.
6. **Lo destructivo y lo que cambia el engaño no es del operador:** `vm.snapshot.load`/`delete`, `vm.start{fresh}`, `console.input`, `audit.read`, el egreso. La auditoría es del admin (puede contener lo que el guest imprimió).
7. **`restrict` nace apagado.** Cuesta el egreso real (paquetes, DNS real), que es una decisión de despliegue; el aislamiento del resto del loopback del host queda entonces como **exposición residual declarada** (§12.7), no resuelta.
8. **El token CSRF sigue siendo uno por arranque del daemon**, no por identidad: con mTLS el HTML que lo lleva solo lo ve alguien autenticado.

### 12.4 Lo que se descubrió

- **El panel era alcanzable desde el engaño** (§12.1): el hallazgo de la fase.
- **El SIEM tenía la contraseña de demostración de `kibanaserver`** en `opensearch_dashboards.yml`, versionada. Es un usuario *reservado*: la API de seguridad no deja cambiarlo (403). Se reemplaza con `securityadmin.sh`, que escribe el
  índice de seguridad directo: se recupera la configuración actual (con los hashes), se cambia solo el hash de `kibanaserver` y se vuelve a cargar solo `internal_users`; la contraseña nueva viaja por un archivo de entorno `0600` (no por la línea de comandos) y sale de
  `siem.env`; Dashboards la lee de su entorno.
- **Un arnés que reusaba binarios del mutante anterior.** `cargo` identifica el crate sin mirar dónde está, así que con un `target` compartido las pruebas de la línea base fallaban por el código *de otro mutante*; el arnés ahora limpia el crate antes de cada medida.
  Y `env!("CARGO_MANIFEST_DIR")` queda **grabado en el binario**: las pruebas lo leen en ejecución.
- **Una prueba de mi propio mutante.** El primer mutante del límite de tasa limitaba *siempre* en vez de *nunca*: lo cazaba cualquier cosa y no probaba nada. Los mutantes se comprueban también por lo que rompen.
- **Un superviviente real:** «revertir exige el rol de lo que se deshace» no tenía ninguna prueba hasta que el mutante lo mostró.
- **El puente de la prueba de la página** descartaba `Connection: Upgrade` si llegaba antes que `Upgrade` (Chrome los manda en ese orden): la terminal y los eventos no conectaban.
- **Chrome no puede usar un certificado de cliente aquí:** no hay `certutil`/`pk12util` ni se puede escribir una política de empresa sin root. Por eso la página se prueba a través de un puente local que presenta el certificado (`tools/mtls_bridge.py`); ver §12.7.
- **Pre-existentes, sin tocar:** el asistente del operador deja el egreso en `guarded` si se acepta Enter (§11.3); `10.0.2.2` también es el servidor DNS de QEMU.

### 12.5 Lo que se midió

**Sin VM** (`tools/sothostd-auth-gate.sh`): **235 pruebas** del daemon (206 de librería, 14 de ciclo de vida contra un QEMU de mentira, 15 contra el **listener TLS real**) y **35 mutantes** que rompen cada defensa a propósito (rol por ruta,
desconocido = lector, CSRF, ritmo, rutas fuera de la tabla, sin identidad = admin, `fresh`, egreso, revertir, actor de la auditoría, teclado de la consola, revalidación de las tres clases de WebSocket, TLS 1.2, clave legible, origen
`http://`, tope de la auditoría de rechazos, roster roto, catálogo distinto del documento, cancelación de escrituras, expulsión de apretones, plazo de primer byte, cupos por identidad, escenarios, huella de confirmación, roster
escribible, nombres reservados, tope de snapshots, empalme de telemetría, path sin recortar) **más un mutante de control que no cambia nada y tiene que sobrevivir**: todos cazados. Los que no estaban cubiertos los mostró el propio arnés
(«revertir exige el rol de lo que se deshace» no tenía ninguna prueba).

**Contra la VM real:**
- **`mgmt-exposure-gate`** (121 s, 14 comprobaciones, 2 arranques): desde un atacante SSH **dentro del señuelo** y con el egreso en `guarded`, el panel ya no entrega HTML ni token ni una respuesta HTTP; un `POST /vm/kill` a ciegas no hace nada y no
  deja `vm.kill` en la auditoría; los intentos quedan contados (`auth.rejected`, p. ej. `handshake_failed: 2` en una ventana de 60 s) y la cadena de hashes verifica. **Un servicio de loopback del host que no es el panel SÍ fue alcanzable** (1 conexión):
  la exposición residual de §12.7, medida. Con `[net] restrict = true` ni el panel ni el canario se alcanzan, y el SSH del señuelo (`hostfwd`, hacia adentro) y el canal de control (UART) siguen andando.
- **`mgmt-roles-gate`** (43 s, 50 comprobaciones): el criterio de salida, con una persona de rol `viewer` (§12.2). Lee el estado de la VM, el del guest (salud, sesiones, procesos, cadena de functores, STOs), la telemetría **en vivo** de una sesión de atacante
  real y la consola como texto; **trece rutas de escritura dan 403 `forbidden_role`** y la auditoría también; lo que teclea en el WebSocket de la consola **no llega** al login del operador (el contador de asteriscos no se mueve) y lo de un admin sí (+3); un operador
  cambia la persona pero no el egreso, y no revierte el cambio de egreso de un admin; la auditoría dice QUIÉN hizo cada cosa (rechazos incluidos) y verifica; al revocarla con la sesión abierta, la **siguiente** petición da 403 y su WebSocket se cierra solo.
- **`sothostd-gate`** (71 comprobaciones, 5 nuevas sobre el binario real): sin certificado de cliente no hay respuesta HTTP; HTTP en claro contra el puerto no devuelve HTTP; sin PKI el daemon **se niega a arrancar** y dice cómo crearla; fuera de loopback sigue prohibido; con la clave privada legible por otros no arranca.
- **Página** (`sothostd-ui-gate --write`, 65 comprobaciones —56 sin `--write`—, 8 de ellas de esta fase; `mgmt-write-gate`, 60/60): como la persona `viewer`, el encabezado dice quién es, los 7 controles del ciclo de vida y el botón de snapshots están deshabilitados, la consola se anuncia de solo lectura, y un `fetch` que se saltea la página recibe 403 (matar, reiniciar, leer la auditoría). La CSP con `style-src-attr 'none'` no produjo violaciones.
- **`kibanaserver`** (contra el stack real de OpenSearch 3.9 y Dashboards 3.9): antes de la rotación entraba con la contraseña de demostración; después, **401** con ella y **200** con la generada, `admin` sigue, los usuarios de demostración borrados siguen dando 401, y Dashboards queda en verde. Es idempotente
  (la segunda corrida lo detecta y no toca nada).
- **Escáner de secretos**: 3 847 archivos, 11 excepciones justificadas (cebos del señuelo, vectores públicos de la RFC 8448, credenciales por omisión documentadas, el propio escáner), 0 pendientes; la **primera corrida encontró un hallazgo real** (la contraseña de demostración de `kibanaserver` versionada en la configuración de Dashboards) y una pregunta legítima
  (la clave TLS de MISP en `0644`, protegida por su directorio `0700`: el escáner ahora razona con el camino completo).

**Barrido de la línea base** (49 gates, 3 en paralelo): **46 en verde** y 3 rojos que no eran el código de la fase: `mgmt-write-gate` (una expectativa vieja de 405 que ahora es 404 por diseño → corregida, 60/60); el escáner de secretos (lo de arriba);
y `mgmt-invisibility-gate` por la sonda de tiempo T5 bajo la carga de tres gates a la vez (**dos barridos seguidos, en variantes distintas: 1,395 y 1,573 contra un tope de 1,25**; sola da 95/95 con cocientes de 1,000 y 0,97 las tres veces que se corrió sola). El runner
ahora la corre en la fase serial (marca `sotk-serial`). Tengo evidencia de que depende de la carga, no de la causa: **no la investigué**.

### 12.6 La revisión adversarial previa, y el pentest que sigue pendiente

**El pentest independiente NO está hecho.** El roadmap pide uno «por alguien que no lo haya escrito» y que no deje «hallazgos críticos abiertos»; yo no soy una persona ajena a este código y no puedo cumplirlo.
Lo que hay es **(a)** un paquete para quien lo haga (`docs/pentest/management-plane-brief.md`: modelos de atacante, alcance, cómo levantar una instancia, formato del reporte) y **(b)** dos pasadas adversariales de
agentes de IA **sin acceso a mi razonamiento** —una de caja blanca que leyó el código, otra de caja negra que atacó una instancia real con certificados de viewer, operator y admin—. Encontraron lo que yo no veía
(**1 alta, 4 medias y varias bajas, ninguna crítica**), pero **no equivalen a un pentester humano**: comparten sesgos de modelo, la de caja negra **no arrancó la VM** (por una restricción de alcance mía) y no se probó
nada desde dentro del señuelo contra la versión final. Un lector que vea «sin críticas» aquí debe leerlo como «dos revisiones automáticas no las encontraron», no como el cierre de la fase.

| # | Quién | Gravedad | Qué | Estado |
|---|---|---|---|---|
| 1 | caja blanca | **alta** | Un operador reescribía el escenario de un admin con `egress: guarded`; el admin lo aplicaba con su `confirm` (que confirmaba «lo que haya»). Escalada de rol por autoría y carrera (TOCTOU) | **corregido**: guardar exige el rol de lo que contiene; quien tiene menos rol no pisa el escenario de quien tiene más (y uno sin autor registrado es de admin); `confirm` repite la huella (`digest`) de lo previsualizado y un cambio en el medio es 409. 2 pruebas, 3 mutantes |
| 2 | caja blanca | media | hyper descarta el handler cuando el cliente cierra: `vm.kill`/`reset`/snapshots/cambios de configuración quedaban **sin entrada de auditoría**, y un `vm.start` a medias dejaba a QEMU vivo fuera del control del panel | **corregido**: toda escritura corre en su propia tarea (`run_detached`); prueba de punta a punta (un QEMU de mentira que ignora el apagado; el cliente corta; la entrada aparece igual, a nombre de quien la pidió). 1 mutante |
| 3 | caja blanca + negra | media / **alta** | **Cupos globales** (16 apretones, 64 conexiones, 16 WebSockets): 16 conexiones TCP colgadas bloqueaban a TODOS, incluido un admin con certificado válido —y el atacante del señuelo no necesita certificado—; un lector con 64 conexiones o 16 WebSockets bloqueaba al admin | **corregido**: un apretón nuevo **expulsa al más viejo** (en vez de rechazarse), plazo de primer byte de 2 s, 24 conexiones y 6 WebSockets **por identidad**. 5 pruebas, 4 mutantes. Residual: §12.7 |
| 4 | caja blanca | media | un lector podía inflar la auditoría (el URI entero, hasta ~64 KiB, quedaba en cada rechazo); y `audit.read` verifica **todo** el archivo bajo el candado, y la página del admin lo pide cada 3 s | **corregido a medias**: el path se recorta a 128 bytes (1 prueba, 1 mutante). **No corregido**: la lectura sigue siendo O(n) |
| 5 | caja blanca | media | el empalme textual de `unmapped.sotos` no comprobaba dónde cae | **corregido**: se hace el empalme de verdad y se exige que el resultado sea EXACTAMENTE la línea más `time` y `unmapped.sotos` (1 prueba, 1 mutante). No detecta claves repetidas en el texto |
| 6 | caja blanca | baja | el teclado de la consola de operador (admin) no dejaba constancia | **corregido**: una entrada al empezar y otra al terminar, con cuánto se tecleó, **nunca el contenido** ni un hash (una contraseña corta se adivina del hash). Sin límite de ritmo (es del admin) |
| 7 | caja blanca | baja | un lector ve `audit.seq/head` en el estado de la VM y las operaciones (`args`, `detail`) por el WebSocket de eventos, aunque la auditoría es «solo admin» | **no corregido**; poca información |
| 8 | caja blanca | baja | higiene de la PKI: nombres `local`/`unknown` (los actores del propio daemon) permitidos; la contraseña del `.p12` por `argv`; el roster solo se protegía por la clave del servidor | **corregido**: nombres reservados; contraseña por entorno; el roster (y su directorio) tiene que ser escribible solo por su dueño, se comprueba **al arrancar y en cada consulta** y falla cerrado. La CA y las claves de cliente en el mismo árbol y uid que QEMU: **declarado** (§12.7) |
| 9 | caja blanca | baja | recursos entre roles: sin tope de snapshots (cada uno guarda la RAM); un `expect` alcanzable (`telemetry/export.rs`) con `panic = "abort"` tumba el panel | **corregido**: 16 snapshots como máximo; el `expect` ya no entra en pánico. No se auditaron todos los `expect()` del daemon |
| 10 | caja blanca | baja | los WebSockets no revalidaban el rol durante la fase de historial | **corregido** (sin prueba propia: ningún mutante lo cubre) |

**Lo que la caja negra intentó y NO funcionó** (todo contra una instancia real, con la VM detenida): variantes de ruta a `/api/v1/audit` como viewer (`//`, barra final, mayúsculas, `%61`, `./`, `../`, `;`, `HEAD`,
`X-HTTP-Method-Override`, `X-Forwarded-*`), operator → lo de admin (`snapshots/load`, `delete`, `egress`, `fresh`), CSRF sin token/con token ajeno/con `Origin` ajeno o `null`, `Host` duplicado en crudo (gana el primero; sin
proxy no es explotable), `Content-Length` + `Transfer-Encoding` (hyper lo sirvió de forma consistente), claves JSON repetidas (rechazadas), sin certificado / de otra CA / TLS 1.2 / certificado de servidor usado como
cliente / certificado vencido (los cinco cortan en TLS), revocación (rige en la siguiente petición, aun en una conexión keep-alive abierta, y cierra un WebSocket abierto en ≤ 2 s), límite de tasa (el 429 en el intento 21;
un rechazo por CSRF o rol no gasta fichas; la cubeta de un rol no afecta a otro), inyección en tags y nombres (`../`, NUL, saltos de línea, longitud), parámetros de consulta, cuerpo de 2 MB, `audit-verify` sobre el log real.
**Lo que NO pudo probar** por no arrancar la VM: nada que dependa del guest (el canal de control, la consola, las operaciones de configuración reales).

### 12.7 Límites, dichos

- **El pentest independiente no está hecho** (§12.6) y es lo que el criterio de salida pide. **Esta fase no está cerrada** hasta que alguien ajeno lo haga.
- **Un navegador con un certificado de cliente instalado de verdad no se probó.** Chrome headless no puede importar uno aquí; la página se prueba a través de un puente local que presenta el certificado (`tools/mtls_bridge.py`) y falta el paso de «seleccionar el certificado»
  del propio navegador. **Tampoco se probó un túnel SSH ni una VPN reales**: no hay `sshd` en esta máquina. La receta de una cuenta de túnel sin shell (`restrict,port-forwarding,permitopen="127.0.0.1:8480"`) está escrita y **sin probar**.
- **El loopback del host sigue alcanzable desde el engaño por omisión** (medido con un servicio canario; desde el 2026-12-30, solo con el egreso en `guarded` u `on`: con `off` ya no se llega, S-032 y S-060): el panel está protegido por mTLS, pero **OpenSearch, MISP, una base de datos local o cualquier otro servicio de loopback no**. Cierra el problema `[net] restrict = true` (a costa del egreso real), o una
  regla de firewall por usuario del proceso de QEMU (no escrita ni probada), o no tener servicios en el loopback mientras haya engaño con egreso. Lo que sí se corrigió: el SIEM ya no tiene la contraseña de demostración de `kibanaserver` (probado contra el stack real).
- **Inundación volumétrica desde el engaño.** La expulsión del apretón más viejo y el plazo de primer byte protegen a un cliente legítimo de conexiones colgadas, pero no de miles de conexiones por segundo, y desde la red del engaño no se distingue al atacante del navegador (ambos llegan desde `127.0.0.1`).
  **No hay una segunda vía de gestión** (un socket Unix): `vm.kill`, el freno de emergencia, pasa por el panel; quien tiene acceso al host puede matar a QEMU a mano.
- **La CA y las claves de cliente emitidas viven en el mismo árbol y bajo el mismo uid que QEMU y el daemon**: un escape de QEMU entrega el roster y la CA (`sothostd-pki.py check` lo recuerda; hay que mover `ca.key` fuera del host al terminar de emitir).
- **Un solo token CSRF por arranque del daemon**, no por identidad; **sin CRL** (se revoca sacando una línea del roster); **sin rotación automática** de certificados (servidor: 825 días, cliente: 90).
- **`audit.read` es O(n)** y la página del admin lo pide cada 3 s; un log muy grande la volvería lenta (§12.6, hallazgo 4).
- **`style-src 'unsafe-inline'` sigue en la CSP** para los ELEMENTOS `<style>` (xterm.js crea cuatro): los scripts son estrictos (sin `unsafe-inline` ni `eval`) y desde esta fase `style-src-attr 'none'` prohíbe los atributos `style="…"` (la página lo pasa sin violaciones). No se probó con un `nonce` para los `<style>`.
- **La contraseña por omisión del operador de la consola** (`dave/deception/opcred.c`, su hash) sigue siendo un default documentado y compilado, sin sustitución por despliegue; el escáner de secretos lo lista como excepción justificada, no lo resuelve.
- **Los certificados de OpenSearch siguen siendo los de demostración** (el shipper y Dashboards no los verifican): solo dentro de la red del compose.
- **OIDC no se hizo** (decisión §5.10).

### 12.8 Regresión y lo que sigue

Los gates de la fase están en `docs/gate-inventory.md` y en la lista de la línea base (`sotkernel/tools/baseline-gates.txt`): `sothostd-auth-gate` (sin VM; con `--mutants` los 35, ~25 min), `mgmt-exposure-gate`, `mgmt-roles-gate`, `secrets-gate`. En `just`: `test-sothostd-auth`, `test-mgmt-exposure`,
`test-mgmt-roles`, `test-secrets`. `mgmt-invisibility-gate` pasa a la fase serial del barrido.

**Lo que falta para cerrar la Fase 7** (no lo puedo hacer yo): **(1)** el pentest de una persona ajena al código (paquete en `docs/pentest/`); **(2)** probar un Chrome con un certificado instalado de verdad y un túnel SSH/VPN reales; **(3)** decidir qué hacer con el loopback del host:
`[net] restrict = true` donde no se necesite el egreso real, o una regla de firewall por usuario del proceso de QEMU donde sí.

Lo que sigue (propuesta, sin decidir): una segunda vía de gestión por socket Unix para el freno de emergencia; leer solo la cola de la auditoría; mover `ca.key` fuera del host; y la **Fase 8** (flota del lab), que se hizo después: §13.

## 13. Fase 8 · la flota del lab: varias instancias, una plantilla, un panel

**Una persona con rol de operador lanza tres señuelos de una plantilla con una sola acción y los ve juntos, con su salud, en el panel.** Es el criterio de salida del roadmap y se mide contra VM reales (§13.4). Lo que no estaba en el roadmap y pesó más que
cualquier decisión de diseño: **el invitado no arranca con menos de 4 GiB** (§13.3), así que la «flota» de una máquina de 15 GiB son **tres** señuelos, no veinte; el diseño gira en torno a esa cifra (la guarda de memoria, el tope, los límites de §13.5).

```
 operador ── POST /fleet/launch {decoy-debian × 3} ──> UN daemon (sothostd) ── guarda (Host·Origin·identidad·rol·CSRF·ritmo) UNA vez
                                                          │   ├─ <estado>/deb-01/  overlay.qcow2 · profile.toml · fleet.json · instance.json · telemetria/   ── QEMU deb-01 ── UART de control propia
 viewer ── GET /fleet (inventario, RAM, señuelo) ─────────┤   ├─ <estado>/deb-02/  …                                                                          ── QEMU deb-02
                                                          │   └─ <estado>/deb-03/  …                                                                          ── QEMU deb-03
                                                          └─ UNA auditoría con hash encadenado: cada entrada dice QUIÉN y de CUÁL instancia
```

### 13.1 Qué hay

| Entregable del roadmap | Estado | Dónde |
|---|---|---|
| Múltiples instancias por host, cada una con su perfil y su canal de control | **hecho**: un daemon, N instancias; cada una con su carpeta, su QEMU, su UART de control, su telemetría y sus snapshots | `src/fleet.rs`, `src/vm.rs` |
| Plantillas de escenario | **hecho (cuatro)**: `decoy-alpine`, `decoy-debian`, `decoy-fedora` (cada una con su persona) y `sensor-aislado` (`restrict`, solo lectura, sin salida). Las cura un admin en disco | `host/templates/*.toml` |
| Clonado desde snapshot | **hecho y medido** (§13.4): la origen detenida; el clon restaura el snapshot en su primer arranque | `fleet.rs::clone_instance`, `vm.rs::snapshot_load_inner` |
| Panel de inventario y salud de la flota | **hecho**: tabla con estado, uptime, RAM, puertos, persona/egreso/sesiones del señuelo, eventos; totales con la RAM reservada y la disponible del host; cada fila abre la página de esa instancia (`?instance=`) | `web/fleet.js`, `web/base.js`, `GET /api/v1/fleet` |
| Evaluar libvirt frente a QMP directo si la flota crece más allá de un host | **evaluado, de escritorio**: conclusión «ahora no» y los disparadores concretos para volver a mirarlo. libvirt no está instalado aquí: **no se probó nada** | `docs/libvirt-evaluation.md` |
| Empaquetado: instalador del host y documentación de operación | **hecho**: instalador de usuario (sin root) con unidad de systemd, y la guía | `tools/install-host.sh`, `docs/operations.md` |
| Multi-tenant | fuera de alcance, como dice el roadmap | — |

| Operación | Rol | Qué hace |
|---|---|---|
| `fleet.list` | viewer | `GET /api/v1/fleet` (inventario), `/fleet/templates`, `GET /instances/{n}` |
| `fleet.create`, `fleet.clone` | operator | `POST /fleet/launch` (N de una plantilla, todo o nada en los nombres), `POST /fleet/instances` (una), `POST /instances/{n}/clone` |
| `fleet.destroy` | **admin** | `DELETE /instances/{n}` con `{"confirm": "<nombre>"}` |
| `/api/v1/instances/{n}/…` | el de la operación de adentro | misma tabla y mismo rol que la ruta de la instancia por defecto (`/api/v1/…`); no hay anidamiento ni se llega a las rutas de la flota por ahí |

El catálogo del código sigue comparándose con las tablas de §3.1 (una prueba falla si difieren).

### 13.2 Decisiones y desvíos del roadmap (dichos)

1. **Un daemon con N instancias, no N daemons.** La auditoría es una cadena de hashes con un solo escritor, y la PKI, el roster, el token CSRF y el puerto son compartidos: con N procesos habría N auditorías (o un coordinador), N puertos y N páginas. Costo: el daemon es un punto común (si
   cae, el panel de todas cae; **las VM no**: viven en su grupo de procesos y se readoptan, §13.4) y las operaciones de la flota se serializan con un candado.
2. **La plantilla es la frontera de confianza.** El operador elige *cuál* plantilla y *cuántas*; **no** elige el egreso, la memoria, las imágenes ni las rutas: la API no los acepta (un `egress` en el pedido da 400 y no se crea nada) y `control.write` y `net.egress` los fija la
   plantilla, que la cura un admin en disco. No hay API para crear plantillas, a propósito: sería dejarle a un operador cambiar el egreso por la puerta de atrás. Una plantilla rota se lista **con su error** (no desaparece).
3. **La persona de la plantilla se aplica cuando el invitado está listo**, por el mismo gestor de configuración de la Fase 6, a nombre de quien lanzó; no está «horneada» en la imagen. Necesita `control.write` (si no, la plantilla se marca inválida). Si el invitado no responde en
   `fleet.persona_wait_s` (120 s), queda `fleet.template_config` con `ok: false` en la auditoría y la instancia sigue con la persona que tenga.
4. **La guarda de memoria cuenta lo que ya prometió.** Se exige que quepa lo que el invitado puede tomar (`reserve_pct` % de su RAM) más 1 GiB de margen (`min_free_mb`) **y además lo que las VM ya arrancadas todavía no ocuparon** (su reserva menos su RSS): una VM recién lanzada no tocó su RAM y el `MemAvailable` no lo sabe (§13.3). Medido: un invitado de 4 GiB ocupa ~2,2 GiB reales (55 %); el perfil del laboratorio reserva el 60 % y el valor por omisión del código es 100 % (no sobreasignar nada: en una máquina de 15 GiB con otras cargas entra UNA). El margen es **del daemon** (se inyecta en cada instancia): una plantilla no puede aflojarlo. De qué archivo se lee el `MemAvailable` lo dice `fleet.meminfo` (por omisión `/proc/meminfo`), que también es del daemon: existe para que las pruebas de la guarda no dependan de la memoria de la máquina donde corren, y en producción no se toca. Los arranques son de a uno (un candado global entre la comprobación y el lanzamiento de QEMU).
5. **Puertos y MAC los asigna la flota.** Puertos del pool `port_base..+port_count`, siempre en loopback y comprobados libres en el host (no solo respecto de las demás instancias); la MAC conserva el OUI de la plantilla y el resto sale de un hash del nombre, corrido si colisiona.
6. **Clonar exige la origen DETENIDA** (el overlay tiene que estar quieto) y copia el overlay con los snapshots adentro. El clon nace con otro nombre, otra MAC y otros puertos, el contador de arranques en cero y una marca `pending_restore`: **restaura el snapshot en su primer arranque**.
   Se hace al arrancar, no al clonar, porque restaurar exige QEMU vivo.
7. **Destruir es lo más cauteloso**: admin, repetir el nombre, instancia detenida, que no sea la por defecto (la del perfil de la línea de comandos), y que el directorio tenga la marca `fleet.json` y el nombre exacto: solo se borra lo que la flota creó.
8. **`KillMode=process` en la unidad.** Sin eso, systemd mata a todo el grupo de control al reiniciar el servicio, **incluidas las VM**, y un reinicio del panel apagaría el honeypot. Se probó con systemd de verdad, con un control (§13.4).
9. **El panel es de un host.** La sección «Flota» no ve otras máquinas; ver §13.5 y `docs/libvirt-evaluation.md` para cuándo cambia eso.

### 13.3 Lo que se descubrió

- **Un invitado de 1 GiB o 2 GiB no arranca** (se midió con un prototipo antes de escribir el daemon); **4 GiB es el mínimo**. De ahí salen la guarda de memoria, el tope y que tres señuelos sean lo que cabe en 15 GiB.
- **axum acumula los parámetros de ruta** de la ruta de entrada y los de la ruta de adentro: un `Path<String>` de un manejador de la instancia (`/guest/{what}`, `/snapshots/{tag}/load`) veía tres parámetros y se negaba («Expected 1 but got 3»). Lo encontró el gate en vivo, no las
  pruebas; se arregló despachando las rutas de instancia por el **path crudo** (el mismo que miró la guarda) en vez de una ruta de captura, y quedó una prueba.
- **El QEMU de mentira no probaba los snapshots de verdad**: ahora vive dentro del qcow2 real (`qemu-img snapshot`), así que clonar «con el snapshot adentro» se prueba sobre archivos reales.
- **Una trampa del cursor de telemetría** (de mi gate, no del producto): `events` devuelve por omisión los más viejos desde `since=0`, o sea los del arranque; el gate de aislamiento leía eso y no veía lo que el atacante hizo después. Se corrigió con `head_seq` antes de la sesión.
- **La guarda de memoria tenía un agujero y lo encontré usándola.** Al lanzar tres señuelos de una vez en la máquina real (8 194 MiB libres, 4 096 MiB por invitado) las tres comprobaciones pasaron —ninguna VM había tocado todavía su RAM, y el `MemAvailable` de ese instante era el mismo para las tres— y juntas dejaron 1,6 GiB libres con el swap lleno (4 095 de 4 096 MiB). La guarda protegía los arranques de a uno, no una ráfaga, y el gate en vivo no lo veía porque pide ~9,8 GB libres. Arreglo: un libro de la memoria prometida a cada VM arrancada (o readoptada), de la que se descuenta lo que ya ocupa (`VmRSS`), y un candado que hace de la comprobación y el lanzamiento una sola decisión. Con eso, a 8 194 MiB y 60 % entran dos y la tercera se niega con el motivo explícito. Se verificó también en vivo: tras reiniciar el servicio, las VM readoptadas cuentan (5 855 MiB pendientes) y arrancar otra se niega.
- **Con `count` 1 y un prefijo, la instancia se llama como el prefijo** (sin `-01`): lo mostró la prueba del navegador, que esperaba `ui-01`. Está dicho en la guía.
- **El arnés de mutantes mostró tres defensas que nadie miraba**: que la MAC se corre si el hash colisiona; que la instancia por defecto no se destruye *por esa razón* (la protegía de todos modos la falta de la marca `fleet.json`: dos capas, y la explícita era invisible a las pruebas); y que la persona
  de la plantilla llegue al invitado. Las tres tienen prueba ahora; para la última la espera se hizo configurable (`fleet.persona_wait_s`).
- **Una expectativa mía equivocada**: una aserción que escribí sobre `config/txn/3` sin canal de control esperaba 404 y la respuesta real es 400; la mostró la línea base del arnés de mutantes. Y el arnés copiaba solo el crate, sin `host/templates`: la prueba de las plantillas entregadas fallaba en la copia.
- **Procesos huérfanos preexistentes**: las pruebas que fallan a mitad dejan `fake_qemu.py` vivos (había siete de hace horas, de corridas de mutantes anteriores). Son inofensivos y los maté a mano; no es nuevo, y no lo arreglé.

### 13.4 Lo que se midió

**Sin VM** (`tools/sothostd-fleet-gate.sh`): **265 pruebas** (221 de librería, 15 de la flota —crear con puertos y MAC únicos, lanzar tres, todo o nada y tope, el pool que salta lo ocupado, readoptar al reabrir, clonar con snapshot, nunca arrancó, destruir, memoria (y una ráfaga que no pasa la guarda), roles y reenvío por HTTP, la
guarda una sola vez, plantillas entregadas, la persona—, 14 de ciclo de vida y 15 del listener TLS real) y **27 mutantes de la flota más un control que sobrevive** (`tools/sothostd-auth-mutants.py --set fleet`): todos cazados. **Tres sobrevivieron al principio** (§13.3) y se cerraron con pruebas; los de la memoria pendiente nacieron con su prueba. El instalador:
**23 comprobaciones** (`tools/install-host-gate.sh`), incluida la propiedad que importa de la unidad probada con systemd de verdad: con `KillMode=process` parar el servicio **no** mata al hijo, y con el modo por omisión **sí** (control).

**Contra VM reales** (`tools/fleet-live-gate.sh`, **43 comprobaciones**, 0 fallas, ~7 GiB de RAM; es `sotk-serial`):
- **El criterio de salida:** un solo `POST /fleet/launch` de un operador crea y arranca **tres** instancias de `decoy-debian` (0,3 s la llamada); las tres contestan por **su** UART de control, el inventario muestra cuatro con tres corriendo, tres QEMU, tres MAC y tres puertos distintos, y los procesos del host llevan el nombre de
  cada una. La **persona de la plantilla (Debian)** llega sola a cada invitado. La RAM libre del host pasó de 9 835 MiB a 3 543 MiB con las tres corriendo.
- **Aislamiento y atribución:** un atacante SSH entra a cada señuelo sin tocar su consola; la telemetría de cada una tiene lo que hizo **su** atacante y nada de las otras dos; la auditoría dice quién lanzó y a cuál instancia se refiere cada operación, y la cadena de hashes de toda la flota verifica.
- **Roles:** un lector ve el inventario y no mata una instancia (tampoco por su ruta de instancia); un operador no pide el egreso (400, **y no se crea nada**) ni destruye (403).
- **Sobrevivir al daemon:** matar al daemon no mata a las VM; el nuevo recuerda las tres con el mismo pid, puerto y MAC, y su canal de control vuelve a contestar.
- **Clonar:** una instancia viva no se clona (409); el clon desde un snapshot tiene otra MAC, otros puertos y su directorio, responde por el canal de control, **sigue siendo Debian** (el snapshot se restauró en su primer arranque), entra por SSH con el **mismo hostname** que el original, y la auditoría registra `snapshot.restore_on_clone`.
- **Tope y destrucción:** la sexta (con la por defecto) da 409 `no_capacity`; destruir pide repetir el nombre (400), no destruye una viva (409), el admin destruye el clon detenido, su directorio desaparece, las demás quedan intactas y el puerto vuelve al pool.

**Página** (`sothostd-ui-gate --write`, **87 comprobaciones**, 22 de esta fase; la variante sin `--write` no se corrió en esta fase): con clics reales, el panel lista la instancia por defecto con su RAM; **Lanzar** una de `decoy-debian` la muestra corriendo con su plantilla, 4096 MiB, un puerto del pool y persona Debian con egreso off; su enlace abre la página de **esa** instancia (nombre, estado y panel del guest
conectado, todas las llamadas con su prefijo); **Matar** y **Destruir** piden repetir el nombre (el botón sigue deshabilitado con el nombre a medias), la fila desaparece y el directorio también; ninguna celda contiene HTML armado con datos; y como `viewer` se ve la flota pero Lanzar, Clonar y todos los botones de las filas están
deshabilitados y un `fetch` que se saltea la página da 403 en las tres escrituras.

### 13.5 Límites, dichos

- **La capacidad es la RAM, no el software.** Con 4 GiB mínimo por señuelo, una máquina de 15 GiB corre tres si tiene ~8,4 GB libres para lanzarlas (con el 60 %); `fleet.max_instances` (6 por omisión) es un techo, y quien decide es la guarda de memoria. **La guarda no se probó agotando la memoria de verdad**: se prueba con la aritmética, con un margen enorme y con una ráfaga contra un QEMU de mentira. Mide en el momento de arrancar: **no impide que una VM ya arrancada crezca después más allá de su reserva**, y el libro es de UN daemon (otro proceso del host que coma RAM después no se ve hasta que pasa por el `MemAvailable`). El RSS baja cuando el sistema manda páginas al swap, así que la guarda cuenta como pendiente lo que está en swap: es conservadora.
- **El panel es de un host.** No hay vista de varios hosts ni scheduling entre ellos; cada host es un `sothostd` con su PKI. libvirt no se probó (no está instalado): la evaluación es de escritorio, y su argumento más fuerte es el confinamiento de QEMU (sVirt/cgroups), no la escala.
- **Un clon es el mismo invitado**: mismo hostname (medido) y el resto del estado del snapshot. Dos clones vivos a la vez son dos máquinas con la misma identidad, un indicio si el atacante las compara. Para señuelos distintos hay que lanzar de la plantilla.
- **Las instancias comparten el loopback del host**: por lo medido en §12.1, un señuelo debería alcanzar por `10.0.2.2` los puertos de reenvío de los demás (y de cualquier servicio de loopback). **No lo medí en esta fase.** `sensor-aislado` usa `restrict` y no lo tiene. Desde el 2026-12-29 tampoco lo tiene un señuelo con el egreso en `off`, que es como nacen las cuatro plantillas (S-032; medido con un señuelo suelto, no con la flota).
- **La cobertura de las reglas dependía de la persona: corregido, con una salvedad.** Una sesión de atacante de prueba contra `deb-01` (persona Debian, egreso off) dio hallazgos de **persistencia** (cron) y de **pivote**, pero **no** el de **lectura de credenciales**: el sensor emitió la apertura y la lectura de `/etc/shadow`, `/home/deploy/.ssh/id_rsa` y `credentials.txt` (`sot_kind` 3 y 1) y ningún `sot_kind` 12, que es el que la regla espera. **La causa** estaba en `src/lucas/backends_static.c`: la lectura de un archivo emitía `SG_EV_CANARY_READ` solo `if (caller_entries(&n) == canary_entries)`, y `persona_table` devuelve esa tabla únicamente para la persona **Alpine en el tier 2**; Debian, Fedora y SUSE devuelven la suya sea cual sea el tier. La regla «lee credenciales» era, sin decirlo, de una sola persona. **El arreglo**: el camino de lectura pregunta a la **persona de la sesión** qué señuelos declara (`persona/*.toml`, `[[decoys]]`; función pura `persona_is_decoy`, probada en el host) y emite el evento —con el mismo contador y la misma línea de operador que el canario Alpine— solo para esos archivos. Debian declaraba un único señuelo (`credentials.txt`); ahora declara también el `id_rsa` de `deploy` y el `.pgpass` de `dbadmin`, que ya servía y que la regla ya listaba. **Verificado** en una VM real (`tools/canary-personas-gate.sh`, 38 comprobaciones): por cada persona se fija en caliente, un atacante SSH lee cada señuelo, y el sensor emite el 12 con esa ruta y el oráculo de la regla lo da por hallazgo; **y no emite el 12 al leer `/etc/hostname` ni `/etc/os-release`** (precisión). **Con el código viejo el mismo gate da 12 fallas** (Debian, Fedora y SUSE: ni el evento ni el hallazgo). Una prueba del repositorio (`test_decoys_sigma.py`) ata los señuelos de las personas a la lista de la regla Sigma y del oráculo. **Salvedades:** `/etc/shadow` está en la regla pero no es un señuelo declarado de ninguna persona (también lo lee el sistema), así que solo dispara en Alpine tier 2, donde la tabla canario emite por cada lectura; y el **intento de salida** sigue sin evento con el egreso apagado (decisión de despliegue).
- **En la persona SUSE el shell no esperaba a sus hijos: corregido.** Una sesión SSH interactiva con la persona SUSE devolvía el prompt al instante (`sleep 3` tardaba 0,15 s), la salida de `cat /etc/hostname` llegaba **con un comando de retraso** —recién al teclear el siguiente— y el canal `exec` de SSH fallaba a veces. Lo vio primero el gate de los señuelos; era idéntico con el código viejo, y un atacante humano lo habría notado. **La causa**, hallada con la traza del propio guest: el bash 4.4 de SUSE llama `wait4(-1, …)` y su libc deja el `-1` en los 32 bajos del registro (`0x00000000ffffffff`); el manejador leía el argumento como un entero de 64 bits —el pid 4294967295—, ningún hijo lo tenía, `sotbox_has_children` daba falso y `wait4` devolvía `ECHILD` en el acto (el mensaje del log lo imprimía truncado a `int`, así que mostraba `-1` y escondía el problema). Debian, Fedora y Alpine pasan el `-1` extendido en signo y por eso andaban. **El arreglo**: un `pid_t` es de 32 bits y Linux ignora los altos; los dos traductores de pid del invitado (`sotbox_pid_arg_to_key` de `wait4` y `sotbox_pid_arg_to_synthetic` de `kill`, en `src/orch/sotbox_table.c`) truncan a `int32_t` antes de mirar el signo. **Verificado** en una VM real con el mismo gate de los señuelos, ahora con dos comprobaciones más por persona (`sleep 2` no devuelve el prompt antes de ~2 s; la salida de `cat` llega antes del comando siguiente): 46 en total, 0 fallas; **con el código sin el arreglo, SUSE falla exactamente esas dos** (prompt a los 0,15 s, salida desordenada) y las otras tres personas pasan. Una prueba del repositorio (`test_pid_t_width.py`) guarda el truncamiento en los dos traductores. **Sin tocar:** `setpgid` loguea «no proc with synthetic_pid» con los pids de display en las cuatro personas (bash sigue andando); y el canal `exec` de SSH, que fallaba en SUSE, no se volvió a medir tras el arreglo. **Dato de operación**: el señuelo admite 4 shells a la vez y un cliente SSH que muere no libera el suyo (medido otra vez al investigar: cuatro sondas dejaron la instancia sin lugar para una quinta).
- **La superficie nueva no tuvo revisión adversarial independiente.** Las rutas por instancia, los nombres en el path y los procesos que se crean/destruyen tienen pruebas y mutantes, pero ninguna pasada de un tercero; el pentest pendiente de la Fase 7 (§12.6) no las cubre porque no existían.
- **La persona de la plantilla es un intento de mejor esfuerzo**: si el daemon se reinicia durante la ventana de espera, la tarea se pierde y no queda ni el fallo en la auditoría.
- **Puertos: carrera entre sondear y usar.** Se comprueba que el puerto está libre y se suelta; QEMU lo toma después. Otro proceso podría ganarlo, y el arranque fallaría con error (no se pierde nada, pero no se reintenta).
- **`max_instances` cuenta también las detenidas**; la auditoría sigue siendo un solo archivo con lectura O(n) (§12.7) y ahora recibe de todas las instancias; un solo token CSRF por arranque, compartido.
- **El instalador es de usuario** (sin root, sin firewall, sin DNAT hacia los puertos del pool): cómo llega un atacante de verdad a un señuelo desde una red es una decisión de despliegue que esta fase no resuelve.
- **El tope de snapshots, los topes de conexiones y el límite de ritmo** son los de la Fase 7 y se cuentan por identidad, no por instancia.

### 13.6 Regresión y lo que sigue

Gates nuevos: `sothostd-fleet-gate` (sin VM; `--mutants` agrega los 27, ~14 min), `install-host-gate` (sin VM) y `fleet-live-gate` (VM real, serial); en `just`: `test-sothostd-fleet`, `test-install-host`, `test-fleet-live`, `install-host`. `sothostd-ui-gate` crece con las 22 comprobaciones de la flota. Las filas están en `docs/gate-inventory.md` y
la lista de la línea base (`sotkernel/tools/baseline-gates.txt`).

**Con esta fase el roadmap de Fases 0–8 está hecho en código.** Lo que queda abierto, y no es de la Fase 8: el pentest humano de la Fase 7 (§12.6) y probar un Chrome con certificado real y un túnel SSH/VPN (§12.7); la decisión sobre el loopback del host (§12.8); medir el alcance entre señuelos (§13.5); los dominios del
IoC de la Fase 5 (§10.5) y qué hacer con el SIEM en la misma máquina. **No arranco nada más sin que lo pidas.**
