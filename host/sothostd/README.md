# sothostd

Daemon del host del plano de gestión de sotOs (Fase 1 del roadmap). Envuelve la VM —QEMU por QMP—, sirve una consola web
y deja un log de auditoría con hash encadenado. **Nada de esto es visible desde lucAs ni daVE**: vive en el host.

Los contratos y el modelo de amenaza están en [`docs/management-plane.md`](../../docs/management-plane.md); este README
dice cómo se usa.

## Uso

```bash
cd host/sothostd && cargo build --release          # la primera vez en un clon nuevo: `cargo fetch`
./target/release/sothostd serve --profile ../profiles/lab.toml
# → http://127.0.0.1:8480/
```

Escucha **solo en loopback** y no hay un flag para cambiarlo. Para acceso remoto: `ssh -L 8480:127.0.0.1:8480 host`.

| Subcomando | Qué hace |
|---|---|
| `serve --profile P [--listen A] [--state-dir D]` | levanta el daemon (por defecto `127.0.0.1:8480`, estado en `~/.local/state/sothostd`) |
| `qemu-args --profile P` | imprime la línea de QEMU que se usaría, y sale |
| `audit-verify FILE` | verifica la cadena de hashes del log de auditoría |

## Lo que hay que saber

- **La VM sobrevive al daemon.** QEMU corre en su propio grupo de procesos; si el daemon muere, el honeypot sigue sirviendo.
  Al volver, el daemon **readopta** la VM (pidfile + QMP). Un honeypot que se apaga porque se reinició el panel es un tell.
- **El disco es un overlay qcow2 por instancia** sobre la imagen dorada. Habilita los snapshots (QEMU solo los hace sobre
  qcow2) y evita escribir en `build/images/sotfs.img`. Si la imagen dorada cambió desde que se creó el overlay (un build, un
  gate), **se niega a arrancar** —un overlay sobre otra base es un disco inconsistente que no avisa—; arrancá con
  `fresh = true` (botón «Iniciar desde cero») para recrearlo.
- **La consola nace de solo lectura.** `console.input` es `admin` en el contrato porque la consola de operador no tiene roles
  internos: quien teclea ahí puede todo. Se habilita en el perfil (`[console] input = true`) y, apagada, el daemon **descarta**
  lo que manda el navegador; no depende de que la UI lo oculte.
- **Todo lo que viene del invitado es hostil.** La salida de la consola pasa por una **lista blanca** de secuencias de escape
  (`src/sanitize.rs`) antes de llegar al navegador; en la UI todo texto entra con `textContent`.
- **El canal de control es de solo lectura por defecto (Fase 2) y la escritura es una decisión de despliegue (Fase 6).** Con `[control] enabled = true` el perfil agrega una UART nueva en COM4
  (`0x2E8`) conectada a `control.sock`; dentro del guest la atiende `mgmtd`. Las rutas `/api/v1/guest/*` son solo `GET`. La ESCRITURA transaccional (personalidad, nivel de contención,
  escenarios) existe solo con `[control] write = true`: el perfil pasa `opt/sotos/mgmt_write` por fw_cfg y `orch` le da a `mgmtd` una segunda capacidad (badge 0xA012) que el kernel
  estampa; sin ella las operaciones 48..63 vuelven `DENIED` y el cliente se niega a usar un guest que no anuncie `rw`. `src/ctl.rs` tiene UNA puerta de escritura (`call_cfg`: exige `rw`,
  no reintenta) y `src/cfgtx.rs` es el único que la usa: validar → aplicar → verificar por otra vía → asentar en la auditoría → confirmar (si no se puede asentar, se deshace). Las operaciones
  que piden confirmación (cambiar la personalidad con sesiones vivas, egreso `guarded`, bajar de nivel) devuelven 428 con las razones. Habilitarlo no cambia ningún otro argumento de la
  línea de QEMU (hay una prueba). Detalle y límites: `docs/management-plane.md` §7 y §11.
- **Telemetría en vivo (Fase 3).** Con `[telemetry] enabled = true` (exige `serial.audit = "file"`) el daemon sigue el NDJSON que sottrace escribe por COM2 (`audit-NNNN.ndjson`, uno por arranque), lo
  **sella con su propio reloj** (el `tsc` del invitado queda aparte, como dato), lo guarda en SQLite (modo WAL) y lo exporta a `export/events-<instancia>-<fecha>-NNNN.ndjson` rotado (y, si se pide,
  a syslog). La UI, el archivo y la base ven **el mismo evento con el mismo `seq` y `metadata.uid`**. Una línea que no cumple el contrato se descarta **con su razón** y se cuenta; nada se arregla en silencio.
  `GET /api/v1/telemetry/{stats,metrics,events,ws}`. La exportación es **al menos una vez**: deduplicá por `(instance, seq)`. Detalle, medidas y límites: `docs/management-plane.md` §8.
- **Sin autenticación hasta la Fase 7.** El control de acceso es el loopback más `Host`/`Origin`/token anti-CSRF (que frenan a una
  página web ajena, no a otro usuario del mismo host). La autenticación y los roles son la Fase 7.

## Pruebas

```bash
just test-sothostd                  # 169 + 13 pruebas: unitarias + ciclo de vida contra un QEMU de mentira (tests/fake_qemu.py) y un guest de mentira (src/ctl.rs)
tools/sothostd-gate.sh              # el daemon contra la VM REAL (KVM): snapshot que restaura de verdad, readopción, auditoría, canal de control
tools/sothostd-ui-gate.sh           # la UI en Chrome headless: clic en Iniciar, teclear, restaurar un snapshot, el panel del guest, sin terminal
tools/mgmt-gate.sh                  # Fase 2 · mgmtd contra la VM real: solo lectura, robustez del canal, sesión de atacante viva
tools/mgmt-invisibility-gate.sh     # Fase 2 · R1 · COM4 y mgmtd son invisibles para lucAs y daVE (la VM arranca con y sin la UART)
tools/mgmt-fuzz-gate.sh             # Fase 2 · el parser del canal bajo libFuzzer (solo host); Fase 6: también el parser de las operaciones de escritura, con mutantes
tools/sto-data-gate.sh              # Fase 6 · el plano de datos del STO (en etapa, todo-o-nada, UNDO): prueba + mutantes + modelo TLA+ (solo host)
tools/mgmt-cfg-gate.sh              # Fase 6 · el motor de transacciones de configuración contra el STO real (solo host)
tools/mgmt-write-gate.sh            # Fase 6 · el criterio de salida en vivo: cambiar un parámetro del engaño, revertirlo y verlo en la auditoría (VM real)
tools/sothostd-ui-gate.sh --write   # Fase 6 · lo mismo desde el navegador
tools/telemetry-gate.sh             # Fase 3 · base, archivos NDJSON, syslog y WebSocket son el MISMO flujo, aun matando al daemon (VM real)
tools/telemetry-flood.sh            # Fase 3 · EXPERIMENTO (~6 min): ritmo sostenido, costo para el atacante, cierre de la cuenta
```

`SOTHOSTD_FUZZ_ITERS=500000 SOTHOSTD_FUZZ_SEED=7 cargo test --release --lib propiedad` exprime el test de propiedad del filtro.

## Estructura

| Archivo | Qué es |
|---|---|
| `src/config.rs` | perfil TOML, validación y armado de la línea de QEMU (`hostfwd` siempre en loopback; sin stdio ni QMP por TCP) |
| `src/qmp.rs` | cliente QMP: varias operaciones en vuelo, respuestas en cualquier orden, plazos |
| `src/vm.rs` | supervisor: ciclo de vida, snapshots (trabajos de QMP), readopción, overlay |
| `src/console.rs` | puente de COM1: scrollback acotado, difusión, entrada opcional |
| `src/sanitize.rs` | el filtro de la consola (lista blanca; decodifica UTF-8 de verdad) |
| `src/ctl_proto.rs` | el protocolo del canal de control (Rust): trama, CBOR canónico estricto, mensajes. Consume los mismos vectores que el lado C |
| `src/ctl.rs` | el cliente de `mgmtd`: lockstep, plazos, «no responde», reconexión, de CBOR a JSON con nombres. Lecturas con `call_read`; la única escritura es `call_cfg` (exige `rw`) |
| `src/cfgtx.rs` | Fase 6: transacciones de configuración del lado del host (validar → aplicar → verificar → auditar → confirmar o deshacer), historial, revertir y escenarios |
| `src/telemetry/` | Fase 3: `tail` (sigue el archivo de COM2), `ingest` (valida, sella, ajusta el reloj), `store` (SQLite WAL), `export` (NDJSON rotado + syslog) y `mod` (une todo, publica en vivo, métricas) |
| `src/audit.rs` | log de auditoría append-only con hash encadenado |
| `src/api.rs` | HTTP + WebSocket y el middleware de seguridad (Host, Origin, CSRF, CSP) |
| `web/deception.js` | el panel «Engaño» (Fase 6): personalidad, egreso, niveles, escenarios y la auditoría; todo texto entra con `textContent` |
| `web/telemetry.js` | el panel de telemetría: eventos en vivo con filtros, árbol de procesos y cadena causal (SVG propio) |
| `web/` | la UI (HTML, JS, CSS) y xterm.js vendorizado (MIT, sin CDN: la CSP no deja cargar nada de afuera) |
