# Ejecución de gates

Los ocho gates siguientes comparten supervisión y retención de evidencia.
Sus comandos publicados siguen funcionando:

```sh
bash tools/bbsh-gate.sh
bash tools/ls-churn-oom-gate.sh
bash tools/mmap-leak-gate.sh
bash tools/orch-vspace-leak-gate.sh
bash scripts/v1.5-endurance-run.sh
bash tools/fidelity/fidelity-diff.sh all
bash tools/eval/baremetal-rerun.sh
python3 tools/demo-combo-gate.py
```

Cada ejecución imprime una carpeta nueva bajo `evidence/gates/`. Endurance
conserva el patrón `evidence/v1.5-*/` que consumen sus watchers; `EVID_ROOT`
cambia ese directorio padre. Para elegir una carpeta exacta, indicar una que
todavía no exista:

```sh
SOTOS_GATE_OUT=evidence/mi-ensayo bash tools/bbsh-gate.sh
```

## Responsabilidades

| Archivo | Responsabilidad |
| --- | --- |
| `gate.py` | Carpeta exclusiva, lock cooperativo del build, captura de salida y código de salida del gate |
| `gate-runtime.sh` | Puente Bash: archivar disco previo, arrancar/esperar/detener QEMU y cerrar el FIFO propio |
| `qemu.py` | Deadline opcional, hashes de entrada, registro de argumentos y terminación de QEMU o del cliente de carga |
| `process.py` | Grupo de procesos creado por el supervisor, señales y espera del hijo |
| Scripts publicados | Escenario de build, argumentos de QEMU, carga guest y evaluación de resultados |

Se usa Linux/WSL y Python estándar; no se necesita un paquete nuevo. El grupo
de procesos pertenece al supervisor que lo creó. Al detenerlo se envía SIGTERM,
se espera un plazo acotado y, si hace falta, SIGKILL. El supervisor de QEMU da
cinco segundos; el de gate da diez para permitir ese cierre interior. Endurance
conserva 15 segundos de gracia para QEMU y el supervisor exterior concede 25;
bare metal concede 30 para la campaña anidada y la restauración de SMT. El cierre
no busca procesos ajenos por nombre. La comprobación previa de QEMU existente
en cada gate es sólo un bloqueo: nunca termina la consola del operador.

Combo usa el mismo supervisor exterior y `OwnedProcess` para `just run-demo`,
el ataque SSH y los dos verificadores. Conserva ocho segundos de gracia por
grupo y el exterior concede 30 para cerrar los hijos y copiar evidencia. Sus
esperas atienden SIGINT/SIGTERM también durante el arranque, ataque, verificación
y ventana de observación; una verificación cancelada conserva su salida parcial.

Bare metal comprueba WSL/aislamiento y autentica `sudo` antes de entrar al
supervisor. Su cuerpo usa otro grupo de procesos dentro de la misma sesión de
terminal, para conservar el alcance del timestamp de `sudo`. QEMU sigue creando
su propia sesión. El resto de gates crea también una sesión para su cuerpo.
Estos scripts siguen requiriendo el entorno declarado: el wrapper no habilita
bare metal sobre WSL ni convierte KVM anidado en una medición nativa.

SIGINT/SIGTERM dejan códigos 130/143. El timeout de QEMU queda registrado como
124. El gate conserva sus criterios anteriores y puede completar su evaluación
después del timeout, como ya hacía `bbsh`. Los archivos JSON describen ejecución
y terminación; no contienen un PASS inferido por el supervisor.

Endurance decide cuándo termina cada arranque según su marcador y presupuesto;
por eso omite `--timeout` en el supervisor interior. Registra por separado cada
QEMU y, si está habilitado, el churn SSH/TLS. Sus `timeout --foreground` conservan
los plazos de 8/30 segundos y dejan los clientes en el grupo que se cerrará.

## Evidencia y disco

La carpeta de cada ejecución puede contener:

- `run.log` y `run.json`: salida completa del gate, estado final, código y hashes.
- `build.log`: salida de la compilación, también cuando falla.
- `serial.log`: bytes originales del UART, sin normalización.
- `qemu.json`: argv exacto, hashes de las imágenes antes del arranque, plazo,
  PID propio, razón de terminación y retorno del hijo.
- `qemu-stderr.log`: salida de QEMU cuando el UART usa directamente un archivo.
- `image-demo-config.json`: copia de la configuración adjunta al disco, si existe
  y el gate llegó al supervisor de QEMU; no acredita por sí sola el contenido.
- `previous-sotfs.img`: disco anterior archivado antes de pedir un binstore nuevo.
- Endurance: `serial/boot-*.log.gz`, `qemu/boot-*.json`, `soak/boot-*.txt`,
  contadores, reinicios y los reportes de campaña. Los hashes recorren estos
  subdirectorios sin seguir symlinks. El reporte de drift de cada arranque ya
  no sobrescribe `scripts/soak-report.txt`; la invocación independiente de
  `scripts/soak.sh` conserva ese destino por defecto (`SOAK_REPORT` lo cambia).
- Fidelity: referencia nueva, referencia anterior si existía, salida guest cruda
  y normalizada. `build/fp-ref.txt` sigue siendo la cache compatible, conservada
  también dentro de cada bundle.
- Bare metal: plataforma, baseline nativo/guest y subdirectorio `soak/` cuando
  se solicita esa fase; la campaña hija tiene archivos propios bajo el lock
  del padre, sin intentar adquirirlo otra vez.
- Combo: `live-paths.json`, `operator.log`, `client.log`, `attacker-report.log`,
  los tres reportes de comprobación y el snapshot fijo `operator-at-check.log`.
  `inputs.json` identifica las tres imágenes antes del arranque y `report.json`
  conserva el veredicto del combo y los comandos/PID/retornos de sus procesos.

Los gates que ya pedían un disco nuevo para evitar entradas persistidas del
binstore ahora mueven el archivo anterior a su carpeta de evidencia en lugar de
borrarlo. Si el build falla, allí sigue disponible; no se restaura automáticamente
sobre un archivo nuevo. Un disco ocupa unos 528 MiB. Su retención es explícita:
ninguna siguiente ejecución borra ese archivo ni los logs anteriores.

Los FIFOs viven en un directorio exclusivo de `/tmp` de Linux y se retiran al
salir. La evidencia puede estar en el disco Windows de WSL, cuyo filesystem no
admite esos FIFOs. El disco recién construido
sigue en `build/images/`, como antes; no es un build aislado por gate. El lock
`tmp/integration-build.lock` serializa estos ocho consumidores durante build,
QEMU y captura final. El archivo de lock permanece, pero el kernel libera su
bloqueo al cerrar el proceso. No coordina compilaciones manuales ni runners que
todavía no lo usan. Se mantienen las precauciones del build compartido descritas
en [la configuración de escenarios](../build/README.md).

Combo no reconstruye imágenes. `--out` conserva la selección explícita del
destino y tiene prioridad sobre `SOTOS_GATE_OUT`. Sin ambos se crea una carpeta
`evidence/gates/combo-*`; ya no se reutiliza el destino fijo `evidence/demo-combo`.
Tanto el destino como `--live-dir` deben ser nuevos, incluso si una carpeta
existente está vacía. `LIVE_PATHS` sigue indicando los logs para las ventanas.
Los crudos en vivo se guardan en Linux, por defecto `/tmp/sotos-demo-combo-*`,
y se conservan al salir junto con su copia en el bundle; retirarlos es una
decisión de retención del operador. El runtime IPC del supervisor sí se elimina.

Las variables `SOTOS_GATE_ACTIVE`, `SOTOS_GATE_DIR` y `SOTOS_GATE_RUNTIME` son
internas al supervisor.
No deben fijarse para saltar la entrada pública ni ejecutar el cuerpo del gate
sin su lock y carpeta exclusiva.

## Validación y alcance de la migración

```sh
just test-gate-runtime
```

Las pruebas ejecutan supervisores y procesos reales: salida binaria, códigos,
SIGTERM ignorado, descendientes, deadlines, señal al supervisor exterior, FIFO,
lock simultáneo y recuperación, directorios existentes y fallos de build. Los
gates públicos se prueban en árboles temporales; los tests host no arrancan QEMU
ni modifican las imágenes del desarrollador.

Las campañas añaden pruebas de arranques múltiples, churn que ignora SIGTERM,
interrupción de la campaña anidada, restauración de SMT, afinidad real de CPU,
sesión para credenciales, cache de referencia y `EVID_ROOT`. Los comandos de
privilegios, QEMU y clientes de red son fixtures explícitos: no se toca sysfs
ni se ejecuta `sudo` real, contenedores o conexiones externas en esas pruebas.
Los chequeos de `/dev/kvm` de esas campañas también son fixtures explícitos;
los scripts productivos mantienen sus precondiciones. Así la batería host no
requiere KVM, como corresponde a la CI.
Los casos de varios arranques avanzan un reloj de fixture al lanzar cada VM;
los tests de deadlines e interrupción conservan el reloj real del host.

Combo ejecuta los verificadores productivos sobre peers host simulados. Sus
casos cubren PASS, FAIL e INCONCLUSIVE, correlación por sesión, salida binaria,
directorios previos, bloqueo con un gate Bash y cancelación durante cuatro fases.
El driver SSH sigue siendo el real; sólo se sustituyen VM, cliente, listener y
pausas del guion. Los deadlines del supervisor usan tiempo real.

`tests/host/gate_runtime/legacy-runtime.json`, `legacy-campaigns.json` y
`legacy-combo.json` conservan argumentos y hashes de las
evaluaciones anteriores a la migración. Es una referencia histórica, no una
salida a regenerar desde los gates nuevos. Los comandos enviados al guest y sus
esperas permanecen en los scripts, junto a sus reglas de resultado.

Esta migración conserva también límites de evaluación anteriores: endurance
reporta logs inconclusos sin incorporarlos a su veredicto agregado; bare metal
puede terminar 0 después de una fase guest/soak fallida, y fidelity puede
continuar tras un fallo de captura. Un retorno 0 del wrapper no amplía esas
garantías. Su corrección requiere un cambio funcional con evidencia propia.

Los otros gates conservan sus runners actuales. La adopción restante y el movimiento de implementaciones a
`tests/integration/` siguen pendientes en R4. Los resultados y el alcance de cada
ensayo real se registran en el [estado del plan](../../docs/status/repository-cleanup.md).
