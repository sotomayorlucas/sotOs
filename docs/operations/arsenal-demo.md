# Arsenal · las dos formas de dar la demo

Black Hat Europe. Hay dos maneras de contar la misma historia, y conviene tener
las dos a mano porque en una mesa de Arsenal pasan las dos situaciones: alguien
que pasa caminando y mira diez segundos, y alguien que se queda veinte minutos
y pregunta.

Las dos abren la **misma ventana** y siguen el **mismo guion**. Lo unico que
cambia es quien marca el ritmo.

| | quien maneja | para que |
| --- | --- | --- |
| `just demo-auto` | nadie | el que pasa caminando · bucle en la mesa · ensayo · respaldo |
| `just demo-live` | vos, con apuntador | el visitante enganchado · preguntas · salirse del guion |

El guion vive en un solo archivo, [`tools/demo/script.py`](../../tools/demo/script.py).
Los dos modos lo leen de ahi. Si alguna vez el automatico y el interactivo
cuentan cosas distintas, es un bug de codigo, no dos guiones que se
desincronizaron.

---

## 0 · Antes de que abran las puertas

```sh
just build-lean            # ver "LEAN o FULL" abajo
just doctor                # toolchain · /dev/kvm · filesystem
just test-demo-script      # contratos del guion · no arranca QEMU · ~2 s
just demo-auto short       # ensayo completo, se autoverifica · ~3 min
```

El ultimo tiene que terminar en **DEMO AUTOMATICA: PASS**. Si dice INCOMPLETE,
mira que beat quedo sin marcador antes de abrir la mesa.

### LEAN o FULL, y por que a estos dos modos no les cambia nada

`SOTOS_DEMO_FULL` es un define de compilacion sobre la consola y nada mas
(`src/sotshell/CMakeLists.txt:36`). Decide que entradas de `demo_commands[]`
quedan vivas, o sea **la bateria de arcos del arranque headless**. No cambia el
contenido de la imagen: los binarios de GTK, DOOM, Wine y Python estan igual en
las dos. **El acto 3 funciona con `build-lean`.**

La bateria corre solo en el arranque headless. El invitado lo decide en
`src/sotshell/main.c:161`:

| como arranca | que hace |
| --- | --- |
| con teclado virtio | shell canary · imprime `demo skipped` |
| con la UART auxiliar | consola del operador directa · tambien la saltea |
| sin ninguna de las dos | corre la bateria entera |

`demo-auto` y `demo-live` adjuntan siempre `virtio-keyboard-pci`, asi que caen
en la primera fila: **nunca ejecutan la bateria, con LEAN o con FULL.**

Entonces `build-lean` sigue siendo lo correcto, pero por dos razones que no son
"FULL rompe la demo":

1. Es el default rapido, y arranca antes.
2. El ensayo previo **si** queda expuesto. `tools/demo-ssh.sh` standalone
   arranca sin teclado y sin UART auxiliar, cae en la tercera fila y corre la
   bateria. El propio script te avisa si detecta `SOTOS_DEMO_FULL:BOOL=ON` en
   `build/CMakeCache.txt`.

Y lo que esta medido de FULL no es que falle, es un dado
([`known-gaps.md` §9j](../known-gaps.md)): una de seis corridas dio INCOMPLETE
con 64 VMFault del cargador dinamico de musl en `slot=0`, con la sesion SSH sana
al lado en `slot=1`; las otras cinco pasaron. La propia nota se corrige a si
misma sobre eso, porque la primera version concluia "FULL falla, LEAN pasa" con
una corrida de cada una. No es un dado que convenga tirar con gente mirando,
pero no es un defecto de la demo.

---

## 1 · La forma automatica

```sh
just demo-auto             # `safe` por defecto · ~5 min · VERIFICADO
just demo-auto short       # solo el acto 1 · ~3 min · VERIFICADO
just demo-auto full        # los 3 actos · hoy termina en FAIL · ver §4
```

El defecto es `safe` y no `full` a proposito. `full` no depende del guion sino
de dos fallos del arbol, y que el comando obvio corra media hora para fallar es
justo lo que no puede pasar con alguien mirando. El defecto vive en
`tools/demo/script.py` (`DEFAULT_PROFILE`), junto a la lista de perfiles que
tienen una corrida propia detras; una prueba de host impide que el defecto
apunte a un perfil sin evidencia.

Arranca el invitado, teclea los tres actos por el teclado virtual, espera el
marcador de cada paso en el serial crudo y cierra con un veredicto. Va narrando
en la terminal mientras la ventana muestra lo que ve el publico.

**Para dejarla en bucle** mientras hablas con otra persona:

```sh
just demo-auto short --loop 0      # hasta Ctrl-C · un arranque limpio por vuelta
```

### El veredicto significa algo

```
PASS        todos los beats obligatorios mostraron su marcador · cero faults
INCOMPLETE  algun beat obligatorio no llego a tiempo
FAIL        aparecio un fault del host
```

No se infiere de que el guion haya terminado. Cada beat obligatorio tiene que
haber mostrado **su propio** marcador, y el reporte guarda el offset de byte
exacto donde aparecio, para que se pueda abrir el serial y comprobarlo:

```sh
python3 -c "import json;r=json.load(open('evidence/demo/auto-XXXX/report.json'));print(*[(b['key'],b['result'],b['serial_start'],b.get('serial_match')) for b in r['beats']],sep='\n')"
```

Un `serial_match` menor que su `serial_start` seria un falso positivo. Por eso
se guarda: para que no haya que creerle al reporte.

Cada corrida deja `evidence/demo/auto-*/` con el serial crudo, `report.json` y,
con `--shots`, un screendump del framebuffer por beat.

---

## 2 · La forma interactiva

```sh
just demo-live             # la herramienta teclea; vos marcas el ritmo
just demo-live-cue         # solo apunta; tecleas vos en la ventana
```

Pone un apuntador en la terminal. Para cada paso dice **que se tipea**, **que va
a aparecer** y **que se dice mientras aparece**. Se avanza con ENTER.

```
ENTER  siguiente       r  repetir       s  saltear      b  volver uno
a      el acto entero  !  un comando suelto            q  terminar
```

Despues de cada paso dice si el marcador aparecio de verdad. **Si no aparecio,
no avanza solo**: te deja decidir si repetis o seguis. Esa es la unica razon
por la que el apuntador verifica: para que no afirmes algo que no paso mientras
lo estas diciendo.

`--cue` es para cuando alguien pregunta algo y te queres salir del guion:
tecleas vos en la ventana y el apuntador te espera donde estabas.

### El atacante real por SSH, desde otra terminal

La ventana reenvia `:18022`, asi que la variante del CFP (la ventana como
pantalla del operador, el atacante manejado desde otra terminal por SSH) sigue
siendo la de siempre:

```sh
bash tools/demo-ssh.sh attack
```

Ese camino usa un cliente OpenSSH real contra el transporte SSH propio del
host, y es el que agrega la captura de credencial al relato. El
[runbook](../arsenal-demo-runbook.md) lo cubre en detalle, incluida la
flakiness medida del round-trip del shell.

---

## 3 · Los tres perfiles, y cuando usar cada uno

| perfil | actos | dura | estado | cuando |
| --- | --- | --- | --- | --- |
| `safe` | 1 + `gnu` | ~5 min | **verificado** | el defecto · la demo de la mesa |
| `short` | 1 | ~3 min | **verificado** | el que pasa caminando · el bucle |
| `full` | 1, 2, 3 | ~26 min | **FAIL** | la demo del CFP, hoy bloqueada |

`safe` existe para un caso concreto: el wifi del venue no coopera o la ventana
no dibuja. Cuenta la asimetria completa y cierra con coreutils, grep y sed de
GNU reales, no los de busybox, ejecutando sobre el microkernel. Termina en
verde igual.

Cierra con `gnu` y **no** con `wine-crt`, que seria mas vistoso, por una razon
concreta: `wine-crt` necesita el sysroot que prepara `tools/wine-stage.sh`, y
ese script necesita podman y red para bajar `alpine:3.20`. Un perfil de
respaldo que exige una preparacion que puede faltar no es un respaldo.

### El acto 3 necesita Wine preparado

Un `just build-lean` limpio **no** deja Wine listo. Se reconoce en el log:

```
[wine] subset absent · run tools/wine-stage.sh
[binstore-pack] skip (absent): build/wine-sysroot/bin/wine
```

Con eso, `wine-crt` aborta con *"loader not found in binstore"* y el beat
`a3.wine` del perfil `full` queda sin marcador. Para habilitarlo:

```sh
bash tools/wine-stage.sh     # necesita podman + red
just build-lean              # repack de la imagen con el sysroot
```

`./demo.sh` hace las dos cosas solo. Si no hay podman en la distro, el acto 3
se corre sin Wine (`--acts 1,2`) o se acepta ese beat sin marcador; el resto
del acto, GTK y DOOM, no depende de esto.

El paso mas lento y mas riesgoso en vivo es `egress-pip`, porque es red de
verdad contra PyPI. Conviene precalentar el camino DNS/TLS con una corrida
antes de la sesion. Si se cuelga, `egress-python` por si solo ya prueba el
egreso TLS verificado.

---

## 4 · Que esta verificado y que no

Medido en esta maquina el **2026-09-14**, WSL2 con KVM anidado y WSLg.

**Sobre que arbol.** No sobre `main`: `main` en `5b96959` no arranca, el root
task aborta al lanzar el orquestador
([nota](../evidence/boot-regression-main-2026-09-14.md)). Todo lo de abajo se
midio sobre el tag `v1.5.0-24h-real-KVM` (`e7667b5`), que si arranca.

| | resultado |
| --- | --- |
| `just test-demo-script` | 24/24 |
| `demo-auto short --display none` | **PASS** · 12 beats, cero faults |
| `demo-auto short --display gtk` | **PASS** · la ventana abre bajo WSLg |
| `demo-auto safe --display none` | **PASS** · 13 beats, `gnu` en 13,8 s |
| `demo-auto full --display none` | **FAIL** · ver abajo |
| screendump del framebuffer | 640x480, 921600 bytes por captura |
| offsets del reporte | ningun marcador anterior a su beat |

**Para la mesa, `short` y `safe` estan verificados. `full` no.**

### Por que falla `full`, y son dos cosas distintas

**El acto 2 no completa su TLS.** El DNS del invitado si funciona
(`[dns-egress] example.com. -> forwarded (61 B real answer)`) y el host tiene
internet, pero `egress-python` termina con `lucas_sys_exit_group(1)` sin imprimir
`PYHTTPS_OK`. La red llega hasta DNS y no mas.

**El acto 3 nunca corre, y la causa es mas seria.** Durante `egress-pip` un
cliente agota el cap de faults, y la limpieza que sigue mata al sistema entero:

```
[lucas] non-syscall fault cap reached (slot=1) · suspending client
[orch] sotBox pid=2 (slot=1) exited code=139 · reaping
[p2a] destroy resources slot=1 pid=2 fds=9 ...
vka_cspace_free@vka.h:193 slot is not free: call vka_cnode_delete first
seL4 root server abort()ed
```

El orquestador aborta reclamando el sotBox suspendido, asi que a partir de ahi
no hay consola: los cuatro beats siguientes no fallan por si mismos, fallan
porque el invitado ya esta muerto. Es un bug del arbol, no del guion, y esta
sobre el tag de release. Acotado en
[su propia nota](../evidence/orch-teardown-abort-2026-09-14.md): ocurre dentro
de `sotbox_destroy`, entre el print de contadores y el revoke del arena, y solo
con recursos vivos (`fds=9 pipe=4`), nunca en el cierre limpio.

Los marcadores de los actos 2 y 3 siguen saliendo de los gates que ya los
validan (`tools/egress-python-gate.sh`, `tools/egress-pip-gate.sh`,
`tools/wine-crt-gate.sh`, `tools/doomwl-gate.sh`,
`tools/gtk3-demo-window-gate.sh`), no de una corrida propia.

### Dos cosas que se midieron y cambiaron el guion

**`busybox canary shell` no significa que se pueda teclear.** Ese mensaje sale
cuando el arranque *decide* abrir la shell, no cuando la shell lee el teclado.
Entre uno y otro se pierden teclas. El guion espera `canary content active`.

**El F12 no es instantaneo.** El invitado desarma el sotBox de la shell antes de
dibujar la consola del operador; medido, mas de ocho segundos. Con un
presupuesto corto el beat parece fallar cuando en realidad llego, asi que ese
paso tiene 90 s.

---

## 5 · Cuando se rompe

**`ya hay un QEMU vivo`** · Hay una ventana de operador abierta. Los dos modos
se niegan a competir por `sotfs.img` y **nunca** matan un QEMU ajeno. Cerra la
otra con `Ctrl-A X`.

**`faltan imagenes`** · `just build-lean`.

**Un beat obligatorio sin marcador, y es `a2.*`** · Casi siempre es la red del
venue. `just demo-auto safe`.

**La ventana no dibuja** · Comproba que haya display (`echo $DISPLAY`). Sin
display, `--display none` sigue dando el veredicto y el serial completo, pero no
hay nada que mirar: para la mesa, el respaldo es
`docs/assets/captures/demo-ssh.svg`, que abre en cualquier navegador sin pedir
nada.

**Se cancela a mitad** · Ctrl-C conserva la evidencia de lo que llego a correr y
cierra solo los procesos propios.

---

## 6 · Que NO poner en la demo publica

`wine-gui` (es un spike, el presupuesto de memoria multiproceso no esta
resuelto) · `pip` compilando desde sdist · volcar logs largos. El guion ya los
deja afuera; si los agregas, agregalos con su marcador.
