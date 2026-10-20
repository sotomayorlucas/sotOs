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
just demo-auto full        # los 3 actos · corre entero, 3/6 · ver §4
```

El defecto es `safe` y no `full` a proposito. Ya no porque `full` este roto —
los dos fallos del arbol que lo bloqueaban estan arreglados y corre los 3 actos
de punta a punta — sino porque dura media hora, depende de red real y es
sensible a la carga del host: medido, 3 de 6 corridas terminan INCOMPLETE por
`a3.wine`. Que el comando obvio quede a merced de la conexion y de la maquina es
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

## 3 · Los perfiles, y cuando usar cada uno

| perfil | actos | dura | estado | cuando |
| --- | --- | --- | --- | --- |
| `safe` | 1 + `gnu` | ~5 min | **verificado** | el defecto · la demo de la mesa |
| `short` | 1 | ~3 min | **verificado** | el que pasa caminando · el bucle |
| `fidelity` | 1 + 4 | ~6 min | **no verificado** (el acto 4 va 3/3) | la historia completa mas corta |
| `tells` | 4 | ~4 min | **no verificado** (3/3) | solo la medicion · para grabar |
| `full` | 1, 2, 3 | ~26 min | corre entero · **no verificado** (3/6) | la demo del CFP · red real + host sin carga |

### El acto 4 y por que existe

El acto 1 muestra que el atacante esta contenido sin notarlo. La pregunta que
hace el publico a continuacion es siempre la misma: *«¿y como saben que no lo
nota?»*. El acto 4 es la respuesta, con numeros en pantalla en vez de una
afirmacion:

- **`sandbox-tells`** · dieciseis comprobaciones que hace un binario evasivo antes
  de decidir si se ejecuta. Un Linux real da **cero**; sotOs da cero. El
  detector esta calibrado contra el host: *si acusa al host, el que esta mal es
  el detector* — su primera version le encontro tres tells a Linux y los tres
  eran bugs del detector.
- **`antidbg`** · el proceso pregunta si lo observan y `ptrace` le dice que no.
  Al morir su caja, los invariantes de capacidades se imprimen sobre un ciclo
  de vida real: `invoke-dead=0 double-free=0 orphan=0`.
- **`syscalltest GetdentsTest*`** · el oraculo de verdad, en vivo. 28 casos de
  gVisor en ~16 s. La corrida completa son 624 y ~50 min: **esa va grabada**,
  no en la mesa.

Es el acto mas barato de sostener: **no pide red, no pide graficos y no depende
de la calibracion del TSC** — los tres motivos por los que `full` es bimodal.

### La pantalla no es el serial

El detector se dibuja en **ASCII puro** y usa el color como unico adorno. La
primera version usaba box-drawing (`╔═╗`) y `✓`/`✗`, que en el **serial** se ven
perfectos — y en el **framebuffer** no aparecen: la fuente de la consola
grafica no tiene esos glifos y los come. El video inverso tampoco se renderiza;
el color si.

Se encontro mirando una captura, no el log. Si vas a tocar la presentacion,
**verificala con `--shots` y abri el PPM**, porque es lo unico que muestra lo
que ve el publico.

La consola grafica ademas antepone `guest:N ` a cada linea del invitado: ~9
columnas que en el serial no estan y que hay que descontar al elegir sangrias.

Nota de lo que se ve en pantalla y no es un fallo: la comprobacion `w-xor-x`
forka un hijo que salta a una pagina de datos y muere de SIGSEGV. El ejecutor
lo reporta como *«un cliente agoto su cap de faults y fue contenido»*. Es el
check funcionando.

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
| `just test-demo-script` | 34/34 |
| `demo-auto short` | **PASS** · headless y con ventana bajo WSLg |
| `demo-auto safe` | **PASS** · 13 beats, `gnu` en 13,8 s |
| acto 1, dentro de `full` | **PASS** · reproducible |
| acto 2, dentro de `full` | **PASS** · cuatro corridas seguidas |
| acto 3 | parcial · ver abajo |
| screendump del framebuffer | 640x480, 921600 bytes por captura |
| offsets del reporte | ningun marcador anterior a su beat |

### Lo que se arreglo el 2026-09-15

`full` estaba clavado por **dos fallos del arbol**, no del guion, y los dos
estan corregidos con antes y despues medido:

- **El reclamo de un sotBox contenido abortaba el root server**
  ([nota](../evidence/orch-teardown-abort-2026-09-14.md)). Un fault contenido se
  llevaba el sistema entero, que es lo contrario de lo que sostiene la charla.
- **El epoch del reloj habia caducado**
  ([nota](../evidence/clock-epoch-tls-2026-09-15.md)). Con 92 dias de atraso, el
  egreso TLS verificado rechazaba todo certificado rotado en el medio por "not
  yet valid". Se leia como "no hay red" y no lo era.

Con eso, el acto 2 pasa entero:

| beat | antes | despues |
| --- | --- | --- |
| `egress-python` | sin marcador en 300 s | **21-38 s**, cuatro corridas |
| `egress-pip` | sin marcador en 260 s | **115-200 s**, PyPI real |

### Lo que falta del acto 3

**`wine-crt` ya no aborta, pero se queda en el wineserver.** Antes moria al
instante (`loader not found in binstore`) porque `tools/wine-stage.sh` exigia
podman y esta maquina tiene docker; el script ahora acepta los dos y el subset
queda empaquetado. Con eso Wine ejecuta de verdad. En una corrida llego a abrir
`msvcrt.dll` tras 16.526 lineas `[wine-sys]`; en otra se detuvo antes, con su
propio mensaje:

```
wine: for some mysterious reason, the wine server never started.
```

Eso coincide con lo que el propio CFP declara pendiente: *"Full
Win32/wineserver/TEB-PEB explicitly not yet done"*. O sea que `wine-crt` puede
no ser alcanzable en este arbol, y la afirmacion de la demo guiada sobre su
salida viene de otro estado. No tratarlo como regresion sin medir antes.

**`gtk3-demo` paso** su marcador (`spawned gtk3-demo`, 1,8 s). Pero ese marcador
prueba el **spawn, no el render**, y la captura lo confirma: headless el cuadro
muestra solo la linea de lanzamiento, sin ventana. El camino Wayland no hace
`gpu_flush` sin display, como ya dice el
[storyboard](cinematic-storyboard.md). Para ver la ventana hace falta
`--display gtk`.

**`doomwl` spawnea y se cuelga.** Llega a `[doom-wl] spawned doomwl.bin` y nunca
a `SDL_Init OK`, con la consola tomada. Se midio en las dos direcciones: con
`gtk → doom` pasa gtk y no doom; con `doom → gtk` no pasa ninguno. Por eso va
ultimo, para que su cuelgue no arrastre al beat anterior. Sin diagnosticar.

### La memoria es el requisito que falta, y es de la maquina entera

Tres corridas seguidas murieron por OOM durante Wine: una con ventana, una
headless con 4096 MiB y una del acto 3 solo con 3072 MiB.

**No es WSL quien se queda corto.** Medido en el momento del corte, dentro de
WSL sobraban 5 GiB. La presion es del **host**: Windows tenia 1,6 GiB libres de
14,8, repartidos entre `svchost` (1,1 GiB), la VM de WSL (950 MiB), el agente de
endpoint (760 MiB), una segunda VM de contenedores (700 MiB) y los navegadores.
Cuando QEMU crece durante Wine, el que choca es el sistema completo.

> Subir `memory=` en `.wslconfig` **empeora** esto, no lo arregla: le da mas
> techo a la VM de WSL para crecer contra el mismo host ya ajustado. Lo apunto
> porque es la reaccion natural y es la equivocada.

Lo que corresponde antes de correr el acto 3 es **liberar memoria del host**:
cerrar navegadores, y apagar la VM de contenedores si no se esta usando
(`wsl --shutdown` de esa distro; docker solo hace falta para
`tools/wine-stage.sh`, que ya se corrio). Con menos de ~4 GiB libres en Windows,
Wine bajo QEMU no entra.

Hasta que haya una corrida limpia, el acto 3 no tiene evidencia propia completa
y los perfiles de la mesa son `short` o `safe`.

Los marcadores del acto 3 siguen saliendo de los gates que ya los validan
(`tools/wine-crt-gate.sh`, `tools/doomwl-gate.sh`,
`tools/gtk3-demo-window-gate.sh`), no de una corrida propia completa.

### Dos cosas que se midieron y cambiaron el guion

**`busybox canary shell` no significa que se pueda teclear.** Ese mensaje sale
cuando el arranque *decide* abrir la shell, no cuando la shell lee el teclado.
Entre uno y otro se pierden teclas. El guion espera `canary content active`.

**El F12 no es instantaneo.** El invitado desarma el sotBox de la shell antes de
dibujar la consola del operador; medido, mas de ocho segundos. Con un
presupuesto corto el beat parece fallar cuando en realidad llego, asi que ese
paso tiene 90 s.

---

## 4b · Grabar en video

Si la demo va filmada, hay **dos** perillas y sólo sirven juntas.

**La resolución** la fija el invitado con lo que QEMU le reporta. Sin pedir nada
usa 1280x800; con `--res` sigue lo que se le pida:

```sh
just demo-auto short --res 1920x1080 --shots
```

El tope es 1920x1080 y no es capricho: `GPU_MAX_FB_PAGES` son 2048 páginas, o
sea 8 MiB de framebuffer, y a 4 B/pixel 1080p entra con 2025 páginas. `--res`
rechaza lo que no entra, porque del lado del invitado el síntoma sería un
arranque a medias que nunca menciona la resolución.

**La escala de fuente** es la que casi nadie toca, y es la que decide si el
video se lee. Subir la resolución **no** agranda el texto: la celda sigue
midiendo lo mismo y lo único que cambia es cuántas columnas entran.

| scanout | escala | grilla | relleno vertical del cuadro |
| --- | --- | --- | --- |
| 1920x1080 | 2 (defecto) | 120x67 | hasta la fila 607 de 1080 |
| 1920x1080 | 3 | 80x45 | hasta la fila 1004 de 1080 |

O sea que a 1080p con la escala por defecto el texto queda chico y sobra medio
cuadro de negro. Con escala 3 se recupera la misma grilla de ~80 columnas que
`console_fb.c` ya documenta como buena, con glifos 50% más grandes.

Para filmar:

```sh
cd build && cmake -DSOTOS_CONSOLE_SCALE=3 .. && cd ..
just build-lean
just demo-auto short --res 1920x1080 --display gtk
```

Y para volver al default, lo mismo con `-DSOTOS_CONSOLE_SCALE=2`.

**Filmá acto por acto** con `--acts`, que corre aislado: si el último paso
falla no perdés veinte minutos de toma. Y `--shots` deja un PNG del framebuffer
por beat, que sirve para stills de slides sin volver a grabar.

Además hay una razón de memoria: las tres corridas de `full` que murieron por
OOM lo hicieron encadenando los tres actos. Grabando acto por acto el pico baja
y el acto 3 completó sin morir, que fue la primera vez.

**Los actos 1 y 2 se pueden grabar headless; el 3 no.** Son texto de consola y
salen idénticos con `--display none`. El acto 3 depende del compositor: `--shots`
headless captura sólo la línea de lanzamiento, sin la ventana, porque el camino
Wayland no vuelca al scanout sin display. Para los beats gráficos hay que filmar
la ventana real con `--display gtk`.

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
