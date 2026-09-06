# Arsenal · runbook de demo

Black Hat Arsenal Europe, Londres 2026. Esto es para leer **parado en la mesa**,
no para estudiar antes. Cada paso dice qué tipear, qué va a aparecer, y qué
decir mientras aparece.

Todo lo que está acá se midió en esta máquina, y donde hay un número hay una
corrida detrás.

---

## 0 · Antes de que abran las puertas

```bash
just build-lean          # NO build-full · ver "Por qué LEAN" abajo
just doctor              # toolchain · /dev/kvm · filesystem
bash tools/demo-ssh.sh   # ensayo completo, se autoverifica
```

El último tiene que terminar en **DECEPTION DEMO: PASS**. Comprueba ejecución
del cliente y una cadena de credencial/sesión/escritura contenida en el serial
crudo. Un `INCONCLUSIVE` requiere revisar evidencia antes de la demo.

**Por qué LEAN y no FULL.** Con un build FULL la batería de arcos corre *en
paralelo* a la sesión SSH y su ruido se cuenta contra el demo: medido, 64
VMFault ajenos en el loader dinámico de musl mientras la sesión SSH vivía sana
al lado. Es intermitente —1 de 6 corridas— pero no es un dado que quieras tirar
con alguien mirando. Con LEAN no puede pasar.

**Tené abiertas dos ventanas.** Es toda la puesta en escena que necesita:

| ventana | qué corre | qué es |
| --- | --- | --- |
| izquierda | `just run-demo` | **el operador** · la verdad |
| derecha | `bash tools/demo-ssh.sh attack` | **el atacante** · la mentira |

---

## 1 · La demo de 3 minutos

### Lo que decís mientras arranca

> "Esto es un host de decepción sobre seL4. La ventana de la izquierda es lo que
> ve el operador. La de la derecha es lo que ve el atacante. Van a ser dos
> historias distintas sobre la misma máquina, y la gracia es que el atacante no
> puede saber cuál está viviendo."

### Los pasos

1. **Izquierda:** `just run-demo` → esperá el prompt `sotos:/>`.
2. **Izquierda:** tipeá `watch`. Ahí queda el feed de verdad corriendo.
3. **Derecha:** `bash tools/demo-ssh.sh attack`.

El modo `attack` imprime la transcripción y **CLIENT CHECK: PASS** sólo si
observó escritura, lectura posterior y finalización. Ese veredicto por sí solo
no afirma contención ni captura: se verifican en la consola del operador.
Para ensayar ambos lados automáticamente, `python3 tools/demo-combo-gate.py`
corre los mismos comandos y guarda sus crudos y hashes.
El ensayo automático usa el [supervisor común](../tools/run/README.md): imprime
una carpeta nueva `evidence/gates/combo-*` y `LIVE_PATHS` con los logs para las
vistas en vivo. `--out` permite elegir otro destino nuevo; `--live-dir` debe ser
una carpeta nueva en Linux. Al cancelar conserva la evidencia y cierra sólo sus
procesos. La ejecución manual de los tres pasos anteriores sigue disponible.

**Por qué `run-demo` y no `run-interactive`.** `run-interactive` abre una
ventana GTK, y en WSL sin socket X **no abre**: QEMU arranca, el invitado
inicializa el virtio-gpu y se queda ahí. El serial llega hasta

```
[gpu] DISPLAY_INFO resp=0x1101 scanout0 640x480 enabled=1
```

y nunca alcanza el prompt. Lo traicionero es que el puerto **igual responde**,
porque SLIRP acepta la conexión aunque el invitado no escuche: parece arriba y
no lo está. Se confirma con `ssh-keyscan -p 18022 127.0.0.1` — si no devuelve
banner, no está.

`run-demo` usa consola interactiva en la terminal y los tres puertos
reenviados. Una UART auxiliar selecciona el arranque directo del operador;
`watch` serial dirige explícitamente su feed a COM1. **Para la demo la ventana gráfica no hace falta**:
el operador vive en el serial. El `F12` sólo alterna el plano *gráfico*, que es
otra demostración.

El script maneja un `ssh -tt` real con auth por password. **No es un shell
scripteado**: es OpenSSH del lado del cliente contra el transporte SSH propio
del host.

**Ejercitado el 2026-08-28** contra un host vivo, que es el unico camino que
antes no tenia evidencia: veredicto `PASS`, y del lado del operador aparecen las
cinco senales que sostienen el relato.

```
SSH cred conn=      1      la password del atacante, capturada
auth ACCEPT         1      la credencial debil entro
canary] pid=        8      leyo la carnada
session upper       2      el backdoor fue al overlay
session overlay     6      y la historia de shell con el
```

### Lo que va a aparecer, y qué señalar

| a la derecha (la mentira) | a la izquierda (la verdad) |
| --- | --- |
| `SSH-2.0-OpenSSH_9.7` | el banner es fabricado |
| `db-prod-07:/# whoami → root` | `[synth-srv] SSH cred conn=N user=root pass=hunter2` |
| `uid=0(root) gid=0(root)` | la credencial quedó capturada, no adivinada |
| `cat /etc/passwd` → 20 cuentas | `[canary] pid=N read /etc/passwd` ← **la carnada** |
| `echo BACKDOOR > /etc/cron.d/persist` | `[isolated] … → session upper` |
| (sin error, "funcionó") | la escritura fue a un overlay por sesión |

**El momento que hay que subrayar es el último.** Decilo así:

> "Fijate que del lado del atacante no pasó nada raro: el backdoor se escribió,
> sin error. Del lado del operador, esa escritura fue a un overlay de la sesión.
> El sistema base no se tocó. Y no le devolvimos un error —devolverle un
> `EBADF` sería *decirle* que está en un honeypot—; le devolvimos éxito."

### Si te preguntan "¿la password la adivinó?"

No. `root/hunter2` está en la lista de credenciales débiles y entra al **primer**
intento. El código lo explica donde decide:

> *The CREDENTIAL decides, not the attempt count. Accepting the third password
> whatever it was answered "is this a honeypot?" for the attacker — three wrong
> guesses then welcome, always on the third.*

O sea: aceptar siempre al tercero **era** un tell, y se sacó a propósito. Es una
buena anécdota, no una excusa.

---

### Para salir

`Ctrl+A` y después `X` en la ventana del operador (es `-serial mon:stdio`, así
que el monitor de QEMU está ahí mismo).

---

## 2 · La versión de 60 segundos

Para el que pasa caminando. Una sola ventana:

```bash
bash tools/demo-ssh.sh        # standalone: bootea, ataca y narra las dos vistas
```

Termina solo, se autoverifica, e imprime las dos transcripciones una al lado de
la otra. Si el veredicto es verde, ya contaste la historia entera.

---

## 3 · Reset entre visitantes

**Medido: la imagen no se degrada.** Seis corridas seguidas de
`demo-ssh.sh` standalone sobre la **misma** `sotfs.img`, arrancando de imagen
fresca:

```
corr  rc   seg   canary  cred   veredicto
1     0    34s   24      1      PASS
2     0    32s   24      1      PASS
3     0    30s   24      1      PASS
4     1    40s    1      1      INCOMPLETE
5     0    30s   25      1      PASS
6     0    30s   24      1      PASS

sotfs.img final = 553648128 bytes (identico al inicial)
```

Las corridas 5 y 6 vuelven a pasar **despues** de la que fallo. O sea que no hay
dano acumulativo: **no hace falta resetear entre visitantes.** La imagen ni
siquiera cambia de tamaño.

**Lo que si hay es una falla intermitente, ~1 de 6, y no es la imagen.** En la
corrida 4 la seccion THE LIE salio vacia, pero la credencial se capturo y el
canario disparo: la auth entro, la sesion existio, y lo que fallo fue que los
comandos del atacante devolvieran salida. Es la misma flakiness del round-trip
del shell sobre SSH que ya estaba medida por otro camino
(`tools/ssh-shell-gate.sh`: 9 de 10).

**Que hacer en la mesa:** correrlo de nuevo. El demo ahora lo dice solo cuando
detecta esa forma exacta — credencial capturada, canario disparado, pero sin
transcripcion del atacante — en vez de un INCOMPLETE pelado que parece que el
producto no engaño.

**Un boot por demo, igual.** El responder del shell SSH es de un solo uso por
arranque: no corras dos sesiones contra el mismo boot. `demo-ssh.sh` standalone
ya bootea el suyo cada vez.

Si algo se ve raro y no sabes por que, siempre queda:

```bash
rm -f build/images/sotfs.img && just build-lean
```

Tarda, pero deja todo como recien salido. Por lo medido, no deberias necesitarlo.

---

## 4 · Cuando se rompe

### El demo no arranca

```
[demo] missing build/images/… · run 'just build'
```
→ `just build-lean`.

```
[demo] a QEMU is already running.
```
→ Hay una ventana de operador viva. O usás `just demo-ssh attack` (que es lo que
querés en la mesa), o cerrás la otra.

### `:22 never came up`

El arranque no llegó a `N2 inbound LISTEN` en 60 s. Casi siempre es memoria.
Medido (`docs/known-gaps.md` §4): con 2816 MB **no** levanta, con 3072 **sí**.
El demo pide 4096, así que en una máquina prestada verificá que QEMU los tenga
de verdad.

Se reconoce porque **falla en silencio**: el arranque queda vivo y la última
línea del serial es

```
[sotcron] polling loop entering
```

con orch reportado como *"shell-loop captive"*. No hay mensaje de error y no
hay prompt. Si ves eso, es RAM — no lo busques en otro lado.

### La ventana del operador se queda en el arranque

Si la última línea es `[gpu] DISPLAY_INFO ... scanout0 640x480` y no llega el
prompt, estás usando `run-interactive` sin display. Usá **`just run-demo`**.

Para distinguir "arriba" de "parece arriba":

```bash
ssh-keyscan -p 18022 127.0.0.1     # sin banner = no está
```

El puerto abierto no alcanza como prueba: SLIRP lo acepta igual.

### `demo-ssh.sh attack` dice que no hay nada en :18022

La ventana del operador no está viva, o todavía no llegó al SSH. Esperá el
`sotos:/>`. El aviso sale al instante, no después del timeout.

### Un gate da rojo y alguien lo ve

Dos casos que **no** son defectos del producto, y conviene saberlos de memoria:

- **`gate-fastpath`** sale 2 (SKIP) en cualquier laptop: su umbral de ciclos es
  de *bare metal* con protocolo de aislamiento, y toda máquina virtualizada
  —WSL2, cualquier VM— tiene otro piso. No es una regresión.
- **`gate-shell-trusted`** está en rojo por un fault conocido y documentado
  (`docs/known-gaps.md` §9n). Las siete patas funcionales pasan, incluido un
  `pip install` real por el cable.

Si te preguntan por deuda técnica, `docs/known-gaps.md` está escrito para que se
lea. Eso es una fortaleza de la charla, no algo que esconder.

---

## 5 · El respaldo, si la máquina del venue no coopera

Las dos figuras de `docs/assets/captures/` son **verbatim** de logs archivados, y sus
pies dicen de qué log, en qué rama y con qué acelerador salió cada una:

- `docs/assets/captures/scenario-A-inhost-REAL.png` — payload adentro del host
- `docs/assets/captures/scenario-B-recon-REAL.png` — recon externo

Y la corrida completa está grabada:

| archivo | qué es |
| --- | --- |
| `docs/assets/captures/demo-ssh.svg` | **abrilo en el navegador** · reproduce la demo entera |
| `docs/assets/captures/demo-ssh.cast` | la grabación canónica (`asciinema play`) |

**Por qué un SVG y no un `.mp4`.** El respaldo tiene que abrir en la máquina del
venue sin pedir nada: sin códec, sin reproductor, sin red, sin JS. El SVG abre
en cualquier navegador, pesa **10 KiB**, y el texto queda **seleccionable** —
alguien puede copiar una línea del serial y buscarla en el repo ahí mismo. Un
GIF de una terminal de 120 columnas pesa decenas de MB y sale pixelado.

**Si el visor no anima**, no ves una imagen negra: el último frame es el estado
base, así que un visor sin SMIL muestra el **veredicto final** — que es lo único
que de verdad hay que mostrar si todo lo demás falla. Está probado con
`rsvg-convert`.

Regenerarlo después de cambiar la demo:

```bash
asciinema rec -q --overwrite /tmp/demo.cast -c 'bash tools/demo-ssh.sh'
python3 tools/captures/cast2svg.py /tmp/demo.cast -o docs/assets/captures/demo-ssh.svg --rows 28
```

---

## Ensayo verificado en la máquina del viaje

El 2026-09-05, `tools/demo-combo-gate.py` terminó **DEMO COMBO: PASS** en la
Samsung 960QGK que el usuario confirmó que viajará: KVM anidado en WSL2,
4096 MiB, arranque operador, `watch` y ataque SSH real. Cliente, credencial,
sesión, creación aislada y evento LIVE quedaron correlacionados. El usuario
también confirmó que ambas vistas de Windows Terminal son visibles y legibles.

El reporte, hashes, límites y los intentos inconclusos previos están en la
[nota de mantenimiento](evidence/maintenance-closure-2026-09-05.md#combo-en-la-máquina-del-viaje).
El resultado verifica este combo en este equipo; el intercalado del serial
sigue pudiendo dejar una captura futura inconclusa. Si el gate lo indica,
conservá esa captura y repetí en un directorio nuevo, sin convertirla en PASS.
