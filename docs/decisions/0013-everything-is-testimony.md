# 0013 · Todo es testimonio: qué puede responder sotOs después de haber mentido

**Status:** aceptado (2026-12-29), salvo la decisión 3, que espera al experimento 1. Lo que hay en el árbol está
en «Qué queda hecho».
**Date:** 2026-12-28
**Deciders:** propietario de sotOs.
**Redacta:** Claude, a partir de dos notas que Lucas pegó en la conversación: «Todo es testimonio» y su
revisión. Donde el código dice otra cosa que las notas, este documento sigue al código y lo dice.

## Contexto

La verdad es coherente sola. Un núcleo que miente pierde esa coherencia y la tiene que administrar.
Cada respuesta es un testimonio: compromete a las siguientes.

## Las cuatro leyes

Desde el 2026-12-29 son invariantes de sotOs (decisión 1): un cambio que rompe una es un defecto, aunque ninguna
prueba lo note. Dónde todavía no se cumplen está en «Límites».

1. **Coherencia.** Todo lo que se le respondió a un proceso, junto, lo puede explicar una sola máquina
   honesta.
2. **Contención.** Nada nacido en una mentira modifica el Estado de Verdad.
3. **Cierre.** Se bifurca a la vez a todos los que pueden comparar notas. Si alguno queda afuera, no se
   miente.
4. **Rendición de cuentas.** Toda mentira queda registrada antes de decirla, donde quien miente no la
   pueda reescribir.

`Deny` no desaparece: es la salida obligada cuando no queda una mentira coherente. En este documento
«denegar» incluye `ENOSPC`, `EPERM` y `EXDEV`, no solo `EACCES`.

**Una precisión sobre la ley 1.** Sin ella la ley no prohíbe nada: leer A y después B siempre lo explica
«otro proceso que escribió B». La máquina honesta de la ley es una **sin más actores que los que el
proceso puede ver**. Por eso `/proc`, `/sys`, `/dev` y `/run` quedan fuera: ahí cambiar es lo honesto.

## La ley 1 no necesita buscar un mundo falso

El estado real al bifurcar ya explica todo el pasado. La contradicción entra al sustituir un objeto cuyas
proyecciones ya se mostraron. Entonces alcanza con guardar, por (grupo, objeto), qué quedó fijo, y
comprobar un señuelo concreto contra eso:

| Proyección | Qué la fija | Qué exige del señuelo |
| --- | --- | --- |
| tamaño, como intervalo | `stat` lo cierra; leer sube el mínimo; un fin de archivo baja el máximo | largo dentro del intervalo |
| contenido, por tramos con resumen | lo que leyó y lo que se le aceptó escribir | los mismos bytes en esos tramos |
| opaco | un mapeo; más tramos de los que entran; un tramo partido por una escritura propia | nada lo cumple: congelado |

La regla que lo hace seguro: **lo que no se puede comprobar cuenta como sabido**. Un índice lleno marca al
grupo como perdido y desde ahí todo le queda congelado. El anillo del Sentinel hace lo contrario (pierde lo
viejo y sigue), y por eso no sirve para decidir.

## Qué se midió

Todo en una máquina (Core Ultra 7 155H, KVM), sobre `f26e61e9` y sobre el árbol con este cambio.

**El índice contra un oráculo de fuerza bruta** (`just test-testimony-unit`): archivos de hasta 4 bytes
sobre dos símbolos, todas las historias de 4 operaciones.

| | Resultado |
| --- | --- |
| señuelos que el índice deja pasar y ninguna máquina honesta explica | **0**, en 2 750 971 estados |
| señuelos explicables que congela de más | 1 606 832 de 3 725 108 (43 %): lo que cuesta no buscar un mundo |
| contradicciones de una máquina honesta | 0 |
| régimen de Tier 1: contradicciones que ve | 334 161 de 431 096 (78 %), sin ninguna acusación falsa |

Son cuentas de un universo de juguete, no probabilidades. Lo que vale es dónde aparece el cero.

**La sesión SSH, que las notas daban por casi resuelta, no lo estaba.** `just gate-coherence` corre doce
comprobaciones de la sesión. La imagen de `f26e61e9` falla diez:

| La sesión hace | Contestaba |
| --- | --- |
| `echo una-linea-larga > f; echo hi > f; cat f` | `hi` y la cola de lo anterior |
| `echo aa >> f; echo bb >> f` sobre un archivo sembrado | se perdía `aa` |
| `cat f` y `stat f` después de escribirlo | dos tamaños distintos |
| `: > f` | éxito, y el archivo entero |
| `rm f; ls` sobre un archivo sembrado en `/tmp` | éxito, y seguía en la lista |

**La caja sin sesión** (`tier-reread`, el experimento 2 en su forma mínima): un programa sin privilegios
escribe, relee y compara. En Linux: 35 escrituras aceptadas, 0 desmentidas. En sotOs, **antes de la decisión
2**: 20 en Tier 0, sin ninguna; 10 en Tier 1 y 5 en Tier 2, **desmentidas las 15**. El índice, desde afuera,
veía las mismas 15. **Con la decisión 2: 35 aceptadas, 0 desmentidas**, contadas de los dos lados.

El programa se amplió para que ese cero diga algo. Son dos procesos: uno cae y el otro, que sigue en Tier 0,
relee lo que el primero dice haber escrito. Prueba también `sendfile`, `copy_file_range`, `ftruncate`, un
mapeo compartido, un pipe, mover, borrar, y escribir hasta que se lo nieguen. Con la vista puesta solo en
quien cae (`MUT_VIEW_ALONE`), el padre desmiente al hijo tres veces y el gate falla.

**Lo que una sesión hacía con un nombre de la base lo veían todos.** Dos sesiones seguidas sobre la imagen de
`f26e61e9`: la primera hace `ln` y `mv` de archivos sembrados en `/tmp`, y la segunda encuentra el enlace y el
nombre nuevo. Es la ley 2, y no estaba en ninguna de las dos notas.

**Lo que salía de una vista sin ser un archivo**, sobre la imagen de `7510497c` (`main` con las decisiones 2, 4 y 5). Las cuatro
primeras son dos sesiones SSH; las otras, un programa sin sesión con una sesión del otro lado:

| Qué hace una | Qué le pasaba a la otra | ¿Estaba anotado? |
| --- | --- | --- |
| `chmod 600 /tmp/welcome` | `stat` le decía `600` | S-017 |
| `kill -9` con un pid que ni `ps` ni `/proc` le muestran | le mataba el proceso; `getpgid` y `getsid` daban sus datos | no |
| `echo x > /dev/shm/a` | a la que escribe le contestaba `EBADF`. Leído: al entrar otra sesión se borraban las tablas de todas | en parte, S-014 |
| `ln -s a b; ls` | el propio `ls` no mostraba `b` | no |
| el programa cae y sigue escribiendo por una conexión con ella | en Tier 1 le llegaba lo mandado con `send`, y en Tier 2 todo | en parte, S-014 |
| el programa, ya en Tier 2, se conecta | la conexión le llegaba | no |
| la sesión crea un archivo en `/tmp` | un programa en Tier 0 que vigila `/tmp` recibía el aviso, con el nombre | no |

Adentro de la misma caja pasaba lo contrario: en Tier 1 se tragaba lo que un proceso le escribía a su propio padre por un
socket, y el padre lo notaba. Con el cambio, `just gate-coherence` y `just gate-coherence reread` pasan, y cada una de seis
imágenes con un arreglo quitado hace fallar lo suyo y nada más.

## Qué queda hecho con este documento

- El índice, `src/lucas/testimony.c`: puro, 152 bytes por objeto, 256 objetos.
- Su conexión, `src/lucas/testimony_tap.c`, en **modo observación**: compara y cuenta, no cambia
  respuestas. `sentinel` muestra las cuentas.
- La sesión cumple la ley 1 para escribir, truncar, medir, borrar y volver a crear archivos.
- **La decisión 2** (`src/lucas/file_view.c`): al caer una caja sin sesión, todo su árbol de procesos pasa en
  ese momento a una vista propia de los archivos. Lo que escribe, trunca, crea o borra queda ahí y lo relee;
  la verdad no cambia. La vista se libera con el último proceso. Una caja con vista no la pierde si el tier
  baja: lo ya contestado sigue contestado.
- Una vista sin sesión puede cambiar 8 archivos de la base, contando todas las que haya, y 64 KiB en cada
  uno; después, `ENOSPC`. Los otros 8 lugares quedan para las sesiones SSH.
- `rename` y `link` de una caja sin sesión en Tier 2 contestan `EACCES`, como ya hacían crear, borrar y
  `mkdir`. Contestaban éxito sin hacer nada.
- Ley 2: `ftruncate`, `O_TRUNC`, `copy_file_range`, la vuelta a disco de un mapeo compartido, y mover o
  borrar en Tier 1 llegaban a la verdad. Ahora van a la vista.
- Ley 2, también para la sesión SSH: mover o enlazar un archivo de la base lo copia en su vista, como hace
  overlayfs, en vez de tocar el grafo compartido.
- **La decisión 4** (`src/lucas/tier_hold.c`, `src/orch/tier_record.c`): `lucas_set_tier` le pide el registro a
  `procd` y cambia el tier solo con su acuse, que nombra la caja y el tier. Sin acuse, la caja que iba a quedar
  más contenida se detiene: ningún hilo suyo corre, ninguna syscall suya se contesta, y orch vuelve a pedir el
  registro cada 50 ms. La syscall que la hizo caer entrega su resultado al soltarla, o corre de nuevo si lo que
  hace depende del tier (abrir una credencial, conectar).
- Una caja que **nace** en Tier 1 o 2 no recibe su primera respuesta hasta que `procd` la tiene anotada. Las que
  no se anunciaban (las demos, y `python`, `apt` y `apk` de una sesión) usan una ranura aparte, que no les cambia
  `getpgrp` ni `setsid` y no aparece en el `ps` de la sesión.
- **La decisión 5** (`src/procd/witness.c`): `procd` tiene una UART propia, en `0x2F0-0x2F7`. root le emite esa
  capability a él y a nadie más. Por ahí sale cada cambio de tier, y cada caja que nace en Tier 1 o 2, **antes**
  de que `procd` lo anote y lo acuse: si la línea no termina de salir no hay acuse, y vale la decisión 4.
- El detalle sale después (`src/sottrace/commit.c`): a menos de un segundo de cada evento forense, orch le
  entrega a `procd` un SHA-256 encadenado de esas mismas líneas que exporta por COM2, y `procd` lo saca por su canal.
  Con los dos archivos, `tools/testimony-verify.py` rehace la cuenta afuera: una línea de orch cambiada, callada o
  agregada después de comprometida deja de dar.
- El registro tiene **un solo escritor**, orch, que es quien hace el cambio. `procd` rechaza `OP_SET_TIER` de
  cualquier otro.
- **Nada de una vista sale de ella** (la ley 2, completada el 2026-12-29). La pregunta «¿esto es de otra vista?» se hace en un
  solo lugar, `lucas_beyond_view` (`src/lucas/file_view.c`), y vale para los archivos y para lo que no es un archivo:
  - *permisos*: `chmod` de un archivo de la base queda en la vista;
  - *enlaces simbólicos*: la tabla va por vista. Un grupo caído sigue viendo los que hizo en Tier 0 y tacha, solo para él,
    los que borra. En Tier 2 sin sesión, `symlink` contesta `EACCES`, como los demás nombres;
  - *`/dev/shm`*: es un subárbol de sotFS, vacío en cada arranque. Era un backend de ocho páginas que cada caja nueva borraba;
  - *`inotify`*: el aviso le llega a quien comparte la vista. Lo que cambia en la verdad les llega a todos;
  - *sockets locales*: con los de su vista habla. A cualquier otro no le llega nada, por `write`, `send` ni `sendmsg`, y una
    conexión nueva no se encola. A la caja se le contesta «enviado»: es lo que se ve cuando el de enfrente no lee;
  - *procesos*: `kill`, `pidfd_open`, `pidfd_getfd`, `getpgid` y `getsid` contestan por un pid de otra vista lo mismo que por uno
    que nadie tiene.
- **Dos vistas no se encuentran** (la ley 3, el 2026-12-30). Un puerto que escucha en `127.0.0.1`, un socket con ruta y un archivo
  tomado con `fcntl` pertenecen a la vista donde se hicieron, y otra no los encuentra (`lucas_view_sees`, `src/lucas/file_view.c` y su
  cabecera). Medido antes: una sesión se conectaba al `nc -l` de otra y le hablaba, y `F_GETLK` le decía con qué pid tenía tomado un
  archivo. Ahora le contestan lo que contesta un número donde no hay nadie, y puede usar el mismo. Una sesión tampoco encuentra lo que
  escucha en la verdad, ni al revés: es D3 de la [guía](../guia-de-desarrollo.md). Quien cae sigue viendo lo que la verdad ya le
  había mostrado.
- Una sesión termina a los suyos: según la ranura del proceso, `kill $!` contestaba éxito, el hijo seguía vivo y el `wait` siguiente
  no volvía (S-062).
- `ls` muestra los enlaces simbólicos que uno crea. No los mostraba.
- Un número de inodo reusado ya no hereda el dueño, el borrado ni el overlay del archivo anterior.

## Dónde el código se aparta de las notas

1. **Promover una caja sin sesión no le cambia las lecturas.** `lucas_set_tier` cambia el funtor de esa
   caja; la tabla de señuelos la elige `vfs_set_tier`, que es global. Lo que la delata son las escrituras
   aceptadas y no guardadas. La fila «canary y descarte» del modelo describe algo que hoy no pasa.
2. **`sotHyper` no puede atestiguar por sotOs.** sotHyper corre invitados; las cajas de sotOs son procesos
   sobre sotKernel y nada en `src/` pide una VM. La separación que la revisión busca ya existe en otro
   lado: `procd` es un proceso aparte, y el cambio de tier le llega por un endpoint con su insignia.
3. **La ley 4 se cumplía al revés, y el registro mentía.** `lucas_set_tier` cambiaba el funtor, después emitía el
   evento y al final avisaba a `procd`, y si el aviso fallaba seguía igual. Además, dos escrituras ponían en
   `procd` menos de lo que pasaba: el monitor de anomalías anotaba su propia decisión, y a una sesión nacida en
   Tier 2 le escribía un 1; y una marca del arranque anotaba en Tier 0 a la primera caja anunciada, que en una
   imagen normal es la primera sesión SSH. Las tres cosas están corregidas (decisión 4).

## Decisiones

| # | Decisión | Opciones | Propuesta | Firmado |
| --- | --- | --- | --- | --- |
| 1 | Las cuatro leyes, con la precisión de la ley 1, son invariantes de sotOs | sí · no | sí | Lucas, 2026-12-29 |
| 2 | Escritura de una caja **sin sesión** en Tier 1 y 2 | seguir como hoy · overlay por grupo · denegar con `ENOSPC` | overlay por grupo mientras haya lugar, y `ENOSPC` después. Reemplaza el «éxito en silencio» que `functor.c` defendía: la medida dice que era lo que la delataba | Lucas, 2026-12-28 |
| 3 | Cuándo el índice pasa de observar a decidir | ahora · después del experimento 1 | después. Sin un detector que salte a tiempo no hay sustitución que autorizar | |
| 4 | Quién registra una mentira | orch · `procd`, y sin su acuse no cambia el tier | `procd`, y la caja queda detenida mientras no haya acuse | Lucas, 2026-12-28 |
| 5 | Qué se saca de la máquina y cuándo | cada mentira, en el camino crítico · solo los cambios de régimen, y el detalle después con resúmenes encadenados | solo los cambios de régimen, por un canal que es solo de `procd` | Lucas, 2026-12-29 |
| 6 | La frase «the program cannot tell which tier it is in» de `docs/PITCH.md` | dejarla · acotarla a sesiones · acotarla a lo que está medido | a lo medido. Se propuso acotarla a sesiones porque para una caja sin sesión era falsa; la decisión 2 lo cambió, y ahora dice qué se comprueba y qué todavía delata | Lucas, 2026-12-29 |

Sobre la 4: que `procd` registre primero impide **callar un cambio de tier** desde el código de hoy. No
impide que un orch comprometido sirva algo falso sin cambiar de tier, ni que anote un cambio que no hizo.

Las mentiras anteriores al compromiso no se borran **si la máquina arrancó con el canal**. Sin la UART, `procd` lo
dice al arrancar y queda lo de antes: el tier actual de cada caja y un anillo de 1 024 eventos en su memoria, que da
la vuelta y se pierde al apagar, y una copia en disco (el WAL) que escribe orch.

## Experimentos

| # | Pregunta | Estado |
| --- | --- | --- |
| 1 | ¿se detecta antes de que se lea todo? | sin correr. Mata la bifurcación en vuelo, no las leyes: una sesión que nace en Tier 2 las necesita igual |
| 2 | ¿la contradicción aparece en la práctica? | el instrumento está; su caso mínimo daba 15 de 15 y con la decisión 2 da 0. **Falta lo que contesta la pregunta: software malicioso real**, y cuántas veces relee |
| 3 | ¿hace falta un núcleo propio? | sin correr. La ventaja a probar no es el overlay: es que la superficie sea chica para calcular el cierre |
| 4 | ¿cuánto delata el reloj? | sin correr. Se parte en remoto y local, con umbrales distintos |
| 5 | ¿el testigo aguanta? | sin correr. Las decisiones 4 y 5 están; faltan un atacante con control de orch y claves por nodo en nanOs |

**La decisión 4, medida.** `just build-tier-nack` arma una imagen cuyo `procd` se niega 20 veces antes de
registrar cada subida, y `just gate-coherence acuse` corre ahí la misma sonda: 4 caídas, 4 detenciones, 0 faltas
servidas mientras tanto, y las mismas respuestas que sin demora. Las otras caídas (`anomaly-test`, ransomware,
módulos del kernel, TLS, fork-bomb) escriben lo mismo, línea por línea, en las dos imágenes. Con un `procd` que
no acusa nunca, la caja queda detenida y una sesión SSH sigue atendida. Avisar después de cambiar
(`MUT_TIER_FIRST`) hace fallar el gate en los 4 cambios; si `connect` no se reinicia, sale a conectar de verdad.

**La decisión 5, medida.** `just gate-testimony` corre una sesión SSH con las dos salidas puestas: las 384 líneas
que exportó orch se rehacen desde afuera, y con una cambiada o callada, no. Con el
canal lleno desde el arranque (`just gate-coherence atascado`, y `just gate-testimony atascado` para una sesión que
llega), ningún cambio se anota y a nadie se le contesta; al vaciarlo, las mismas 4 caídas dan las mismas 35 y 0. Si
`procd` anota sin esperar la salida (`MUT_WITNESS_AFTER`), el gate falla. `just test-witness-unit` corre el código de
los dos lados contra una UART que se atasca al azar: 1,7 millones de comprobaciones, ocho archivos alterados, un orch
que deja de comprometerse y siete mutantes. Cuesta 0,3 ms por cambio de tier, 0,6 ms por resumen (uno
cada 0,7 s como mucho) y 5 µs por evento resumido, en una máquina con KVM.

Los umbrales se escriben antes de mirar los datos. Este documento no fija ninguno.

## Límites

- **El grupo de cierre es una aproximación:** la sesión, o el árbol de procesos. Dos árboles que hablan por
  la red, un socket o un archivo son dos grupos para el índice y uno para el atacante.
- **Las tablas tienen un tope que es de todos.** Una vista puede escuchar en 8 puertos sin tocar el lugar de las otras, pero hay
  16 conexiones locales y 64 archivos tomados para todas juntas: la que los agota le hace ver a otra `Connection refused` o `ENOLCK`.
- Que a alguien de la verdad no le llegue lo que dice un programa ya caído se prueba en el host (`just test-file-view-unit`). El gate
  lo probaba con una sesión del otro lado, y esa conexión ya no existe; en la imagen no queda cómo armarla.
- Dos terminales de la misma persona son dos sesiones, y tampoco se encuentran por `127.0.0.1` (decisión D3 de la guía).
- **Lo que se le acepta y no se guarda** (medido): `chown` y `touch -d` contestan éxito y el `stat` siguiente dice lo de antes;
  `chmod`, también, si el archivo es de los que la persona trae fijos (`/etc/hostname`). Es la ley 1, y está en S-025.
- `pidfd_open` y `pidfd_getfd` hacen la misma pregunta que `kill` y no se probaron en la imagen: el Python que trae no los tiene.
- Quedarse sin lugar es de todas las vistas juntas: 128 permisos cambiados, 1 024 enlaces. A una caja sin sesión se le corta
  antes (64 y 64) para que no se los saque a las sesiones; una sesión sí puede agotárselos a otra, y esa lo ve como `ENOSPC`.
- Un enlace duro a un archivo de la base es una copia: `ls -i` y el conteo de enlaces lo muestran. Quien
  tiene un archivo de la base abierto y lo mueve sigue escribiendo en el de antes, como en overlayfs. Mover
  un directorio de la base da `EXDEV`, y `mv` lo copia.
- `ENOSPC` llega con espacio libre en `df`: el índice no sigue el espacio.
- **La detención se nota por el reloj:** la syscall que la causó tarda lo que tarde el acuse. Con un `procd` sano
  y el canal puesto son 0,3 ms de más; a 115 200 baudios, en hardware real, serían unos 6 ms (calculado, no medido).
- **Una caja sin acuse no se suelta sola**, y se va con su sesión. El operador la puede terminar con `kill <pid>`
  desde el 2026-12-30 (S-020); no se probó con una detenida. En el arranque sin operador, una demo detenida frena a las siguientes.
- **Lo que `procd` puede afirmar es que la línea salió de la UART, no que alguien la guardó.** Con el disco del host
  lleno QEMU tira los bytes sin avisar, y `procd` acusa igual (medido con `/dev/full`: las 4 caídas siguieron de largo);
  con un socket sin nadie del otro lado debería pasar lo mismo. Cerrarlo pide que el host conteste cada línea, y eso es
  otra decisión: las cajas pasarían a depender de que haya un lector vivo.
- **Un canal que deja de drenar detiene a las cajas que caen y a las sesiones que llegan** (un lector que tiene el tubo
  abierto y no lee). Es la ley 4: si no se puede registrar, no se miente. Una sesión que nació así no tiene
  ranura propia en `procd`, porque su anuncio falló y se la registra aparte: por lo que dice el código, no aparece en
  su propio `ps`.
- **El canal prueba el orden y que nada se sacó, no quién escribió.** Sus líneas no van firmadas: quien puede editar el
  archivo en el host lo puede rehacer entero, con el detalle incluido. Guardar los dos en máquinas distintas lo evita.
- **orch comprometido todavía puede** mentir sin pedir un cambio de tier, o dejar de entregar resúmenes: lo primero no
  se ve, lo segundo hace fallar al verificador. Y maneja el DMA de las virtio sin IOMMU (H6), así que puede
  escribir la memoria de `procd`: desde ahí en adelante el canal vale lo que valga orch. Lo que ya salió, no.
- Hasta que sale su resumen, un evento forense está solo en orch. `SYSCALL_ENTER` y `SYSCALL_EXIT` no entran: tampoco
  salen por COM2.
- Una hija de una caja contenida hereda el tier sin línea propia; su nacimiento está en el detalle.
- **Si `procd` se cuelga sin contestar, se detiene todo:** la llamada no tiene plazo y orch la espera. Ya pasaba
  con cada `fork` y cada `exit`. Es seguro, y deja la máquina muda.
- Un hijo hereda el tier de su padre y se anuncia, pero si ese anuncio falla corre igual: el régimen es el del
  padre, que está registrado.
- Un PE de daVE que cae a mitad de una syscall se detiene después de recibir esa respuesta, no antes.
- El índice sigue tamaño y contenido. No sigue nombres (que un `rm` aceptado se note), fechas, inodos,
  permisos, listados ni espacio libre.
- Un archivo mapeado con escritura compartida deja de compararse. Si lo lee otro grupo, su relectura puede
  contarse como contradicción.
- Un programa que toca más de 256 archivos pierde su grupo: seguro para decidir, inútil para medir.
- No se probó con vim: la imagen construida acá no lo trae (`tui-gate.sh` falla igual en la base).
- Seguir cada lectura cuesta un SHA-256 del bloque, igual en todos los tiers. No se midió.
- La objeción de Neagoe y Bishop (2006) sigue en pie contra bots de barrido. La ley 1 se defiende para
  quien verifica: una persona interactiva o un agente automático.
- Los trabajos externos citados en las notas no se leyeron para escribir esto.
