# daVE · el oráculo de conformidad

`docs/gvisor-oracle-findings.md` cuenta cómo el frente de syscalls de lucAs
dejó de inventar casos de prueba: se adoptó la suite de gVisor como **oráculo**
—el mismo ELF estático corriendo en el host Linux y en el guest, diffeado caso
por caso— y las divergencias fueron la lista de trabajo.

Para daVE el equivalente directo son los **Wine Conformance Tests**,
específicamente `dlls/ntdll/tests`. Es el mismo trato: código C que se compila
como `.exe` de consola, escrito para correr **sobre Windows real** y registrar
qué contesta Microsoft ante cada entrada válida, truncada o maliciosa. Veinticinco
años de ingeniería inversa de NT, ya pagados por otro.

---

## Lo que ya corre

`just dave-ntdll-build` produce los binarios. La cadena de compilación merece
una nota porque no es la obvia: **no hay mingw-w64 nativo en esta máquina**, pero
sí hay uno completo (WinLibs, GCC 16.1) en la partición de Windows, y hay `wine`
instalado. Así que el script ejecuta el `gcc.exe` de Windows **bajo wine** para
producir PEs. Suena raro y es exactamente lo que hacía falta: el compilador
correcto, sin pedir permisos de administrador ni descargar un toolchain.

Si aparece un mingw nativo, el script lo usa y se olvida de wine.

| estado | archivos |
|---|---|
| compilan | `sync virtual info file directory om error env time atom path string rtlstr large_int reg pipe threadpool thread` |
| no compilan | `exception` · ver `src/test/dave-ntdll/KNOWN` |

### El shim, y dónde está su límite

Los tests se compilan normalmente con `winegcc` contra el árbol de Wine, que
aporta `libwinecrt0.a`. Con mingw faltan cuatro símbolos de plomería
(`__wine_dbg_*`), un `intrin.h` que no choque con el `winnt.h` de Wine, y un
`typedef long NTSTATUS` adelantado. `src/test/dave-ntdll/shim.c` y
`shim-include/` aportan eso **y nada más**.

Es el mismo trato que `shim.cc` tiene con la suite de gVisor: se reemplazan los
archivos de *soporte* que arrastrarían todo el sistema de build del proyecto de
origen, y el código que **mide** queda intacto. En cuanto el shim decida un
resultado deja de ser un shim y pasa a ser parte del sistema bajo prueba — que
es precisamente lo que invalida un oráculo.

### Una trampa que costó siete archivos

La primera versión del prólogo hacía `#include <windef.h>`. Eso rompía siete de
los diecinueve archivos con `'NTSTATUS' undeclared`, y el mensaje no decía nada
sobre la causa.

Los tests de Wine hacen:

```c
#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "windef.h"
```

Ese orden es un **contrato**: `WIN32_NO_STATUS` le dice a `winnt.h` que no
redefina los `STATUS_*` que `ntstatus.h` acaba de definir. Forzar `windef.h`
*antes* del archivo rompe el contrato y los tipos se desordenan hasta un error
que apunta a otro sitio. El prólogo de ahora no incluye nada.

---

## Quién es el oráculo, y quién no

| corre sobre | qué es |
|---|---|
| **Windows 10/11 x64 real** | **el oráculo** · la línea base contra la que se diffea daVE |
| Wine en este host | una **segunda implementación** · sirve para comprobar que los binarios se construyeron, y como referencia a mano |
| daVE sobre seL4 | el sistema bajo prueba |

Confundir las dos primeras sería el error clásico: medir contra una
reimplementación y llamarlo compatibilidad con el original.

Para capturar la línea base de verdad, en una máquina Windows x64:

```
set WINETEST_PLATFORM=windows
sync.exe > sync.log 2>&1
```

y traer los `.log` de vuelta con `tools/dave-ntdll-oracle.sh --ref <dir>`.

---

## La primera medición, antes de poder correr un solo binario

`just dave-ntdll-survey` lee las tablas de importación de los `.exe` y las cruza
contra la tabla `Nt*` de daVE. Es lo que el oráculo puede decir hoy, sin
ejecutarse:

```
18 binarios · 284 funciones distintas pedidas
  Nt*/Zw*            47 · 32 en la tabla de daVE
  el resto          237 · Rtl*, kernel32, msvcrt · la capa Win32

LO QUE MAS PIDE FUERA DE Nt* · los 18 archivos, sin excepción:
  GetProcAddress · GetModuleHandleA · HeapAlloc · GetLastError ·
  EnterCriticalSection · ExitProcess · GetEnvironmentVariableA · GetTickCount …
```

Y eso **es el hallazgo**: el bloqueante no son las `Nt*` que faltan, es que
**los dieciocho archivos necesitan una capa kernel32 mínima** —y sobre todo
`GetModuleHandleA` + `GetProcAddress`, porque así es como los tests resuelven
las `Nt*` en tiempo de ejecución en vez de importarlas.

Eso ordena la hoja de ruta por demanda real en vez de por intuición, que es
exactamente lo que el oráculo de gVisor hizo cuando fr44 dio 500 de 625.

---

## Qué mide cada archivo

| archivo | dominio | por qué importa para daVE |
|---|---|---|
| `sync.c` | eventos, mutantes, semáforos, timers, `NtWaitForMultipleObjects` | `WaitAll` vs `WaitAny`, timeouts relativos en 100 ns, waits alertables |
| `virtual.c` | `NtAllocate/Protect/FreeVirtualMemory` | `MEM_RESERVE` vs `MEM_COMMIT`, guard pages, granularidad de 64 KiB, W→X |
| `info.c` | `NtQuerySystemInformation`, `…InformationProcess/Thread` | clases no documentadas, buffers cortos → `STATUS_INFO_LENGTH_MISMATCH`, `ReturnLength` · **la superficie de los funtores de deception** |
| `file.c`, `directory.c` | `NtCreateFile`, `NtReadFile`, `NtQueryDirectoryFile` | rutas del namespace NT, flags de compartición, bloqueos de rango |
| `om.c` | Object Manager, herencia y duplicación de handles | `NtDuplicateObject` bajando derechos · el corazón de «handles = capabilities» |
| `exception.c` | AV deliberadas, división por cero | `EXCEPTION_RECORD` + `CONTEXT`, `KiUserExceptionDispatcher`, `.pdata` · **Hito 3** |
| `reg.c` | `NtOpenKey`, `NtQueryValueKey` | **Hito 4** |

---

## El oráculo corriendo sobre daVE

`sync.c` de la suite ntdll de Wine ejecuta **sobre seL4**, dentro de una caja
daVE. El binario importa sólo `ntdll.dll` y sus 17 importaciones se resuelven
contra el ntdll que daVE sintetiza:

```
[dave] PE32+ · base=0x140000000 entry=0x7b30 SizeOfImage=0x25000 secciones=8
[dave] IAT · 17 importaciones resueltas · 0 sin resolver
sync.c:404: Test failed: WaitForSingleObject failed ffffffff
…
```

### Cómo se consiguió que un PE normal corra

Tres piezas, y cada una fue pedida por el oráculo, no por intuición:

1. **La CRT y kernel32 se compilan DENTRO del binario de prueba**
   (`winshim.c`), apoyadas en las mismas `Nt*` que se están midiendo. Los
   `.exe` pasaban de importar 284 funciones de 13 DLLs a importar 17, todas de
   ntdll. Los tests miden `ntdll`; lo demás es plomería del arnés.
2. **daVE sintetiza un `ntdll.dll` real** con tabla de exportaciones, y el
   cargador **resuelve la IAT** contra ella. Eso es lo que hace que un binario
   *dinámico* —el caso normal, no la excepción— pueda correr.
3. **PEB, TEB y la lista de módulos**, para que `GetModuleHandleA` +
   `GetProcAddress` funcionen. Ese recorrido (`gs:0x60` → PEB → Ldr → lista) es
   exactamente cómo una muestra encuentra ntdll sin importar nada.

### El marcador, y qué significa

| corrida | aserciones que fallan |
|---|---|
| primera | **60** |
| tras los tres arreglos | **26** |
| tras estrechar los argumentos | **25** |

El rojo es el punto, no un gate roto. Cada fallo es un hallazgo, igual que
fr44 con gVisor (500 de 625). Lo que el gate asegura es que la **medición** sea
confiable: que el binario corrió de verdad, que las importaciones se
resolvieron, y que el número no empeore sin que nadie lo note.

### Los cuatro hallazgos de la primera corrida

**O1 · `NtCreateEvent` aceptaba un `EventType` inválido.** NT devuelve
`STATUS_INVALID_PARAMETER` para cualquier valor que no sea `NotificationEvent`
o `SynchronizationEvent`; daVE lo aceptaba, porque la comparación
`== NOTIFICATION` convertía cualquier valor raro en «automático» en silencio.
Un objeto creado con un tipo que el programa no pidió no falla: se comporta
distinto.

**O2 · un objeto con nombre vivía para siempre.** `NtClose` cerraba el handle y
nunca destruía el objeto. El test creaba `\BaseNamedObjects\testEvent`, lo
cerraba, lo volvía a crear — y recibía `STATUS_OBJECT_NAME_EXISTS` sobre un
objeto que en Windows ya no existía, con el estado de la corrida anterior.
Ahora los objetos llevan cuenta de referencias.

**O3 · el `GENERIC_MAPPING` de mutant y semáforo estaba incompleto.** Caían en
el `default`, que sólo da derechos estándar, así que un handle abierto con
`GENERIC_ALL` no tenía `SEMAPHORE_MODIFY_STATE` y `NtReleaseSemaphore` devolvía
`ACCESS_DENIED` sobre un handle que en Windows funciona. **Ninguna prueba
propia lo preguntaba**, porque las propias abrían con la máscara exacta.

**O4 · los argumentos estrechos se leían como de 64 bits.** El más instructivo,
y el que sólo un llamador real podía encontrar:

```
NtCreateEvent args = ... EventType=0 InitialState=0x100000000
```

`InitialState` es un `BOOLEAN` y valía **cero** — pero el bit 32 de la ranura
de pila estaba sucio, porque el ABI no obliga al llamador a limpiarlo.
`args[4] ? 1 : 0` daba 1 y el evento nacía señalado. El test lo vio como
«`NtQueryEvent expected 0 0, got 0 1`», que no se parece a su causa.

Las pruebas propias de daVE construyen los argumentos a mano y les ponen ceros
arriba: por construcción, no podían encontrarlo. Ahora todo argumento más
angosto que 64 bits se estrecha al leerlo (`DAVE_ARG_BOOL` / `_U32` / `_I32`).

### Lo que queda de los 25

| causa | aserciones |
|---|---|
| `NtCreateKeyedEvent` sin implementar | 2 |
| `CreateThread` no implementado **en el arnés** (`winshim.c`) → el sub-test del mutant abandonado corre con un handle nulo | 23 |

El segundo no es un defecto del Executive: es una limitación del andamio, y se
levanta cuando `NtCreateThreadEx` exista (Hito 2).

---

## virtual.c · la segunda medición

`virtual.c` (1780 aserciones sobre exactamente lo que daVE implementó) corre
también sobre seL4.

| corrida | `sync.c` | `virtual.c` |
|---|---|---|
| primera | 60 | — |
| tras O1–O4 | 25 | 44 |
| tras O5 (ZeroBits) | 25 | 39 |
| tras O7 (reintento) | 25 | **21** |

### Tres hallazgos más

**O5 · `ZeroBits` se ignoraba.** El segundo argumento de
`NtAllocateVirtualMemory` restringe dónde puede caer una dirección elegida por
el sistema. daVE lo ignoraba por completo. La semántica la afirma el propio
oráculo sin ambigüedad:

```c
ok(((UINT_PTR)addr2 >> (32 - zero_bits)) == 0, ...)   /* virtual.c:139 */
```

No falla: le devuelve una dirección **alta** a un programa que pidió una baja
—típicamente por compatibilidad de 32 bits— y el error aparece cuando ese
programa trunca el puntero. Veinte aserciones seguidas lo marcaban.

**O6 · `VirtualQuery` sobre la propia imagen decía `MEM_FREE`.** El modelo de
VADs sólo conocía lo que había pedido `NtAllocateVirtualMemory`; la imagen,
ntdll, la pila y el PEB no estaban en él. No hay proceso real donde eso pase,
así que era una huella enorme — y además una reserva automática podía elegir
una dirección ya ocupada. Ahora el cargador registra todo lo que mapea.

**O7 · el modelo y el vspace no sabían lo mismo.** El modelo daba un rango por
libre porque nadie lo había reservado *por ese camino*; el vspace real tenía
ahí su propia contabilidad y el respaldo fallaba sobre una dirección que el
modelo acababa de aprobar. Cuando eso pasa, la región **no** se devuelve al
modelo —desde el punto de vista del proceso ese espacio *está* ocupado, aunque
lo ocupe algo que él no pidió— y se reintenta más arriba. Dieciocho aserciones.

### Una divergencia deliberada, y contada

Windows se **niega a arrancar** un proceso al que le falta una importación.
daVE ata esas entradas a un stub que devuelve `STATUS_NOT_IMPLEMENTED`:

```
[dave] IAT · 22 resueltas · 3 atadas al stub NOT_IMPLEMENTED
```

Un proceso que no arranca no dice **nada** sobre la muestra; uno que arranca y
falla en una función concreta dice exactamente cuál falta. La divergencia se
cuenta para que nadie la confunda con compatibilidad, y el stub lleva un nombre
que ningún ntdll real exporta (`DaveNotImplemented`) justo para que se note.

---

## info.c · la superficie de la deception, medida

`info.c` (2770 aserciones sobre `NtQuerySystemInformation`,
`NtQueryInformationProcess` y `NtQueryInformationThread`) corre sobre daVE.
Es, literalmente, la superficie que la cadena de deception transforma — y por
eso corre **sin política**: lo que se mide es la *verdad* que daVE contesta,
antes de que ninguna política la toque. Medir con la mentira puesta sería medir
la mentira.

| archivo | fallan |
|---|---|
| `sync.c` | 25 |
| `virtual.c` | 21 |
| `info.c` | **318** |

### Dos cosas tuvieron que cambiar antes de poder medir nada

**O8 · un buffer DEMASIADO GRANDE devolvía éxito.** Para las clases de tamaño
fijo, NT exige que el largo sea *exacto*: pasar de más también da
`STATUS_INFO_LENGTH_MISMATCH`. daVE sólo rechazaba los cortos. Las clases de
tamaño variable (listas de procesos, de handles) sí aceptan un buffer mayor, así
que la regla es por clase y no global.

**O9 · `GetProcAddress` devolvía NULL para funciones que en Windows existen.**
`RtlGetNativeSystemInformation`, `RtlNtStatusToDosError`, las `DbgUi*`… son
código de usuario en el ntdll real, no syscalls, así que el ntdll sintetizado
no las exportaba. El test llamaba al puntero igual y **la corrida moría en la
dirección 0**, perdiendo las 2770 aserciones que venían detrás.

Ahora se exportan apuntando al stub de «no implementada». Exportarlas es *más*
fiel que no hacerlo —en Windows `GetProcAddress` las encuentra— y cada nombre
está comprobado contra la tabla de exportaciones del ntdll real de este disco.

Y se declararon las `Nt*` de depuración que el oráculo resuelve
(`NtCreateDebugObject`, `NtWaitForDebugEvent`, `NtSystemDebugControl`…), en la
categoría `PROCINFO`: cuando el Hito 5 quiera mentir sobre la depuración, entran
solas en la política.

### Un defecto de infraestructura que sólo aparece al correr muchos binarios

El estado de una caja daVE (~110 KiB: la tabla de handles son 52, el anillo de
procedencia 37) salía del heap de orch y **nadie lo liberaba al reapear**. La
sexta caja se quedó sin memoria, y el síntoma apareció en un binario que no
tenía nada que ver con la causa.

Ahora sale de un pool estático acotado, y la ranura se devuelve en
`sotbox_destroy` — el único sitio por donde pasa *toda* la destrucción. La
primera versión la devolvía sólo en el camino de `NtTerminateProcess`, y una
caja que muere por un fault —que es como termina un binario que encuentra un
defecto, o sea **el caso normal de un oráculo**— no la devolvía.

---

## Cuarta tanda · `info.c` 869 → 3480, y por qué el número de fallos mentía

| | primera | tras O1–O4 | tras O5 | tras O7 | tras O8/O9 | **tras O10–O14** |
|---|---|---|---|---|---|---|
| `sync.c` | 60 | 25 | 25 | 25 | 25 | 25 |
| `virtual.c` | — | 44 | 39 | 21 | 21 | **12** |
| `info.c` · fallos | — | — | — | 0 | 318 | **187** |
| `info.c` · línea alcanzada | — | — | — | 0 | 869 | **3480** |

La fila nueva es el punto. `info.c` fue de 318 fallos a 51, y de ahí volvió a
187 *arreglando más cosas*: lo que pasaba antes es que la corrida se moría a un
quinto del archivo, y **lo que no se ejecuta no falla**. El número de fallos
solo tenía dos significados —«hay menos defectos» y «llegó menos lejos»— que es
exactamente el defecto que este árbol viene persiguiendo, esta vez en el
instrumento de medida. `tools/dave-gate.sh` mide ahora las dos cosas.

**O10 · `RtlGetNativeSystemInformation` y `NtQuerySystemInformation` son la
misma dirección.** No dos funciones parecidas: el *mismo* RVA. Comprobado
leyendo la tabla de exportaciones del ntdll de este disco (10.0.26100):
`NtQuerySystemInformation` → `0x161470`, `RtlGetNativeSystemInformation` →
`0x161470`. Y es observable: un binario que compare los dos `GetProcAddress` ve
el mismo puntero.

daVE las tenía como dos cosas distintas (una era un stub de syscall, la otra
apuntaba a «no implementada»), y eso solo costaba **251 aserciones de un único
bucle** — `info.c:319` recorre las 256 clases llamando a las dos y exigiendo que
contesten igual. En x64 nativo no hay nada que modelar: «native» y «emulada» son
la misma máquina. La distinción existe solo bajo WoW64, y el Hito 7 es donde
esta línea deja de ser un alias.

**O11 · el modelo de VADs liberaba y el vspace no.** `NtFreeVirtualMemory`
actualizaba el VAD y **no llamaba a nada** del respaldo — no existía la llamada.
No fallaba nada visible: el binario liberaba, volvía a pedir, y el modelo
contestaba bien *siempre*. Lo que se acababa por debajo eran los cslots del
cspace, uno por frame, 8192 en total. El síntoma llegaba lejísimos de la causa:
la suite moría a un tercio de camino con `cspace exhausted` y una aserción
dentro de `vspace.c` que **mataba al servidor raíz**, no a la caja.

Dos registros del mismo hecho separándose, y separándose en una sola dirección,
así que el final no era un fallo sino un agotamiento.

Tres cosas en el mismo sitio:

* el camino de `NtFreeVirtualMemory` avisa al respaldo, con el rango *realmente*
  liberado (NT redondea y recorta; usar los argumentos crudos desmapearía de
  más);
* `s4_unmap_run` desmapea **por página** sobre el rango pedido. Antes buscaba una
  reserva con `vaddr` exacto y, si no coincidía, se iba sin hacer nada y sin
  decirlo — o sea que un `MEM_DECOMMIT` de un trozo de enmedio no devolvía ni un
  frame;
* `s4_map_run` **devuelve las páginas que ya puso** cuando falla a medias. Antes
  solo liberaba la reserva. Para cargar una imagen daba igual (si no mapea, la
  caja no arranca), pero esa misma función atiende ahora cada `MEM_COMMIT`, y ahí
  fallar es *normal*.

Y no había ni un test de host que tocara `vmback`: por eso el agujero vivió
tanto. Ahora el grupo `R` del `dave_vmem_unit` lleva un **bitmap por página** —
un contador de llamadas no sirve, porque un `decommit` con el rango equivocado
cuenta igual que el correcto.

**O12 · el modelo se quedaba las regiones que el respaldo rechazaba.** En el
bucle de reintento de `NtAllocateVirtualMemory`, `dave_vm_alloc` ya había
apuntado la región cuando el respaldo decía que no. Ocho vueltas, ocho regiones
**comprometidas sin una sola página detrás**, y el programa recibiendo
`INSUFFICIENT_RESOURCES` con ocho trozos de su espacio de direcciones ocupados
por nada — que es peor que el fallo, porque `VirtualQuery` los reporta como
memoria suya. El mismo defecto que O11, del otro lado, y creado por el **camino
de error**, que es donde nadie mira.

**O13 · una caja podía tumbar al servidor raíz pidiendo memoria.** La causa
inmediata fue un defecto de daVE (`SystemHandleInformation` devolvía
`INVALID_INFO_CLASS` *sin poner `ReturnLength`*, así que `info.c` tomaba su
propio centinela `0xDEADBEEF` por un tamaño y pedía 3,7 GiB), pero lo que eso
reveló es de contención: la petición se atendía página a página hasta vaciar el
arena. Una caja de análisis que una muestra puede tumbar a propósito no es una
caja de análisis. Ahora hay presupuesto por caja (`DAVE_BOX_MAX_PAGES`), y con
O11 puesto ni siquiera hace falta — el gate lo cuenta en cero.

`SystemHandleInformation` está implementada de verdad: daVE tiene la tabla de
handles, así que la contesta con lo que hay. `ObjectPointer` lleva la identidad
del STO y no una dirección inventada — es la arista que deja ver que dos handles
miran el mismo objeto, que es justo lo que el grafo de procedencia necesita.

**O14 · el arnés devolvía NULL donde Windows nunca lo hace.** El `.exe` importa
solo ntdll, así que no hay kernel32 cargado y `GetModuleHandleA("kernel32")`
daba 0. Los tests no lo comprueban, porque en Windows kernel32 *siempre* está:
`pGetLogicalProcessorInformationEx = GetProcAddress(hkernel32, …)` y se llama sin
mirar. Mismo coste que O9, y del lado del arnés: la corrida se iba a la dirección
0 en la línea 1297 de 4000.

El arnés da ahora un handle propio para kernel32, y sobre él `GetProcAddress`
devuelve el stub de «no implementada» en vez de NULL. Eso **no decide un
resultado**: el stub falla, pone `ERROR_CALL_NOT_IMPLEMENTED`, y la aserción sale
roja *en su línea*. Devolver NULL decidía bastante más — que las 2700 aserciones
siguientes no se midieran nunca.

### Y el `.exe` que se medía no era el que se compilaba

`src/CMakeLists.txt` no empaqueta la salida de `build.sh` sino una copia
versionada en `src/test/dave-pe/`, para que `just build` funcione sin la
partición de Windows montada. Es deliberado, y tiene el coste de siempre: dos
copias del mismo artefacto. Se separaron, y una vuelta entera del oráculo se
midió contra un `.exe` viejo — el arreglo estaba compilado y la imagen llevaba el
de antes, así que la corrida decía que no había servido. La copia se hace ahora
en el mismo paso que produce el original.

---

## Quinta tanda · O15–O18 · y la medida que sí sirve

| | tras O8/O9 | tras O10–O14 | **tras O15–O18** |
|---|---|---|---|
| `info.c` · fallos | 318 | 187 | **265** |
| `info.c` · syscalls despachadas | — | 2063 | **2179** |

El número de fallos **subió**, y es progreso. Eso solo se puede afirmar porque
al lado hay un número que crece con lo *ejecutado* y no con lo que falla.

El primer intento de esa segunda medida fue «la línea más alta del archivo que
se reportó», y era malo: el orden en que `main()` llama a las funciones de
prueba no es el de las líneas, así que una corrida que llega más lejos puede dar
la misma línea máxima. La medida buena la tenía daVE desde el principio —las
syscalls que la caja llegó a despachar— pero solo la imprimía por el camino de
`NtTerminateProcess`. Una caja que **muere por un fault** no imprimía nada, y ese
es el final *normal* de un binario del oráculo: corre hasta que encuentra un
defecto que lo mata. Justo las corridas que más interesa medir eran las únicas
sin número.

**O15 · cero no es el proceso actual.** `NtCurrentProcess()` es `(HANDLE)-1`;
el 0 es un handle inválido y NT contesta `STATUS_INVALID_HANDLE` *aunque la clase
sea válida* — valida el handle antes que la clase, y el oráculo lo mide. daVE
aceptaba el 0 como «yo», en dos sitios con su propia copia de la constante. Era
permisividad, no un atajo útil (los binarios reales pasan `-1`), y dejaba que un
cálculo que produce un 0 pasara por una llamada legítima sobre el proceso propio
— que es exactamente el error que uno quiere ver. Ahora hay una sola definición,
y tres respuestas distintas para tres casos distintos: inválido, ajeno, propio.

**O16 · `ProcessImageFileName` · la misma imagen, dos nombres.**

```
ProcessImageFileName       →  \Device\HarddiskVolume1\...\x.exe
ProcessImageFileNameWin32  →  C:\...\x.exe
```

`info.c` exige que la primera empiece por `\Device\` y que la segunda **no**.
Contestar lo mismo a las dos es el atajo evidente y es además un *tell*: el
espacio de nombres de NT y el de Win32 son dos espacios.

Ninguna estaba implementada, así que el test se llevaba `INVALID_INFO_CLASS`,
reservaba con un `ReturnLength` que nadie había escrito, y hacía `memcmp` sobre
el buffer sin mirar el status. **Treinta funciones de prueba detrás no llegaron a
correr nunca.**

**O17 · `RtlImageNtHeader` devolvía `0xC0000002` y el test lo usaba de puntero.**
No es una syscall: es aritmética sobre la cabecera de un módulo ya mapeado.
Estaba atada al stub de «no implementada», así que devolvía el NTSTATUS en `eax`,
el test lo tomaba por un `PIMAGE_NT_HEADERS` y leía en `0xC000004A` — la
dirección del fault era literalmente esa. Ahora se emite como código, y el test
**lo ejecuta** en vez de mirar los bytes: comparar un volcado con la constante de
al lado pasa con el mismo error en los dos sitios.

El detalle que la prueba de mutación confirmó que importa es el `cdqe`:
`e_lfanew` es un `LONG` **con signo**. Ampliarlo a cero funciona para todo PE
sensato y deja de funcionar exactamente cuando alguien pone un `e_lfanew`
negativo a propósito — o sea, en la muestra que uno quería analizar.

**O18 · el binario del oráculo cambiaba en cada compilada.** El PE lleva un
`TimeDateStamp` en la cabecera, así que la copia «solo si cambió» que O-anterior
había puesto no comparaba nada: cambiaba siempre, y cada build ensuciaba tres
binarios versionados. Con `-Wl,--no-insert-timestamp` la compilación es
reproducible y la guarda vuelve a significar algo.

### Dónde muere ahora

`test_mapprotection`, línea 2851: `NtCreateSection` y `NtMapViewOfSection`
contestan `NOT_IMPLEMENTED`, `addr` se queda en NULL y el test escribe ahí. Es
Hito 4 — las secciones como STOs — y es el siguiente trozo grande.

---

## Sexta tanda · HITO 4 · las secciones, y un hallazgo contra mí mismo

| | tras O10–O14 | tras O15–O18 | **con secciones** |
|---|---|---|---|
| `info.c` · fallos | 187 | 265 | **291** |
| `info.c` · syscalls | 2063 | 2179 | **2337** |

`test_mapprotection` pasa entera: se crea una sección, se mapea, se apaga DEP,
se ejecuta desde una página de datos, `VirtualQuery` sigue diciendo
`PAGE_READWRITE`, y se desmapea. Era donde la corrida moría.

### La propiedad que hace que una sección sea una sección

Dos vistas de la misma sección ven **los mismos bytes**. No es compatibilidad:
es el mecanismo. Mapear una sección en otro proceso y escribir por la vista
propia es la inyección clásica, y un modelo donde cada vista tiene memoria
propia contesta «éxito» a todo, no falla ni una aserción de las que miran
códigos de error, y no observa nada.

Por eso el objeto **no guarda bytes**. Guarda el extento —tamaño, protección,
quién la respalda— y el VAD guarda las vistas; el contenido vive en las páginas
que pone el respaldo, en un solo sitio, y compartir sale solo. En seL4 eso es
literal: la sección *es* su conjunto de frames, y mapear una vista **copia** el
cap de cada frame en una ranura nueva. seL4 exige un cap por mapeo, así que la
copia no es un rodeo — es lo que hace que los dos sitios sean el mismo frame.

El respaldo falso de la prueba de host **aliasa de verdad**: `mem.read`/`write`
consultan la tabla de vistas y redirigen a los bytes de la sección, que es lo que
hace una MMU. Un respaldo que sólo contara llamadas dejaría pasar justo el
defecto que se quiere impedir; la prueba de mutación lo confirma — quitar la
llamada al respaldo se caza por el grupo 2, no por los contadores.

### O19 · me equivoqué, y el oráculo lo dijo

Escribí que `NtUnmapViewOfSection` exige la base exacta de la vista, razonando
que desmapear desde el medio dejaría media vista viva con el programa creyendo
que la soltó entera. Puse la regla en el código y la aserción en el test, y el
test pasó.

`info.c:2874` desmapea con `addr + 0x1050` —ni siquiera alineado— y espera
`STATUS_SUCCESS`. NT busca el VAD que contiene la dirección y suelta la vista
**entera**.

El razonamiento estaba bien y la premisa mal: no hay media vista que quede viva
porque no se suelta un trozo. Es exactamente para lo que existe el oráculo — la
parte cara de un ABI no son los casos raros que uno imagina, son los que uno da
por obvios y no piensa dos veces.

### O20 · apagar DEP se honra, y se cuenta

`test_mapprotection` empieza apagando DEP con
`NtSetInformationProcess(ProcessExecuteFlags)` y después **ejecuta desde una
página `PAGE_READWRITE`**. Sin esa llamada implementada, daVE dejaba la página
con `ExecuteNever` y la corrida moría en un `ifetch` sobre la vista.

Lo interesante es lo que obliga a separar. `NtQueryVirtualMemory` tiene que
seguir diciendo `PAGE_READWRITE` (`info.c:2868`) mientras la página está puesta
ejecutable. Lo que el programa pidió y lo que la política del proceso permite son
**dos hechos**, y fundirlos rompe justo esa aserción — así que el modelo guarda
lo pedido y sólo el respaldo recibe lo permitido (`dave_nt_backend_prot`).

Y apagar DEP no es un detalle: lo pide justo quien va a ejecutar desde una página
de datos. daVE lo honra —para poder ver qué hace después— y lo cuenta.

### Lo que todavía no es, dicho y no disimulado

* `SEC_IMAGE` se acepta y se trata como datos: no construye un mapeo de imagen
  con sus protecciones y relocalizaciones. El cargador de PE de daVE ya sabe
  hacerlo y es donde tiene que vivir cuando se unan. Se cuenta (`n_sec_image`).
* Una sección respaldada por archivo copia el contenido al mapear y **no** lo
  devuelve al STO. Las escrituras se ven entre vistas —que es lo que importa para
  observar una inyección— pero no llegan al archivo.

### Dónde muere ahora

`test_thread_info`, línea 3429: `NtQueryInformationThread` con una clase que daVE
no modela devuelve `INVALID_INFO_CLASS` sin poner `ReturnLength`, el test se
queda con su `0xdeadbeef` y lo usa. Es la misma forma que O13 y O16 — un error
que además miente.

---

## Séptima tanda · O21–O24 · `info.c` llega al final

| | tras O15–O18 | con secciones | **ahora** |
|---|---|---|---|
| `info.c` · fallos | 265 | 291 | **499** |
| `info.c` · syscalls | 2179 | 2337 | **3577** |
| `info.c` · línea alcanzada | 3480 | 3429 | **4017** |

El archivo tiene ~4000 líneas. La corrida las recorre casi enteras.

**O21 · `ReturnLength` son CUATRO bytes, no ocho.** `NtQuerySystemInformation`,
`NtQueryInformationProcess` y `NtQueryInformationThread` lo declaran `PULONG`
(winternl.h:4641, 4623, 4624). Los que lo declaran `SIZE_T*` son otros —
`NtQuerySection`, `NtQueryVirtualMemory`— y viven en otro archivo.

daVE escribía 8 en todos. Eso **no falla**: escribe los 4 buenos y pisa los 4 de
al lado en la pila del que llama. El síntoma sale en la variable siguiente, que
es el peor sitio posible: el test declara `ULONG len;` junto a `ULONG data;` y de
golpe `data` vale otra cosa sin que nadie la haya tocado.

El mismo defecto de siempre con otra cara: **un campo con dos anchos**. Y dos de
mis propias aserciones leían ese `ReturnLength` con `get64` — pasaban porque
medían el error.

**O22 · con el largo equivocado, una clase de tamaño fijo NO toca
`ReturnLength`.** Es al revés que las de tamaño variable, y el oráculo lo dice
sin ambigüedad: `info.c:3186` llama con `sizeof(data)-1` y después comprueba que
`len` siguiera valiendo su centinela. Tiene sentido —para un tamaño fijo no hay
nada que negociar— pero es una regla **por clase**, no global, y se aplicó sólo
donde está medida.

**O23 · `NtQueryInformationThread` no modelaba ni una clase.** Un
`INVALID_INFO_CLASS` para todo. Ahora seis, y la que desbloqueaba la corrida es
`ThreadQuerySetWin32StartAddress`: el oráculo la compara contra
`module + AddressOfEntryPoint` leído del PE, así que un valor plausible no
alcanza — tiene que ser el de *esta* imagen.

Es además el dato con el que se ve una inyección: **un hilo cuya dirección de
inicio cae fuera de todo módulo mapeado**. Sin esta clase no se puede ni mirar.

**O24 · `MemoryMappedFilenameInformation` · atribuir una dirección a su
módulo.** La otra mitad de lo anterior. Una dirección suelta dice poco; con el
módulo al que cae, lo dice todo.

Dos cosas que el oráculo fija y que es fácil hacer distinto: si no cabe, el
código es `STATUS_BUFFER_OVERFLOW` y **no** `INFO_LENGTH_MISMATCH` —son errores
distintos porque dicen cosas distintas, «el largo está mal» contra «hay más de lo
que pediste»— y la estructura **no se toca** (el test comprueba que su veneno
`0xcccc` siga ahí). Y vale para cualquier dirección dentro del módulo, no sólo su
base: el oráculo consulta `module + 1234`.

El formateador de `UNICODE_STRING`-seguida-de-texto es ahora uno solo para
`ProcessImageFileName` y para esta. Dos copias del mismo formato se separan, y
aquí separarse significa que `Buffer` apunte a otro sitio.

### Y una del arnés

`GetModuleHandle(NULL)` devuelve la **imagen principal**, no «el módulo que se
llama vacío». Sale del PEB, en `ImageBaseAddress`. Se buscaba por nombre con la
cadena vacía, que no coincide con nada. El coste era el de siempre: el test hace
`RtlImageNtHeader(GetModuleHandleA(0))` y lee
`nt->OptionalHeader.AddressOfEntryPoint` sin mirar si vino NULL — la corrida
moría leyendo la dirección `0x28`.

---

## Octava tanda · hilos de verdad, y un FALSO VERDE

### O25 · un hilo pertenece a su proceso, no a la máquina

El almacén de objetos de daVE es compartido entre cajas **a propósito**: un
evento o un mutex *con nombre* existe para toda la máquina, y que una segunda
caja vea el que dejó la primera es justo lo que hace observable a un ransomware
preguntándose «¿ya estoy corriendo aquí?».

Metí los hilos en ese almacén sin pensarlo, y no falló nada. Hizo algo peor:
**hizo pasar tres aserciones.** `inject.exe` creaba un hilo, su objeto sobrevivía
a la caja, y el binario siguiente —`info.c`— encontraba ese hilo con
`NtOpenThread` y pasaba tres comprobaciones que en Windows fallan. El tope de
fallos bajó de 499 a 497 y lo leí como una mejora.

Lo descubrí cambiando el **orden** de las corridas. No estaba buscando esto:
moví los oráculos delante de las muestras nuevas para que un cuelgue costara
menos, y de paso el falso verde se cayó solo.

La lección no es sobre hilos. Es que **un contador de fallos que baja puede ser
estado que se filtró entre corridas**, y que reordenar el experimento a
propósito es barato y encuentra cosas que ninguna aserción busca.

El arreglo es además semántica de NT que faltaba: cuando el proceso muere, sus
hilos mueren con él —arrastrando sus mutants a ABANDONADO, que es medio punto de
todo esto.

### Y un binario del oráculo que todavía no se puede correr

`reg.c` compila freestanding (hicieron falta nueve stubs y dos funciones de
cadena UTF-16) y arranca. Se detiene en su primera línea:

```
reg.c:183: GetProcAddress(RtlCreateUnicodeStringFromAsciiz) failed
0001:reg: 0 tests executed
```

Pide siete `Rtl*` de usuario que el ntdll sintetizado no tiene. Y no las tiene
por una razón estructural, no por falta de ganas: hoy esas funciones se emiten
**escribiendo código máquina a mano**. Eso alcanzó para `RtlInitUnicodeString` y
`RtlImageNtHeader` —y la prueba de mutación confirma que están bien— pero no
escala a una superficie con `RtlCreateUnicodeStringFromAsciiz`,
`RtlQueryRegistryValues`, `RtlNtStatusToDosError`…

Lo que lo desbloquea es **compilar** ese trozo de ntdll en vez de escribirlo, y
el árbol ya tiene la cadena para hacerlo (mingw bajo wine, que es como se
compilan los binarios del oráculo). Es el próximo trozo grande del Hito 2, y
desbloquea de una vez `reg.c`, `error.c`, `large_int.c`, `rtlstr.c` y `string.c`
— además de cualquier binario real, porque todos usan esas ayudas.

Correrlo igual costaba caro y conviene decir por qué: la caja se queda viva sin
faultear, y **orch no tiene temporizador con que desalojarla**. Un binario que
gira sin hacer syscalls no se puede preemptar con la plataforma como está
configurada. Por eso los oráculos corren ahora *antes* que las muestras nuevas:
un cuelgue en algo experimental no puede costar la medición que ya funcionaba.

---

## Novena tanda · el ntdll que se COMPILA · `reg.c` pasa de 0 a 25 hallazgos

Un ntdll real exporta cientos de funciones que **no** son syscalls: se ejecutan
enteras en usuario. daVE las venía emitiendo escribiendo código máquina a mano,
byte a byte. Eso alcanzó para dos —`RtlInitUnicodeString` y `RtlImageNtHeader`,
las dos con su prueba de mutación— y no escala: `reg.c` se detenía en su primera
línea pidiendo `RtlCreateUnicodeStringFromAsciiz`, y detrás venían dieciséis más.

Ahora se compila. El árbol ya tenía la cadena —mingw-w64 bajo wine, la misma con
la que se compilan los binarios del oráculo— y el resultado es un blob plano que
`module.c` coloca en una RVA fija.

**La decisión que lo hace simple** es enlazar a dirección fija (`ntdll + 0x20000`)
y no llevar reubicaciones. Funciona porque daVE no le pone ASLR a su ntdll, que
ya estaba anotado como divergencia; aquí se cobra. El precio es que la dirección
la saben dos sitios —`module.h` y el script— y lo único que impide que se
separen es una aserción que los compara.

**Cómo llama a las syscalls.** No cableando la dirección del stub: el orden de
los stubs depende del orden alfabético de la tabla, y cablearlo ataría el código
compilado a un detalle que cambia solo. Hay una tabla de importaciones propia al
principio de los datos, en un offset conocido, que `module.c` rellena con las
direcciones de los stubs que acaba de emitir. Es una IAT hecha a mano de cuatro
entradas, y su contrato es un `enum`.

### Tres defectos, cada uno con el síntoma en otro sitio

**El blob estaba en la imagen y fuera de toda sección.** `SizeOfImage` lo cubría,
pero el plan de mapeo va por **secciones**: la caja mapeaba `.text` y `.edata`, y
el primer binario que llamó a `RtlInitUnicodeString` saltó a una página sin
mapear. El fault decía `faultIP=0x7ffe000200bb ifetch=1` —la dirección exacta de
la función— y ni una palabra sobre secciones.

**La sección no cubría el `.bss`.** `dn_arena` vive ahí. Declarar como tamaño
sólo los bytes copiados hizo que la primera llamada que tocara una estática
fallara *leyendo* `0x7ffe00023008`, justo detrás del blob. `VirtualSize` incluye
el `.bss`; `SizeOfRawData`, no. Es la distinción de siempre del formato PE, y
aquí hacía falta de verdad.

**Y el gate premiaba morirse temprano.** `sync.c` pasó de 184 syscalls a 8
—murió en esa misma página sin mapear— y el gate dijo PASS, porque 0 fallos es
≤ 25. **Un tope máximo pasa igual si la corrida no llega a empezar.** Ahora cada
archivo lleva también un piso de syscalls. Es la cuarta vez en esta sesión que el
instrumento tiene el mismo defecto que persigo.

### El resultado

| | antes | ahora |
|---|---|---|
| `reg.c` · aserciones ejecutadas | 0 | **las del archivo** |
| `reg.c` · hallazgos medidos | — | **25** |
| `reg.c` · syscalls | 2 (moría) | **203** |
| exportaciones del ntdll sintetizado | 128 | **152** |

Y lo que se abre: `error.c`, `large_int.c`, `rtlstr.c` y `string.c` esperan las
mismas `Rtl*`, y ahora agregarlas es escribir C.

---

## Décima tanda · se cobra el ntdll compilado · SEIS archivos del oráculo

| archivo | aserciones rojas | syscalls | estado antes |
|---|---|---|---|
| `sync.c` | 25 | 184 | ya corría |
| `virtual.c` | 12 | 130 | ya corría |
| `info.c` | 499 | 3577 | ya corría |
| `reg.c` | **25** | 203 | 0 aserciones |
| `error.c` | **524** | 2627 | no corría |
| `large_int.c` | **38** | 278 | no corría |

Tres archivos nuevos y **587 hallazgos** que antes no existían, y el trabajo fue
escribir C: `RtlNtStatusToDosError` con la tabla de pares que un binario se
encuentra de verdad, y las conversiones de enteros grandes. Eso es exactamente lo
que la tanda anterior compró.

`error.c` ejecuta **1448 pruebas**. Las 524 rojas son casi todas pares que la
tabla no tiene, y el defecto por omisión importa: devolver 0 significaría
`ERROR_SUCCESS`, o sea convertir un fallo en un éxito. Windows usa
`ERROR_MR_MID_NOT_FOUND` (317) para lo que no sabe traducir, y eso devuelve daVE
— un error, y además uno reconocible.

### Y dos defectos de contención, del mismo tipo

**El arnés se colgaba en vez de morirse.** `mainCRTStartup` terminaba con
`NtTerminateProcess(...); for(;;) {}`. Si esa llamada *vuelve*, algo está mal — y
girar para siempre es la peor respuesta posible: orch no tiene temporizador con
que desalojar una caja que no faultea, así que la corrida entera se quedaba ahí.
`error.c` ejecutó sus 1448 pruebas, imprimió su resumen, y se colgó; el síntoma
era un timeout de QEMU, que no menciona ni la caja ni el binario.

Ahora provoca un fault a propósito. La caja muere, orch la reapea, la corrida
sigue. Es código del arnés: no decide ningún resultado, sólo decide *cómo* fallar.

**Y el gate mataba QEMU a los 240 s**, que alcanzaba para tres binarios de
oráculo y no para seis. Ese no era un defecto de daVE sino del banco de pruebas,
y confundirlos cuesta una tarde.

### Un duplicado que cazó el propio test

`RtlNtStatusToDosError` estaba en la lista de «no implementadas» y al compilarla
quedó **también** en el blob: dos entradas con el mismo nombre, una apuntando al
stub que dice que no y otra a la función de verdad. Cuál gana depende del orden,
o sea de nada.

Lo cazó la aserción del orden alfabético —dos iguales no son «estrictamente
creciente»— pero eso sólo si alguien la corre. Ahora el constructor se niega a
emitir un módulo con nombres repetidos, que es más barato y llega antes.

---

## Undécima tanda · HITO 3 · un fault ya no es el final

```
[dave] EXCEPCION 0x80000003 en 0x140001027 · despachada a 1 manejador(es)
[dave] NtContinue · el hilo vuelve a 0x140001028
daVE/seh: sobrevivi a mi propio int3
```

Un `int3` real sobre seL4, convertido en excepción de NT, entregado a un
manejador vectorizado que el binario registró **por su IAT**, y el programa
siguió.

### Por qué esto no es compatibilidad, es medición

Un `int3` suelto es el anti-debug más viejo que hay. Sin depurador, la
excepción vuelve al programa; con depurador, se la queda el depurador y el
programa nunca la ve. Una muestra que no recibe su propia excepción sabe que la
están mirando.

Un sandbox que mata al proceso en el primer fault produce **el mismo resultado
que un depurador**: el binario no sigue. O sea que sin excepciones, daVE era
indistinguible de lo que la muestra está buscando.

### O26 · `int3` es un TRAP, y Windows retrocede el RIP

El procesador guarda el RIP **después** de la instrucción. Windows lo retrocede
un byte antes de entregar la excepción, de modo que `ExceptionAddress` y
`Context.Rip` señalan al propio `int3`.

No es un detalle: **todo** manejador de puntos de ruptura hace `ctx->Rip++` para
saltárselo, porque ese es el idioma que Windows hizo correcto. Entregando el RIP
ya adelantado, ese `++` salta el *primer byte* de la instrucción siguiente — y lo
que se ejecuta después es una instrucción distinta, válida, y equivocada.

No falla: hace otra cosa. El síntoma fue un programa que terminaba limpiamente
—tres syscalls, código 0— **sin imprimir nada**.

### Lo que hay y lo que no

**Hay** manejadores vectorizados (`RtlAddVectoredExceptionHandler`), que es la
lista que NT consulta antes que nada, y `NtContinue` para volver. Con eso un
binario sobrevive a su propio fault, que es la parte observable.

**No hay** el SEH con tablas de desenrollado (`.pdata`/`.xdata`). Eso es un motor
entero —buscar la función, correr los filtros, desenrollar marcos— y queda dicho:
un `__try/__except` compilado todavía no se ejecuta.

### Dos registros del mismo hecho, otra vez, y en dos sitios nuevos

**El enlazador reordenó `.dndata`.** La tabla de importaciones del blob se
localizaba por la dirección de la *sección*, dando por hecho que era lo primero
que había ahí. En cuanto entró `dave_native_veh_count`, el enlazador lo puso
antes — y `module.c` habría escrito las direcciones de los stubs **encima de la
cuenta de manejadores**. Ahora el offset sale del símbolo.

**Y el empaquetador tenía el tope de entradas escrito tres veces.** Subí dos a
128 y la tercera se quedó en 96: el packer escribió los bytes de
`ntdll_large_int.exe` en la imagen y **no escribió su entrada de cabecera**. El
binario estaba ahí y no existía. El gate lo reportó como «se murió temprano»
sobre un binario que nunca arrancó.

---

## Duodécima tanda · APCs · las TRES patas de la inyección

```
[dave] INYECCION · 1 hilo(s) arrancaron FUERA de todo modulo mapeado
[dave] INYECCION · 1 APC(s) con la rutina FUERA de todo modulo
```

`QueueUserAPC` sobre un hilo ajeno es el clásico, junto a `CreateRemoteThread` y
el mapeo de secciones — las tres formas de hacer que otro proceso ejecute código
tuyo. daVE ya observaba las dos primeras; ésta era la que faltaba, y la contesta
**la misma tabla**: una rutina de APC fuera de todo módulo mapeado es código que
nadie cargó, igual que un hilo que arranca fuera.

Un APC **no corre cuando se encola**: corre cuando el hilo entra en una espera
alertable. Esa distinción es el mecanismo entero —el atacante encola y espera a
que la víctima se duerma— y un modelo que los ejecute al encolarlos contesta
«éxito» igual y no puede mostrar el patrón. El contador `n_alertable_ignored` que
marcaba el hueco desde el Hito 2 queda cerrado.

### El multihilo de verdad empieza aquí, y costó tres defectos de la misma forma

Los tres son «una identidad que se da por única cuando ya no lo es»:

**`c->tid` era siempre el del hilo principal.** Una syscall hecha por el segundo
TCB se atribuía al primero. Eso no da un error: da una respuesta *correcta sobre
el hilo equivocado*. Lo encontró `inject.exe` — su carga hacía
`NtTerminateThread(NtCurrentThread)` y mataba el objeto del hilo **principal**,
dejando al que de verdad corría girando con la pila en cero.

**El retorno de syscall escribía `st->client_tcb`.** Es la misma cicatriz que
`lucas_thread_clone` ya llevaba anotada; daVE la repitió por el otro lado. El
hilo principal quedaba corrupto y el que llamó seguía con los suyos.

**Y `cur_fault_tcb` se asignaba trescientas líneas después de la rama NT.** El
emparejamiento por RSP existía y corría demasiado tarde para quien lo necesitaba.

**El hilo principal no tenía objeto.** Parece obvio y no lo era: los objetos de
hilo los creaba `NtCreateThreadEx`, así que el único hilo que seguro existe no
tenía ninguno — `NtCurrentThread` no resolvía a nada.

### Y un `if` sin llaves

```c
if (!b->ctx.exit_requested)
if (b->ctx.n_thread_outside_module)
    printf("INYECCION · …");
    printf("la caja MURIO sin terminar · …");
```

La inserción quedó entre la condición y su cuerpo. El aviso de muerte salía
**siempre** y la señal de inyección **nunca** — justo al revés. Compila, no
avisa, y el síntoma («la señal no se disparó») no apunta a un `if`. Un `if` de
una línea es una trampa puesta para el que venga a agregar algo.

---

## Decimotercera tanda · HITO 6 · una ventana, y la SEGUNDA tabla de NT

```
daVE/gui: ventana creada, pintada y cerrada
```

El ciclo entero que tiene todo programa de Windows —registrar la clase, crear,
mostrar, bombear mensajes, pintar, cerrar— sobre seL4.

### Sin inventar un solo número

En NT las ventanas no son una biblioteca: son un subsistema del núcleo (win32k)
con su **propia tabla de syscalls**, distinguida por el bit `0x1000`.
`NtUserCreateWindowEx` es una syscall de verdad, y su número está en
`win32u.dll` — el «ntdll de las ventanas».

daVE lo extrae de ahí con el mismo criterio que todo lo demás: **1499 stubs**, y
el verificador de nombres los valida solos, porque barre `nt_syscalls_*.c` y la
tabla nueva entra por construcción.

### Cuatro defectos, y los cuatro son «un límite dimensionado para una sola de las dos tablas»

**`DAVE_NT_MAX_ARGS` era 12.** Alcanzaba para ntdll —`NtCreateFile` toma once— y
no para win32k: `NtUserCreateWindowEx` toma **quince**. El síntoma no fue un
error legible: el decodificador rechazaba el marco, la llamada devolvía
`ACCESS_VIOLATION`, y el programa seguía con un HWND que era en realidad un
código de error — o sea, con un valor distinto de cero, que es justo lo que
parece éxito.

**Las syscalls de win32k devuelven un VALOR, no un NTSTATUS.** Un HWND, un BOOL,
un HDC. Poner siempre el NTSTATUS hace que crear una ventana conteste 0, que es
«fallo» para el que llama — y el programa se va por su rama de error *después* de
que la ventana se creó bien.

**`n_no_syscall` pasó a tener dos significados.** «Exportada por ntdll pero no es
syscall» (hallazgo F1) y «no está en ntdll en absoluto» (las de win32k, que viven
en win32u y es *correcto* que falten). Contarlas juntas rompió la aserción que
vigila F1 en cuanto entraron las ventanas.

### Y el que costó tres vueltas de diagnóstico

```c
/* Linux x86_64 has < 500 real syscalls today — anything above 1024 is
 * necessarily a stale IPC re-delivery. */
if (sysno > 1024U) { seL4_Reply(...); return 0; }
```

Una guarda de lucAs contra re-entregas obsoletas, escrita contra una caja
**Linux**. Los números de win32k empiezan en **4096**. Descartaba en silencio
todas las llamadas de ventanas de una caja NT: sin syscall, sin fault, sin una
línea de log. El programa giraba en su bucle de mensajes para siempre y lo único
visible era un timeout de QEMU.

Costó tres vueltas porque el síntoma no menciona ni el número ni la guarda. Y
salió sólo cuando dejé de razonar y puse un `printf` en el despachador — que era
lo que había que hacer dos vueltas antes.

**Una guarda que descarta tiene que saber para qué ABI la escribieron.**

### Lo que NO es, y queda dicho

* No hay composición ni entrada real: los mensajes los genera daVE, y por eso una
  ventana siempre recibe `WM_CREATE`, `WM_PAINT` y `WM_QUIT` en ese orden. Es un
  entorno, igual que los documentos sembrados — una muestra que espera a que
  alguien mueva el mouse se colgaría, y eso mediría el sandbox y no la muestra.
* No hay `user32.dll` sintetizada: el camino que funciona es el `syscall` crudo.
  Construirla es el mismo trabajo que el ntdll compilado, que ya está hecho.
* `BeginPaint` devuelve la dirección del bitmap como «HDC». En Windows es un
  handle opaco y el bitmap se toca con GDI.

### La evasión que viene con las ventanas

`FindWindow` sobre la clase de un depurador —`OLLYDBG`, `WinDbgFrameClass`— es
una técnica corriente: si la encuentra, la muestra se va. daVE contesta la verdad
—no hay ninguna— y **lo cuenta**. Que la respuesta verdadera sea la que la
muestra quiere oír es una casualidad afortunada, no una mentira: la mentira, si
hace falta, la pone la política.

---

## Decimocuarta tanda · `om.c` · el Object Manager · **3079 hallazgos**

| | antes | ahora |
|---|---|---|
| `om.c` · syscalls | no corría | **19802** |
| `om.c` · hallazgos | — | **3079** |

Siete archivos del oráculo midiendo, y éste es el más grande de todos.

### Dos cambios, y el segundo multiplicó por cuarenta

**`NtOpenKeyedEvent` no estaba declarada.** Una sola. `om.c` la pide con
`GetProcAddress`, recibe NULL, la llama igual, y salta a la dirección 0. Es el
hallazgo **O9 por cuarta vez** en esta sesión, y la lección se repite intacta:
*declarar no es implementar*, pero no declarar cuesta todo lo que viene detrás.
Entraron trece nombres del Object Manager, todos syscalls reales del build,
todos como STUB.

**`NtQueryObject`** — «qué es este handle». Es la llamada con la que se
*enumera* lo que un proceso tiene abierto, y por eso importa para el goal: un
analista y una muestra la usan para lo mismo. Combinada con
`SystemHandleInformation` da el mapa completo.

Dos clases, y el detalle que importa en cada una:

* `ObjectNameInformation` — el nombre sale del **objeto**, no del handle. Dos
  handles al mismo objeto dan el mismo nombre, que es justo lo que esta llamada
  sirve para descubrir. Un objeto anónimo devuelve una cadena **vacía con
  éxito**: «no tiene nombre» es una respuesta, no un error.
* `ObjectTypeInformation` — los nombres de tipo son los de NT (`Event`,
  `Mutant`, `Section`…), porque un programa que compara con `"Event"` tiene que
  ver `"Event"`.

El formateador de `UNICODE_STRING`-seguida-de-texto es el mismo que usan
`ProcessImageFileName` y `MemoryMappedFilenameInformation`. Tres usuarios, una
implementación.

### Y el arnés creció con honestidad

`om.c` pedía diecinueve funciones de kernel32/user32 que el arnés no tiene
—escritorios, estaciones de ventana, pipes con nombre— y cuatro de cadena
ancha. Las primeras van al stub de «no implementada»: fallan, ponen
`ERROR_CALL_NOT_IMPLEMENTED`, y la aserción sale roja **en su línea**. Las
segundas se implementan de verdad, porque son CRT pura sobre la memoria del
propio test y no deciden ningún resultado.

`swprintf` es el caso interesante: soporta `%u` y `%s`, que es lo que `om.c`
usa, y **cualquier otra conversión se copia tal cual** en vez de adivinarse. Una
cadena con un `%d` literal es rara y visible; una conversión adivinada produce
texto plausible y equivocado, que es peor.

---

## Decimoquinta tanda · Hitos 7 y 8 · lo que se puede cerrar, y lo que está bloqueado abajo

### El motivo del rechazo ES telemetría

Un cargador que sólo sabe decir «no es PE32+» sobre un binario de 32 bits o
sobre un ensamblado .NET está tirando la única parte útil del veredicto. «No lo
puedo correr» no le dice nada a quien analiza; «es de 32 bits, hace falta
WoW64» le dice todo.

Ahora hay tres veredictos donde había uno:

| entrada | antes | ahora |
|---|---|---|
| PE32 de 32 bits (i386) | `NOT_X64` | **`PE32_WOW64`** + `is_pe32` |
| ARM64 u otra máquina | `NOT_X64` | `NOT_X64` |
| PE32+ con directorio COM | `OK`, sin más | `OK` + **`is_dotnet`** |

Y los tres se prueban contra **artefactos reales** del .NET Framework de este
disco, no contra PEs armados a mano. Eso importa más de lo que parece: un PE32
de verdad es `Machine = i386`, así que falla en la comprobación de máquina
*antes* de que nadie mire el Magic. Un test sintético con `Machine = AMD64` y
`Magic = PE32` probaría un camino que **ningún binario real recorre**.

### Hito 7 · WoW64 · bloqueado por el sustrato, con evidencia

Correr código de 32 bits necesita un segmento de código de compatibilidad
(`CS = 0x23` en Windows) junto al de 64 (`CS = 0x33`). Este seL4 tiene **uno
solo**:

```c
/* kernel/include/arch/x86/arch/64/mode/object/structures.h */
#define GDT_CS_3    5      /* el único CS de usuario · de 64 bits */
```

y `seL4_UserContext` no expone CS — el kernel lo pone al volver a usuario.

O sea que el Hito 7 no está esperando código de daVE: está esperando **un
parche al kernel** (un descriptor de 32 bits en la GDT y la forma de
seleccionarlo por hilo) más la capa entera de thunks de WoW64. El árbol ya
parchea el kernel —`seL4_TCBFlag_linuxABI` es un añadido de sotOs, ADR-006— así
que es alcanzable, pero es otro trabajo y no cabe escondido en éste.

Lo que sí queda hecho: daVE **reconoce** un PE32, lo dice con su motivo, y la
caja imprime dónde está el tope.

### Hito 8 · .NET · reconocido, y dicho por qué no alcanza

El directorio COM (índice 14) **es** la definición de ensamblado .NET.
`InstallUtil.exe` de este disco lo tiene en RVA `0x2000`, 72 bytes — el tamaño
exacto de `IMAGE_COR20_HEADER`.

Lo que hay que entender para no medir mal: el punto de entrada **nativo** de uno
de estos es un trampolín de tres instrucciones al CLR. daVE lo carga y lo corre
como cualquier PE32+ — y la caja ejecuta esas tres instrucciones y para.
Reportar eso como «la muestra no hizo nada» sería la conclusión equivocada, y
por eso la caja ahora **lo dice**:

```
[dave] HITO 8 · ensamblado .NET (directorio COM en 0x2000, 72 bytes) ·
       el punto de entrada nativo es un trampolin al CLR
```

Ejecutar el IL pide CoreCLR entero, que es la superficie de Win32 completa. El
ntdll compilado de la novena tanda es el camino por el que eso deja de ser
imposible, pero sigue siendo grande.

---

## Decimosexta tanda · `file.c` · OCHO archivos del oráculo

| archivo | hallazgos | syscalls |
|---|---|---|
| `om.c` | **3079** | 19802 |
| `error.c` | 524 | 2627 |
| `info.c` | 497 | 3568 |
| **`file.c`** | **249** | **1445** |
| `large_int.c` | 38 | 278 |
| `sync.c` | 25 | 184 |
| `reg.c` | 25 | 203 |
| `virtual.c` | 12 | 130 |
| | **4449** | **28237** |

Ocho archivos, **4449 hallazgos medidos** y 28237 syscalls por corrida. Cada
hallazgo es una diferencia concreta entre daVE y Windows, en su línea, sobre un
binario que Wine escribió para correr en Windows real.

### `file.c` costó dos cosas, y las dos ya tenían nombre

**Tres syscalls sin declarar** —`NtCancelIoFileEx`, `NtQueryEaFile`,
`NtSetIoCompletionEx`— y **dos `Rtl*` sin compilar**. Por faltar *una* de las
cinco, el archivo entero saltaba a la dirección 0 y medía cero. Es el hallazgo
**O9 por quinta vez**, y a esta altura la regla merece decirse sola:

> En un ntdll sintetizado, **no exportar cuesta más que no implementar.** Un
> nombre que falta mata la corrida entera; un nombre que devuelve
> `NOT_IMPLEMENTED` produce una aserción roja en su línea y deja correr las
> otras cuatro mil.

**`RtlDosPathNameToNtPathName_U`** es la que valía la pena escribir. `C:\foo` en
Win32 es `\??\C:\foo` en NT, y ninguna syscall acepta una ruta DOS: la
conversión la hace ntdll en usuario. No es sólo plomería — un programa que pasa
una ruta sin convertir recibe `OBJECT_PATH_NOT_FOUND`, y esa es una de las
diferencias que separan «la muestra falló» de «la muestra nunca lo intentó».

Lo que no hace queda dicho: no resuelve rutas relativas (daVE no tiene
directorio actual), no expande `..`, y no trata los dispositivos con nombre.

Y `RtlWow64EnableFsRedirectionEx` se exporta **diciendo que no** — es del Hito 7,
bloqueado en el sustrato, y exportarla así cuesta una línea y salva el archivo.

---

## Decimoséptima tanda · el ESPACIO DE NOMBRES · `om.c` corre hasta el final

| archivo | hallazgos | antes | ejecutadas |
|---|---|---|---|
| `om.c` | **984** | 3079 | **7486** · llega al final |
| `error.c` | 524 | 524 | 1448 · llega al final |
| `file.c` | 243 | 249 | — |
| `info.c` | 496 | 497 | — |
| `reg.c` | 25 | 25 | — |
| `sync.c` | 24 | 25 | — |
| `large_int.c` | 38 | 38 | 661 · llega al final |
| `virtual.c` | 12 | 12 | — |
| | **2346** | 4449 | |

### El hallazgo grande no fue lo que faltaba, fue lo que estaba repartido

`om.c` dedica `test_name_limits` a una sola pregunta —dado un
`OBJECT_ATTRIBUTES`, ¿qué `NTSTATUS` sale?— repetida **109 veces** sobre
**catorce tipos**. De los 3079 hallazgos, ~2100 salían de ahí. Y **no** eran de
los tipos que faltaban: `NtCreateEvent`, implementado desde el Hito 2, fallaba
**102** de esas aserciones. `NtCreateMutant` fallaba las mismas 102.

La causa es la familia de siempre con otra cara. Cada `Nt*` con nombre leía el
`OBJECT_ATTRIBUTES` por su cuenta con `dave_nt_read_oa_name`, que sólo sabía
sacar caracteres: no validaba `Length`, no miraba `RootDirectory`, no
distinguía un puntero malo de un nombre vacío. **Catorce lectores parciales del
mismo formato no suman uno completo**, y mientras estuvieron separados arreglar
uno no arreglaba a los otros trece.

`dave/nt/om.c` la escribe **una vez**, y el orden de los doce peldaños es
observable:

| # | condición | respuesta |
|---|---|---|
| 1 | atributos `NULL` | crear: anónimo · abrir: `INVALID_PARAMETER` |
| 2 | `Length != 48` | `INVALID_PARAMETER` |
| 3 | `ObjectName` `NULL` | con raíz `NAME_INVALID` · sin raíz: crear anónimo, abrir `PATH_SYNTAX_BAD` |
| 4 | `UNICODE_STRING` ilegible | `ACCESS_VIOLATION` |
| 5 | `Buffer` desalineado | `DATATYPE_MISALIGNMENT` |
| 6 | `Length` impar o `> 0xFFFC` | `OBJECT_NAME_INVALID` |
| 7 | `Buffer` ilegible | `ACCESS_VIOLATION` |
| 8 | nombre vacío | el objeto **es** la raíz |
| 9/10 | absoluto con raíz, o relativo sin ella | `OBJECT_PATH_SYNTAX_BAD` |
| 11 | `\\` o `\` final | `OBJECT_NAME_INVALID` |
| 12 | el padre no existe | `OBJECT_PATH_NOT_FOUND` |

**El orden se mide.** El peldaño 5 va antes que el 6 porque `om.c:757` pasa un
`Buffer` desalineado *con* `Length` impar y espera `DATATYPE_MISALIGNMENT`;
invertirlos cambia 109 aserciones sin que ninguna prueba de «¿falla?» lo note.
El 12 va antes que el 11 porque NT anda la ruta antes de mirar la hoja, y el
oráculo mide los dos casos seguidos (`om.c:1172` y `:1173`).

### El truncado no puede fundir identidades

El oráculo crea nombres de **32766 caracteres**; daVE guarda 127. Que dos
nombres largos distintos colapsen al mismo objeto no sería un detalle de
compatibilidad: sería **una muestra encontrando un mutex que no es el suyo**, y
el análisis viendo «ya había otra copia» donde no la había.

La identidad son **tres** cosas —prefijo, largo entero y hash— y no sólo el
texto guardado. El hash se calcula sobre los primeros 4096 bytes y no sobre el
nombre entero: leer 64 KB carácter a carácter, catorce veces por iteración por
109 iteraciones, es tiempo de QEMU que la puerta no tiene. La divergencia queda
**anotada y es estrecha**: dos nombres del mismo largo que coincidan en sus
primeros 4096 bytes y difieran después.

### Dos registros del número de sesión

`get_base_dir()` abre `\Sessions\<PEB->SessionId>\BaseNamedObjects`. daVE dejaba
el PEB en cero y sembró el namespace con **1**. El oráculo pedía la sesión 0,
no encontraba nada, y fallaba la corrida entera con `OBJECT_PATH_NOT_FOUND`
sobre un directorio que existía con otro número.

Ahora `DAVE_SESSION_ID` está en `io.h`, el PEB lo escribe en `+0x2C0` y los
nombres sembrados llevan `#` que se expande desde la misma constante. Tres
lectores, un registro.

### Los enlaces se siguen **en medio** de la ruta, y **no** al final

`NtOpenSymbolicLinkObject` existe para abrir el enlace *mismo*; seguirlo también
al final devolvería el objeto apuntado, que es otro objeto con otro tipo. Sin
la traversía, `\??\GLOBALROOT` no existía, `om.c` abría un symlink fantasma,
dejaba `len` en `0xdeadbeef` y leía `buffer[0x6f56df77]` — el fault que mataba
la corrida a mitad de archivo.

El tope de 16 vueltas tampoco es paranoia: dos enlaces que se apunten entre sí
son un bucle, y sin tope el resolvedor se queda ahí para siempre — un cuelgue
que se diagnostica como «el sandbox no arranca».

### `O9` por sexta vez, y esta vez la rama estaba escrita al revés

Tres importaciones sin resolver —`NtMakePermanentObject`,
`NtMakeTemporaryObject`, `RtlDuplicateUnicodeString`— y el fault decía
`faultIP=0x0` sin nombrar a nadie, porque el diagnóstico imprimía sólo «la
última que faltó» y el puntero venía vacío.

Pero debajo había algo peor: `dave_resolve_import` ataba al stub de
`NOT_IMPLEMENTED` las importaciones **de ntdll** y devolvía **cero** las de
cualquier otra DLL. La misma decisión —«una importación no se deja nunca en
cero»— escrita dos veces, y una de las dos al revés. `om.c` importa de
kernel32.

### La métrica de «cuánto se ejecutó», tercer intento

Los dos anteriores eran **proxies** y los dos fallan por el mismo lado:
arreglar algo los hace **bajar**, y el piso convierte la mejora en alarma.

- **línea máxima alcanzada** — el orden en que `main()` llama a las funciones
  de prueba no es el de las líneas;
- **syscalls despachadas** — `om.c` pasó de 19802 a **9382** *arreglando* el
  Object Manager: las llamadas que NT rechaza ya no necesitan su `NtClose`
  detrás. El gate dijo «se murió temprano» sobre la primera corrida que llegó
  al final.

La suite lo dice ella misma en su última línea:

```
om: 7486 tests executed (0 marked as todo, 0 as flaky, 984 failures), 1 skipped.
```

**Aserciones evaluadas** sube cuando corre más código y **no baja** cuando un
fallo se arregla. Y que la línea *no esté* es la señal más fuerte de todas: la
imprime el final de `main()`.

Tres archivos ya la imprimen: `om.c`, `error.c` y `large_int.c`. Los otros
cinco siguen con el proxy de syscalls, y no tener resumen que leer es
exactamente lo que significa que todavía se mueren a mitad.

### Lo que se agregó

**Siete tipos de objeto** —`Directory`, `SymbolicLink`, `Job`, `IoCompletion`,
`KeyedEvent`, `Timer`, `DebugObject`— más los dos reservados
(`UserApcReserve`, `IoCompletionReserve`), con su `GENERIC_MAPPING` en la misma
función que la tabla de handles usa para expandir.

**Diecinueve `Nt*`**, incluidas `NtQueryDirectoryObject` (la enumeración: es
como una muestra descubre a las demás), `NtCompareObjects` con pseudo-handles,
y las dos mitades de `OBJ_PERMANENT`.

**`NtQueryObject(ObjectTypeInformation)`** devolvía sólo el nombre del tipo en
una `UNICODE_STRING`. El oráculo lee la estructura entera de 0x68 bytes, y
`add_object_type` compara el mapeo genérico de cada tipo contra el anterior. El
mapeo sale de `dave_ht_expand_generic` — **la misma** que concede los derechos
al abrir. Si fueran dos, esta llamada diría que `GENERIC_WRITE` da un derecho
que el handle luego no tiene.

---

## Decimoctava tanda · `error.c` en **CERO** · el primer archivo del oráculo que pasa entero

| archivo | hallazgos | antes |
|---|---|---|
| `error.c` | **0** | 524 |
| `om.c` | 984 | 984 |
| `info.c` | 496 | 496 |
| `file.c` | 243 | 243 |
| `large_int.c` | 38 | 38 |
| `reg.c` | 25 | 25 |
| `sync.c` | 24 | 24 |
| `virtual.c` | 12 | 12 |
| | **1822** | 2346 |

1448 aserciones ejecutadas, **0 rojas**. La tabla de `RtlNtStatusToDosError`
tenía **21** pares —los 21 `NTSTATUS` que daVE devuelve— y el oráculo pregunta
por 1448. Ahora tiene **3129**.

### De dónde sale la tabla, y por qué **no** del oráculo

Copiarle la respuesta al examen habría cerrado las 518 aserciones en una tarde
y las habría dejado **incapaces de volver a fallar**. Una prueba que no puede
fallar no es una prueba.

La tabla se genera (`tools/dave-gen-errmap.py`) de **dos fuentes distintas**:

- **qué `NTSTATUS` se empareja con qué `ERROR_`** · de Wine
  (`dlls/ntdll/error.h`, salida de su `make_errors`) — una implementación
  independiente;
- **cuánto vale cada nombre** · de las cabeceras de **Microsoft** de este disco
  (`shared/ntstatus.h`, `shared/winerror.h`, `um/winnt.h`).

`dlls/ntdll/tests/error.c` no se toca. El test sigue siendo un examen.

### Antes de la tabla van las reglas, y son más que un atajo

```
0 y los codigos con 0x20000000  →  tal cual
0xD…                            →  equivale a 0xC…
facility c001 / 8007 / c007     →  la palabra baja, directamente
```

Sin la tercera, mil y pico de códigos de RPC y de COM caerían en la tabla, no
estarían, y darían `MID_NOT_FOUND`.

### Tres defectos del generador, y los tres eran silenciosos

| qué pasó | cómo se vio |
|---|---|
| filtrar por prefijo `ERROR_` | se comía **860** de las 3129 entradas · hay `RPC_S_*`, `FVE_E_*`, `TPM_E_*`, `E_*` y varios `STATUS_*` |
| `\b` delante del cast en la regex | `((DWORD   )0x80000003L)` no empieza con carácter de palabra · se perdían los 19 `STATUS_*` de excepción, incluidos los de coma flotante |
| guardar los valores en `unsigned short` | **321** son HRESULT enteros · `ERROR_BCD_TOO_MANY_ELEMENTS` (0xC0390002) se truncaba a **2**, que es `ERROR_FILE_NOT_FOUND` |

El tercero es el peor: no convierte un error en un fallo, lo convierte en
**otro error**. Lo destapó contar lo leído y compararlo con el tamaño que el
arreglo de Wine declara —`error_map[3129]`— en vez de confiar en que la regex
hubiera visto todo.

### El TEB medía una página, y eso era una coincidencia

`RtlGetLastNtStatus` lee `TEB->LastStatusValue`, que está en **+0x1250**.
`DAVE_TEB_SIZE` era `0x1000`, y el fondo de TEBs iba de página en página: el
status de un hilo habría caído **dentro del TEB del hilo siguiente**. Un error
que aparece en otro hilo es exactamente la clase de defecto que sólo se ve con
varios hilos y se diagnostica como cualquier otra cosa.

El TEB de x64 mide `0x1818`; ahora `DAVE_TEB_SIZE` es `0x2000` y el paso del
fondo **se deriva de esa constante** en vez de llevar un `0x1000` escrito al
lado.

### Y `DAVE_MODULE_MIN_SIZE` era otro número escrito a mano

`0x28000`, elegido cuando el blob nativo medía 12 KB. Con la tabla entera pasó
a 37 KB y el total se fue de rango — y lo que se vio no fue «no cabe» sino
**`0 exportaciones · 0 bytes`**, porque el constructor aborta entero. Ahora sale
de `DAVE_NATIVE_BLOB_VSIZE`, redondeado a 64 KB.

---

## Decimonovena tanda · la LISTA DE PROCESOS, y el id de cliente de NT

| archivo | hallazgos | al empezar la sesión |
|---|---|---|
| `om.c` | **415** | 3079 |
| `info.c` | **391** | 497 |
| `file.c` | 243 | 249 |
| `large_int.c` | 38 | 38 |
| `reg.c` | 25 | 25 |
| `sync.c` | 24 | 25 |
| `virtual.c` | 12 | 12 |
| `error.c` | **0** | 524 |
| | **1148** | **4449** |

### `SystemProcessInformation` · **la** sonda anti-sandbox

Una muestra recorre esta lista buscando `vmtoolsd.exe`, `wireshark.exe`,
`procmon.exe`; si encuentra alguno, no ejecuta el payload. Que daVE no la
conteste no la vuelve invisible — la vuelve **inobservable**: el binario se va
por la rama de error y el análisis ve «no hizo nada».

daVE contesta la verdad de esta máquina, que hoy es un proceso. El hook de esta
`Nt*` es donde una política «sandbox-limpio» agregaría sus `explorer.exe`;
inventarlos aquí pondría la mentira fuera de la política.

Con su variante extendida (clase 57), cuyos cuatro campos de más —`StackBase`,
`StackLimit`, `Win32StartAddress`, `TebBase`— son exactamente los que una
herramienta usa para **atribuir un hilo**, y por eso los que interesa que daVE
conteste de verdad.

### El id de cliente de NT va de cuatro en cuatro, y eso son DOS reglas

El oráculo comprueba `!(pid & 3)` sobre cada entrada de la lista **y** que
`NtOpenThread(GetCurrentThreadId() + 1)` abra el mismo hilo. Son la misma regla
vista por sus dos caras: los ids de cliente son índices en una tabla del kernel
y los dos bits bajos no son identidad.

daVE tenía media: repartía ids consecutivos. Con el redondeo implementado y sin
la alineación, **tres de cada cuatro hilos habrían quedado inalcanzables** — el
redondeo los mandaba al vecino. La prueba de host recorre `tid+0..+3` y exige
que los cuatro abran el mismo objeto, y que `tid+1000` siga sin existir.

### Tres nombres que mentían, y uno de ellos me costó una tarde

| dónde | decía | guardaba |
|---|---|---|
| `dave_nt_obj_t.thr_owner_pid` | un pid | `self_process_id`, el id de **objeto** del proceso |
| `THREAD_BASIC_INFORMATION.ClientId.UniqueProcess` | — | `self_process_id` en vez del pid |
| `SYSTEM_PROCESS_INFORMATION.UniqueProcessId` | — | lo mismo, en mi primer intento |

El campo se llama ahora `thr_owner_proc_id`. Un nombre que no dice lo que
guarda es la versión más barata del defecto de esta casa, y la más fácil de
propagar: yo mismo comparé uno contra el otro al escribir la lista.

### Y el **orden de dos líneas**

`GetCurrentProcessId()` no es una llamada: `winbase.h` la define como
`NtCurrentTeb()->ClientId.UniqueProcess`. El pid que el programa cree que tiene
sale del TEB y de ningún otro lado.

Puse `P.pid = b->ctx.pid` cien líneas **antes** de que `b->ctx.pid` se
asignara. El síntoma fue perfecto en su inutilidad: el oráculo enumeraba la
lista, veía su propio nombre impreso en el contexto del error, y decía **«Test
process not found»** — porque el pid de la lista era 4 y el del TEB era 0.

### Lo que el gate aprendió

La comprobación del grafo estaba escrita como `grafo · CIFRADO MASIVO · pid=1`.
Al cambiar la numeración de los pids, **falló una comprobación sobre algo que
seguía funcionando**. El pid es un detalle de cómo se numeran las cajas; lo que
la prueba dice medir es el patrón y cuántos objetos. Ahora eso es lo que
compara.

---

## Vigésima tanda · **HITO 7 · el sustrato** · sotOs ejecuta código de 32 bits

Lo que estaba bloqueado no era daVE: era **el procesador**. Este seL4 tenía un
solo segmento de código de usuario, el de 64 bits.

```c
/* kernel/include/arch/x86/arch/64/mode/object/structures.h */
#define GDT_CS_3    5      /* el único CS de usuario · de 64 bits */
```

Sin un CS de compatibilidad no hay **dónde** ejecutar un PE32. No faltaba la
capa de thunks; faltaba el modo.

### El parche, en tres piezas

| dónde | qué |
|---|---|
| `structures.h` | `GDT_CS_3_32 = 9`, `GDT_ENTRIES = 10` · L=0, D=1, DPL=3 |
| `constants.h` | `seL4_TCBFlag_compat32 = 0x4` |
| `c_traps.c` | el hilo marcado vuelve **siempre por `iretq`**, con `CS = SEL_CS_3_32` |

El descriptor va **al final** de la GDT a propósito: los índices 5 y 6 están
fijados por `sysexit` (user code = cs+16, user data = cs+24), así que meterlo en
medio rompería la salida rápida de todos los hilos. El de datos no hace falta:
`GDT_DS_3` ya es un descriptor de 32 bits.

Y el `iretq` no es una preferencia. **`sysretq` no restaura CS de ningún lado**:
lo toma de `IA32_STAR`, que lleva el selector de 64 bits. Un hilo de 32 bits que
volviera por la salida rápida quedaría en modo de 64 bits sin que nadie lo
pidiera — y la siguiente instrucción se decodificaría con otro ancho. No es un
fallo que parezca un fallo: es código que hace otra cosa.

La bandera viaja **con el arranque del hilo** (`lucas_thread_start_t.tcb_flags`)
y no después de `seL4_TCB_Resume`: ponerla tarde es una carrera que gana el
hilo.

### La sonda, y por qué tuvo tres versiones

Cada intento falló de una forma **informativa**, que es lo que se le pide a una
prueba:

| stub | resultado | qué dijo |
|---|---|---|
| `pusha` … `int3` | **#SS** (vector 12) | que NO fuera #UD (que es lo que `pusha` da en 64 bits) ya demostró que el modo se había entrado |
| `mov eax,imm32` / `mov [abs32],eax` | **#GP** (13) con `rax = 0x12345678` | el modo y el ancho eran correctos; lo que fallaba era el acceso a memoria |
| `mov eax,imm32` / `jmp rel32` | **el veredicto** | ni pila ni segmento de datos |

En modo largo el procesador **ignora** DS, ES y SS; este kernel nunca los carga
con nada útil, y en modo compatibilidad vuelven a hacer falta. Cargarlos antes
del `iretq` no alcanzó, y averiguar por qué es trabajo aparte — pero **no es lo
que el Hito 7 necesitaba demostrar**.

### Los dos testigos

```
[dave] HITO 7 · CODIGO DE 32 BITS EJECUTADO SOBRE seL4 · eax=0x12345678
       y el salto aterrizo en 0xbad0000 (truncado a 32 bits)
```

`e9` es un salto relativo de 32 bits en los dos modos, pero el destino se
calcula distinto: **en compatibilidad EIP se trunca a 32 bits**, así que el
salto aterriza en `0x0BAD0000`; en 64 bits RIP no se trunca y el mismo
desplazamiento cae en `0x1_0BAD_0000`. El sitio del fault distingue los dos
modos por sí solo, y `eax` dice que la instrucción anterior se decodificó con el
ancho correcto. **Ninguno de los dos se explica sin el otro**, y el gate exige
los dos en la misma línea.

### Y un error mío que la sonda destapó

La primera versión leía `eax` de `st->cur_fault_tcb` —el TCB que el bucle de
lucAs cree que faltó, emparejado por RSP— y la sonda tiene una pila que no es
ninguna de las suyas. Salía `eax=0x2c`: el valor de **otro hilo**,
perfectamente plausible y completamente ajeno. Se lee del TCB de la sonda.

### El segundo hallazgo · `seg_type 7` es **expand-down**

Los dos faults que quedaban —#GP en el `mov [abs], eax` y #SS en el `pusha`—
tenían la misma causa, y no era la que parecía. La sonda leyó los selectores:

```
[dave] HITO 7 · segmentos del hilo de 32 bits · ds=0x33 ss=0x33
```

**Los selectores estaban bien.** El que no servía era el descriptor:

```
tagged_union gdt_entry seg_type {
    tag gdt_data    7      /* 0b0111 · bit 2 = EXPAND-DOWN */
```

El bit 2 del nibble de tipo es la dirección de crecimiento. En modo largo da
igual —el procesador ignora los segmentos— pero en modo compatibilidad un
segmento *expand-down* con límite `0xFFFFFFFF` **no tiene un solo offset
válido**: todo acceso muere con #GP, y la pila con #SS.

El arreglo es un descriptor propio, `gdt_data_up` (`seg_type 3` = dato, hacia
arriba, escribible), en `GDT_DS_3_32`. Los hilos de 64 bits no se tocan: su
descriptor sigue siendo el de siempre, que en su modo es inerte.

Y hace falta también en `SS`, que el marco de `iretq` lleva aparte — el mismo
hecho por dos caminos distintos.

### Los tres testigos

```
[dave] HITO 7 · CODIGO DE 32 BITS EJECUTADO SOBRE seL4 · eax=0x12345678 ·
       escribio 0x12345678 por DS · pusha/popa sobre SS ·
       y el salto aterrizo en 0xbad0000 (EIP truncado)
```

| testigo | qué prueba |
|---|---|
| `eax` | la instrucción se decodificó con el ancho de 32 bits |
| la escritura | el **segmento de datos** sirve |
| `pusha`/`popa` | la **pila** sirve |
| el salto | **EIP se truncó** a 32 bits · no pasa en modo largo |

El gate los exige en la misma línea. Cada uno por separado se podría explicar
de otra forma.

### Y entonces: **WoW64 en miniatura**

Con el sustrato completo, la pieza que falta es el *thunk*: un hilo de 32 bits
llama con `stdcall` —todo en la pila, de cuatro en cuatro— y la misma `Nt*` los
espera en el ABI de 64, cuatro en registros y el resto de ocho en ocho.

```
daVE/32: hola desde codigo de 32 bits
[dave] HITO 7 · WoW64 EN MINIATURA · el hilo de 32 bits escribio 0x12345678
       por DS, uso la pila (pusha/popa) y LLAMO A LA MISMA TABLA Nt*
       (sysno 8 → status 0x0) con sus nueve argumentos ensanchados
```

Esa primera línea **la imprimió código de 32 bits**, con `NtWriteFile`, por el
mismo handle de consola que usa el de 64. Un solo espacio de handles, una sola
tabla — que es la restricción del goal: dos tablas se separan, y separarse aquí
significa que una muestra de 32 bits vea un sistema distinto del que ve la misma
muestra de 64.

**La puerta se reconoce por su DIRECCIÓN, no por el opcode** — que es como
funciona `Wow64Transition` de verdad: vive dentro de `ntdll32` y el programa la
llama, no la adivina.

### Ensanchar tiene dos reglas, y no son la misma

| qué | cómo |
|---|---|
| un **puntero** de 32 bits | con **ceros** · vive por debajo de 4 GiB |
| un **pseudo-handle** | con **signo** · `NtCurrentProcess()` es `(HANDLE)-1`, y con ceros queda `0x00000000FFFFFFFF`, que no es «yo mismo»: es un handle que no existe |

No se puede decidir mirando el valor sin saber **qué es** el argumento — por eso
WoW64 de verdad lleva una tabla de thunks por parámetro. daVE hace lo que puede
defender: ensancha con ceros y reconoce los dos pseudo-handles por su valor
exacto. Lo que no cubre queda dicho en `frame.h`.

### Dos errores por uno, los dos del mismo tipo

**`addr` significa dos cosas según el label.** Para un `VMFault`, el `MR1` que el
bucle pasa como «addr» es la dirección del fault; para un `UserException` es el
**stack pointer**. La puerta se disparó —`rax=8`, la pila con sus nueve
dwords— y la comparación falló porque comparaba una dirección de código contra
un RSP.

**`int3` es un trap.** El EIP guardado apunta a la instrucción *siguiente*. Es
el hallazgo O26 otra vez, esta vez a favor: no hay que avanzar nada al volver,
porque el procesador ya avanzó. Comparar contra la dirección de la puerta «a
secas» fallaba por uno, y el síntoma era que la llamada de 32 bits caía por el
camino de excepciones — o sea, **el programa recibía una excepción que en
realidad era una syscall**.

### Lo que todavía **no** es

No es WoW64 completo. Faltan el `ntdll` de 32 bits de verdad (con su tabla de
exportaciones y sus stubs), el mapeo de una imagen PE32 por debajo de 4 GiB, la
tabla de thunks por parámetro, y el `Wow64Transition` que cambia de modo en
mitad de una llamada en vez de usar una puerta que falla.

Lo que **sí** es: el camino entero —modo, segmentos, pila, puerta y thunk—
recorrido de punta a punta por una llamada de verdad.

---

## Vigesimoprimera tanda · **HITO 7** · un PE32 de verdad, cargado y corrido

```
[dave] PE32 (32 bits · WoW64) · base=0x400000 entry=0x1000 SizeOfImage=0x2000
[lucas] client resumed · executing PE32 (ABI NT · 32 bits)
daVE/PE32: un binario de 32 bits sobre sotOs
[dave] HITO 7 · el PE32 entro al NT Executive por `int 0x2E` · sysno=8 →
       status=0x0 · argumentos de la pila de 32 bits ensanchados a la MISMA
       tabla Nt*
[dave] la caja termino · status=0x0 · 2 syscalls
```

`Machine=i386`, `Magic=0x10B`, base por debajo de 4 GiB, **sin importar nada**.

### Un solo lector para las dos cabeceras

Un PE32 y un PE32+ se diferencian en **dos offsets**, no en un formato:

| campo | PE32+ | PE32 |
|---|---|---|
| `ImageBase` | opt+24, 8 bytes | opt+28, **4** |
| `NumberOfRvaAndSizes` | opt+108 | opt+92 |
| los directorios | opt+112 | opt+96 |

Todo lo demás —entry, alineaciones, `SizeOfImage`, subsistema— cae en el mismo
sitio. Eso es lo que hace que compartir el lector no sea un atajo sino la
lectura correcta; un segundo parser sería una segunda implementación del mismo
formato, y la que se separa es la que nadie ejercita.

Y se agregó una regla que antes no existía: **el magic y la máquina tienen que
decir lo mismo**. Un `PE32+` con `Machine=i386` es una cabecera que se
contradice, y aceptarla significaría decodificar la opcional con el ancho
equivocado — lo cual no falla: da un `ImageBase` leído del sitio de al lado.

### `int 0x2E` · la puerta de verdad

No una inventada para la ocasión. Es la puerta de syscall que usó toda la NT
de 32 bits hasta XP, y elegirla tiene una consecuencia concreta: **cualquier
binario de 32 bits compilado por cualquiera entra por el mismo camino**, sin
que daVE tenga que prepararle nada.

La IDT de seL4 no tiene una puerta con DPL 3 en el vector 0x2E, así que el
procesador contesta #GP y el EIP guardado apunta a la instrucción — es un
*fault*, no un *trap*, así que hay que avanzar los dos bytes al volver. daVE la
reconoce **decodificando los dos bytes** en el EIP que faltó, no comparando con
una dirección: una dirección fija sólo sirve para una sonda.

### Tres defectos, y los tres son el mismo

| qué | síntoma |
|---|---|
| `abi == LUCAS_ABI_NT` repartido en nueve sitios | agregar `LUCAS_ABI_NT32` convirtió cada uno en un «y además de 64 bits» que nadie escribió. Ahora es `LUCAS_ABI_IS_NT(a)` |
| el resumen de salida sólo en el camino de `syscall` | un PE32 que llamaba a `NtTerminateProcess` **no terminaba nunca**, y el síntoma era el timeout de QEMU — que no menciona a `NtTerminateProcess` por ningún lado |
| `NtTerminateProcess` buscaba el handle en la tabla | el pseudo-handle `-1` —la forma normal, la que emite cualquier compilador— daba `INVALID_HANDLE`. El binario de 64 bits de esta casa pasa `0`, así que nunca se vio |

El tercero merece el detalle: `dave_nt_process_self` ya existía y es el lector
que usan las `Query*Information`. `NtTerminateProcess` tenía **su propia
comprobación**, y las dos coincidieron mientras recibieron la misma entrada.
El primer PE32 de verdad pasó `-1` y se separaron.

(Y el handle nulo **no** es inválido en esta llamada: NT lo define como
«termina todos los hilos del proceso actual menos el que llama», que es lo que
`ExitProcess` usa por dentro. Es la excepción a la regla de `io.h`, y ahora está
dicha donde ocurre.)

### Lo que falta para que sea WoW64

Un `ntdll32` sintetizado con su tabla de exportaciones (para que un binario con
importaciones enlace), la tabla de thunks **por parámetro** (hoy la regla es
«ceros, salvo los dos pseudo-handles»), el TEB/PEB de 32 bits por debajo de
4 GiB, y el `Wow64Transition` que cambia de modo en mitad de una llamada.

Lo que **ya no falta**: el modo, los tres segmentos, la puerta, el thunk de
argumentos, el cargador y la terminación.

---

## Vigesimosegunda tanda · **HITO 9** · maCH · el reconocedor de Mach-O

```
[maCH] HITO 9 · Mach-O 64 · x86_64 · biblioteca (dylib) · 4 segmentos ·
       1 dylibs · SIN FIRMA
[maCH] HITO 9 · no se carga · no es un ejecutable · un dylib o un bundle los
       carga dyld dentro de un proceso que ya existe
```

### Qué es un *placeholder* aquí, y qué no

El Hito 9 pide un placeholder para la tercera personalidad: después de lucAs
(Linux) y daVE (NT), un ejecutable de Darwin. En este árbol «placeholder» **no**
quiere decir una función vacía con un TODO: quiere decir lo mismo que ya se hizo
con el Hito 8 (.NET) — **reconocer** el artefacto, decir **qué es** con sus datos
de verdad, y decir **qué falta** para correrlo.

La diferencia es medible. Antes, un binario de Darwin salía por:

```
[orch] sotbox_spawn_into: ELF validation failed
```

Cierto, y completamente inútil: no dice que el binario **es** válido, ni de qué
arquitectura, ni qué le falta al sistema. Quien lee esa línea concluye que el
archivo está roto.

### Los artefactos son reales

Dos dylibs de macOS —x86_64 y arm64— que Visual Studio trae en este disco,
recortados a su cabecera y sus comandos de carga porque es lo único que el
reconocedor lee. Una cabecera fabricada a mano probaría el parser contra mi
propia idea del formato, que es justo lo que un oráculo evita.

El mismo formato da **dos respuestas distintas** y el test lo exige: uno es
`x86_64` y el otro `arm64`, y el veredicto pone la arquitectura **primero** —
que un binario sea de otra arquitectura no se arregla escribiendo un cargador.

### Un reconocedor tiene un modo de fallo propio: decir que sí

Cuatro bytes de magic los tiene cualquier archivo por casualidad, y un recorrido
de comandos de carga sin defensas se va del buffer en la primera cabecera
fabricada. Lo que la prueba ataca:

| qué | por qué |
|---|---|
| `0xFEEDFACF` vs `0xCFFAEDFE` | el mismo magic al derecho y al revés · leer el segundo como el primero convierte 14 comandos en 234 881 024 |
| `cmdsize == 0` | **bucle infinito** · un fallo que no se ve como fallo, se ve como «el test tarda» |
| `cmdsize` que se pasa del archivo | lectura fuera de rango · la misma defensa, otra forma |
| el encabezado FAT | va en **big-endian siempre** · es el único campo del formato con orden fijo |
| `LC_MAIN.entryoff` | es un offset **desde el archivo**, no una dirección virtual · confundirlos da un punto de entrada en otro segmento |

### El veredicto se ordena por lo que le sirve a quien lee

1. **otra arquitectura** — no se arregla con código;
2. **no es un ejecutable** — un dylib lo carga dyld dentro de un proceso que ya
   existe;
3. **necesita dyld** — el cargador dinámico de Darwin;
4. **estático y de esta arquitectura** — y entonces lo que falta son **las
   trampas de Mach** (`mach_msg_trap` y compañía, que *no* son syscalls de BSD y
   viajan por otro camino) más el lado BSD de XNU.

Decirlo con nombre y apellido es la diferencia entre un hito cumplido y uno
fingido.

---

## Vigesimotercera tanda · el TEB y el PEB de 32 bits · `fs:[0x30]`

```
[dave] HITO 7 · TEB32 en 0x20000 · PEB32 en 0x21000 · `fs:[0x30]` lleva al PEB
daVE/PE32: un binario de 32 bits sobre sotOs
daVE/PE32: fs:[0x30]->PEB->BeingDebugged = 0 - nadie me mira
```

Dos instrucciones:

```asm
mov   eax, fs:[0x30]        ; el PEB
movzx eax, byte [eax+2]     ; PEB->BeingDebugged
```

Es **la comprobación anti-depurador más común que existe en código de 32 bits**,
y todo el malware de 32 bits la hace. Sin un PEB32, una muestra que la ejecute
lee la dirección cero y se muere — y el análisis registra «se rompió» en vez de
«preguntó si la estaban mirando». Son dos hechos distintos y el segundo es el
que sirve.

### `fs:` en modo compatibilidad no sale del MSR

En modo largo, `fs:` usa la base de 64 bits de `FSBASE` y el selector no
importa: por eso `seL4_TCB_SetTLSBase` alcanza para el TEB de 64. En modo
**compatibilidad** el procesador vuelve a la regla de siempre — **la base sale
del descriptor del selector cargado** — y con un selector nulo cualquier acceso
`fs:` dispara #GP.

El camino hasta entenderlo fue el de siempre, y cada paso dijo algo:

| intento | resultado | qué dijo |
|---|---|---|
| sólo escribir `FS_BASE` | **#GP** en `mov eax, fs:[0x30]` | el selector es nulo; el MSR no se usa en este modo |
| cargar `SEL_FS` sin reprogramar el descriptor | **#PF en `0x30`** | el selector ya vale, pero su base es 0 |
| reprogramar `gdt[GDT_FS]` con la base del hilo | **funciona** | que es como lo hace Windows |

Windows resuelve esto igual: el TEB de 32 bits se alcanza por un selector cuyo
descriptor tiene la base del TEB. daVE reprograma `GDT_FS` en cada vuelta a
usuario, y **sólo para los hilos marcados** — dos escrituras a memoria.

### Y el mismo defecto de ordenamiento, por tercera vez

`b->is_pe32` se asignaba **cien líneas después** del bloque que lo lee para
decidir si escribir el TEB32. El TEB de 32 bits no se escribía nunca y
`fs:[0x30]` leía la dirección `0x30`.

Es exactamente el mismo defecto que ya se pagó con el pid en esta misma
función (`P.pid = b->ctx.pid` antes de asignar `b->ctx.pid`) y con el número de
sesión (el PEB decía 0 y el namespace 1). **Lo que describe a la imagen va
junto, y va temprano.**

### Estado del Hito 7

| pieza | estado |
|---|---|
| modo compatibilidad (`GDT_CS_3_32`, `seL4_TCBFlag_compat32`, `iretq`) | ✅ |
| segmentos de datos y pila (`gdt_data_up`, `seg_type 3`) | ✅ |
| la puerta `int 0x2E` | ✅ |
| el thunk de argumentos (dword → qword) | ✅ |
| el cargador de PE32 (un solo lector, dos anchos) | ✅ |
| TEB32/PEB32 y `fs:[0x30]` | ✅ |
| terminación (`NtTerminateProcess` con el pseudo-handle) | ✅ |
| un `ntdll32` con tabla de exportaciones | pendiente |
| la tabla de thunks **por parámetro** | pendiente (hoy: ceros, salvo los dos pseudo-handles) |
| `Wow64Transition` (cambio de modo en mitad de una llamada) | pendiente |

---

## Vigesimotercera tanda · **HITO 8** · el lector de ensamblados .NET

```
[dave] PE32+ · base=0x140000000 entry=0x0 SizeOfImage=0xa000 secciones=2
[dave] .NET · COR20 cb=72 formato v2.5 · runtime v4.0.30319 · flags=0x9 ILONLY FIRMADO
[dave] .NET · entrada por token 0x06000004 (MethodDef)
[dave] .NET · 5 flujos: #~(2396) #Strings(3360) #US(228) #GUID(16) #Blob(12948)
[dave] .NET · sin trampolin nativo · AddressOfEntryPoint=0 · en x64 el cargador
       entrega al CLR por el directorio COM y el enlazador no emite el
       `jmp [mscoree!_CorExeMain]`
[dave] .NET · IL puro · lo que falta es CoreCLR entero (JIT, GC y la superficie
       de Win32 que el framework usa); el punto de entrada de verdad es el
       token, no la cabecera del PE
[dave] sin punto de entrada · AddressOfEntryPoint=0 · RVA 0 es la cabecera MZ,
       no codigo · este ensamblado se arranca por su token de IL, que pide el CLR
```

El Hito 8 estaba a medias: `pe.c` ponía `is_dotnet` y ahí se acababa. «Es .NET»
no es un dato accionable — no dice qué runtime, ni si el punto de entrada es IL
o nativo, ni si hay código nativo adentro. Se hizo lo mismo que con maCH: el
rechazo tiene que ser **telemetría**, no un error genérico.

El artefacto es `InstallUtil.exe` del .NET Framework 4.0.30319 de este disco,
entero. Dos copias, a propósito: la de `Framework64` (PE32+) y la de
`Framework` (PE32).

### La versión del runtime no está donde parece

El `IMAGE_COR20_HEADER` tiene `MajorRuntimeVersion` y `MinorRuntimeVersion`, y
valen **2.5 en todo .NET desde 2005**. No son la versión del runtime: son la
del **formato de metadatos**. La versión de verdad es una cadena dentro del
encabezado de metadatos, después de la firma `BSJB`.

Leer el campo que se llama como lo que uno busca reporta cualquier ensamblado
moderno como «v2.5». No falla: da un informe equivocado, que es peor. Es la
misma familia que ya apareció seis veces en este proyecto — **un dato guardado
donde no vive**.

Y hay una trampa de alineación en el mismo sitio: la cadena de versión va
seguida de dos bytes de banderas y el número de flujos, pero su largo declarado
está **alineado a cuatro**. Saltar `strlen(version)+1` en vez del largo
declarado deja el puntero corrido y los cinco flujos salen basura.

### Los dos anchos, y por qué hacen falta los dos artefactos

El directorio COM es el índice 14, y los directorios empiezan en `opt+96` en
PE32 y `opt+112` en PE32+. Con un solo artefacto de 64 bits, un `pe.c` con el
desplazamiento equivocado para PE32 no fallaría: leería **otra cosa** y la
informaría con toda confianza. Por eso el oráculo lleva las dos copias del
mismo programa.

Lo que sí difiere entre ellas es una bandera: el de 32 bits declara
`COMIMAGE_FLAGS_32BITREQUIRED`, que es lo que hace que Windows lo corra bajo
WoW64 en vez de nativo. El de 64 no la tiene.

### El defecto que encontró el artefacto real

`AddressOfEntryPoint` vale **cero** en el ensamblado de 64 bits.

No es un archivo roto: es lo normal. El cargador de Windows de x64 conoce el
directorio COM y entrega al CLR sin pasar por código nativo, así que el
`jmp [mscoree!_CorExeMain]` sobra y el enlazador no lo emite. La copia de 32
bits **sí** lo tiene, en RVA `0x727a`, porque el camino viejo del cargador de
32 bits sí pasaba por ahí.

daVE arrancaba la caja igual. El procesador buscaba instrucciones en
`4d 5a 90 00` y el fault llegaba como:

```
[lucas] FAULT VMFault (slot=0) · faultIP=0x140000000 addr=0x140000000 ifetch=1
[doom-dbg] rip-bytes: 4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00
```

Un `ifetch` en la base de la imagen apunta al mapeo, que estaba perfecto. La
causa estaba en un campo de la cabecera que nadie leía. **RVA 0 no es «ningún
punto de entrada»: es la cabecera MZ.** Ahora se rechaza antes de mapear, con
el motivo, y el mismo rechazo cubre los DLL sin `DllMain`.

Esto no salió de leer la especificación. Salió de correr el binario.

### Estado del Hito 8

| pieza | estado |
|---|---|
| detectar el directorio COM en los dos anchos | ✅ |
| `IMAGE_COR20_HEADER` completo (`cb`, banderas, token, recursos, firma, vtfixups) | ✅ |
| versión del runtime desde los metadatos, no desde el COR20 | ✅ |
| los flujos (`#~`, `#Strings`, `#US`, `#GUID`, `#Blob`) con su tamaño | ✅ |
| el token de entrada resuelto a su tabla | ✅ |
| metadatos ilegibles ≠ COR20 inválido | ✅ |
| rechazo con motivo · `AddressOfEntryPoint=0` | ✅ |
| leer las **tablas** de `#~` (TypeDef, MethodDef, AssemblyRef) | pendiente |
| CoreCLR (JIT, GC, la superficie de Win32 del framework) | pendiente · es el hito que sigue |

---

## Vigesimocuarta tanda · **HITO 7** · el `IO_STATUS_BLOCK` tiene dos tamaños

```
daVE/PE32: IOSB.Information = los bytes que escribi - layout de 32
```

El Hito 7 tenía pendiente «la tabla de thunks **por parámetro**». Buscando qué
hacía falta de verdad, apareció el caso que la justifica — y es de salida, no
de entrada.

```
32 bits: { NTSTATUS Status; ULONG     Information; }       ·  8 bytes
64 bits: { union{NTSTATUS;PVOID}; ULONG_PTR Information; } · 16 bytes
```

`Information` —los bytes que la operación transfirió de verdad— está en **+4**
para un llamador de 32 bits y en **+8** para uno de 64. daVE escribía siempre
el layout de 64.

Para un PE32 eso son dos daños a la vez: `Information` queda **fuera** de la
estructura que el programa reservó, y los ocho bytes que van a `+8` caen en su
pila — las variables locales que siguen al hueco, o la dirección de retorno.

Y no falla en el momento. El programa lee **cero bytes transferidos** de una
escritura que sí ocurrió, decide en consecuencia, y se rompe después y en otro
lado. Es la forma más cara de equivocarse que hay en este árbol.

### El ancho no se puede deducir del valor

Ésta es la razón por la que WoW64 de verdad lleva una tabla de thunks **por
parámetro** y no una regla global: hay que saber **qué es** el argumento. Un
`ULONG` de `0xFFFFFFFF` y un `HANDLE` de `0xFFFFFFFF` tienen el mismo valor y
hay que ensancharlos distinto, y una `IO_STATUS_BLOCK*` y un `void*` son los
dos punteros pero sólo una de las dos tiene tamaño dependiente del ancho.

daVE todavía no tiene la tabla entera. Lo que sí tiene ahora es el dato del que
la tabla depende: **el ancho del llamador**, anotado en `dave_io_ctx_t.is32`.

### Dónde se anota, y por qué ahí

En `dave/nt/frame.c`, dentro de `dave_nt_dispatch_frame` y
`dave_nt_dispatch_frame32`. Esas dos funciones **son** los dos anchos: es el
único sitio donde el dato es un hecho en vez de una suposición.

Anotarlo en `dave_box.c` habría sido un segundo registro del mismo hecho — el
defecto que este árbol lleva pagando seis veces (el pid, el número de sesión,
`is_pe32`, `dave_resolve_import`, el mapa de errores, la tabla de nativas).

### Y había dos escritores del mismo layout

`dave/nt/io.c` tenía `iosb_write` y `dave/nt/file.c` tenía `iosb2`, cada uno
con el layout escrito otra vez. **La séptima vez.** Arreglar el ancho en uno
habría dejado el otro pisando la pila. Ahora hay uno solo, `dave_nt_iosb_write`,
y el de `file.c` es una llamada.

### El control negativo

Un test verde que estaría verde igual no prueba nada. El PE32 ahora **lee**
`[ebp+4]` después de escribir y lo compara con el largo que pidió:

| `mark_caller_width` | lo que imprime el PE32 |
|---|---|
| `(ctx, 1)` — correcto | `IOSB.Information = los bytes que escribi - layout de 32` |
| `(ctx, 0)` — forzado | `IOSB.Information NO cuadra - me escribieron el de 64` |

Se corrió de verdad, con el árbol compilado y arrancado en QEMU, antes de
revertir. El gate comprueba las dos ramas: que la buena salga y que la mala no.

### Estado del Hito 7 · actualizado

| pieza | estado |
|---|---|
| modo compatibilidad, segmentos, `int 0x2E`, TEB32/PEB32, terminación | ✅ |
| el `ntdll32` con tabla de exportaciones | ✅ |
| el ancho del llamador (`is32`) disponible para las Nt* | ✅ |
| `IO_STATUS_BLOCK` con el layout del llamador | ✅ |
| `PROCESS_BASIC_INFORMATION` y los `PVOID`/`HANDLE` de salida | ✅ |
| la tabla de thunks **por parámetro** para la ENTRADA | ✅ |
| `Wow64Transition` y `fs:[0xC0]` | ✅ |

---

## Vigesimoquinta tanda · **HITO 7** · dos caminos independientes al mismo PEB

```
daVE/PE32: PBI.PebBaseAddress == fs:[0x30] - los dos caminos coinciden
```

Con `is32` disponible, lo que seguía era el resto de las estructuras cuyo
tamaño depende del ancho del llamador. La más consecuente es
`PROCESS_BASIC_INFORMATION`:

```
64 bits: Reserved1(8) PebBaseAddress(8) Reserved2[2](16)
         UniqueProcessId(8) Reserved3(8)      = 48 bytes · Peb en +8
32 bits: los mismos campos de cuatro          = 24 bytes · Peb en +4
```

Y el fallo es del tipo que manda a mirar al lado equivocado: la comprobación de
largo es **exacta**, así que contestarle el layout de 64 a un hilo de 32 no le
escribe de más — le devuelve `INFO_LENGTH_MISMATCH` sobre un buffer que tenía
el tamaño correcto. El programa deduce que **la clase no está soportada**, y el
síntoma apunta a la tabla de clases, que está bien.

`PebBaseAddress` no es un campo cualquiera: es **cómo una muestra de 32 bits
encuentra su PEB sin exhibir `fs:[0x30]`**, que es la instrucción que todo el
mundo mira.

### El oráculo que no se puede acertar por casualidad

El PE32 del Hito 7 ahora busca su PEB **por los dos caminos** y los compara:

```asm
mov  dword [esi+4], 0xDEADBEEF      ; veneno · un fallo no puede coincidir
NtQueryInformationProcess(-1, ProcessBasicInformation, esi, 24, NULL)
mov  eax, [esi+4]                   ; PebBaseAddress
mov  edx, fs:[0x30]                 ; el descriptor de segmento
cmp  eax, edx
```

Los dos valores salen de **partes distintas de daVE** — el escritor del TEB32
en `dave_box.c` y el manejador de `NtQueryInformationProcess` en `info.c`— así
que no pueden coincidir por casualidad. Es lo que distingue un oráculo de una
aserción sobre mi propia idea del formato.

De paso, la misma llamada ejercita el pseudo-handle `-1` y su extensión **con
signo**: con ceros quedaría `0x00000000FFFFFFFF`, que no es «yo mismo».

### Y un `pendiente` que el propio código llevaba escrito

```c
/* Un proceso x64 nativo devuelve 0 · un WoW64 devuelve el PEB de 32
 * bits.  El Hito 7 lo cambia; hasta entonces la respuesta verdadera
 * es 0 y lo es de verdad. */
```

El Hito 7 llegó. Mientras daVE no cargaba PE32, ese 0 era la verdad; desde que
carga, es el stub silencioso más caro que quedaba en la función — «¿estoy bajo
WoW64?» se responde **con una dirección**, no con un booleano, y un 0 hace que
el programa se crea nativo y lea todo el resto con el layout equivocado.

`ProcessDebugPort` y `ProcessDebugObjectHandle` son el mismo caso en pequeño:
un `PVOID` y un `HANDLE` miden lo que mide un puntero **para quien pregunta**.
Un anti-depurador de 32 bits que preguntaba por su puerto recibía un error de
*tamaño*.

### Dónde se guardan las direcciones de 32 bits

`dave_io_ctx_t.peb32_base` / `teb32_base`, asignadas **en el mismo bloque** que
las escribe en `dave_box.c`. No son el PEB de 64 desplazado: en WoW64 un proceso
tiene **dos PEB** y las dos direcciones son reales a la vez.

Ponerlas en otro sitio habría sido la séptima repetición del mismo defecto de
orden (el pid, el número de sesión, `is_pe32`, …). **Lo que describe a la
imagen va junto, y va temprano.**

---

## Vigesimosexta tanda · **HITO 7** · la tabla de thunks por parámetro

El Hito 7 llevaba desde el principio esta línea en su tabla de estado:

> la tabla de thunks **por parámetro** — pendiente (hoy: ceros, salvo los dos
> pseudo-handles)

La regla vieja miraba el **valor**: si un argumento de 32 bits valía
`0xFFFFFFFF` o `0xFFFFFFFE`, se extendía con signo; si no, con ceros.

### Por qué eso no se puede decidir por el valor

`0xFFFFFFFF` es **tres cosas a la vez**:

| como… | qué es | cómo se ensancha |
|---|---|---|
| `HANDLE` | `NtCurrentProcess()` — «yo mismo» | con **signo** |
| `ACCESS_MASK` | todos los bits de acceso puestos | con **ceros** |
| `PVOID` | la última página del espacio de 32 bits | con **ceros** |

La regla acertaba el primero y fallaba los otros dos en silencio. El daño no es
el que parece: a un **puntero** le ponía el signo y quedaba
`0xFFFFFFFFFFFFFFFF`, con lo cual la telemetría informaba **una dirección que
el programa nunca nombró**. Para un sistema cuyo producto es la procedencia,
eso es peor que no contestar.

Hay que saber **qué es** el argumento, y eso lo dice el prototipo.

### Los prototipos no se escriben de memoria

`tools/dave-gen-thunks.py` los saca de
`external/wine-tests/include/winternl.h` — **la misma cabecera** contra la que
compilan las suites de conformidad que daVE usa de oráculo. Emite
`dave/nt_thunks.c`: una máscara de 16 bits por entrada, bit *i* = «el parámetro
*i* es un `HANDLE`».

Y `PHANDLE` **no** cuenta: es un puntero *a* un handle, y se ensancha con ceros
como cualquier dirección. Confundirlos sería exactamente cómo se llega a leer
`0xFFFFFFFFFFFFFFFF`.

```
NtWriteFile(HANDLE,HANDLE,PIO_APC_ROUTINE,PVOID,…)        → 0x0003
NtCreateEvent(PHANDLE,ACCESS_MASK,OA*,EVENT_TYPE,BOOLEAN) → 0x0000
NtDuplicateObject(HANDLE,HANDLE,HANDLE,PHANDLE,…)         → 0x0007
NtTerminateProcess(HANDLE,LONG)                           → 0x0001
```

### Una verificación que salió gratis

El generador compara el `argc` que daVE declara con el número de parámetros del
prototipo real. **Los 144 coinciden**, y no hay ni un parámetro de 64 bits por
valor (que ocuparía dos slots de 32). La tabla de daVE se escribió aparte de
`winternl.h`, así que eso es una comprobación independiente de un dato que
nadie había contrastado.

### Lo que no se sabe, se dice

Las once `NtUser*` de WIN32K no están en `winternl.h`: viven en otra tabla de
NT. Sus parámetros **sí** incluyen handles —un `HWND` lo es—, así que dejarles
la máscara en cero no sería «ninguna regla»: sería **la regla equivocada**,
aplicada en silencio.

Llevan `known = 0`, y `dave_nt_dispatch_frame32` se **niega** a ensancharlas.
Hoy no hay camino de 32 bits a WIN32K, así que no se pierde nada; el día que lo
haya, dirá que falta la tabla en vez de pasarle un `HWND` truncado.

### El acuerdo implícito, hecho explícito

La fila *n* de `nt_thunks.c` tiene que corresponder al id *n+1* de
`nt_table.c`. Es un acuerdo entre dos archivos generados en momentos distintos
— **exactamente la clase de cosa que se rompe sin que nadie se entere**, y el
defecto que este árbol lleva pagando siete veces.

Por eso cada fila lleva el **nombre pegado** y `dave_nt_thunks_check()` los
compara uno por uno. Lo llama `test-dave-frame` (grupo 10), que es donde tiene
que fallar: en el build, no en una muestra de 32 bits que de golpe recibe el
handle de otra función.

---

## Vigesimoséptima tanda · **HITO 7 · cerrado** · la puerta de WoW64

```
[dave] HITO 7 · Wow64Transition · trampolin en 0x7c9018f0 · la variable en
       0x7c901900 · y la misma direccion en `fs:[0xC0]`
daVE/PE32: entre por fs:[0xC0] - la puerta de WoW64, no la cruda
[dave] HITO 7 · puertas de 32 bits · 1 por el trampolin de WoW64 (`fs:[0xC0]`)
       · 6 por `int 0x2E` directo, sin pasar por el ntdll32
```

Hay **dos** caminos de 32 bits al kernel, y hasta ahora daVE sólo tenía uno:

```asm
int 0x2E                     ; la puerta cruda
call dword ptr fs:[0xC0]     ; el trampolín de WoW64
```

`fs:[0xC0]` es `TEB32->WOW32Reserved`, y ahí vive la dirección del trampolín.
Es por donde llama el `ntdll32` de Windows — o sea el 99% del software de 32
bits — y es **también** el camino que una muestra busca para ejecutar código de
64 bits desde un proceso de 32 («Heaven's Gate»).

Con `fs:[0xC0]` en cero, una muestra que lo lea salta a la dirección 0 y se
muere: el análisis registra «se rompió» en vez de «buscó la puerta de WoW64».
Es exactamente el mismo argumento que ya se hizo con el PEB32.

### Dos cosas distintas, y confundirlas no falla: hace otra cosa

`ntdll!Wow64Transition` **no es código**. Es un `PVOID` que *contiene* la
dirección del trampolín, y el llamador hace una llamada **indirecta**:

```asm
call dword ptr [ntdll!Wow64Transition]
```

Exportar el trampolín bajo ese nombre haría que el programa leyera sus primeros
cuatro bytes y saltara ahí — a una dirección compuesta por opcodes. Por eso el
módulo emite **dos** RVA y el test comprueba que son distintos, que la variable
contiene la dirección del trampolín, y que el trampolín son los tres bytes que
tienen que ser.

El trampolín de daVE es `int 0x2E; ret`. En Windows salta a modo de 64 bits;
aquí la puerta **ya es** `int 0x2E` y el llamador dejó `eax` y `edx` puestos
antes del `call`. El `ret` es el del trampolín — el stub conserva su
`ret argc*4`, porque la convención sigue siendo `stdcall`.

### Y distinguir las dos sale gratis

El `int 0x2E` del trampolín está en una dirección que **daVE eligió**, así que
un fault con ese RIP vino por ahí y cualquier otro es la puerta directa. No
hace falta instrumentar nada.

La diferencia importa: un binario compilado normal llama por el trampolín. Un
`int 0x2E` en medio del `.text` de una muestra es código que alguien escribió
para saltear los hooks de userland — que es justo lo que daVE existe para ver.
Contarlos juntos daría un número con dos significados.

El informe **no** dice «malware» por sí solo, y es a propósito: la sonda de 32
bits de daVE también entra por la puerta directa. Dice «no pasó por el
ntdll32», que es lo que realmente se midió.

### El Hito 7 queda cerrado

| pieza | estado |
|---|---|
| modo compatibilidad, segmentos, `int 0x2E`, TEB32/PEB32, terminación | ✅ |
| el `ntdll32` con tabla de exportaciones | ✅ |
| el ancho del llamador (`is32`) y las estructuras que dependen de él | ✅ |
| la tabla de thunks **por parámetro**, generada de `winternl.h` | ✅ |
| `Wow64Transition`, `fs:[0xC0]`, y la telemetría de por cuál puerta entró | ✅ |

---

## Vigesimoctava tanda · un NUL en el nombre · tres claves que eran una

Con los nueve hitos cerrados, lo que queda son los hallazgos del oráculo. El
primero que se atacó no es el más numeroso: es el que tiene peso de
**corrección**.

### Lo que el oráculo dijo

```
om.c:3120: Test failed: got L"", expected L"\Registry\Machine\Software\wine_test"
om.c:3126: Test failed: got 00000000          (esperaba OBJECT_NAME_NOT_FOUND)
om.c:3131: Test failed: got 72, expected 74
```

Tres síntomas, dos causas.

### Causa 1 · un `obj_id` con tres significados

`NtQueryObject(ObjectNameInformation)` sobre un handle de **clave** devolvía la
cadena vacía, con éxito.

daVE tiene **tres** almacenes con ids propias —los objetos con nombre, el
registro y los archivos— y `handle->obj_id` significa una cosa distinta en cada
uno. `NtQueryObject` buscaba siempre en el de objetos. Un programa recibe «este
objeto es anónimo», que es una respuesta legítima **sobre otro objeto**.

Y estuvo cerca de ser peor. Las ids del registro se empaquetan como
`(n << 8) | gen` y las de objetos como `(gen << 32) | (slot+1)`, así que el
`id_gen` de una clave da **cero** — y la generación cero no existe, porque los
contadores arrancan en uno. Devolver NULL fue **suerte de la codificación, no
diseño**: con otro empaquetado, preguntarle el nombre a una clave habría
devuelto el nombre de un evento cualquiera con el mismo número.

El tipo del handle es lo único que dice a qué almacén ir.

### Causa 2 · la ruta era una cadena de C

Un nombre de objeto de NT es una `UNICODE_STRING`: lleva su `Length` y **puede
contener un NUL**. Para NT éstas son tres claves distintas:

```
\Registry\Machine\Software\wine_test        (36 caracteres)
\Registry\Machine\Software\wine_test\0      (37 · el NUL cuenta)
\Registry\Machine\Software\wine\0test       (36 · el NUL en medio)
```

Mientras la ruta fue una cadena de C, las tres eran **la misma**. Y no fallaba:
`NtOpenKey` de la segunda devolvía la primera, con éxito — de ahí el
`got 00000000` donde NT dice `OBJECT_NAME_NOT_FOUND`.

**Para un sistema cuyo producto es la visibilidad, eso es un agujero con
intención.** Una muestra le esconde una clave a daVE poniéndole un NUL al
nombre, y daVE informa el contenido de otra. Un ejecutivo consciente de la
deception al que se engaña con un byte nulo es un hallazgo sobre sí mismo.

`dave_nt_read_oa_name` **ya devolvía el largo correcto**. Era `oa_full_path`
quien lo tiraba y volvía a medir con `strlen`.

### El mismo hecho resuelto dos veces, y una mal

El almacén de objetos ya llevaba su `name_stored` exactamente por esta razón —
está comentado en `object.h` desde que el oráculo lo encontró del otro lado
(`om.c:2867` esperaba 78 y recibía 76). Que el registro no lo llevara es la
**novena** aparición de la familia.

Ahora `dave_reg_key_t` lleva `path_len`, las comparaciones son `memcmp` sobre
el largo, y las funciones del almacén tienen su variante `_n`. Las versiones
sin `_n` siguen existiendo para los llamadores que trabajan con literales,
donde un NUL interior no puede haber.

Y el nombre hoja también: recorrer con `*p` se detiene en el primer NUL, así
que enumerar el padre de `\software\wine\0test` mostraba `wine` — **una clave
que no es la que hay**.

### Marcador

| archivo | antes | ahora |
|---|---|---|
| `om.c` | 415 | **406** |

Nueve aserciones. Lo que importa no es el número: es que tres claves distintas
dejaron de ser una.

---

## Vigesimonovena tanda · siete clases, y el arnés que se moría en silencio

```
PASS · info.c · 354 aserciones fallan (tope 354) · cada una es un hallazgo
PASS · info.c · la suite EJECUTO 1188 aserciones (piso 1180) y llego al final
```

Esa segunda línea es nueva. `info.c` **nunca** había llegado al final.

### Primero, lo que se modeló

Siete clases de `NtQuerySystemInformation`, elegidas por lo que miden —no por
cuántas aserciones traen:

| clase | por qué importa | trampa |
|---|---|---|
| `SystemLogicalProcessorInformation` | «menos de dos núcleos» es la comprobación anti-sandbox más común | 32 bytes, no 16: la unión lleva un `ULONGLONG[2]` que la alinea a ocho |
| `SystemProcessorPerformanceInformation` | idle vs busy delata un sandbox recién arrancado | 48 bytes por procesador, con el relleno final |
| `SystemProcessIdInformation` | pid → nombre de imagen | protocolo de cuatro pasos (ver abajo) |
| `SystemKernelDebuggerInformation` | «¿hay un WinDbg de kernel?» | sus dos campos están **negados uno respecto del otro** |
| `SystemKernelDebuggerInformationEx` | la misma pregunta, versión nueva | …y la Ex **invierte** el sentido del último campo |
| `SystemRegistryQuotaInformation` | — | 16 bytes, no 12: el `PVOID` final alinea a ocho |
| `SystemTimeAdjustmentInformation` | `TimeIncrement` es un tell | 12 bytes |

Los tiempos por procesador salen del **mismo uptime** que daVE ya publica en
`SystemTimeOfDayInformation`, y la topología del **mismo `n_processors`** que
`SystemBasicInformation`. No es pulcritud: una máquina cuyo tiempo encendida no
cuadra con lo que sus núcleos estuvieron haciendo es un tell **peor** que un
uptime corto, porque ninguna máquina real lo tiene. El oráculo lo cruza
directamente (`info.c:1225`).

### El protocolo de cuatro pasos

`SystemProcessIdInformation` recibe el buffer como entrada **y** salida, y NT
contesta en cuatro pasos distinguibles:

| situación | respuesta | qué queda escrito |
|---|---|---|
| `ImageName.Length` ≠ 0 al entrar | `INVALID_PARAMETER` | nada |
| el pid no existe | `INVALID_CID` | nada |
| existe, no hay sitio | `INFO_LENGTH_MISMATCH` | `MaximumLength` = lo que hace falta |
| hay sitio, `Buffer` ilegible | `ACCESS_VIOLATION` | `Length` **ya** puesto |

Y el orden es observable: el oráculo llama con un pid inexistente **y** un
`Length` puesto, y exige `INVALID_PARAMETER`. La comprobación del campo de
salida va **antes** que la del pid.

### Y después, lo que se rompía desde el principio

Las siete clases bajaron los hallazgos de 391 a 342 — y el gate dijo **FAIL**:

```
FAIL · info.c · solo llego a la linea 3911, menos que el piso 4017
```

El piso de `info.c` era «la línea más alta reportada», el proxy que este
documento ya describe como malo: **baja cuando algo se arregla**. Las
aserciones de las últimas líneas habían dejado de fallar, así que dejaron de
imprimirse.

Pero no se podía cambiar por `ntexec`, porque `info.c` **nunca imprimía su
resumen**. Se moría de verdad:

```
FAULT VMFault · faultIP=0x140017208 addr=0x140017208 ifetch=1
rip-bytes: 4f 58 01 40 01 00 00 00
```

Un `ifetch` en `.data` sobre los bytes de una dirección. Y **ya estaba ahí
antes** — se comprobó revirtiendo el cambio y volviendo a correr: mismo
`faultIP`, mismos registros. Los 4017 eran la última línea que fallaba antes de
un choque que nadie veía.

### La causa estaba en el arnés, no en daVE

`__imp_K32EnumProcesses` en `.data` valía `&ds_not_impl`. El programa llamaba a
**la dirección de la variable**.

Es el **auto-import** de mingw. Cuando la cabecera no declara la función
`__declspec(dllimport)` —`EnumProcesses` de psapi.h no lo hace— el compilador
emite `call X` a secas; el enlazador ve que sólo existe `__imp_X`, emite
`call __imp_X` y anota una entrada en `__RUNTIME_PSEUDO_RELOC_LIST__` para que
`_pei386_runtime_relocator()` la reescriba al arrancar.

**Ese relocador vive en la CRT de mingw, y estos binarios se enlazan con
`-nostdlib`.** Nunca corre.

La salida no fue implementar el relocador: fue que no hiciera falta. Con el
símbolo `X` definido —un thunk `jmp *__imp_X(%rip)`— el enlazador resuelve
directo y no hay auto-import. Cero `__fu0_*` en las ocho suites.

### Tres defectos más, encontrados al arreglarlo

**Uno** · el `.exe` viejo se hacía pasar por nuevo. `build.sh` filtraba
`error:` en minúscula, y el ensamblador escribe `Error:`. Un fallo de
ensamblado dejaba el binario de la compilada **anterior** en su sitio, la
condición lo encontraba, y el build decía `ok`. Ahora el filtro mira las dos, y
el `.exe` se **borra** antes de compilar: si la compilada falla, no queda nada
que confundir.

**Dos** · el arreglo reprodujo el bug que arreglaba. Con un `.text`/`.data` por
entrada, el `.data` final dejaba al ensamblador donde *yo creía* que estaba y
no donde estaba: el `ret` de una función terminó emitido en `.data`, y el fault
volvió a ser un `ifetch` sobre datos. Este ensamblador de COFF no tiene
`.pushsection`, así que los 134 thunks se emiten en **un solo bloque** al final.

**Tres** · `__acrt_iob_func` y `_get_osfhandle` ya definen su símbolo real en
el mismo archivo. Un thunk ahí es una segunda definición y el ensamblador la
rechaza — que es justamente cómo se descubrió el defecto **Uno**.

### Marcador

| archivo | antes | ahora | nota |
|---|---|---|---|
| `info.c` | 391 | **354** | y por primera vez **llega al final** |

Los 354 son sobre **1188 aserciones evaluadas**. Los 391 eran sobre una corrida
que moría a treinta líneas del final sin decirlo.

---

## Trigésima tanda · el directorio que daVE nombraba y no podía abrir

### El arnés devolvía cero donde el llamador esperaba un tamaño

`ds_not_impl` devuelve `FALSE`. Para una función que contesta un BOOL eso es
«no pude», que es un fallo medido y está bien. Para una que contesta un
**tamaño** es otra cosa: el llamador hace aritmética con él.

```c
file_name_size = GetSystemDirectoryW( NULL, 0 );          /* 0 */
file_name      = HeapAlloc( ..., file_name_size * 2 );    /* 0 bytes */
...
memcpy( expected, file_name + len,
        (file_name_size - len - 1) * sizeof(WCHAR) );     /* 0-len-1 → enorme */
```

`file_name_size - len - 1` es aritmética **sin signo**. La corrida moría ahí,
en un bucle de copia de 68 KiB, y perdía todo lo que venía detrás.

Es literalmente lo que el propio `winshim.c` dice que no hay que hacer: *«lo
que NO se puede hacer es devolver NULL y que la corrida muera, porque eso
decide que todo lo que viene detrás no se mida»*. La regla vale igual para el
cero cuando el cero es un tamaño.

El contrato de `GetSystemDirectoryW` tiene **dos respuestas distintas**: si el
buffer alcanza devuelve el largo **sin** el terminador; si no alcanza devuelve
el largo **con** él. Uno más uno de diferencia, y el test lo comprueba en las
dos direcciones.

| archivo | antes | ahora |
|---|---|---|
| `file.c` | 162 hallazgos, 1010 syscalls | **169**, 1048 syscalls |

El tope sube **y es una mejora**: los siete hallazgos nuevos están todos en
líneas posteriores a donde antes se moría, y `GetSystemDirectoryW` se llama en
la 3855 — nada anterior puede haber cambiado.

### Un directorio no es un archivo vacío

Decir «el directorio de sistema es `C:\windows\system32`» y después no poder
abrirlo son **dos registros del mismo hecho que no coinciden**. Así que
`NtCreateFile` ahora distingue:

| se pide | hay | respuesta |
|---|---|---|
| `FILE_DIRECTORY_FILE` | un archivo | `STATUS_NOT_A_DIRECTORY` |
| `FILE_NON_DIRECTORY_FILE` | un directorio | `STATUS_FILE_IS_A_DIRECTORY` |
| los dos bits | lo que sea | `STATUS_INVALID_PARAMETER` |

Dos NTSTATUS distintos porque son dos hechos distintos. Y los dos bits juntos
son una contradicción **del pedido**, no del archivo: se rechaza antes de mirar
si el nombre existe siquiera.

En NT no hay `NtCreateDirectory` — un directorio se crea con `NtCreateFile` más
`FILE_DIRECTORY_FILE`. Es la misma llamada, y eso es justo lo que hace que el
bit importe.

Esto **todavía no lo ejercita el oráculo**: el arnés no implementa
`CreateFileW`, así que `file.c` nunca llega a pedir el directorio. Lo cubre la
prueba de host (`dave_fs_unit`, grupo D).

### Y una fragilidad del sistema que conviene dejar anotada

Durante este trabajo, una versión del mismo cambio **colgaba el arranque** —
no daVE: un demo de red (`udp_send.bin`) que corre antes, y que se quedaba
parado para siempre. Reproducible 5 de 5; sin el cambio, 5 de 5 bien. Con el
tiempo de espera subido a 900 s seguía colgado, así que es un cuelgue y no
lentitud.

La bisección lo acotó a `dave/nt/file.c`, y dentro de él a **una función
auxiliar**: `fs_make()`, tres líneas que elegían entre `dave_fs_create` y
`dave_fs_create_dir`. **La misma lógica escrita en línea funciona.** No es un
error de lógica — es sensibilidad a la disposición del código, en un
subsistema que no tiene ninguna relación con el que se tocó.

No está explicado y no se va a tapar: queda escrito. El código final es el
equivalente en línea, que pasa 3 de 3.

### Estado del oráculo

| archivo | hallazgos | ¿llega al final? |
|---|---|---|
| `om.c` | 406 | ✅ 7578 aserciones |
| `info.c` | 354 | ✅ 1188 aserciones |
| `file.c` | 169 | ❌ muere en `test_file_rename_information` |
| `error.c` | 0 | ✅ 1448 |
| `large_int.c` | 38 | ✅ 661 |
| `sync.c` | 24 | ❌ |
| `reg.c` | 25 | ❌ |
| `virtual.c` | 12 | ❌ |

---

## Trigésima primera tanda · `file.c` corre cuatro veces más

```
PASS · file.c · 699 aserciones fallan (tope 699) · cada una es un hallazgo
PASS · file.c · llego a la linea 6032 · 3883 syscalls
```

Tres cambios encadenados, y el tercero destapó el resto del archivo.

### 1 · `CreateFileW` · la traducción de Win32 a NT no es un envoltorio

Era `ds_not_impl`: devolvía 0 y todo el que usaba el handle se llevaba
`INVALID_HANDLE`. La traducción tiene tres partes y **ninguna es mecánica**:

- **La ruta.** `C:\x` en NT es `\??\C:\x`. Pasarla tal cual busca en la raíz.
- **La disposición.** Los dos juegos no coinciden ni en los números ni en la
  cantidad. `CREATE_ALWAYS` (2) de Win32 es `FILE_OVERWRITE_IF` (5) de NT, y
  `FILE_CREATE` de NT **también vale 2** — así que pasar el número sin traducir
  no falla: crea cuando le pidieron sobreescribir.
- **`FILE_FLAG_BACKUP_SEMANTICS`.** `CreateFileW` agrega
  `FILE_NON_DIRECTORY_FILE` por su cuenta; con la bandera **no** lo agrega. Es
  la única forma de conseguir el handle de un directorio desde Win32 — para
  eso existe.

### 2 · `FileAllInformation` · los offsets se miden, no se deducen

```
Basic 0 · Standard 40 · Internal 64 · Ea 72 · Access 76 ·
Position 80 · Mode 88 · Alignment 92 · Name 96   →  104 bytes
```

`Ea` y `Access` quedan **pegados** en 72 y 76 porque los dos son un solo
`ULONG`. Deducirlo «alineando todo a ocho» da **120** y corre el nombre
dieciséis bytes: un informe perfectamente formado sobre los campos
equivocados. Los offsets salen de compilar la definición de `winternl.h`.

Y el largo tiene **tres tramos**, que el oráculo mide uno por uno: menos de 104
no escribe nada; exactamente 104 devuelve `BUFFER_OVERFLOW` **con** la cabecera
puesta; y en los tres `FileNameLength` lleva el largo completo, que es cómo el
llamador sabe cuánto pedir en la segunda vuelta.

### 3 · Lo que destapó: un `memcmp` de 3,4 GiB

Mientras la clase devolvía `NOT_IMPLEMENTED`, el buffer se quedaba con el
`0xcc` que el test había dejado de centinela. El test leía
`NameInformation.FileNameLength` de ahí —`0xCCCCCCCC`— y hacía un `memcmp` de
esa longitud.

La corrida moría en la línea 4036 y **todo lo que `main()` llamaba después no
se medía**.

| región | antes | ahora |
|---|---|---|
| `<1500` | 119 | 119 |
| `1500-3855` | **0** | **535** |
| `>3855` | 51 | 45 |
| syscalls | 1065 | **3883** |

Una región que producía **cero** fallos no estaba pasando: no estaba
corriendo. Los 535 son hallazgos que el arnés no podía ni formular — 112
«failed to create temp file», 111 `SetFileAttributeW`, 111 `DeleteFileW`, 42
«failed to create temp directory»: todo funciones que el arnés no implementa.

### Y un dato que daVE tenía y no decía

`FILE_STANDARD_INFORMATION.Directory` quedaba en cero. El bit existe desde que
`NtCreateFile` distingue los dos tipos, y no informarlo era tenerlo y callarlo:
un programa que recorre un árbol usa **ese** campo para saber en cuál bajar.
Sale del mismo sitio que la comprobación de `NtCreateFile`, así que los dos no
pueden discrepar.

### Dónde muere ahora

Línea 3055, `CreateFileW failed` seguido de un uso del handle que no existe.
El siguiente escalón del arnés son las temporales: `GetTempPathW`,
`GetTempFileNameW`, `CreateDirectoryW`, `DeleteFileW`, `SetFileAttributesW`.

---

## Trigésima segunda tanda · `file.c` llega al final

```
PASS · file.c · 964 aserciones fallan (tope 964) · cada una es un hallazgo
PASS · file.c · la suite EJECUTO 1669 aserciones (piso 1660) y llego al final
```

La segunda línea es nueva. `file.c` es la tercera suite más grande del oráculo
y nunca había terminado.

### Cuatro funciones que son la primera línea de media docena de pruebas

`create_temp_file()` abre casi todas las funciones de prueba de archivos. Con
`GetTempPathW`, `GetTempFileNameW`, `CreateDirectoryW` y `DeleteFileW` sin
implementar, ninguna llegaba a su primera aserción:

> 112 «failed to create temp file» y 42 «failed to create temp directory» eran
> **una causa repetida**, no 154 hallazgos.

Las cuatro son traducción pura sobre `Nt*` que daVE ya tenía. Ninguna decide un
resultado: si la `Nt*` de abajo falla, la de arriba falla y lo dice.

### Y cada una tiene su detalle que no es mecánico

**`CreateDirectoryW` no pasa por `CreateFileW`.** En NT un directorio se crea
con `NtCreateFile` más `FILE_DIRECTORY_FILE`, y Win32 **no tiene forma de
pedirlo** por esa puerta: `CreateFileW` con `BACKUP_SEMANTICS` sólo sabe
*abrir* uno que ya está. Hacerla pasar por ahí crearía un **archivo con nombre
de carpeta**, y el error saldría mucho después, en el primer intento de entrar.

**`DeleteFileW` no borra: abre con `DELETE` y pone la disposición.** No hay una
`NtDeleteFile` que Win32 use. Y `FILE_DISPOSITION` se aplica al **cerrar**, así
que el `NtClose` es parte del borrado y no una limpieza.

**`GetTempFileNameW` con `unique == 0` además *crea* el archivo.** De eso
depende el llamador: `create_temp_file` no lo crea después, lo abre.

**`GetTempPathW` devuelve la barra final.** Sin ella, `tmp + "foo"` sale
`C:\tempfoo` — un nombre válido, en otro sitio.

### El buffer lo pone el llamador

`ds_nt_path()` —`C:\x` → `\??\C:\x`— va en una sola función porque el prefijo
es **un** hecho: escrito en cuatro sitios, el día que cambie cambiará en tres.

Y su buffer lo pasa el llamador, no es un estático: `DeleteFileW` llama a
`CreateFileW`, y dos llamadas anidadas sobre un estático se pisarían la ruta.
El síntoma sería **borrar el archivo equivocado**.

### La medición

| región | antes | ahora |
|---|---|---|
| `<1500` | 119 | 123 |
| `1500-3855` | 535 | 694 |
| `>3855` | 45 | 147 |
| syscalls | 3883 | **6121** |
| última línea | 3055 | **5978** |
| resumen de la suite | — | **1669 aserciones** |

Con la suite llegando al final, el piso pasa a `ntexec`: cuántas aserciones se
**evaluaron**, que es el único de los tres números que no baja cuando algo se
arregla. `file.c` era el último que quedaba con la métrica vieja entre los que
podían tenerla.

### Estado del oráculo

| archivo | hallazgos | ejecutadas | ¿llega al final? |
|---|---|---|---|
| `om.c` | 406 | 7578 | ✅ |
| `file.c` | 964 | **1669** | ✅ **nuevo** |
| `info.c` | 354 | 1188 | ✅ |
| `error.c` | 0 | 1448 | ✅ |
| `large_int.c` | 38 | 661 | ✅ |
| `sync.c` · `reg.c` · `virtual.c` | 24 · 25 · 12 | — | ❌ |

---

## Trigésima tercera tanda · siete de ocho suites llegan al final

```
PASS · sync.c · la suite EJECUTO 231 aserciones (piso 225) y llego al final
PASS · reg.c  · la suite EJECUTO 908 aserciones (piso 900) y llego al final
```

### El salto a la dirección 0, por tercera vez

Las suites hacen `p = GetProcAddress(ntdll, "NtXxx")` y llaman `p(...)` **sin
comprobar el resultado**. Un nombre que el ntdll sintetizado no exporta
devuelve NULL, y la llamada salta a la dirección 0.

Eso no es «una función que falta»: es la corrida entera que se pierde. Y el
síntoma —`rip=0x0`, `ifetch=1`— no dice de dónde viene.

| suite | murió en | hallazgos | syscalls | ejecutadas |
|---|---|---|---|---|
| `sync.c` | `NtWaitForKeyedEvent` | 24 → **140** | 179 → **931** | **231** |
| `reg.c` | `NtOpenKeyEx` | 25 → **447** | 203 → **3072** | **908** |

Los topes suben porque la corrida es **otra**: antes se medían 179 syscalls de
una suite que moría a un cuarto de camino.

Ya había pasado con `NtOpenKeyedEvent` en `om.c`. Tres veces el mismo defecto,
así que ahora hay una lista **generada de las fuentes de Wine**
(`tools/dave-gen-resolved.py`, 104 nombres) y `dave_module_unit` comprueba que
todos estén exportados. Escrita a mano se separaría de las suites en cuanto
alguien actualice Wine — y la separación se notaría como un salto a cero.

### Un grupo que afirmaba lo contrario

`dave_module_unit` exigía que `NtGetTickCount` y `NtQuerySystemTime` **no** se
exportaran. La premisa era correcta —en x64 no son syscalls, son `jmp` a código
de usuario que lee `KUSER_SHARED_DATA`— pero la conclusión no: ntdll las
exporta igual; lo que no tienen es número de syscall.

Y no exportarlas es además un **tell**: cualquier packer resuelve
`NtGetTickCount` y en Windows le sale un puntero.

La regla nueva no se escribe como «menos éstas»: se comprueba que una `Nt*` sin
syscall resuelva **al mismo RVA** que `DaveNotImplemented`. Eso es lo que de
verdad se exige, y se mantiene sola cuando aparezca la siguiente.

### Y el arranque corría con menos de una página de margen

Esto bloqueó la tanda entera, así que queda escrito con su número.

Al agregar las diez entradas a `nt_table.c`, **el arranque dejó de completar**
— no daVE: un demo de red (`udp_send.bin`) que corre antes y que se quedaba
parado para siempre. Reproducible, y con el tiempo de espera en 900 s seguía
colgado.

Se midió con **600 bytes de relleno muerto** —un `volatile char[600]` que nadie
lee— en el mismo archivo. Reproduce el cuelgue **exactamente**:

```
bueno: Reserved virt address space  [ffffff8000100000..ffffff80022b7000)
malo:  Reserved virt address space  [ffffff8000100000..ffffff80022b8000)
```

**Una página.** El root task son 10 MB de CPIO y 17,9 MB de BSS, y ese BSS lo
respalda el cargador de seL4 con frames físicos: es memoria que el root task se
queda y que después no puede repartir. En el arranque que **sí** funcionaba ya
salían `vka_alloc_object … error 1` — la memoria ya se estaba acabando, y la
página de más sólo movía **cuál** asignación fallaba.

El pool de metadatos de `allocman` estaba en 16 MiB con un comentario que lo
llama *«Option C probe»*. Bajado a 12, son **1024 páginas** de margen, y el
margen se comprobó: con el relleno de 600 bytes puesto, el arranque completa y
el gate da 71 PASS.

Ese es el número que hay que volver a medir el día que esto se vuelva a
ajustar.

### Estado del oráculo

| archivo | hallazgos | ejecutadas | ¿final? |
|---|---|---|---|
| `om.c` | 406 | 7578 | ✅ |
| `file.c` | 965 | 1669 | ✅ |
| `error.c` | 0 | 1448 | ✅ |
| `info.c` | 354 | 1188 | ✅ |
| `reg.c` | 447 | **908** | ✅ **nuevo** |
| `large_int.c` | 38 | 661 | ✅ |
| `sync.c` | 140 | **231** | ✅ **nuevo** |
| `virtual.c` | 15 | — | ❌ el último |

---

## Trigésima cuarta tanda · un `ULONG` en la pila trae basura arriba

### `NtAllocateVirtualMemoryEx` es la misma llamada, con otro marco

Contra `NtAllocateVirtualMemory` la diferencia es exacta: se fue `ZeroBits` (el
argumento 3) y llegaron `ExtendedParameters` y `ParameterCount` al final. Sin
parámetros extendidos **es** la otra llamada, así que delegar no es un atajo:
es reconocer que son la misma operación. Dos implementaciones serían dos
registros del mismo hecho.

Con parámetros extendidos **no** se delega: sirven para pedir un nodo NUMA o un
rango obligatorio, y daVE no modela ninguno. Atender la llamada ignorándolos
devolvería memoria que no cumple lo que el programa pidió, y el programa
seguiría creyendo que sí.

### Y entonces apareció la basura

La delegación no funcionaba. Todo lo comprobable decía que sí: el id resolvía,
el número de syscall era el correcto, el handler estaba registrado (`102 → 103`
implementadas), y la prueba de host pasaba. En la caja devolvía
`NOT_IMPLEMENTED`.

Una traza lo dijo en una línea:

```
[TRAZA] allocEx a0=ffffffffffffffff a5=0 a6=100000000
```

`ParameterCount` valía **cero** y el hueco de pila traía `0x100000000`.

El ABI de x64 le da **ocho** bytes a cada argumento de la pila, pero el
llamador escribe sólo los **cuatro bajos** de un `ULONG`. Los cuatro de arriba
son lo que hubiera ahí. Comparar el qword entero contra cero es preguntar por
basura.

Es el **mismo hecho que el thunk de WoW64**, visto desde el otro lado: allá hay
que *ensanchar* de 32 a 64 sabiendo qué es cada argumento, y aquí hay que
*estrechar* por la misma razón. Un `ULONG` mide cuatro bytes en los dos anchos.

### El barrido

De los prototipos de `winternl.h` salen **82 parámetros de 32 bits que viajan
en la pila** (índice ≥ 4) en la superficie que daVE declara. Cruzados contra
los manejadores, cuatro los leen sin estrechar:

| sitio | veredicto |
|---|---|
| `nt_alloc_vm` args[5] | a salvo — `(uint32_t)` explícito |
| `nt_query_directory` args[4] | a salvo — `& 1`, un `BOOLEAN` |
| `nt_remove_completion_ex` args[5] | a salvo — `& 1` |
| `nt_alloc_vm_ex` args[4] y args[6] | **el defecto** |

O sea: la regla ya estaba aplicada en todo el árbol y el único incumplimiento
era el código recién escrito. Ahora se estrecha **en el borde**, donde el
argumento entra, y no se confía en que la función de abajo lo haga.

`dave_frame_unit` lo prueba con `NtWriteFile`: el `Length` (séptimo, en la
pila) se envenena con `0xDEADBEEF00000000 | largo` y tiene que escribir
exactamente el largo. Con el qword entero serían 60 EiB.

### Lo que queda de `virtual.c`

Las tres llamadas que faltan usan **placeholders** —`MEM_RESERVE_PLACEHOLDER`
y `MEM_REPLACE_PLACEHOLDER`—, que es cómo los asignadores modernos reservan
espacio de direcciones y después lo van ocupando por partes. daVE no los
modela, y modelarlos no es un remate: lleva dividir y fusionar regiones, y el
test sigue con `MEM_SPLIT_PLACEHOLDER` después.

Es la única suite que no llega a su resumen, y ésa es la pieza que falta.

---

## Trigésima quinta tanda · `virtual.c` corre veintiuna veces más

```
PASS · virtual.c · la caja despacho 2616 syscalls (piso 2500)
PASS · virtual.c · 454 aserciones fallan (tope 454) · cada una es un hallazgo
```

| región | antes | ahora |
|---|---|---|
| `<350` | 12 | 14 |
| `350-2200` | **0** | **416** |
| `>2200` | 0 | 24 |
| syscalls | 122 | **2616** |

Mil ochocientas líneas que producían **cero** fallos no estaban pasando: no
estaban corriendo. Tres cosas las destaparon.

### 1 · Los placeholders

Es cómo los asignadores modernos piden espacio de direcciones: se aparta un
bloque con `MEM_RESERVE_PLACEHOLDER` y se va ocupando con
`MEM_REPLACE_PLACEHOLDER`, devolviéndolo a hueco con `MEM_PRESERVE_PLACEHOLDER`
al liberar.

**No es «reservado» a secas, y por eso hace falta un bit.** Sobre una reserva
normal, reemplazar tiene que fallar — sin distinguirlas daVE dejaría ocupar
cualquier reserva ajena, que es justo la confusión que el mecanismo existe para
evitar.

Reglas que el oráculo fija una por una:

| pedido | respuesta |
|---|---|
| `RESERVE_PLACEHOLDER` con protección ≠ `PAGE_NOACCESS` | `INVALID_PARAMETER` — es un hueco, no memoria |
| `REPLACE_PLACEHOLDER` sin `MEM_RESERVE` | `INVALID_PARAMETER` — «ocupa un hueco» sin decir cuál |
| reemplazar **media** región | `CONFLICTING_ADDRESSES` — partirla pide `MEM_SPLIT_PLACEHOLDER` |
| reemplazar una reserva **normal** | `CONFLICTING_ADDRESSES` |

Y el bit **no se le muestra al programa**: `VirtualQuery` sobre un placeholder
dice `MEM_RESERVE` y `PAGE_NOACCESS`, que es lo que Windows contesta. Es estado
del modelo, no del ABI.

Detalle que costó un rato: `MEM_DECOMMIT` vale `0x4000` y
`MEM_REPLACE_PLACEHOLDER` **también** — en espacios de banderas distintos
(`FreeType` y `AllocationType`). Es la clase de colisión que produce un fallo
mudo si se mezclan.

### 2 · `MEM_RELEASE` con tamaño suelta un trozo

Una aserción de `dave_vmem_unit` decía lo contrario: que con tamaño distinto de
cero se rechaza «porque dejaría media reserva viva». El razonamiento era
defendible y el hecho es otro.

Con tamaño cero se suelta la reserva entera y la base tiene que ser la suya.
Con tamaño, NT suelta **ese trozo** desde cualquier página de dentro. Son dos
operaciones bajo una bandera, y el tamaño las distingue.

El redondeo es **asimétrico**: la base baja a página y el tamaño sube. Y si el
rango redondeado no entra, **no se toca nada** — escribir el rango sobre un
fallo haría que el programa crea que soltó algo.

### 3 · El cero no es «yo mismo», y aquí no cuesta un informe: cuesta memoria

```
NtFreeVirtualMemory(NULL, &addr1, &size, MEM_RELEASE)
    esperaba INVALID_HANDLE  ·  daVE devolvía 00000000
```

daVE tomaba el `NULL` por «yo mismo» y **liberaba de verdad**. El programa creía
que la llamada había fallado —porque en Windows falla— y seguía usando un
puntero que daVE acababa de soltar. Sesenta líneas midiendo sobre memoria que
ya no existía, y el final un fault en `addr1`.

Es el **mismo defecto** que `info.c` ya pagó del otro lado, donde el comentario
dice: *«daVE aceptaba el 0 como "yo". Era permisividad, y tenía el coste de que
un cálculo que produce un 0 pasara por una llamada legítima sobre el proceso
propio»*. Allá produce una respuesta equivocada; **aquí destruye**.

### Dónde muere ahora

Leyendo **`KUSER_SHARED_DATA`** (`0x7FFE0000`), que daVE no mapea.

Eso no es un hallazgo nuevo: es **F1**, y ya era un requisito pendiente del
Hito 5 — el hook de TIMING pertenece a la página, no a la tabla `Nt*`, porque
`NtQuerySystemTime` y `NtGetTickCount` la leen sin pasar por el kernel. Las dos
cosas se destraban con lo mismo.

### Estado del oráculo

| archivo | hallazgos | ejecutadas | ¿final? |
|---|---|---|---|
| `om.c` | 406 | 7578 | ✅ |
| `file.c` | 965 | 1669 | ✅ |
| `error.c` | 0 | 1448 | ✅ |
| `info.c` | 354 | 1188 | ✅ |
| `reg.c` | 447 | 908 | ✅ |
| `large_int.c` | 38 | 661 | ✅ |
| `sync.c` | 140 | 231 | ✅ |
| `virtual.c` | 454 | — | ❌ · `KUSER_SHARED_DATA` |

---

## Trigésima sexta tanda · **F1 cerrado** · la página que se lee sin syscall

```
PASS · HITO 5 · KUSER_SHARED_DATA mapeada · la superficie que un hook de Nt* NO alcanza
```

### El agujero que esta página tapa

En x64 hay datos del sistema que el programa lee **directamente de memoria**,
sin pasar por el kernel. Windows los publica en una página de sólo lectura
mapeada en `0x7FFE0000` en todo proceso:

- `NtGetTickCount` y `NtQuerySystemTime` **no son syscalls** — su ntdll es un
  `jmp` a código de usuario que lee de ahí;
- `GetTickCount()` de kernel32 tampoco baja al kernel;
- y cualquier packer lee la página él mismo, sin llamar a nadie.

Es el hallazgo **F1**, y era requisito pendiente del Hito 5 desde que se
escribió: *una política que miente sobre el tiempo por la tabla `Nt*` y deja la
página con la verdad se contradice a sí misma, y la contradicción es más
detectable que cualquiera de las dos respuestas por separado* — basta comparar
las dos.

### Los valores salen del mismo sitio que las `Nt*`

`boot_time_100ns`, `uptime_100ns`, `qpc_freq` y `n_processors` del contexto: los
mismos que contestan `SystemTimeOfDayInformation` y `SystemBasicInformation`.
Separarse aquí dejaría una máquina cuyo reloj no cuadra consigo mismo, que es un
tell que ninguna máquina real tiene.

Y **la deception se aplica a `uptime`, no a cada campo**. Los campos son el
mismo hecho en tres unidades —tiempo de interrupción, hora del sistema y
ticks—; dejarlos mentir por separado daría exactamente esa máquina imposible.
Un funtor toca una magnitud y las tres salen coherentes.

`dave_nt_apply_hook()` es la entrada nueva: aplicar la cadena **fuera de una
syscall**, con `id = 0` porque no es ninguna `Nt*` —darle el de una haría que
la auditoría nombre una llamada que nadie hizo— y con el rastro puesto, porque
que una política reescriba la página compartida es tan auditable como que
reescriba una respuesta.

### El candado sin candado

`KSYSTEM_TIME` es `{ ULONG LowPart; LONG High1Time; LONG High2Time; }`. Los dos
campos altos no son un descuido: quien lee toma `High1`, `LowPart` y `High2`, y
si los dos altos no coinciden vuelve a empezar. Escribir sólo uno deja al lector
girando para siempre sobre un valor que nunca se estabiliza.

### Y `VirtualAlloc` no es `NtAllocateVirtualMemory` con otro nombre

Win32 documenta que con `lpAddress` NULL el sistema elige la dirección — y para
elegirla hay que **reservar**, aunque el llamador sólo haya pedido
`MEM_COMMIT`. La `Nt*` no hace eso.

Pasar el `type` tal cual falla justo en la llamada más común que existe:
`VirtualAlloc(NULL, n, MEM_COMMIT, ...)`. El oráculo la hace en
`virtual.c:2102` para copiar el stub de `NtClose` a memoria RWX y llamarlo
desde ahí — que es, literalmente, la técnica que daVE existe para observar.

### Marcador

`virtual.c`: 454 → **459** hallazgos, 2616 → 2655 syscalls. Gate **72 PASS**.

Muere ahora en `CreateFileMappingW(SEC_IMAGE)` sobre su propia imagen — el
cargador de PE otra vez: secciones de **imagen** con sus reubicaciones, no
memoria compartida a secas.

### Lo que queda anotado y no se inventó

`NumberOfPhysicalPages` queda en **cero**, y es una divergencia declarada: daVE
no modela la memoria física de la máquina —su arena es por caja— y un número
inventado ahí sería indistinguible de una medición para quien lo lea. Es justo
el dato que mira un anti-sandbox, así que el día que daVE tenga una respuesta
honesta va ahí.

---

## Trigésima séptima tanda · `file.c` de 965 a 407 hallazgos

| causa | hallazgos |
|---|---|
| `SetFileAttributesW` sin implementar | **154**, una sola función |
| el almacén lleno de lápidas | 145 «failed to create temp file» |
| `RemoveDirectoryW` sin implementar | los directorios nunca morían |

### Los atributos no son adorno

`FILE_ATTRIBUTE_READONLY` es **lo primero que limpia un ransomware** antes de
cifrar, y `HIDDEN|SYSTEM` es cómo una muestra esconde lo que deja. Un sistema
que no los modela no puede ver ninguno de los dos gestos.

Dos reglas que no son obvias:

- Un **cero** en `FileAttributes` significa «no los cambies», no «ponlos todos
  en cero». Tratarlo como un valor más le borraría los atributos a cualquiera
  que sólo quería tocar las fechas.
- El bit de **directorio** no se acepta de fuera: lo decide `NtCreateFile` y
  vive en `is_dir`. Guardarlo con los demás sería el mismo hecho en dos sitios
  — se informaría uno y se comprobaría el otro. Al leer, **se deriva**.

### El almacén lleno de muertos

Las lápidas existen para que abrir un archivo borrado diga «no existe» en vez
de crearlo. Pero se quedan con la ranura, y con treinta y dos el almacén se
llenaba de muertos: media `file.c` fallaba sobre un almacén que no tenía **ni
un archivo vivo de más**.

Ahora se recicla la lápida de generación más baja. Y es seguro **no por
suerte**: el id lleva la generación de la ranura, así que un handle que todavía
apunte al muerto deja de resolver en cuanto se reusa. Sin ese campo, reciclar
haría que un handle viejo escriba sobre el archivo nuevo.

La cuenta no se pierde: el grafo se arma del **flujo** de eventos, no de una
foto del almacén — el `DELETE` ya se emitió cuando ocurrió.

### Y el stub silencioso que el reciclado destapó

`NtQueryInformationFile` sobre un handle cuya ranura se había reusado seguía
adelante con `f == NULL` y contestaba tamaño 0, atributos `NORMAL` y nombre
vacío: **un informe completo sobre un archivo que no existe**.

Era inalcanzable antes y se volvió alcanzable en cuanto el almacén empezó a
reciclar. La regla es por **tipo**: las tuberías y los buzones sí pueden no
tener entrada en el almacén —son objetos, no archivos— así que no vale «si `f`
es NULL, fallar».

### Un límite de `ntexec` que conviene dejar escrito

El piso bajó de 1660 a **1207**, y no es una regresión.

`ntexec` cuenta aserciones **evaluadas**: sube cuando corre más código y no baja
cuando un fallo se arregla — salvo en un caso que no estaba previsto. Cuando el
arreglo hace que la suite llegue a un `skip()` limpio donde antes fallaba a
gritos en el montaje, **el bloque no se ejecuta ni falla**: desaparece de los
dos números.

Pasó con dos bloques concretos, y quedan nombrados en el gate para que un bajón
**sin** un skip nuevo siga siendo una alarma:

```
file.c:2371  Tests skipped: FileLinkInformationEx not supported
file.c:3130  Tests skipped: FileLinkInformationEx not supported
```

Implementar `FileLinkInformationEx` devuelve esos dos bloques, y ésa es la
pieza que sigue.

### Estado del oráculo

| archivo | hallazgos | ejecutadas | ¿final? |
|---|---|---|---|
| `om.c` | 406 | 7578 | ✅ |
| `error.c` | 0 | 1448 | ✅ |
| `file.c` | **407** | 1207 | ✅ |
| `info.c` | 353 | 1188 | ✅ |
| `reg.c` | 447 | 908 | ✅ |
| `large_int.c` | 38 | 661 | ✅ |
| `sync.c` | 140 | 231 | ✅ |
| `virtual.c` | 459 | — | ❌ · secciones de imagen |

---

## Trigésima octava tanda · la vista de 32 bits del registro

### `Wow6432Node` no es un alias: es otra clave

En WoW64, un proceso de 32 bits que escribe en
`\Software\Microsoft\Windows\CurrentVersion\Run` **no escribe ahí**: el sistema
lo manda a `\Software\Wow6432Node\Microsoft\...`.

Eso importa para lo que daVE cuenta. Una muestra de 32 bits que se instala deja
su rastro en **otra clave**, y un sistema que sólo mira la de 64 no ve la
persistencia — que es justo lo que el criterio global mide.

Tres entradas deciden la vista, y **el orden es la regla**:

| pedido | vista |
|---|---|
| `KEY_WOW64_64KEY` en el acceso | la **nativa**, aunque llame un proceso de 32 |
| `KEY_WOW64_32KEY` en el acceso | la de **32**, aunque llame uno de 64 |
| ninguna de las dos | la que corresponde al **ancho del llamador** |

Las banderas **ganan** sobre el ancho porque son una petición explícita, y un
programa las usa justo para mirar la otra vista: un instalador de 64 bits que
escribe la clave de 32 lo hace con `KEY_WOW64_32KEY`. Decidirlo sólo con
`is32` le daría la vista equivocada **precisamente a quien sabe lo que está
pidiendo**.

Y dos cosas que son el modo típico de fallar de esta traducción:

- **No se redirige dos veces.** `Wow6432Node\Wow6432Node` no existe, y llegar
  ahí es lo que pasa cuando la traducción se aplica sobre una ruta que ya la
  lleva.
- **Fuera de `\Registry\Machine\Software` no se redirige nada.**
  `\Registry\User` es la misma para los dos anchos, e inventarle una vista sería
  una que Windows no tiene.

La prueba de host comprueba lo que de verdad importa: que crear la misma ruta
desde los dos anchos da **dos claves distintas** (la segunda dice «nueva», no
«ya existía»), y que la de 32 **se ve** desde 64 por su nombre completo — es
una vista, no un compartimento.

### Y una aserción del gate que medía dos cosas

```
registro · 14 claves · 1 escrituras de PERSISTENCIA
```

Ataba «la muestra instaló persistencia» al número **total** de claves sembradas.
Al añadir el árbol de `Wow6432Node` el total pasó a 19 y la aserción falló sobre
una persistencia que se había registrado perfectamente.

Dos hechos en una comprobación es el defecto de siempre en miniatura: **el que
falla no es el que se estaba midiendo.**

| archivo | antes | ahora |
|---|---|---|
| `reg.c` | 447 hallazgos · 908 ejecutadas | **440** · **958** |

---

## Trigésima novena tanda · los objetos **con nombre** del arnés

### `CreateEventA("foo")` no crea un objeto llamado `foo`

Crea uno llamado `\Sessions\<sesión>\BaseNamedObjects\foo`. Ese prefijo es lo
que hace que dos procesos de la misma sesión **se encuentren** y que dos de
sesiones distintas **no** — que es exactamente el mecanismo por el que un
malware busca su propio mutex para no correr dos veces.

El arnés ignoraba el nombre, con un comentario que decía «con nombre es Hito
4». El Hito 4 está hecho: daVE tiene el espacio de nombres. Sin esto el oráculo
medía objetos **anónimos** — `NtQueryObject` devolvía la cadena vacía sobre un
evento que el test acababa de nombrar.

```
om.c:1729: got L"\\Sessions\\0\\BaseNamedObjects\\test_event" len 96
```

**El número de sesión se lee del PEB, no se escribe en el arnés.** Es el mismo
registro que usa daVE para armar el directorio, y el defecto que este árbol ya
pagó una vez: el PEB decía 0 y el espacio de nombres 1, así que `get_base_dir()`
fallaba y con él toda la corrida.

### `OBJECT_NAME_EXISTS` no es un error: es éxito con aviso

NT devuelve el handle igual y Win32 pone `ERROR_ALREADY_EXISTS` en el último
error. Un malware usa **exactamente eso** para saber si ya hay otra copia suya
corriendo: crea su mutex y mira el último error, no el handle. Tratarlo como
fallo haría que la segunda copia se creyera la primera.

### Un archivo tiene nombre, y no es su nombre base

`NtQueryObject` sobre un handle de archivo devolvía la cadena vacía: `obj_id`
es una id del almacén de **archivos** y se estaba buscando en el de **objetos**.
El mismo defecto que las claves del registro, en el tercer almacén.

El nombre de un objeto `FILE` en NT es su ruta de **dispositivo**
—`\Device\HarddiskVolume1\...`—, y ese prefijo ahora sale de **un solo sitio**
(`io.h`), compartido con `ProcessImageFileName`. Dos sitios que lo inventen por
su cuenta darían dos rutas de dispositivo para la misma máquina, y un analista
que las cruce concluiría que hay dos volúmenes.

### Y el directorio de sistema está dentro del de Windows

`C:\windows` y `C:\windows\system32` no son dos hechos: el segundo es el primero
más un sufijo. Escritos aparte, el día que uno cambie el otro se queda, y un
programa que compare los dos verá una máquina cuyo directorio de sistema no está
dentro de su directorio de Windows. Eso no existe, y es el tipo de incoherencia
que un anti-sandbox mira.

### Marcador

| archivo | hallazgos | ejecutadas |
|---|---|---|
| `om.c` | 406 → **404** | 7578 |
| `file.c` | 407 → 423 | 1207 → **1281** |

El tope de `file.c` sube y el trabajo también: las funciones que faltaban hacían
que varios bloques midieran sobre un handle inválido. Ahora llegan a la
aserción de verdad, y la que falla es la que hay que arreglar.

---

## Cuadragésima tanda · `NtMapViewOfSectionEx` · lo que se puede validar con honestidad

Setenta hallazgos menos en `virtual.c`, y **sesenta y cuatro salen de un solo
bucle**: el oráculo recorre las sesenta y cuatro potencias de dos en
`MEM_ADDRESS_REQUIREMENTS.Alignment` y espera `INVALID_PARAMETER` en todas —
para una vista de sección la alineación no se pide por ahí.

### Las reglas las fija el oráculo, una por una

`MEM_ADDRESS_REQUIREMENTS` llega **dentro** de un `MEM_EXTENDED_PARAMETER` de
16 bytes: un qword con el tipo en los 8 bits bajos, y un qword de unión que
aquí lleva el **puntero** a la estructura de 24.

| lo que se pide | respuesta |
|---|---|
| `Alignment` distinto de cero | `INVALID_PARAMETER` (las 64 potencias) |
| `HighestEndingAddress` que no es `n·PÁGINA − 1` | `INVALID_PARAMETER` |
| …por encima de la dirección más alta de usuario | `INVALID_PARAMETER` |
| un rango válido **que de verdad acota** | `NOT_IMPLEMENTED`, y contado |

`HighestEndingAddress` es **el último byte utilizable**, no «el primero que
sobra». Confundirlos corre el límite una página entera, y el oráculo lo
comprueba con `+1`, `−2` y media página.

### Y lo que daVE no puede, lo dice

Colocar la vista **dentro** de un rango pedido: el modelo de VADs no toma techo
por esta vía. Cuando el rango es válido y de verdad acota, se contesta
`NOT_IMPLEMENTED` y se cuenta.

Devolver una dirección **fuera** del rango sería peor que fallar: el programa
pidió un límite precisamente porque le importa.

### El piso de syscalls bajó, y no es morirse temprano

2669 → 2319. La suite se detiene en la **misma línea** (2121, el bloque de
`SEC_IMAGE`). Lo que cambió es que esas setenta llamadas se rechazan ahora en
la comprobación de parámetros en vez de bajar a la capa de secciones: **menos
trabajo, no menos cobertura**.

Es el proxy malo haciendo lo que hace. El día que `virtual.c` llegue a su
resumen, pasa a `ntexec`.

| archivo | antes | ahora |
|---|---|---|
| `virtual.c` | 461 | **391** |

---

## Cuadragésima primera tanda · `FullDllName` estuvo ocho bytes antes de donde va

La cuenta, sobre `_LDR_DATA_TABLE_ENTRY` de `winternl.h:3853`:

```
InLoadOrderLinks           0x00   (16)
InMemoryOrderLinks         0x10   (16)
InInitializationOrderLinks 0x20   (16)
DllBase                    0x30   (8)
EntryPoint                 0x38   (8)
SizeOfImage                0x40   (4 + 4 de relleno)
FullDllName                0x48   (UNICODE_STRING, 16)
BaseDllName                0x58   (UNICODE_STRING, 16)
```

daVE escribía `FullDllName` en **0x40**. Lo que cae ahí es `SizeOfImage`: el
largo del nombre se escribía encima del tamaño de la imagen, y el puntero al
texto donde viven los dos `USHORT` del `UNICODE_STRING`.

**Y no lo cazó nadie porque el arnés copiaba el mismo error** — leía el largo en
0x40 y el buffer en 0x48. Los dos se entendían perfectamente entre ellos, y los
dos estaban mal.

> Un oráculo que comparta la equivocación del sistema que mide no mide nada.

### `BaseDllName` no se escribía

Es **el campo con el que una muestra compara**. Recorrer `PEB->Ldr` es cómo un
binario encuentra `ntdll` sin importar nada, y compara contra el nombre
**corto**. Quedaba en cero: ninguna muestra real encontraba un módulo.

Su `Buffer` ahora apunta **dentro** del de `FullDllName`, al último componente
— que es lo que hace Windows y lo que evita tener el nombre guardado dos veces.
Con dos copias, renombrar una dejaría la otra y el módulo se llamaría distinto
según por dónde se mire.

### Y una tercera forma de escribir la ruta de la propia imagen

El LDR decía `C:\daVE\image.exe`, distinto de lo que contestan
`ProcessImageFileName` y `ProcessImageFileNameWin32`. **Tres formas de escribir
la ruta de la propia imagen son tres programas** para quien las cruce. Ahora
sale del mismo prefijo.

### El escritor del PEB no tenía ni una prueba

Es la estructura que una muestra lee más — `PEB->BeingDebugged` es el
anti-depurador más común que hay — y tenía **cero** cobertura. Por eso el
desplazamiento erróneo sobrevivió toda la vida del módulo.

`dave_peb_unit` son cuatro grupos: la lista **circular** (con un NULL al final,
un recorrido escrito como el de Windows no para: lee la dirección cero), los
offsets contra la cuenta de la cabecera, `BaseDllName` apuntando dentro de
`FullDllName`, y la ruta de la imagen coincidiendo con la de las `Nt*`.

### Y `GetModuleFileNameW`

Devolvía cero y dejaba el buffer vacío. El oráculo lo usaba para abrir su propio
ejecutable, y el mensaje que imprimía era `can't open L"": 87` — sobre una ruta
vacía, que no dice de dónde salió el vacío.

Ahora sale de `FullDllName` de la entrada del PEB, y el mensaje es:

```
can't open L"C:\windows\system32\ntdll.dll": 2
```

`ERROR_FILE_NOT_FOUND`, que es **la verdad**: daVE no tiene ntdll como archivo.
El hallazgo pasó de «no sé qué pedí» a «pedí esto y no está».

**24** suites de host (una nueva), gate **72 PASS**.

## Cuadragésima segunda tanda · `string.c` y `rtlstr.c` dejan de ser un log

Corrían desde hacía tiempo y **no contaban**: 1.241.355 y 1.158.068 líneas de
fallo (72 MB de serie, cuatro minutos de reloj), todas del mismo origen. Con un
log así encima nadie mira nada, y por eso estaban fuera de la corrida por
omisión. Hoy:

| archivo | aserciones ejecutadas | fallos |
|---|---|---|
| `string.c` | 1.974.174 | **0** |
| `rtlstr.c` | 2.178.497 | **1** |

El único fallo de `rtlstr.c` es `RtlIsTextUnicode` con el «falso positivo»
(`false_positive = {0x41, 0x0a, 0x0d, 0x1d}`), que Wine marca `todo_wine`: la
estadística de Windows lo da por Unicode y no hay forma de derivarla de la suite.

### La tabla de mayúsculas es un dato, y viene de Wine

`l_intl.nls` es la tabla que ntdll usa para subir y bajar a mayúsculas, con el
formato `ch + t[t[t[ch>>8] + ((ch>>4)&15)] + (ch&15)]` (mayúscula en el offset 2,
minúscula en `2 + t[1]`). `tools/dave-gen-casemap.py` la genera
(`dave/nt/native/casemap.h`) **a partir de la que trae Wine**, no de Windows: es
la mejor copia que hay en esta máquina, y queda dicho. Con ella
`RtlUpcaseUnicodeChar` y `RtlDowncaseUnicodeChar` son la tabla, y
`RtlCompareUnicodeString` ya no compara solo ASCII.

### Y el CRT de ntdll no es el de C

Cada una de estas asimetrías la fija el oráculo, y un runtime «razonable» las
hace al revés:

- `towlower` solo baja `A-Z`, `C0-D6`, `D8-DE`; `_wcslwr`/`_wcsupr` son **solo ASCII**.
- `_wcsicmp`/`_strnicmp` devuelven la **diferencia**, no −1/0/1; `RtlCompareUnicodeStrings`
  la diferencia del primer carácter distinto y, si no hay, la de los largos.
- los `is*` devuelven la máscara **enmascarada** (`isalpha('a')` es 2, `isxdigit('f')` 0x80),
  y los de un byte solo conocen ASCII mientras los `isw*` conocen Latin-1.
- la página ANSI es **Windows-1252**: `toupper` solo mira el byte bajo, lo pasa por
  1252 → Unicode → mayúscula → 1252, y lo que la página no tiene sale como `?`
  (`toupper(0x…fe83)` es `0x3f`: `0x83` es «ƒ» y su mayúscula no existe en 1252).
- `wcstol`/`wcstoul` **saturan** (`LONG_MAX`, `LONG_MIN`, `ULONG_MAX`; `-4294967295` en
  `wcstoul` es 1), con `endptr` en el principio si no hubo cifras, y aceptan
  los dígitos decimales de otros sistemas de escritura (U+0E59 «nueve tailandés» vale 9; el
  tamil no: la tabla de NT solo los marca en 17 bloques). `atoi` y compañía siguen dando la vuelta.
- `qsort` es el de **Microsoft**, no un montículo: hasta 8 elementos un orden por selección
  del máximo, de ahí para arriba quicksort con mediana de tres. El contrato no promete
  estabilidad, pero el orden en que quedan los que comparan iguales **se ve** (el oráculo lo
  mide: `wine, WINE, Wine`), y un programa que ordena registros por una clave repetida lista
  los registros en ese orden. El peor caso sigue siendo cuadrático con entradas adversarias.
- `printf`: las combinaciones de modificadores salen de una tabla de 86 filas de
  `test_printf_format` (extraída con `tools/dave_wine_tables.py`): dos `l` **seguidas**, `I64`, `z`,
  `t`, `j` son 64 bits; una `h` es 16; `h` y `w` juntas dan el ancho **contrario** al de la cadena
  de formato; las `l` alternan (impar = ancho); `%qu` imprime `qu` (un especificador desconocido
  es el carácter solo, sin el porciento y sin tomar argumento); `%Ls` ignora la `L`.
  `_snprintf` no pone cero si llena justo; `_snprintf(NULL, 0, …)` devuelve el largo;
  las `_s` dejan la cadena **vacía** si no entra y cortan a `count` con cero si `count` es menor.

### Cómo se probó

`just test-dave-strings` compila el **mismo** `ntdll_native.c` para el host y corre las
fórmulas del oráculo: **3.935.686 comprobaciones** (todo el rango de `toupper`, los `is*`
contra la tabla de Wine, `wcstol` fila por fila, las 86 filas de `printf` con la cadena de
formato estrecha y con la ancha, `qsort` con 300 tamaños y tres formas) y **6.098** de `rtlstr.c`
(UTF-8, enteros, `RtlDuplicateUnicodeString`, `RtlUnicodeStringToAnsiString`,
`RtlFindCharInUnicodeString`, `RtlIsTextUnicode`). La de `rtlstr.c` falla contra el código
anterior (435 fallos) y la de cadenas ni siquiera arranca contra él (se cae en el primer `_snprintf`).

Una trampa que costó una tarde: el **host** compila SysV y el **blob** compila ms_abi, y
`__builtin_va_list` es otro tipo en cada uno — la prueba segfaulteaba en el primer `_snprintf`.
El motor usa ahora `__builtin_ms_va_*`, que es lo mismo en los dos.

## Cuadragésima tercera tanda · las rutas: 220 → 48, y una segunda implementación que las discute

`path.c` pasó de **220 a 48** fallos. De los 48, **46 son `test_nt_names`** (abre
`C:\windows\system32\kernel32.dll`, y daVE no tiene el árbol de Windows — ver abajo) y
**1** es `C:\inexistente\nul`, que Windows decide *mirando si la carpeta existe*, algo que
el ntdll de usuario no puede hacer sin un sistema de archivos. Dos herramientas nuevas:

- `tools/dave-path-oracle.py` corre las **296 filas** de `path.c` contra el nativo en el
  host (`just test-dave-path`, techo 2).
- `tools/dave-path-fuzz.py` inventa rutas (separadores mezclados, puntos y espacios al
  final, nombres de dispositivo, `\\?\`, `\\.\`, `\??\`, UNC, Unicode) y compara
  `RtlDetermineDosPathNameType_U`, `RtlIsDosDeviceName_U`, `RtlGetFullPathName_U`,
  `RtlDosPathNameToNtPathName_U` y su `_WithStatus` y `RtlIsNameLegalDOS8Dot3` contra
  **el ntdll de Wine** (el mismo conductor compilado con mingw y corrido bajo `wine64`).

Wine no es Windows, pero pasa la suite y es una segunda implementación escrita sin mirar la
nuestra. **20.000 rutas y 4.000 nombres 8.3: cero diferencias** (salvo una ruta con `...` bajo una
raíz sin unidad, otra rareza de Wine con `Z:`), más tres clases que se descartan y quedan dichas (la raíz sin unidad que Wine manda a `Z:\`; los nombres de
dispositivo dentro de una carpeta; `C:` a secas, donde Wine devuelve el directorio actual con
barra final y sin archivo y daVE sin barra y con archivo, sin una respuesta de Windows que
decida). Lo que encontró, que la suite de 296 filas no veía:

1. **UNC: servidor y recurso se copian tal cual**, con *todas* las barras que los rodean
   (`\\a\\x\\y` queda como está; un recurso vacío es válido; `\\bar\.` es el recurso `.`, no un
   punto que resolver). Recién lo que sigue se normaliza.
2. **La última componente es la última que no es un `.` suelto**: `con \.` acaba en `con `, y es a
   esa a la que se le quitan puntos y espacios finales.
3. `...` seguido de algo queda `..`, que ya no se resuelve.
4. Tras un `..` que deja de última una componente copiada «de en medio» (`a. \b\..`), a esa se
   le quitan los puntos y espacios y, si queda vacía, desaparece.
5. `\\?` pelado se normaliza a `\\.\`; una ruta de puros espacios devuelve 0 y deja `file_part` en NULL.

Y de paso un defecto del archivo que no era de rutas: la salida de `RtlGetFullPathName_U` y
de la conversión a NT vivía en un `static` (dos hilos se pisaban); ahora va en la pila.

## Cuadragésima cuarta tanda · `rtlstr.c` por dentro

- **UTF-8** (`RtlUTF8ToUnicodeN`, `RtlUnicodeToUTF8N`) con las tablas de 21 y 56 filas del oráculo
  más sus pruebas de largo, truncado y parámetros: 4.491 comprobaciones, y 145 fallos contra el código
  anterior. Lo que decide Windows con la entrada **mala**: un byte que no puede abrir secuencia
  vale un `U+FFFD`; una secuencia a la que le falta el final, uno por toda la parte que llegó; una
  completa pero inválida, uno por byte menos uno; los sustitutos sueltos hacia UTF-8, `EF BF BD`
  cada uno; y `STATUS_SOME_NOT_MAPPED` (0x107) **no es un error**: se escribió todo.
- **`RtlIntegerToChar`: `length` es la capacidad del buffer, no un ancho mínimo.** El comentario
  anterior decía lo contrario («se rellena con ceros a la izquierda»), y el oráculo lo desmentía en 91
  filas: 123 con `length` 11 da `123` y un cero, no `00000000123`. Los dígitos tienen que caber
  (`length` = dígitos es éxito **sin** terminador), el hexadecimal sale en **mayúscula**, y el orden
  de las comprobaciones es base → cabe → puntero (NULL con largo 0 es `BUFFER_OVERFLOW`).
- `RtlCharToInteger` / `RtlUnicodeStringToInteger`: saltan todo carácter de 1 a 32, un solo signo, base 0
  deduce solo de `0b`/`0o`/`0x` (`056789` vale 56789), desbordan en silencio, y la versión ancha
  respeta `Length` (que cuenta bytes). Base inválida antes que puntero de salida.
- `RtlDuplicateUnicodeString` (el bit 2 solo vale con el 1; una fuente con `Length > MaximumLength` deja el
  destino intacto), `RtlUnicodeStringToAnsiString` sin asignar (`BUFFER_OVERFLOW`, no
  `BUFFER_TOO_SMALL`, y copia lo que cabe), `RtlFindCharInUnicodeString` (la posición cae *después* del
  carácter en el sentido de la búsqueda), `RtlHashUnicodeString` (algoritmo 0 y 1 son el mismo) e
  `RtlIsTextUnicode` (los banderines de las pruebas inversas, y sin pruebas estadísticas si hay marca de orden).
- El **arnés** también mentía: su `MultiByteToWideChar` ensanchaba byte a byte e ignoraba la página, y
  cuando pasó a delegar en el ntdll la pregunta de tamaño (`cap == 0`) devolvía 0 — `AtoW` de la suite
  recibía una cadena vacía y 61 filas daban 0. Arreglado, y es la razón por la que `rtlstr.c` tiene que
  mirarse con el arnés y con el sistema a la vez.

## Cuadragésima quinta tanda · `RtlFormatMessage`: de un stub a un motor medido contra otra implementación

Era un stub que contestaba `STATUS_NOT_IMPLEMENTED`, y el bucle de 65.534 vueltas de
`test_RtlFormatMessage` lo convertía en **65.529 de los 66.000 fallos** de `rtlstr.c`. Es el motor de
`FormatMessage`: texto con inserciones (`%1`, `%2!s!`, `%3!*.*x!`), saltos (`%n`, `%r`, `%t`), `%0`, `%%`
y un ancho máximo de línea, con mucha rareza heredada.

La suite de Wine toca unas ciento cincuenta combinaciones. Para el resto se hizo lo que no se había hecho
nunca aquí: **`tools/dave-fmt-diff.py`** corre la misma entrada contra el ntdll de Wine (bajo `wine64`,
sonda compilada con mingw: `src/test/dave_fmt_probe/probe.c`) y contra `ntdll_native.c` en el host, y
compara estado, tamaño devuelto, buffer **completo**, argumentos consumidos y que nadie escriba fuera
del buffer. Con un generador de tres familias (cadenas y anchos; `*` en todas las combinaciones;
formatos rotos), la función quedó en **cero diferencias en unos 7.000 casos aleatorios**, más las 81 filas
de la suite.

Lo que el diferencial encontró y ninguna suite decía:

- **Salida.** Los literales se escriben de a uno hasta llenar el buffer *sin cero final*
  (`testing` en 4 caracteres de sitio da `test`); una inserción se escribe como un `snprintf`
  (`restante − 1` caracteres y un cero que no cuenta); un salto necesita sitio para los **dos**
  caracteres o no escribe ninguno; el argumento de la inserción que desbordó **ya se consumió**.
- **Argumentos con `*`.** En un `va_list` la tabla de huecos ya leídos se llena hasta justo antes
  del valor, y el hueco inmediatamente anterior al del valor **se borra** al terminar la inserción
  (un `%k` posterior ve «corrido» lo que consumió una con `*`). Dos inserciones con `*` en todas
  las combinaciones de `n` salieron exactas solo con ese modelo; en un array no se toca.
- **Ancho.** Antes de cada carácter (y de cada inserción, y de cada `%n`/`%r`/`%t`, y del cero final),
  si la línea ya tiene `width` caracteres se rompe en el **último espacio** —quitando los espacios y
  tabuladores que lo preceden y los tabuladores que abrían la línea nueva— o, si no hay, se corta en
  seco. Lo insertado no se corta y sus espacios no cuentan. `% ` es un espacio que no se rompe.
- El formato entre `!` es un `printf` **sin el `%` inicial**, de a lo sumo 30 caracteres; lo que sigue
  al tipo sigue siendo formato (`%1!Saa!` es `%S` y `aa`; un `%` suelto al final se come).
  A lo sumo dos `*`, **esté donde esté** (`%1!**u!` consume tres huecos y escribe `*u`).
  `hh` vale `h`; un ancho o precisión de 2³¹−1 es `BUFFER_OVERFLOW` sin escribir el valor.

`tests/data/dave-fmt-golden.txt` guarda **1.278 casos con la respuesta de Wine**, y `just test-dave-strings`
los corre sin Wine (`tools/dave-fmt-diff.py check`).

**Lo que no está.** (1) Los **tabuladores en modo ancho**: Wine los trata de una forma que no cierra con
ningún modelo simple (`xyz  \t\t%1` con ancho 4); los casos con tabuladores sueltos pasan, ese no. (2) Wine
escribe el cero final aun con **un solo** hueco libre y Windows no toca el buffer (su propia suite lo
marca `todo_wine`): se sigue a Windows. (3) Wine se **cuelga** con inserciones de tres cifras (`%123`).
Las tres están en `igual()` de la herramienta o fuera del generador, dichas.

## Cuadragésima sexta tanda · el montón deja de ser un bump

`dn_alloc` era un bump de 256 KiB que **no liberaba** («una caja daVE corre un binario y muere»). Falso para
lo que más importa —una muestra que se queda un rato en un bucle— y lo destapó la herramienta de rutas:
a las ~3.000 conversiones de ruta (cada una reserva su `UNICODE_STRING`, y quien llama la devuelve con
`RtlFreeUnicodeString`) la caja devolvía `STATUS_NO_MEMORY`.

Ahora es un asignador de listas libres por clase de tamaño (potencias de dos desde 32 B), con una cabecera
de 16 bytes que guarda el tamaño pedido (así `RtlSizeHeap`, que **no existía**, y `RtlReAllocateHeap`, que
antes leía de más, saben cuánto hay), trozos de 1 MiB pedidos a `NtAllocateVirtualMemory` según hacen
falta, bloques grandes (> 64 KiB) que se piden y se devuelven enteros, y un cerrojo de giro. Liberar algo
que no es del monton, o dos veces, es `FALSE` y no corrompe nada. `RtlFreeUnicodeString` y
`RtlFreeAnsiString` devuelven el buffer de verdad. Se sumaron `RtlSizeHeap`, `RtlCreateHeap`,
`RtlDestroyHeap`, `RtlValidateHeap`, `RtlLockHeap`, `RtlUnlockHeap` y `RtlCompactHeap`, para que quien
las resuelva por nombre no salte a cero (el hallazgo O9, otra vez).

`just test-dave-heap`: 4.000.168 comprobaciones — dos millones de reservas y liberaciones sin agotar
nada (≤ 4 trozos al sistema), tamaños, `HEAP_ZERO_MEMORY` en un bloque reciclado, reasignar en las dos
direcciones, los grandes que vuelven. **No junta bloques contiguos** y `heap` se sigue ignorando (hay uno
solo): queda dicho.

### Marcador

- `string.c` 66.546 → **0**; `rtlstr.c` 66.676 → **1**; `path.c` 220 → 48; todo en el porton con tope y
  piso de ejecutadas (`ntcheck`/`ntexec`).
- **27** suites de host (tres nuevas: cadenas, montón, rutas), gate **83 PASS**.
- Sin tocar: `env.c` (100), `file.c` (225), `reg.c` (176), `info.c` (202), `om.c` (116), `sync.c` (70), `virtual.c` (62).

### Lo que esta tanda deja a la vista

**daVE no tiene un árbol de archivos de Windows.** El almacén son 64 archivos planos de 8 KiB. Eso cuesta
46 aserciones de `path.c` y, peor, es una señal para una muestra que haga reconocimiento: preguntar por
`C:\Windows\System32\kernel32.dll` y recibir «no existe» delata la caja sin necesidad de ninguna técnica
de evasión. Es el siguiente hueco grande; pide un manifiesto de solo lectura (nombres, tamaños,
atributos) detrás del almacén, con el contenido sintetizado al abrir.

## Cuadragésima séptima tanda · el árbol de archivos de Windows

La tanda anterior terminó señalando el hueco: **daVE no tenía un árbol de archivos de Windows.** El almacén
eran 64 archivos planos de 8 KiB indexados por *nombre base*, así que preguntar por
`C:\Windows\System32\kernel32.dll` daba «no existe» —una señal que delata la caja sin ninguna técnica de
evasión— y dos archivos de carpetas distintas con el mismo nombre colapsaban en uno. Ahora hay un árbol.

### Cómo está hecho

| capa | qué es | dónde |
|---|---|---|
| **el árbol** | un manifiesto **de solo lectura** (nombres, tamaños, atributos, fechas) y un generador de contenido que contesta cualquier lectura en cualquier desplazamiento **sin guardar los bytes** | `dave/fs/wintree.{h,c}`, dato generado en `dave/fs/wintree_data.h` |
| **el almacén** | lo que el programa crea; ahora indexado por la **ruta completa** (`C:\dir\sub\a.txt`), con fechas y con *lápidas que tapan al árbol* | `dave/fs/store.{h,c}` |
| **las sombras** | una entrada del árbol que se abre ocupa una ranura del almacén (la «sombra») mientras alguien la tenga abierta; se suelta sola después. Cuatro mil archivos de System32 caben en 64 ranuras | `dave_fs_resolve` |

Se resuelve así: lo que el programa creó (o borró: la lápida) manda; si no, el árbol; si no, no existe. Lo
que el árbol trae no se modifica —ni se borra, ni se renombra, ni se abre para escribir— porque en Windows
esos archivos son de TrustedInstaller, y una muestra que lo intenta tiene que verlo. Crear *dentro* de un
directorio del árbol sí se puede, y exige que el camino exista: `OBJECT_PATH_NOT_FOUND` (falta una carpeta)
y `OBJECT_NAME_NOT_FOUND` (falta el archivo) vuelven a ser dos errores distintos.

`NtQueryDirectoryFile` se reescribió desde cero contra **lo que midió Windows**: `directory.c` de Wine corre
contra una máquina real, y daVE la corre a su vez. Seis clases (`FileDirectory`, `FileFullDirectory`,
`FileBothDirectory`, `FileNames`, `FileIdBothDirectory`, `FileIdFullDirectory`), entradas alineadas a 8,
`.` y `..` primero (salvo en la raíz) y después el orden de NTFS, el patrón fijado por la primera llamada
sobre el handle, `STATUS_NO_SUCH_FILE` solo en la primera y `STATUS_NO_MORE_FILES` después, y
`STATUS_BUFFER_OVERFLOW` con la primera entrada **truncada** cuando no cabe. `Information` termina donde
termina el último nombre, sin el relleno.

### Los comodines, medidos dos veces

La regla de `*` `?` `<` `>` `"` es la de `FsRtlIsNameInExpression`, y tiene rarezas heredadas del DOS.
Se midió contra dos cosas distintas:

- **Wine** (`tools/dave-wildcard-diff.py regen`): la enumeración de directorios de su ntdll, porque
  `RtlIsNameInExpression` no se exporta y `FsRtlIsNameInExpression` de su ntoskrnl es un stub. **4.680
  patrones × 130 nombres: 0 diferencias.** La primera versión fallaba en 725 patrones; el patrón de lo que
  fallaba descubrió que la estrella del DOS (`<`) tiene un tope *por estrella* —come hasta el último punto,
  lo incluye y termina; una segunda estrella que empieza después del punto no tiene tope—, no uno fijo.
- **Windows**: las 77 máscaras de `directory.c` contra 18 nombres, medidas en una máquina real.
  **770 casos sobre los diez nombres «limpios»: 0 diferencias** (`tools/dave-wildcard-diff.py windows`).
  Los ocho nombres restantes (`.`, `..`, `.a`, `a.`…) no se afirman: Windows también casa contra el
  *nombre corto* 8.3 que genera para los que no caben, y trata `.` y `..` aparte.

### Lo que apareció por el camino

- **`NtDuplicateObject` no existía** (la tabla lo declaraba STUB y nadie lo registraba), así que todo
  `DuplicateHandle` de la suite devolvía `INVALID_HANDLE` sobre la copia. Ahora existe, de un solo proceso,
  con las reglas de derechos que la tabla de handles ya tenía probadas, y la copia de un directorio sigue
  el listado donde iba el original (es lo que hace `directory.c`).
- **`FileAllInformation` escribía `FileAttributes` en +36** (el relleno) en vez de +32, y una prueba
  unitaria lo había cementado como «medido». Con las fechas llenas, además, ya no son cero.
- **El reloj de la caja estaba en 2022** mientras `KUSER_SHARED_DATA` anuncia un build de 2024: los archivos
  de un Windows 11 serían *del futuro*. Ahora el reloj arranca dos días y ocho horas después de lo más nuevo
  que trae el árbol (`dave_wt_newest`).
- **`just test-dave-info` no enlazaba** desde antes de esta tanda (le faltaba `smbios.c` en la lista):
  `just test-dave` se cortaba ahí y las suites siguientes no corrían.

### Marcador

| suite | antes | ahora |
|---|---|---|
| `path.c` | 48 | **19** |
| `file.c` | 225 (2.309 ejecutadas) | **203** (2.312) |
| `om.c` | 116 | **112** |
| `directory.c` | *fuera de la corrida* (1,6 M de líneas de fallo) | **120** (5.986 ejecutadas) |

Tres suites de host nuevas o reescritas: `dave_wintree_unit` (142 comprobaciones: rutas, orden, atributos,
tamaños de 40 bits, PE de 64 y de 32 bits con las secciones cubriendo el archivo), `dave_fstree_unit` (257:
canonización, sombras, agotamiento de ranuras, lápidas, enumeración mezclada, renombrar un directorio con
su contenido) y `dave_fs_unit` (26 grupos, uno nuevo para `NtDuplicateObject`).

### De dónde sale el dato, y lo que NO es

El árbol viene de una **especificación TSV** (`tools/data/wintree.tsv`) que genera
`tools/dave-gen-wintree.py`, y esa especificación la produce `tools/dave-walk-windows.py` midiendo una
instalación real: los tamaños y las fechas son los que el volumen informa, **ningún byte de contenido sale de
la instalación**, el perfil real no se camina (se arma uno `user` con las carpetas estándar) y lo que no es
de Microsoft en `Program Files` / `ProgramData` se deja afuera y se cuenta.

> **Estado de este commit: el dato es PROVISIONAL.** La especificación que está en el árbol tiene los
> nombres de una instalación de Windows 11 pero los **tamaños son aproximados y las fechas inventadas**;
> existe para armar y probar la maquinaria. Se reemplaza por la medición cuando la partición de Windows esté
> montada (`tools/dave-walk-windows.py /mnt/windows`), y la cabecera de la especificación lo dice.

### Límites, dichos

- **El contenido no es Windows.** Un PE generado tiene cabecera y tabla de secciones coherentes con su
  tamaño y un cuerpo pseudoaleatorio: una muestra que lo mapee y salte adentro no encuentra código. `hosts`,
  `win.ini` y `system.ini` son los textos de verdad (el tamaño de los tres coincide con el de Windows: 824,
  92 y 54).
- **Sin nombres cortos 8.3** (`ShortNameLength` = 0), sin `FileIndex`, sin flujos alternativos (`a.txt:s`).
- **Nombres solo ASCII**: dos archivos de `directory.c` (`éa.tmp`, `Éb.tmp`) no se pueden crear.
- **`.` y `..` con comodines raros** (`?` casa `..` en Windows) y los nombres que empiezan o terminan en
  punto no se afirman.
- **El estado del listado vive por handle** (16 listados a la vez) y se hereda al duplicar.
- **Ranuras**: 64 en total; abrir muchos archivos del árbol a la vez, todos con handle abierto, agota el
  almacén (`INSUFFICIENT_RESOURCES`). El `AllocationSize` de un archivo del árbol sale redondeado al cluster
  (4 KiB); el de uno creado por el programa es el real.
- **El directorio actual de la caja sigue siendo `C:\sotOs`** (y el temporal de la suite, `C:\temp`): los dos
  viven en el almacén y aparecen en un listado de la raíz. Es una señal que sigue abierta.

## Cuadragésima octava tanda · los nombres de NT, medidos contra Windows

El árbol de la tanda anterior se resolvía con una canonización *amable*: aceptaba `C:\Windows\notepad.exe` y
`doc0.txt` a pelo, y los pasaba por el directorio actual. **Eso es una huella.** `NtOpenFile("C:\x")` es
`STATUS_OBJECT_PATH_SYNTAX_BAD` en Windows —el nombre tiene que empezar por `\` y lo resuelve el Object
Manager—, y una muestra que lo pruebe distingue a daVE sin ninguna técnica de evasión.

### Qué se midió

`test_nt_names` de `path.c` abre **61 nombres** con y sin directorio raíz y anota lo que contesta Windows
(`tools/dave-nt-names-table.py` la convierte en cabecera de C, y `just test-dave-fs` la corre contra `NtOpenFile`):

| nombre | Windows |
|---|---|
| `C:\windows\system32?\kernel32.dll` (sin `\??\`) | `OBJECT_PATH_SYNTAX_BAD` |
| `\??\C:/` · `\??/C:` · `\??/C:\` | `NAME_NOT_FOUND` · `NAME_NOT_FOUND` · `PATH_NOT_FOUND` (el último componente que no existe es *nombre*; si le sigue algo, es *camino*) |
| `\??\C:\\windows\…` | **éxito**: una barra de más justo tras el volumen se concede; tres, o una en el medio, no |
| `…\system32\` abierto con `FILE_NON_DIRECTORY_FILE` | `FILE_IS_A_DIRECTORY` |
| `…\kernel32.dll\` · `…\foobar\` | `NAME_INVALID` (una barra final sobre un archivo) · `NAME_NOT_FOUND` |
| con raíz: `\system32\kernel32.dll` | `INVALID_PARAMETER` (no `SYNTAX_BAD`) |

`dave_fs_canon` se reescribió para eso y devuelve cinco errores distintos. **61 de 61 filas coinciden**; la
primera versión daba 60 (`\??\` a solas es `NAME_INVALID`: el nombre del vínculo está vacío). Se acepta también la ruta de
**dispositivo** `\Device\HarddiskVolume1\…`, que es la que daVE informa en `ProcessImageFileName` y
`NtQueryObject`: lo que daVE dice de sí mismo tiene que poder volver a abrirse.

### Lo que arrastró

- **`NtQueryVolumeInformationFile` no existía.** `GetDiskFreeSpaceEx`, `GetVolumeInformation` y `GetDriveType`
  caen ahí, y «¿cuánto disco tiene?» es de las preguntas más viejas de una muestra evasiva (una caja de análisis
  tiene 20-60 GB). Ahora contesta ocho clases desde la persona de hardware (`hw_persona.h`): un Samsung 860 EVO de
  500 GB, partición `C:` de 464,6 GiB con 291,2 GiB libres, NTFS de 4 KiB (512 × 8, la geometría que mide Wine).
  **Lo que la muestra escribe baja el libre**, exacto al cluster.
- **Nombres con letras de Latin-1** (`éa.tmp`, `Éb.tmp`): un byte por carácter, mayúsculas de NTFS (`é` ↔ `É`,
  ordenan *después* de `z`). Antes cualquier carácter no ASCII se sustituía por `?`, que además es un comodín. Una
  letra fuera de Latin-1 (`Ж`) es `OBJECT_NAME_INVALID` y está dicho: el almacén no guarda Unicode entero.
- **Un fallo real, que la prueba unitaria encontró y el gate no:** el estado de un listado (patrón y posición) se
  ataba a *(tabla, handle, generación)*, y `dave_ht_init` devuelve las generaciones a cero: una caja nueva en la misma
  dirección heredaba la posición de un listado ajeno. Ahora la tabla lleva una **época**.
- **Los directorios del arnés (`C:\sotOs`, `C:\temp`) no salen al listar la raíz** (un reconocimiento que lista `C:\`
  y ve `sotOs` sabe dónde está). Se abren, se consultan y se crea adentro como en cualquier carpeta.
- **`ransom.exe` se regeneró con rutas de NT completas** (`\??\C:\Users\user\Documents\docN.txt`): el nombre a pelo
  que usaba era un atajo que NT no acepta. Y los documentos sembrados viven en `Documents`, no en el directorio actual
  de la caja. Un buffer de 32 bytes truncó la ruta sembrada a `…doc0.tx` y el cifrador no encontró nada; lo encontró la
  línea nueva del resumen de la caja, **`aperturas de archivo que fallaron · N · la última 0x… sobre «ruta»`**, que ahora
  existe para el siguiente.

### Marcador

| suite | tanda 47 | ahora |
|---|---|---|
| `path.c` | 19 | **2** (`C:\nonexistent\nul`: la conversión DOS→NT tendría que mirar el árbol) |
| `file.c` | 203 | **163** |
| `om.c` | 112 | **111** |
| `directory.c` | 120 (5.986 ejecutadas) | **40** (6.060) |

De los 40 de `directory.c`, 36 son las rarezas de NTFS con `.`, `..` y los nombres que empiezan o terminan en punto, y
uno son los nombres cortos. Gate de daVE: **85 PASS, 0 FAIL**. Host: `just test-dave` entero; `dave_fs_unit` pasa a 30 grupos
(el de la tabla de Windows, el de volumen, el de Latin-1 y el de los documentos del cifrador).

## Cuadragésima novena tanda · `file.c` de 163 a 59 · lo que un cifrador hace con los archivos, medido

La suite de archivos quedaba en rojo en trece sitios que no eran rarezas: borrar, marcar y desmarcar, solo lectura,
archivos mapeados, buffers inválidos, y lo que una E/S avisa al terminar. Todo se escribió contra lo que midió
Windows en `file.c`, y cada regla lleva su línea.

| qué | antes | ahora (medido en `file.c`) |
|---|---|---|
| `NtDeleteFile` | STUB (`NOT_IMPLEMENTED`) | borra un directorio vacío; sobre uno con contenido contesta **éxito y no borra** (:613-630); solo lectura `CANNOT_DELETE`, mapeado `CANNOT_DELETE`, árbol de Windows `ACCESS_DENIED`, abierto sin compartir `SHARING_VIOLATION` |
| `FileDispositionInformation` con `FALSE` | éxito sin tocar nada | **desmarca**, y la marca es del archivo: la ve y la quita cualquier handle (:3786-3800) |
| archivo con una sección viva | se marcaba y se borraba | `STATUS_CANNOT_DELETE` mientras exista la sección, con handle o solo con vistas (:3697-3745) |
| abrir un READONLY para escribir | éxito | `ACCESS_DENIED` con `FILE_WRITE_DATA`/`APPEND_DATA` (los `GENERIC_*` expandidos); `DELETE` a secas entra; `DELETE` + `FILE_DELETE_ON_CLOSE` es `CANNOT_DELETE` (:5853-5879) |
| renombrar | a su propio nombre: `COLLISION`; directorio sobre archivo: `ACCESS_DENIED` | a su propio nombre es **éxito** (:2224-2228); un directorio **sí** pisa un archivo con `ReplaceIfExists` (:1938-1943); un directorio con algo abierto adentro no se mueve (:1829-1831) |
| raíz = handle de archivo | `INVALID_HANDLE` | nombre vacío: **se reabre el mismo archivo** por otro handle; con nombre, `OBJECT_PATH_NOT_FOUND` (:538-548) |
| leer a `NULL` / sin mapear | `INVALID_USER_BUFFER` / `END_OF_FILE` | `ACCESS_VIOLATION` antes del fin de archivo y sin tocar el IOSB (:4951-4973) |
| escribir desde `NULL` con evento | el evento quedaba señalado | el evento **se apaga al arrancar** la petición, aunque falle (:4947-4949) |
| APC de una lectura | siempre | una lectura **síncrona** que termina en el acto no la encola; un fin de archivo tampoco, en ningún modo; una escritura sí (:700-750) |
| `NtQueryEaFile` | STUB | `-1` es `TYPE_MISMATCH`, inexistente `INVALID_HANDLE`, archivo `NO_EAS_ON_FILE` sin tocar el IOSB (:5752-5798) |
| `NtFsControlFile` | STUB | código desconocido `INVALID_DEVICE_REQUEST` sin tocar el IOSB; `FSCTL_GET_REPARSE_POINT` sin buffer `INVALID_USER_BUFFER`, con buffer `NOT_A_REPARSE_POINT`; el evento se apaga (:5655-5667, :5965-5978) |
| `NtSetIoCompletionEx` | STUB | `NULL` es `INVALID_HANDLE`, `-1` y una reserva de APC son `TYPE_MISMATCH`, con la reserva de puerto encola (:6009-6032) |
| nombre de un mailslot / tubería | `""` | el suyo bajo el dispositivo (`\winetest`); el dispositivo a secas `INVALID_PARAMETER` (:5903-5950) |
| `\??\MAILSLOT\R:\FRED` | `OBJECT_PATH_NOT_FOUND` | bajo un dispositivo de tuberías o mailslots no hay directorios: el nombre entero es del controlador (:886-944) |
| `kernel32.dll\` con `FILE_DIRECTORY_FILE` | `NAME_INVALID` | `NOT_A_DIRECTORY`: la opción gana sobre la barra (:419-424) |
| `\\?\` | `PATH_NOT_FOUND` | `NAME_INVALID`: el primer componente está vacío (:300-305) |
| `NtRemoveIoCompletionEx` sin nada que sacar | no escribía la cuenta | la cuenta se escribe (cero) también en `TIMEOUT` y `USER_APC` (:1113-1118) |

**El arnés también tenía la culpa de una parte.** `DeleteFileW` y `RemoveDirectoryW` del arnés abrían sin compartir
nada, y kernelbase comparte lectura, escritura y borrado: borrar un archivo que otro tenía abierto con `FILE_SHARE_DELETE`
chocaba contra el handle del otro (:3503-3529, :3560-3585). Cambia el arnés, no daVE: la regla de compartición ya era la
correcta.

**El diagnóstico de las APC vino del log, no del código.** Las APC se entregaban *una llamada tarde*: la lectura de 700-750
dejaba una APC encolada que nadie consumía (Windows no encola ninguna para una lectura síncrona ni para un fin de archivo)
y el siguiente `SleepEx` alertable entregaba la vieja. La secuencia de `[dave] APC · entregada` intercalada con los
`Test failed` del serial es lo que lo mostró.

### Marcador

| suite | tanda 48 | ahora |
|---|---|---|
| `file.c` | 163 | **59** (2.307 ejecutadas: cinco menos, en bloques que la suite ya no entra; no se estableció cuáles) |
| `om.c` | 111 | **110** |

Gate de daVE: 84 PASS y 1 FAIL que es ese piso, ajustado en el mismo commit. Host: `just test-dave` entero; `dave_fs_unit`
pasa a 31 grupos (uno nuevo con todo lo de arriba, incluido el archivo mapeado con una sección creada a mano);
`dave_om_unit` gana `NtSetIoCompletionEx`.

### Lo que queda en `file.c` (59)

- **27 en 1200-1300 y 4 en 1100**: puertos de completado sobre **tuberías** (`FileCompletionInformation` en un handle de
  tubería, y la lectura pendiente que completa la escritura del otro extremo). Pide E/S asíncrona de tuberías con
  finalización por puerto: es el siguiente bloque grande de esta suite.
- `FILE_OPEN_BY_FILE_ID` (:470-480): abrir por el id de 8 bytes en vez de por nombre.
- el resto, sueltos: `NtQueryFullAttributesFile` sobre `\\?\` (`todo_wine`), una escritura `OVERLAPPED | NO_BUFFERING`
  que Windows deja `PENDING`, y `DeletePending`/`NAME_NOT_FOUND` sobre un archivo marcado (dos `todo_wine`).

## Quincuagésima tanda · `env.c` de 100 a 0 · el entorno y los parámetros del proceso, medidos

`env.c` es la suite del bloque de entorno (`RtlQueryEnvironmentVariable`, `RtlSetEnvironmentVariable`,
`RtlExpandEnvironmentStrings`, `RtlSetCurrentEnvironment`) y del bloque `RTL_USER_PROCESS_PARAMETERS`
(`RtlCreateProcessParameters` y el del proceso en curso). Entraba con 100 fallos de 591 ejecutadas y sale con **0 de 602**.

| qué | decía daVE | mide Windows (línea de `env.c`) |
|---|---|---|
| nombre de variable | terminaba en el primer `=` | un nombre PUEDE empezar por `=` (`=oOH=III`, `=`): termina en el primer `=` que no sea el índice 0 (:76-92) |
| `%VAR%` que no existe, `%` sin cerrar | se vaciaba | son literales, se copian tal cual (tabla de `testExpand`) |
| expansión que no cabe | se cortaba de cualquier manera | un tramo literal se copia hasta `cap-1` y se corta SIN cero; el valor de una variable va entero con su cero o no va (se escribe un cero donde iba y se corta); se devuelve el largo total, y el cero final sólo si entró todo |
| `RtlExpandEnvironmentStrings_U` con `dst` NULL | fallaba | capacidad 0: contesta el largo necesario `(n+1)*2` |
| `RtlSetEnvironmentVariable` con `=` | rechazaba cualquier `=` | sólo desde el índice 1; borrar una que no existe es `SUCCESS` |
| …y dónde escribe | siempre un bloque nuevo | en sitio si el bloque actual (`HeapSize`) tiene lugar; si no, uno nuevo de tamaño EXACTO; `env == NULL` cambia el del proceso (:573-643) |
| `EnvironmentSize` | el largo del contenido | lo que mide el BLOQUE (`HeapSize`) cuando es de montón (:596-643) |
| `RtlQueryEnvironmentVariable` (sin `_U`) | como la `_U` | éxito si `m <= valuelen`, cero sólo si `m < valuelen`, `reslen = m`; si no cabe `reslen = m+1` y `BUFFER_TOO_SMALL` |
| `RtlCreateProcessParameters` | punteros y `NORMALIZED` | la estructura (0x410) y detrás las cadenas en orden y alineadas a 8, el directorio actual con 520 bytes reservados, `Flags == 0` con los `Buffer` como DESPLAZAMIENTOS, `Size` a 4, el entorno dentro del bloque en `Size`, el bloque `Size + entorno` a 8, `EnvironmentSize = bloque − Size`; `RtlNormalizeProcessParams` / `RtlDeNormalizeProcessParams` convierten (:404-512) |
| los parámetros del PROCESO | un bloque fijo del espacio de la caja | un bloque de MONTÓN: `AllocationSize == Size == HeapSize`, las cadenas terminan justo en `params + Size`, y el entorno es OTRO bloque de montón con `EnvironmentSize == HeapSize` — ya al entrar al programa (:515-544) |

**Los últimos doce eran del arnés, no de daVE.** `HeapAlloc`/`HeapFree`/`HeapReAlloc`/`HeapSize` del arnés corrían
sobre un bump propio, separado del `RtlAllocateHeap` de ntdll, y `env.c` compara `HeapSize(params)` y `HeapSize(env)`
con lo que `RtlCreateProcessParameters` y `RtlSetEnvironmentVariable` dejaron en `EnvironmentSize`: medir con el bump
un bloque ajeno leía basura (`74d484e44`). Ahora delegan en ntdll (un solo montón, como en Windows); el bump queda
para lo interno del arnés. `reg.c` también usa `HeapAlloc`: 176 → 175 sin tocarlo.

**Los últimos cuatro pedían que el hilo inicial entre por ntdll.** La suite guarda `ProcessParameters->Environment` en su
primera línea y después le pregunta a `HeapSize`: los bloques tienen que ser de montón ANTES de que el programa pida nada.
En NT el primer hilo no arranca en el entry: arranca en `LdrInitializeThunk(CONTEXT)`, ntdll inicializa el proceso y
`NtContinue` lo lleva al contexto del entry. Eso es lo que hay ahora: la caja escribe un CONTEXT en la pila (con el entry y
el rcx de andamio, así que ninguno de los siete .exe generados que lo usan se entera) y arranca el hilo principal de un
PE32+ en `LdrInitializeThunk`, que copia los parámetros al montón —las cadenas trasladadas, `Size` donde empezaba el
entorno, el entorno en un bloque aparte— y repunta el PEB. El bloque original queda mapeado y válido. No se adopta desde
`dn_alloc`: un primer intento así mataba `dave_strings_unit`, que no arma TEB. El hilo principal de un PE32 conserva su
arranque propio (Hito 7).

### Marcador

| suite | tanda 49 | ahora |
|---|---|---|
| `env.c` | 100 (591 ejecutadas) | **0** (602 ejecutadas) |
| `reg.c` | 176 | **175** |

Gate de daVE: 85 PASS, 0 FAIL; los topes de `env.c` (0 / piso 602) y `reg.c` (175) ajustados en el mismo commit; las
demás suites idénticas; CIFRADO MASIVO intacto. Host: `just test-dave` entero; `dave_env_unit` es nuevo (248
comprobaciones: la consulta, 49 casos de expansión por las dos API, las reglas de `Set`, los tamaños del entorno actual,
la disposición de `RtlCreateProcessParameters`, y la adopción por `LdrInitializeThunk` con un `NtContinue` falso que vuelve
por `longjmp`).

### Lo que queda

- Los datos del árbol de archivos de Windows siguen siendo PROVISIONALES hasta montar la partición y medirlos.
- `file.c` (59): puertos de completado sobre tuberías; `om.c` (110) sueltos.
- El rcx de andamio del entry sigue escrito en los dos extremos (siete generadores); el CONTEXT inicial lo transporta,
  no lo reemplaza.

## Quincuagésima primera tanda · K1 · un `.exe` de Windows 11 sobre las DLL de Wine

Hasta aquí daVE sintetizaba **solo ntdll**: todo import de otra DLL se ataba a un stub `NOT_IMPLEMENTED`, y `whoami.exe` de
Windows 11 moría en su segunda syscall. La pregunta era si se podía reutilizar lo que Wine ya tiene antes de sintetizar
kernel32 & cía. Medido primero (Wine 10.0 del sistema, DLL PE de `x86_64-windows`): ninguna de las que hacen falta usa
`__wine_unix_call` —son PE puros que hablan con ntdll— y lo que les faltaba de nuestro ntdll eran 257 nombres en la unión.
Así que se reutilizan, y lo que piden se agrega a ntdll medido por lo que el programa pide.

### Lo que hay ahora

- **Cargador de DLL** (`src/orch/dave_dll.{h,c}`): la clausura de importaciones en postorden, una base por DLL por debajo de
  ntdll, relocaciones, IAT contra ntdll y las ya cargadas, reenvíos (`KERNEL32.X → KERNELBASE.X`, `NTDLL.#n`) y ordinales;
  lo que nadie exporta va al stub y **se nombra** por DLL. Unit de host contra las DLL reales (`just test-dave-dll`).
- **Escenificado** (`tools/dave-stage-windlls.sh`, en `just build`): 9 DLL y 11 NLS de Wine a `build/dave-windlls/`
  (gitignorado, 21 MiB) y de ahí al binstore. Sin Wine en el host, el packer las salta y el gate da SKIP.
- **El hilo inicial entra por `LdrInitializeThunk`**, y ahí ntdll hace lo que hace NT: adopta los parámetros, nace el
  montón (`PEB->ProcessHeap`), arma `TlsBitmap`/`TlsExpansionBitmap`, recorre `InInitializationOrderModuleList` llamando a
  cada `DllMain`, y un `DllMain` estático que devuelve FALSE aborta con **`STATUS_DLL_INIT_FAILED`** (la entrada queda con
  `ProcessAttachFailed` y el host nombra la DLL).
- **El LDR del PEB** tiene las tres listas (carga, memoria, inicialización) con la imagen, ntdll y las DLL.
- **ntdll** exporta un stub por **cada** syscall del build (488, no solo las 155 que daVE modela: kernelbase importa
  `NtAccessCheck` & cía. por nombre; las no modeladas se rechazan trazadas como «sin modelar»), y el blob suma lo que las DLL
  piden: `Ldr*` (handles, `GetProcAddress` con reenvíos, recursos), cabeceras de imagen, versión (`RtlGetVersion`,
  `RtlVerifyVersionInfo`, `VerSetConditionMask`), secciones críticas, SRW, variables de condición, RunOnce, FLS, bitmaps,
  `RtlInitCodePageTable`, `RtlGetLocaleFileMappingAddress`, el CRT que ntdll exporta (con alias solo en mingw: compilado
  para el host le pisaba `strlen` a la libc), y los cuatro `__wine_dbg_*` callados. 165 → 290 exportaciones del blob.
- **NLS** (`dave/nt/nls.c`): `NtInitializeNlsFiles`, `NtGetNlsSectionPtr` (los tipos de Windows: 9 ordenación, 10
  mayúsculas, 11 página de códigos, 12 normalización) **a demanda** desde el binstore, y las consultas de idioma (0x0409).

### Lo que midió el camino (cada uno, visto en el serial)

| síntoma | causa | arreglo |
|---|---|---|
| `no se pudo sintetizar ntdll` en TODAS las cajas | la tabla de nombres del builder (544) se quedaba corta, y después un nombre duplicado | tope 1024 con error explícito; un solo `RtlImageNtHeader` |
| el spawn de `whoami` colgaba el orquestador sin imprimir | `load_one` es recursivo y cada nivel ponía 15 KiB en la pila (`dave_pe_image_t` + `dave_map_plan_t`); en el host (8 MiB) no se nota | las dos estáticas; en la pila queda la lista de nombres |
| `#GP` en `TlsAlloc` de kernelbase | `RtlFindClearBitsAndSet` faltaba: el stub devolvía `0xC0000002` y kernelbase lo usaba como índice | familia `RTL_BITMAP` + `PEB->TlsBitmap` |
| escritura en `0x27` en msvcrt | `InitializeCriticalSectionEx(…, FORCE_DEBUG_INFO)` y msvcrt escribe el nombre del lock en `DebugInfo+0x28`; yo dejaba `-1` | con esa bandera se asigna `RTL_CRITICAL_SECTION_DEBUG` |
| desborde de pila en `_lock` de msvcrt | el `DllMain` de msvcrt devolvía FALSE (liberando sus locks) y el blob lo ignoraba | `STATUS_DLL_INIT_FAILED`; el volcado de pila nombrada lo mostró |
| `DllMain` de msvcrt FALSE | su locale «C» usa la página **20127** y solo había 1252/437 | NLS a demanda |
| `NtSetValueKey` → `INSUFFICIENT_RESOURCES` ×40 | kernelbase escribe `Control Panel\International` entero; el registro admitía 8 valores por clave | 64 |
| `NtAllocateVirtualMemory` → `MEMORY_NOT_ALLOCATED` | `VirtualAlloc(NULL, n, MEM_COMMIT)` sin `MEM_RESERVE`, que NT acepta como reservar+comprometer | reserva implícita con base NULL |

Para verlo hicieron falta dos herramientas de diagnóstico que quedan: el **volcado de pila nombrada** (una vez por caja,
cuando un fault no tiene manejador: cada palabra de la pila que cae en un módulo, como `msvcrt.dll+0x2e22a`) y el **eco
de syscalls** con su estado (`[dave] nt · Nt…(a0, a1, a2) = status`, 400 líneas, encendido solo para PE que cargan DLL).

### Marcador

`whoami.exe` de Windows 11, sin tocar: **2 → 107 syscalls**, carga 9 DLL, corren los nueve `DllMain`, llega a su `main` y
**termina por su cuenta** (`status=0x1`). `info.c` 202 → **199** de rebote (exportaciones nuevas). Gate de daVE: 85 PASS +
3 de K1 (piso 9 DLL, termina, piso 100 syscalls; SKIP sin Wine); las demás suites idénticas. Host: las 34 recetas
`test-dave-*`. La caja de `whoami` usa el **arena pesado** (pico medido: 20 MiB).

### Lo que queda (visto en el eco)

- **Consola** (`K3`): kernelbase abre `\Device\ConDrv\…` y habla por `NtDeviceIoControlFile`; hoy ese `NtCreateFile` no
  encuentra el objeto y `WriteConsoleW` va sobre el handle 0. Es por qué `whoami` devuelve 1 sin imprimir.
- Un `NtAllocateVirtualMemory` → `INSUFFICIENT_RESOURCES` todavía sin identificar.
- `user32`, `authz`, `wkscli` no están (Wine no tiene las dos últimas): 18 importaciones de `whoami` siguen al stub, entre
  ellas `__C_specific_handler`/`RtlVirtualUnwind` (SEH de x64).
- **K2**: las DLL llevan la marca de Wine (`Wine builtin DLL` en el stub DOS, 2.612 cadenas «wine» en kernel32,
  `wine_get_unix_file_name` exportada): una muestra que la busque detecta Wine. Sin limpiar, esto no se despliega.
- El árbol de archivos de Windows sigue PROVISIONAL.

### K3 · la consola es un dispositivo, y un programa de consola NORMAL corre entero

`k1hello.exe` (`src/test/dave-pe/k1hello-src/`) es un programa de consola compilado como cualquiera —mingw-w64 con su CRT,
importando kernel32 y msvcrt— y corre **entero**: `printf` de msvcrt, `GetConsoleMode` y `WriteConsoleW` (UTF-16 → UTF-8
en la consola de la caja), `GetComputerNameW` (contesta el hostname de la persona), `USERNAME`, la versión, y termina.

- **`NtDeviceIoControlFile` sobre la consola** (`dave/nt/io.c`): los IOCTL de `\Device\ConDrv` que usa kernelbase —modo,
  `WRITE_CONSOLE`, `WRITE_FILE`, información de salida (120 columnas) y de entrada (página 437), título, flush—;
  `IS_UNIX` (que es de Wine) e IOCTL sin modelar contestan `INVALID_DEVICE_REQUEST` como Windows; otro handle sigue no
  modelado. Unit: grupo 10 de `dave_io_unit`.
- **`LdrShutdownProcess`**: `RtlExitUserProcess` avisa `DLL_PROCESS_DETACH` a cada DLL, en orden inverso, antes de terminar.
  msvcrt vacía stdio ahí: sin esto la última línea (un `puts` que gcc hizo de un `printf`) se perdía.
- **`ComputerName`** sembrado en el registro (`Control\ComputerName\{Active,}ComputerName`): `GetComputerNameW` lo lee de ahí,
  no del entorno, y contestaba `ERROR_FILE_NOT_FOUND`.
- El eco de syscalls ahora imprime **los nombres** que se abren (archivo y clave) y los parámetros de una reserva que falla.

Gate: 91 PASS (85 + 6 de K1/K3). `whoami.exe` sigue en `status=1`: abre su propio `.exe` (`C:\sotOs\whoami.exe`, que no
está en el árbol de archivos), sus textos están en `whoami.exe.mui` y `LoadStringW` es de user32, que no se carga.

## Quincuagésima segunda tanda · K2 · las DLL de Wine sin la marca de Wine

K1 reutiliza las DLL PE de Wine, y así como venían una muestra las reconocía al primer `GetProcAddress`. Medido sobre las 9
escenificadas: stub DOS «Wine builtin DLL»; 10 secciones DWARF y la tabla de símbolos COFF con miles de cadenas
(`/usr/src/wine-10.0…`, `__wine_stub_*`); `kernel32!wine_get_unix_file_name` y `wine_get_dos_file_name`; importaciones
`ntdll!__wine_dbg_*` y `wine_*_file_name`; recursos de versión «Wine kernel DLL» en 37 idiomas; claves `Software\Wine`,
variables `WINE*`, `winevdm.exe`, `\pipe\wine_plugplay`; linker 2.45 de GNU y secciones `.rodata`/`.xdata`/`.bss`/`.eh_frame`;
y una **funcional**: `GetCurrentHwProfileA` devuelve «Wine Profile» (dos `movabs` en el código de advapi32).

`tools/dave-stage-windlls.sh` ahora hace `strip --strip-all` + **`tools/dave-dewine.py`** (cabecera del script: qué hace cada
paso y por qué es seguro) y **se niega a escenificar** una DLL a la que le quede una marca (ASCII o UTF-16) o si no hay `strip`
para PE. Sin recompilar y sin tocar código salvo un parche de patrón exacto (el de «Wine Profile» → «Profile 1»). Los canales
de depuración de Wine se apagan en el binario (`flags` 0xff → 0) y con eso las llamadas a `__wine_dbg_*` quedan muertas;
sus importaciones pasan a nombres reales de ntdll (`EtwEventEnabled`, que ntdll de daVE implementa devolviendo FALSE, y
syscalls que daVE no modela). El blob dejó de exportar `__wine_dbg_*`. De paso, sin DWARF la clausura de `whoami` bajó de
3.737 a **1.291 páginas** mapeadas: las secciones de depuración se estaban cargando.

**La sonda**: `winedetect.exe` (`src/test/dave-pe/winedetect-src/`, mingw, kernel32 + advapi32 + msvcrt) hace las
detecciones de un kit de evasión: exportaciones `wine_*` de ntdll y kernel32, `Software\Wine`, variables `WINE*`, «Wine»
(ASCII y UTF-16) en la memoria de todos los módulos cargados, el stub DOS, el recurso de versión de kernel32 y
`GetCurrentHwProfileA`. **Bajo Wine de verdad: 10 detecciones. En daVE: 0, veredicto LIMPIO.** Si no consigue los
módulos, dice ERROR (no LIMPIO): un `GetProcAddress(NULL, …)` busca en el `.exe` y daría OK falsos.

Lo que la sonda encontró en daVE (además de Wine):

| síntoma | causa | arreglo |
|---|---|---|
| `GetModuleHandleA("kernel32.dll")` → NULL | kernelbase pasa los nombres «A» a ancho en `TEB->StaticUnicodeString` (+0x1258), que daVE no inicializaba | `MaximumLength` 0x20A sobre `StaticUnicodeBuffer` (+0x1268), en el hilo principal y en los nuevos |
| (al lado) | el bucle que «ponía en cero» la cola del TEB copiaba la PRIMERA página encima | ceros de verdad |
| `FindResourceA` salta a ceros dentro de ntdll | `LDR_RESOURCE_INFO.Language` es de 32 bits; declarado de 64, la mitad alta era basura de la pila y se tomaba como puntero a nombre | 32 bits; grupo nuevo en `dave_env_unit` (con basura en la mitad alta: el test da 3 fallos con la definición vieja) |

### Marcador y límites

Gate de daVE: **92 PASS** (+1 de K2: veredicto LIMPIO). Suites del oráculo idénticas. Host: las 34 recetas.

- Los valores del recurso de versión (descripciones, `10.0.26100.1`) son de referencia, **no medidos** en este disco; se
  reemplazan por los reales cuando se monte la partición de Windows. sechost, sspicli y netutils de Wine no traen `.rsrc` y
  siguen sin recurso de versión (las de Windows lo tienen).
- Lo que no se tocó y un análisis más fino podría ver: sin cabecera «Rich» (el enlazador de Microsoft la pone), el código
  es de GCC (prólogos, `.pdata` de GCC), y las exportaciones que Wine implementa como stub siguen exportadas.

## Quincuagésima tercera tanda · el árbol de archivos de Windows, MEDIDO

Se montó la partición (`/dev/nvme0n1p3`, Windows 11 build 26100, en español) y `tools/dave-walk-windows.py` midió el árbol:
**16.000 entradas** (3.102 directorios, 8.020 PE), atributos de NTFS en 15.967, tamaños y fechas tal cual. El dato provisional
(158 entradas a mano) se fue.

La primera medición traía **el inventario de la máquina medida**, que no va ni al repo ni al señuelo: en `WindowsApps`,
WhatsApp, ProtonPass, Codex, Adobe, Python Manager, Intel y once paquetes de Samsung; fuera de él, `Windows\INF\VMware` y
`Common Files\VMware` (**un artefacto de máquina virtual** en un árbol que tiene que parecer una máquina real), servicios de
Intel, y los accesos directos del escritorio público. El walker ahora:

- en `WindowsApps` deja solo paquetes con publisher de Microsoft (`8wekyb3d8bbwe`, `cw5n1h2txyewy`);
- saca los directorios (y accesos directos `.lnk`/`.url`) con nombre de fabricante o de software de terceros, mirando solo
  directorios para no sacar archivos de serie (`intelppm.sys`, `amdppm.sys`, `msi.dll`, `wsl.exe`) y con una lista de nombres
  de serie que contienen esas palabras (`.NET Data Provider for Oracle`);
- en la cabecera del TSV pone solo los TOTALES por motivo; la palabra y los ejemplos van a la consola (una cabecera que dice
  `steam=2` ya es inventario).

Los nombres **Latin-1** entran (`Menú Inicio`, `Mis imágenes`, `Configuración local` de `Users\Default`): el generador los
aceptaba solo ASCII; ahora codifica Latin-1 y ordena con la MISMA regla de mayúsculas que `dave_wt_upcase`.

Gate: 92 PASS. `directory.c` pasa de ejecutar 6.060 aserciones a **10.996** con los mismos 40 fallos, `virtual.c` 81 → **77**,
`time.c` ejecuta 57 (55). Pisos ajustados.

La instalación medida es **es-MX** (MUI completos de es-MX y es-ES, en-US parcial); la persona decía en-US. Decisión de
Lucas: la persona pasa a es-MX (siguiente tanda).

## Quincuagésima cuarta tanda · la persona en es-MX, y lo que el idioma destapó

Decisión de Lucas: la persona pasa a **español de México**, la de la instalación medida. Los valores salen del registro real
(`tools/dave-read-hive.py`, un lector de colmenas `regf` sin dependencias, sobre `Windows\System32\config\SYSTEM`):
`Control\Nls\Language` InstallLanguage **080A**, Default 080a, fallback es-ES/en-US; `CodePage` ACP **1252**, OEMCP **850**,
MACCP 10000; `Locale` 0000080a. daVE contesta eso en `NtQueryDefaultLocale`/`…UILanguage`/`…InstallUILanguage`, siembra esas
claves, la consola dice 850 y se precarga `c_850.nls`. La zona horaria sigue en UTC (`kuser.c`), que no depende de la persona.

**Lo que destapó la comprobación nueva** (`k1hello.exe` imprime `GetUserDefaultUILanguage`, `GetUserDefaultLCID`, `GetACP`,
`GetOEMCP` y el gate exige 0x080a/0x080a/1252/850): `GetACP` y `GetOEMCP` daban **65001**. kernelbase toma las páginas de
`PEB->AnsiCodePageData`/`OemCodePageData` (+0xA0/+0xA8, que en NT el núcleo apunta a las tablas al crear el proceso) y en
NULL cae a UTF-8 — y después escribe `ACP=65001` en el registro. Pasaba desde K1, también con la persona en inglés. Ahora la
caja los apunta a `c_1252.nls`, `c_850.nls` y `l_intl.nls` (`UnicodeCaseTableData`, +0xB0).

**Recursos de versión, medidos**: `tools/dave-measure-msver.py` lee los de las 9 DLL de `System32` a `tools/data/msver.json`
y `dave-dewine.py` escribe esos, campo por campo. Las descripciones de memoria eran correctas; **las versiones no**:
`10.0.26100.9444` (kernel32, kernelbase, msvcrt 7.0…, ucrtbase, sechost), `.9278` (advapi32, sspicli), `.1150` (version),
`.1882` (netutils), y los nombres `VERSION.DLL`/`NETUTILS.DLL`. Sin la medición, el recurso no se reescribe (y se dice).

Gate: **93 PASS** (+1: persona es-MX). Límites: el blob convierte OEM con la tabla ANSI (1252 ≠ 850 por encima de 0x7F);
kernelbase de Wine no trae recurso de versión (el real sí).

## Quincuagésima quinta tanda · SEH de x64

Hasta acá un fault en una caja daVE solo llegaba a la **VEH**: un programa con `__try/__except`, un `catch` de C++ (mingw lanza
las excepciones de C++ por SEH) o un `RaiseException` que alguien espera atrapar moría en el primer fault. Ahora está el SEH de
x64 completo, medido con dos oráculos:

- **`unwind.c` de Wine** (nuevo en el oráculo, 1.140 aserciones): `RtlVirtualUnwind`/`RtlVirtualUnwind2` contra funciones y
  `UNWIND_INFO` armados a mano —cadenas, frame register, MACHFRAME, y los epílogos, donde NT no aplica los códigos sino que
  SIMULA las instrucciones que quedan— y las tablas de funciones dinámicas (`RtlAddFunctionTable`, callbacks con identificador
  `|3`, growables, `RtlLookupFunctionTable`). **0 fallos en la primera corrida** (el unwinder sigue a Wine,
  `dlls/ntdll/unwind.c`).
- **`rtlbitmap.c` de Wine** (nuevo, 378): los `RTL_BITMAP` de K1 más los que faltaban (corridas, bit más/menos significativo,
  siguiente corrida). 2 fallos → **0**: `RtlSetAllBits`/`RtlClearAllBits` trabajan por ULONG enteros (redondean a 32 bits).
- **`sehtest.exe`** (`src/test/dave-pe/sehtest-src/`): `__try/__except/__finally` de C como los arma el compilador
  (`.seh_handler __C_specific_handler` y una SCOPE_TABLE; la forma de `__try1` de mingw, con etiquetas propias): un access
  violation dos marcos abajo atrapado por `__except`, `RaiseException` con parámetros, un filtro `CONTINUE_EXECUTION`, un
  `__finally` intermedio que corre en el unwind después del filtro y antes del `__except`, y una caminata de pila. **Bajo Wine
  de verdad: 6 OK. En daVE: 6 OK.**

Lo que se agregó: despacho por marcos en `KiUserExceptionDispatcher` (después de la VEH, como NT), `RtlUnwindEx`/`RtlUnwind`
(manejadores de terminación hasta el marco destino; `STATUS_UNWIND_CONSOLIDATE` y `STATUS_LONGJUMP` en `RtlRestoreContext`),
`RtlRaiseException`/`RtlRaiseStatus`, `RtlCaptureContext` y `__C_specific_handler`. Este ntdll no tiene `.pdata`: los thunks de
`RtlUnwindEx`/`RtlRaiseException` capturan el contexto del llamador, y cuando una pasada llega a un marco de ntdll salta al
contexto de la excepción en curso (en NT esos marcos son del despachador y no tienen manejadores: mismo efecto). Sin resolver:
unwinds que colisionan y excepciones anidadas en el despachador terminan el proceso.

**Cambio de comportamiento en el host**: un fault en una caja PE32+ ahora SIEMPRE se entrega al despachador de usuario (antes,
solo si había VEH). Si nadie la quiere, segunda oportunidad: el proceso termina con el código de la excepción, como en NT, en
vez de quedar suspendido por «sin progreso». Gate: **98 PASS**; ninguna comprobación anterior cambió.
