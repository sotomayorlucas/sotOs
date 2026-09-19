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
