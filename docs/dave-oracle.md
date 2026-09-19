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
