# daVE · hallazgos contra Windows real

Este archivo recoge lo que se aprendió midiendo, no diseñando. Cada entrada
dice **de dónde salió el dato**, porque el valor de un hallazgo está en poder
volver a comprobarlo.

El método es el mismo que el frente de syscalls de gVisor: **un oráculo, y lo
que el oráculo diga manda**. Allí el oráculo era la suite de gVisor corriendo
el mismo ELF estático en Linux y en el guest. Aquí son las cabeceras y los
binarios de un Windows real:

| oráculo | qué verifica | herramienta |
|---|---|---|
| `um/winternl.h`, `ddk/ntifs.h` | la columna `argc` de la tabla `Nt*` | `just check-dave-argc` |
| `System32\ntdll.dll` | los números de syscall por build, y que los nombres existan | `tools/dave-extract-syscalls.py` |

---

## F1 · `NtGetTickCount` y `NtQuerySystemTime` no son syscalls en x64

**Cómo apareció.** Al extraer los números de syscall de
`ntdll.dll 10.0.26100.9444`, dos de las 103 entradas de la tabla de daVE no
aparecieron entre los 488 stubs. No era un fallo del extractor: son
exportaciones cuyo cuerpo es un `jmp` a código de **usuario**.

**Los bytes, decodificados del archivo:**

```
NtGetTickCount     → 0x145570
    b9 20 03 fe 7f        mov  ecx, 0x7FFE0320      ; KUSER_SHARED_DATA.TickCount
    48 8b 09              mov  rcx, [rcx]
    8b 04 25 04 00 fe 7f  mov  eax, [0x7FFE0004]    ; TickCountMultiplier
    48 0f af c1           imul rax, rcx
    48 c1 e8 18           shr  rax, 24
    c3                    ret

NtQuerySystemTime  → 0xed060
    48 8b 04 25 14 00 fe 7f   mov  rax, [0x7FFE0014] ; SystemTime
    48 89 01                  mov  [rcx], rax
    33 c0                     xor  eax, eax          ; STATUS_SUCCESS
    c3                        ret
```

**Por qué importa, y no es una curiosidad.** El Hito 5 pide inmunidad a
técnicas de anti-sandbox, y la categoría `DAVE_HOOK_TIMING` existe para eso.
Un hook colgado de estas dos entradas **nunca se aplica**: no hay transición al
kernel que interceptar. Un binario que llama a `GetTickCount()` —o que lee
`0x7FFE0320` él mismo, que es lo que hace cualquier packer— obtiene el valor
sin que daVE se entere.

O sea: **la categoría TIMING tiene un agujero que ninguna `Nt*` puede tapar.**

**Consecuencia de diseño para el Hito 5.** El punto de engagement real es la
página `KUSER_SHARED_DATA`, que el kernel mapea de sólo lectura en todo proceso
en `0x7FFE0000`. daVE tiene que mapearla con contenido que él controle, y eso
es una superficie de deception **sin syscall**: hay que construirla aparte de
la cadena `F_n`, que está indexada por categoría de `Nt*`.

Hay una decisión que hay que tomar explícitamente cuando se llegue allí:

- **mapearla presente y con contenido controlado** — rápido e invisible, pero
  daVE **no ve** las lecturas;
- **dejarla no-presente y atender el fault** — daVE ve cada lectura, pero paga
  un fault por `GetTickCount()`, y *el tiempo que tarda un fault en resolverse
  es observable desde el binario*. Un anti-sandbox que mida el coste de leer
  esa página encontraría la trampa buscando justo lo que la trampa hace.

La segunda opción convierte la herramienta de observación en la huella que la
delata. Salvo que aparezca un motivo mejor, la primera.

**Offsets verificados** (sólo estos tres; cualquier otro campo de la página
estaría inventado — no hay `KUSER_SHARED_DATA` en las cabeceras `um/` de este
disco):

| offset | campo | de dónde |
|---|---|---|
| `0x7FFE0004` | `TickCountMultiplier` | instrucción de `NtGetTickCount` |
| `0x7FFE0014` | `SystemTime` (`KSYSTEM_TIME`) | instrucción de `NtQuerySystemTime` |
| `0x7FFE0320` | `TickCount` (`KSYSTEM_TIME`) | instrucción de `NtGetTickCount` |

**Cómo no se pierde.** `tools/dave-argc-check.py` conoce las dos por nombre,
con su motivo. Si alguien las borra de la tabla, o si aparece una tercera, el
oráculo lo dice.

---

## F2 · El número de syscall es del *build*, y el build es una mentira que daVE elige

488 stubs extraídos de `10.0.26100.9444`. `NtWriteFile` es el **8** en ese
build; el valor no se parece a ningún otro build y no hay forma de deducirlo.

De ahí sale una regla que no es de implementación sino de coherencia:

> **El build que daVE dice ser tiene que ser el build cuya tabla usa.**

daVE le informa un build al binario (`PEB->OSBuildNumber`, y el Hito 5 puede
mentir sobre él). Una muestra que calcula sus números a partir del build
informado y recibe el despacho de otra tabla ejecuta **la función equivocada**,
y eso no se nota: se analiza mal.

Es el mismo defecto que este árbol viene pagando en todas sus formas —dos
registros del mismo hecho que se separan— y por eso cada tabla generada lleva
el `sha256` del `ntdll.dll` del que salió.

**Tres desenlaces, no dos.** Una syscall cruda puede terminar en tres sitios y
fundirlos perdería justo lo útil:

| desenlace | contador | qué significa |
|---|---|---|
| no hay tabla para ese build | `unknown_build` | daVE no puede ni mirar |
| el número no existe en ese build | `unmapped_raw` | la muestra prueba la superficie, o trae números de otra versión |
| existe y daVE no la modela | `unmodeled_raw` | se sabe **qué** pidió · entrada de hoja de ruta |

---

## F3 · `argc` · 45 de 103 verificados, y los otros 58 **no** están bien por omisión

`um/winternl.h` y `ddk/ntifs.h` documentan parte de la superficie nativa. Con
eso se verificaron 45 entradas: **0 divergencias**.

Las 58 restantes no tienen prototipo público en este disco. El oráculo **las
lista una por una** en vez de callarlas. Un `argc` equivocado hace que el
despachador le pase basura del stack a la `Nt*`, y el fallo aparece dentro de
la función, lejos de la causa.

Marcarlas como correctas porque el script no encontró con qué compararlas sería
exactamente la clase de afirmación sin respaldo que este árbol paga caro.
