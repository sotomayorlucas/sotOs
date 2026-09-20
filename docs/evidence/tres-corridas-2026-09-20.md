# Tres corridas · un `.exe` conocido, un ELF complejo, y una imagen OCI

Fecha: 2026-09-20 · imagen: `just build` de `demo/arsenal` @ `e085b5d`+

Las tres piden lo mismo y por eso van juntas: **correr algo que no escribí yo**.
Un binario propio prueba que el camino que imaginé funciona; uno ajeno prueba
cuál es el camino de verdad.

---

## 1 · Un `.exe` conocido · `whoami.exe` de Windows 11

El de este disco, byte por byte. 98 KB, siete secciones, once DLLs importadas.

```
[dave] === UN .exe REAL DE WINDOWS · whoami.exe · 98304 bytes via binstore ===
[dave] PE32+ · base=0x140000000 entry=0x1cb0 SizeOfImage=0x18000 secciones=7
[dave] plan · 8 corridas · 15 paginas ejecutables · 0 W^X · 0 huecos
[dave] IAT · 0 resueltas · 127 atadas al stub NOT_IMPLEMENTED · faltan:
       LookupPrivilegeDisplayNameW, LookupPrivilegeNameW,
       GetSidIdentifierAuthority, LookupAccountSidW, GetLengthSid, …
[dave] caja lista · entry=0x140001cb0
```

Carga, mapea y **arranca**. No termina: pide 127 funciones de ADVAPI32,
KERNEL32, msvcrt y USER32, y daVE presenta ntdll. Eso ya se sabía.

**Lo que no se sabía, y sólo apareció con un binario real:**

### El espacio de sombra tiene que existir

La instrucción **número uno** del punto de entrada murió:

```
[lucas] FAULT VMFault · faultIP=0x140001af0 addr=0x10041000
[doom-dbg] rip-bytes: 48 89 5c 24 08 …          ; mov [rsp+8], rbx
```

El ABI de x64 de Windows dice que el **llamante** reserva 32 bytes encima del
retorno para que el llamado guarde ahí sus cuatro primeros argumentos. El
prólogo que emite MSVC lo usa **siempre**, aun sin argumentos.

daVE ponía `rsp` en el tope **exacto** de la pila mapeada, así que `rsp+8` caía
una página afuera. Con los binarios de esta casa no se vio nunca —los escribí
yo y empiezan con `sub rsp`— y el síntoma fue un `VMFault` en `0x10041000` que
no menciona la palabra «sombra» por ningún lado.

### Y el diagnóstico de importaciones mentía

La primera corrida dijo `faltan: , , , ,` — ocho nombres vacíos. `resolve_import`
se guardaba el **puntero** al nombre, y `dave_pe_imports_foreach` lo lee en un
buffer **local suyo**: una referencia a una pila que ya volvió. Perfecto en su
inutilidad, y justo en la corrida donde los nombres hacían más falta.

Ahora se copian, y por eso la línea de arriba dice `LookupAccountSidW` en vez de
una coma.

---

## 2 · Un ELF de Linux complejo · `git` 2.9 MB

```
[gitdemo] === git init /tmp/gitrepo ===
│guest:1│ Initialized empty Git repository in /tmp/gitrepo/.git/
[gitdemo] === git commit --allow-empty ===
│guest:1│ [master (root-commit) 85125fc] track README on sotOs
│guest:1│  1 file changed, 2 insertions(+)
[gitdemo] === git log --oneline ===
│guest:1│ 85125fc (HEAD -> master) track README on sotOs
```

`init`, `add`, `commit`, `ls-files`, `log`. Un binario real, con su closure de
bibliotecas dinámicas, resolviendo su intérprete por el VFS.

Y lo que lo hace sotOs y no «Linux otra vez»: **154 transacciones STO** para ese
`git init/add/commit`, cada una con su entrada de WAL y su traza:

```
[sto] tx=92  BEGIN op=sotfs:create_file path=/gitrepo/.git/refs/heads/master.lock
[wal] tx=92  kind=create_file parent=345 name=master.lock mode=644
[sottrace] tsc=20465548021 pid=1 FS WRITE bytes=40 path=…/master.lock
[sto] tx=102 BEGIN op=sotfs:rename …/master.lock -> …/master
```

El `rename` atómico con el que git publica una referencia **es** una
transacción del almacén, no una llamada que el almacén imita.

---

## 3 · Una imagen OCI · `alpine:3.20`, con la metodología acordada

### Por qué no es «portar Docker»

Docker no es un formato de ejecución: es un demonio que habla con un runtime
(`runc`) que habla con el kernel de Linux por **namespaces, cgroups y
capabilities**. Portar eso a sotOs sería portar la implementación de un
aislamiento que sotOs **ya tiene**, y tenerlo dos veces.

Lo que sí es un formato es la **imagen**: un rootfs en capas más un
`config.json`. Y una sotBox ya es lo que un contenedor quiere ser. Así que la
integración no es un puerto: es un **shim** que traduce el config a una
especificación de sotBox.

| `config.json` | sotBox |
|---|---|
| rootfs (las capas) | el árbol montado en sotfs |
| `process.args` / `env` / `cwd` | argv, envp y directorio del spawn |
| `linux.namespaces` | **no se traduce** · una sotBox ya está aislada por construcción |
| `linux.resources` | la arena de la caja · su tope de memoria **es** el cgroup |
| `process.capabilities` | las capabilities de seL4 que se le dan — el modelo de verdad, no una lista de excepciones |
| `mounts` | las vistas de sotfs |

### La corrida

`podman save docker.io/library/alpine:3.20` → la capa → `/bin/busybox`, al
binstore byte por byte.

```
[oci] imagen: docker.io/library/alpine:3.20
[oci]   config digest sha256:bf8527eb54c3…a731 · Cmd=["/bin/sh"] · 1 capa
[oci]   /bin/busybox de ESA capa · 808712 bytes via binstore · PIE musl

[glibcdyn] === OCI · busybox de alpine:3.20 · su propia version ===
│guest:1│ BusyBox v1.36.1 (2025-11-23 14:32:18 UTC) multi-call binary.
│guest:1│ Currently defined functions:
│guest:1│ 	[, [[, acpid, add-shell, addgroup, adduser, adjtimex, arch, arp, …

[glibcdyn] === OCI · uname -a desde el contenedor ===
│guest:1│ Linux alpine-host 6.6.30-0-lts #1-Alpine SMP PREEMPT_DYNAMIC … x86_64

[glibcdyn] === OCI · /bin/sh -c · el Cmd del config.json ===
│guest:1│ hola desde alpine:3.20 sobre sotOs
```

`BusyBox v1.36.1 (2025-11-23)` es la build de `alpine:3.20` — no la de sotOs.
Ese número es la prueba de que corrió **el binario de la imagen**.

### Lo que la corrida dejó dicho que falta

El `sh -c` ejecutó el `echo` (un builtin, sin fork) y **no** el `id` ni el `pwd`
que venían detrás. El log lo dice con nombre:

```
[fork] child resumed (slot=1 pid=2) · no nested loop · returning to parent
```

El shell del contenedor hace `fork`+`exec` para cada applet externo, y el bucle
de faults del orquestador **no anida**: el hijo arranca y el padre vuelve. O sea
que hoy corre el intérprete y sus builtins, y un pipeline de varios procesos
necesita esa pieza.

Es exactamente el tipo de cosa que sólo aparece corriendo software ajeno: yo no
habría escrito un binario que hace fork para imprimir `id`.
