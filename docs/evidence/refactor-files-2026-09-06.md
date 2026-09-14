# Refactor de comandos de archivos y directorio actual

Fecha: 2026-09-06. Continuación de R6 sobre el árbol local de la
[entrega de ejecución/servicios](refactor-dispatch-2026-09-06.md).
Se conservaron los cambios y renombres pendientes de las entregas anteriores.

## Resultado

`main.c` pasa de 4.766 a **4.304 líneas**. `commands_files.c` (537 líneas con
formato) reúne diez comandos y el alias `dir`: listado, lectura, instalación,
creación/borrado, filtrado, instalación de binarios y navegación.

El módulo posee el directorio actual y expone una vista de sólo lectura para
los dos prompts y el lanzamiento de comandos reales. El dispatcher recibe el
endpoint por llamada, distingue reconocimiento y resultado y mantiene privados
los handlers y la resolución de rutas. No introduce capabilities nuevas.
Los adaptadores de argumentos de `install`/`grep` también salen de `main.c`.

El [README de sotShell](../../src/sotshell/README.md) documenta estas fronteras.
El código nuevo adopta el estilo C del proyecto; se conservaron por separado
la extracción sin formato y la versión final. R6 continúa abierto: quedan
los comandos de procesos/lanzamiento, red, observación y otros dominios.

## Contratos preservados

- OpCodes, structs productivos, orden/padding de palabras MR y retornos.
- Diez comandos y el alias `dir`, textos de salida y errores de argumentos.
- Cwd inicial `/`, resolución léxica y aceptación de rutas inexistentes por `cd`.
- `install`/`grep` conservan rutas crudas; los comandos que ya resolvían contra
  cwd mantienen esa resolución. Glob, redirecciones y editor siguen separados.
- Lectura por CAT/READ_AT y truncaciones existentes. Un error en READ_AT conserva
  la salida parcial de `cat` y su retorno 0. `tail`/`grep` sólo procesan hasta
  511 bytes del primer CAT; `grep` sin coincidencias retorna 0.
- LS sigue limitado a 16 entradas e INSTALL a 255 bytes de contenido.
  Un origen de `bininstall` mayor de 63 bytes conserva su parseo histórico:
  el resto se interpreta como destino. Estos límites no se corrigen en este lote.

La comparación de tokens contra el snapshot confirma los cuerpos de los ocho
handlers IPC, `pwd`, `cd` y el resolvedor de rutas. Sólo se normaliza el nombre
del buffer privado, de `g_cwd` a `cwd`. La reorganización del despacho se valida
con pruebas de comportamiento y la comparación guest, además de revisar el diff.

## Verificación

- Build seL4 default LEAN aprobado con Ninja.
- Batería general final: **50/50 suites host aprobadas**.
- Las **nueve pruebas host de sotShell** pasan. La nueva compila el módulo
  completo con ASan/UBSan y headers IPC productivos; reemplaza sólo la frontera
  del orquestador. Comprueba bytes/padding de requests, replies vacíos y mayores
  que el struct, lecturas cortas/chunks/EOF/error, límites, rutas y salida.
- El primer intento general dio **49/50 suites**: el test de campaña incompleta
  no registró un cliente churn antes del cierre. El caso usa un plazo de un
  segundo y comparte una CPU fijada; el fallo es compatible con una carrera de
  temporización, pero esta corrida no prueba su causa. Pasó al repetirlo aislado
  sin modificar ese test ni el supervisor; la repetición completa también pasó.
  Se conservan los tres logs: general inicial, caso aislado y general final.
- Formato: 22 archivos, cero diferencias. Inventario: cero problemas.
- QEMU/KVM: **30/30 comandos aprobados con cada binario** y las 30 observaciones
  seleccionadas son iguales. Incluye cwd/prompts, `.`/`..`, alias, archivos,
  filtros, borrado, rutas inexistentes y errores de argumentos/bininstall.

Cada comando espera un nuevo prompt y valida una respuesta dentro de su tramo
del serial crudo. Los logs completos conservan timestamps y bytes distintos;
la igualdad declarada corresponde sólo a las observaciones seleccionadas.
Cada arranque usó `just run-demo` y el empaquetador productivos, reutilizando
kernel/rootserver y reemplazando sólo sotShell en una copia privada del disco.

El disco original mantuvo SHA-256
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
El scan no encontró `Invocation of invalid cap`, `CapFault` ni `code=139`.
No quedó QEMU ejecutándose. Es un ensayo de consola nativa; no revalida
SSH/LIVE, framing serial, framebuffer ni una campaña FULL.

## Evidencia local

Bundle: `evidence/refactor-files-20260906T124845Z/`.
Snapshot `source.zip`: **2.001 archivos**, incluidos los cambios locales previos;
SHA-256 `500801f1c14bd57c3cf953d3f9d9d081f1ca53a33096e7d785d43c19cdbdba9d`.

| Artefacto | SHA-256 |
| --- | --- |
| Binario anterior | `69a5368b3e25754cb16e5d3d900771a0405ec393b1a0c84ca8eabb36082cb443` |
| Binario actual | `623bdd5c79dbcc1cf0cf4c6cd8cd27f4008c895dec1d19ee2ebb04b66a0e36b8` |
| Serial anterior | `2a215c1e4f65900d9e20e5b3d0bb7d141c28be3964c96b3911bded8acf0f7c64` |
| Serial actual | `39d0035c366919374dd6a9ccc35899f06b63d30156ed62dac3b61de17e41d7fd` |

`guest-before/` y `guest-after/` conservan las corridas comparadas.
`guest-comparison.json` registra la igualdad observada; `body-equivalence.json`,
la comparación C. Se retienen logs de build/tests/checks, el driver, fuentes
ejecutadas, estado Git inicial y el delta del lote contra el snapshot local.
