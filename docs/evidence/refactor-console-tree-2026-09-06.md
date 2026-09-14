# Refactor de consola y organización documental

Fecha: 2026-09-06. Base Git `89d950f98858a410f548abc806d2fda71fc36ee5`,
con el lote de combo previo aún local. El snapshot anterior a esta entrega
incluye esos cambios; no se descartaron ni se publicaron commits nuevos.

## Código C

- `src/sotshell/console.c` (228 líneas) posee el transporte UART/teclado,
  la comprobación de autoridad, el latch F12 y el tee al framebuffer.
- `src/sotshell/sotnano_session.c` (282 líneas) reúne carga/guardado por IPC,
  entrada del editor y resultados de guardado. Desaparece el `extern` local
  que vinculaba el editor al lector serial privado de `main.c`.
- `main.c` pasa de 5.499 a 5.164 líneas, incluyendo el formato expandido de
  cuatro funciones que cambiaron su conexión con el transporte. El despacho
  general y los handlers por dominio siguen pendientes.

El editor conserva sus 1.519 tokens C de implementación, salvo el nombre del
callback y la eliminación de aquella declaración local; comentarios y formato
se revisaron por separado. Los headers IPC productivos, opcodes, mensajes,
capabilities y el catálogo LEAN/FULL mantienen sus contratos.

## Árbol documental

Se realizaron [32 traslados](../reference/relocations-2026-09-06.json): guías
a development/operations, capturas a assets y principal/borradores a papers.
Las imágenes, grabaciones, grafos y los cinco borradores/derivados archivados
conservan sus bytes. Los índices y generadores usan las rutas nuevas.
Las tres guías publicadas en la raíz conservan entradas breves; también se
retiene el índice viejo que aparece en las leyendas de los SVG históricos.
Las mudanzas están preparadas en el índice de Git para revisar los renombres.

## Verificación y límites

- Compilación del ejecutable seL4 con Ninja: aprobada, default LEAN.
- `just test`: **50/50 suites host**. La suite de sotShell ahora tiene seis
  pruebas, con cinco variantes de transporte y cinco sesiones del editor.
  Se compilan módulos C completos con ASan/UBSan y sólo se sustituyen fronteras.
- Formato: 13 archivos, cero diferencias. Inventario: cero problemas.
- Enlaces Markdown activos: sin destinos rotos. Cinco SVG regenerados en un
  árbol temporal con las rutas nuevas y XML válido; originales preservados.

| Ensayo real, QEMU/KVM y SSH | Prompt/watch | Cliente | Scan faults | Correlación del combo |
| --- | --- | --- | --- | --- |
| C nuevo, primera corrida | Sí | 0 | 0 | INCONCLUSIVE |
| C nuevo, segunda corrida | Sí | 0 | 0 | INCONCLUSIVE |
| C anterior recompilado | Sí | 0 | 0 | INCONCLUSIVE |

Las tres corridas pierden la cadena verificable en una línea de credenciales
empalmada con salida de red. No se modificó el verificador ni se recompusieron
bytes para convertirla en PASS. El problema de framing serial permanece
abierto. Este contraste no reemplaza una campaña FULL ni la comprobación visual
del framebuffer; F12 y sus mensajes se verificaron en host, no en una ventana.

El binario anterior reconstruido coincide exactamente con el de la entrega
previa: `51ce26f01d56b13c4874f94b2b073517294c76492806f11222c3010f584176f8`.
El nuevo es `a4c67446fc00893ce8667ca818fcd5679b9e7b11b675b18ca711287a85220b38`.
Se usaron copias privadas de disco con el empaquetador productivo; el original
conservó `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`
en cada ensayo. No quedó QEMU ejecutándose.

## Evidencia local

Bundle: `evidence/refactor-console-tree-20260906T042501Z/`.
`source.zip` conserva 1.978 archivos previos y tiene SHA-256
`2778bd365501cfd6bf5729666e0f3f233db66c3c6bd623c05eddad251f7a54a7`.
Los subdirectorios `guest/`, `guest-repeat/` y `guest-baseline/` conservan los
reportes y crudos; `baseline-build/` guarda el C anterior, comandos y binario.
Los logs host, de build, de formato, de enlaces y de generación conservan su
alcance por separado. `lot.zip` y `lot-manifest.json` identifican esta entrega
respecto del snapshot, incluidas las eliminaciones por traslado.
