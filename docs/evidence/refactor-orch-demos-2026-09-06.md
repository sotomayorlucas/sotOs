# R7: escenarios y despacho común del orquestador

Fecha: **2026-09-06**. Base limpia:
`8b23e22342addac05ce0c8c880932a1546559182`.

`src/orch/main.c` baja de **6.055 a 4.129 líneas**: **1.926 menos, 31,8 %**.
Se retiran los escenarios completos y la repetición de sus ramas en dos
endpoints. La cifra describe la reducción de main; no es una reducción neta
del repositorio, que incorpora contratos y pruebas y aplica el formato C.

## Organización y contratos

| Destino | Responsabilidad |
| --- | --- |
| `src/orch/demo/dispatch.c` | Única lista de 27 opcodes, bootstrap y selección de modo Wine |
| `demo/compat.c` | Git, GNU, glibc estática/dinámica y batería de archivos |
| `demo/packages.c` | Secuencia dpkg e instalación |
| `demo/network.c` | DNS canario y HTTPS de BusyBox |
| `demo/python.c` | HTTPS, descarga/extracción, pip, dependencias y construcción de wheel |
| `demo/graphics.c` | Doom y GTK/Wayland |
| `demo/memory.c` | Validate concurrente, churn, MAP_FIXED y PROT_NONE |
| `demo/wine.c` | Prefix y PE del launcher Wine |
| `launch_pool.c`, `launch_env.c` | Pool compartido con launches diferidos y entornos Python |

Las rutas abreviadas de la tabla son relativas a `src/orch/`.
El header público `demo.h` expone solamente el despacho. Su llamador conserva
la recepción y autorización, y el endpoint principal entrega `bootstrapped`.
El endpoint de la consola ya tiene el entorno inicializado. Las operaciones
ajenas no tienen efectos; las reconocidas poseen su único reply, incluido
el rechazo previo al bootstrap. Se conserva el momento de respuesta de cada
escenario: varios reconocen la solicitud antes de ejecutar el huésped.

El contexto de cuatro cajas y marcas de validación pertenece a `dispatch.c`.
Los handlers reciben su préstamo por parámetro; no se exportan arrays mutables
para facilitar la mudanza. El slot 0 conserva su doble uso como caja de
validación y guarda de comandos secuenciales; PROT_NONE utiliza el 1. Las
otras tres cajas y sus dueños pertenecen a `launch_pool.c`. La adquisición
rechaza dueños vivos y agotamiento; sólo el reap normal destruye recursos.

Wine recibe baked/PE por parámetro y desaparece `g_wine_pe`. Los entornos
Python siguen siendo constantes compartidas. `spawn.h` concentra las firmas
de lanzamiento y configuración usadas por los módulos. Los cinco helpers
de secuencias siguen privados a su dominio. Se corrigen comentarios de
implementaciones abandonadas y se formatean los archivos extraídos.

## Validación

- **393 referencias host nuevas**, obtenidas de los cuerpos y switch de la
  versión anterior, con ASan/UBSan. Cubren 27 opcodes, orden de reply/carga/
  spawn/fault loop, argv/envp/scripts exactos, tier/trust/pledge, fallos de las
  primeras tres cargas y spawns, bootstrap, desconocidos, pools agotados,
  reentrada y reutilización. Sumadas a las otras fronteras: **846 referencias
  en 20 grupos**. Los stubs no acreditan un layout guest ni reap real de seL4.
- **29 cuerpos de handlers/helpers** conservan sus tokens después de aplicar
  las sustituciones explícitas de contexto, parámetro Wine y declaraciones.
  En validate se retira basename porque los tres nombres son literales sin
  directorio. El resto de main coincide con las extracciones y llamadas
  declaradas; diez fuentes de dueños/backends/protocolo conservan sus hashes.
- **51/51 suites host**, **86 archivos** sin diferencias de formato e
  inventario sin problemas de clasificación o rutas.
- **Build completo**: `ninja -C build sotOs-shell rootserver_image` compila
  los módulos, enlaza orch/root y regenera la imagen. Kernel y sotShell
  mantienen sus hashes. La última reconstrucción tras ajustar comentarios
  produce el mismo ELF e imagen que los ensayos.
- **10 comandos QEMU por imagen**, con observaciones iguales y **25 cargas
  de programas** con la misma fuente y tamaño. Se ejecutan glibc, GNU, Git,
  DNS canario, churn de 300 MiB, MAP_FIXED y PROT_NONE repetidos y un comando
  final de consola. Se usan discos privados completos y el sotShell registrado.
- **Combo PASS** en la PC del viaje: prompt, watch, cliente SSH y cadena cruda
  credencial/sesión/creación aislada, con evento LIVE correlacionado. Cliente,
  verificador operador y scan de faults retornan 0. No quedan QEMU propios.
- **`just gate-pool-reentry` PASS**. La entrada pública ahora ejecuta los
  grupos de propiedad/reentrada de los módulos productivos. Se comprueba
  también su salida 3 ante un QEMU presente, sin ejecutar los tests.

El primer driver guest reutilizaba un rechazo global de `code=139`. El control
anterior completó los diez comandos pero ese último chequeo falló. El fixture
PROT_NONE provoca deliberadamente tres lecturas fatales en hijos: el padre
debe observar `35584` en las tres, `SYMMETRIC` y `FORK-PRESERVES`. Se conserva
la corrida inicial como tal y se vuelve a verificar su serial completo con
esas condiciones. El control posterior usa el verificador corregido. Hay
exactamente seis muertes esperadas en las dos ejecuciones PROT_NONE y ninguna
fuera de ellas; no se borran faults ni segmentos del log para obtener el PASS.

## Límites y continuación

El combo es un PASS de esta corrida e imagen LEAN; satisface la comprobación
integral pendiente del piloto C con el sotShell registrado. No demuestra que
el framing serial intercalado esté arreglado, no autentica al emisor de cada
línea ni acredita una campaña FULL. Se conserva la confirmación visual previa
del usuario; esta corrida no vuelve a ensayar la legibilidad de las ventanas.

Las rutas de red se comparan en host por sus llamadas y scripts, sin ejecutar
descargas. La corrida guest usa DNS canario local y no prueba instalaciones
externas, GTK ni Wine completos. El gate del pool tampoco equivale al doble
lanzamiento cronometrado de Doom dentro de una VM.

Dos peculiaridades anteriores quedan caracterizadas: varias salidas tempranas
de los escenarios Python dejan activo `g_egress_trusted_active`; el entorno
estático de Wine retiene el nivel de trazas reducido después de CRT/GUI. Las
correcciones deben cambiar explícitamente las expectativas funcionales.
Main todavía contiene launches diferidos, sesiones SSH, bombas y bootstrap.
La siguiente frontera debe fijar dueño, consumo, cancelación y reintentos del
staging retenido por heavy-exec antes de separar sesiones.

## Evidencia y recuperación

Bundle local: `evidence/refactor-orch-demos-20260906T211500Z/`. Contiene snapshot
previo, manifiesto, fuente extraída anterior, corpus/salidas host, imágenes,
drivers, builds, seriales completos, combo y auditorías. `comparison.json`
registra equivalencia por frontera; `final-checks.json` identifica el delta
final. Se conserva el driver inicial fallido y su verificación semántica
posterior, sin cambiar retroactivamente `guest-before/validation.json`.

La imagen anterior reutiliza el build validado del commit base, comprobando
sus fuentes modificadas y cuatro hashes de binarios. La imagen posterior se
reconstruye en este lote. El disco original conserva su hash antes/después.

| Artefacto | SHA-256 |
| --- | --- |
| Snapshot anterior ZIP | `0224a685177021cb259f4a1e9bad7fe2ad0af6daf7038e960d51e8ed3d1df2b7` |
| Orch anterior | `3280b4ff82a199699e4c5e6f629845b8da4990a6728b556a57bc9e995b840e65` |
| Orch nuevo | `7768b75aca03396257a304bdd958307c8d409c0eeaf37daa978f9f33f9cfeba8` |
| Rootserver anterior | `975e0f343fe8d86c5c9413c28520f4ecf970ba1290068178769ca8258c9296cf` |
| Rootserver nuevo | `7f470fff7e81842aa6900324b9e9540a0b121f412a0a49fc3b8f66bda9d52d2d` |
| SotShell común | `d05bd18be429de3f717ecd35a1339e7aa4646c974deffb4ffea302108270582a` |
| Serial control nuevo | `ee8a6f8363c1ed6d33e8e953e996070b60c0f4424f1f46055c123152f24a33a4` |
| Serial combo | `fd0a272d905146878fab6ec48cedb1ed529871577ba771b4db5df41366f1e7ca` |
| Disco original | `9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5` |
