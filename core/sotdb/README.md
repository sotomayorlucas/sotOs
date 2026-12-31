# sotDB · el motor y su borde con C

Un almacén clave-valor ordenado y transaccional, pensado como **micro-DB**: un
núcleo chico y auditable que solo sabe tres cosas (gestionar páginas, confirmar
transacciones de forma atómica y verificar lo que lee) y nada de SQL, JSON,
red ni usuarios.

El motor es una biblioteca pura, probada en el host (fase 1). **Desde v0.6
está en el sistema que arranca**: el PD `sotfs` lo enlaza y guarda en él los
`.mrepro` y los blobs, en una zona propia del disco. Cómo lo aloja (quién le
da bloques, qué significa `barrier` ahí, qué pasa si entra en pánico) está en
[core/sotfs/README.md](../sotfs/README.md); acá están el motor, su formato y
la frontera con C. Lo que sigue está en [docs/ROADMAP.md](../../docs/ROADMAP.md).

| Dónde | Qué es |
|---|---|
| `src/` | **el núcleo**. Rust `no_std`, sin `alloc`, sin `unsafe`, sin recursión, sin dependencias |
| `ffi/sotdb.h` | **la interfaz para C**: lo que ve quien aloja a sotDB |
| `ffi/api.rs` | qué hace cada operación de esa interfaz sobre un `Db`. Rust seguro (`forbid(unsafe_code)`) |
| `ffi/raw.rs` | la frontera con C: **el único archivo de sotDB con `unsafe`** (ocho bloques) |
| `src/format.rs` | el formato en disco, byte a byte (es la referencia; este README lo repite) |
| `src/superblock.rs` | el superbloque dual |
| `src/node.rs`, `src/wide.rs` | nodos del árbol: validar y leer; armar y partir |
| `src/freelist.rs` | espacio libre: la cadena de libres y la regla de reciclado |
| `src/db.rs` | transacciones, snapshots, `get`/`seek`/`put`/`delete` |
| `src/sha256.rs`, `src/hash.rs` | el hash de página, detrás de una interfaz |
| `src/blockdev.rs`, `src/io.rs` | las tres primitivas de bloque y los dos únicos caminos de E/S de datos |
| `adapters/file_dev.rs` | adaptador de host: un archivo como dispositivo (acá sí hay `std` y `fdatasync`) |
| `adapters/cli.rs` | `sotdb-cli`, para tocar una base a mano |
| `tests/` | la batería: disco hostil, modelo, verificador, corrupción, fuzzing, defectos plantados, y el conteo de `unsafe` |

## Qué ofrece

```rust
let mut db: Db<Dispositivo, Sha256> = Db::format(dispositivo, max_pages)?;   // o Db::open
db.begin()?;
db.put(b"clave", b"valor")?;
db.delete(b"otra")?;
let generacion = db.commit()?;            // Ok solo cuando ya es durable

let mut valor = [0u8; VAL_MAX];
let len = db.get(b"clave", &mut valor)?;  // Option<usize>
db.seek(b"cla", true, &mut k, &mut v)?;   // primera clave >= "cla": así se recorren rangos

let foto = db.snapshot()?;                // fija la última generación confirmada
db.get_at(&foto, b"clave", &mut valor)?;  // la sigue leyendo aunque después se escriba
db.verify_at(&foto)?;                     // recorre su árbol entero; db.verify() hace lo mismo con la confirmada
db.release(foto);

static mut BASE: Db<Dispositivo, Sha256> = Db::unopened(DISPOSITIVO);   // sin sistema operativo:
base.open_in_place(max_pages)?;           // el manejador vive en memoria estática y se abre (o se
base.format_in_place(max_pages)?;         // formatea) en el lugar, sin pasar por la pila
```

- **Un solo escritor, un solo hilo.** Todo método toma `&mut self`.
- **Claves** de 0 a 128 bytes, **valores** de 0 a 1024, ordenados byte a byte.
- **Los errores son valores** (`Error`). El núcleo no imprime ni asigna memoria.
- `Snapshot` es un manejador de solo lectura, no clonable, que vive en memoria:
  no sobrevive a cerrar la base. Hasta 8 a la vez.
- `verify` recorre entera una generación: cada página del árbol se lee al
  menos una vez y se compara con el hash que guarda quien la apunta, y la
  cantidad de claves con la del superbloque. No mira la cadena de libres (se
  verifica al usarla). Cuesta `claves x niveles` lecturas.
- Después de un `commit` que falló mientras cambiaba de superbloque,
  `needs_reopen()` es verdadero y hay que llamar a `open_in_place`.

## Decisiones, y por qué

**Lenguaje: Rust `no_std`, con `#![forbid(unsafe_code)]`.** El árbol ya tiene C
y Rust (1.97, con el destino `aarch64-unknown-none` instalado). Se eligió por
lo que dejaba comprobar *con lo que había en la máquina* al elegir (fase 1): no
estaban Kani, CBMC, Miri, clang/libFuzzer, AFL ni cargo-fuzz (los dos primeros
se usan desde v0.7, ver "Verificación acotada"). Sin esas herramientas, en C lo único disponible era ASan/UBSan de gcc, que
comprueba solo las ejecuciones que uno corre. En Rust sin `unsafe`, "nunca leer
fuera de rango" vale para todas las ejecuciones por construcción del lenguaje:
el peor caso de un defecto en el deserializado es un pánico, no una lectura
indebida, y los pánicos sí se pueden buscar con fuzzing. Lo que se pierde: los
PDs del sistema son C11, y hace falta un borde entre los dos lenguajes (abajo).

**Hash: SHA-256, como parámetro del formato.** El diseño original nombra BLAKE3
y también "cero dependencias". Se eligió SHA-256 porque el árbol ya confía en
él (cápsulas, blobs de sotFS, comic-vm): un solo primitivo criptográfico que
auditar en todo el sistema, con vectores publicados que cualquiera puede
contrastar. La ventaja de BLAKE3 es velocidad, que en un almacén frío no es lo
que limita. No quedó cableado: el núcleo es genérico en `PageHash`, el
superbloque guarda el identificador (1 = SHA-256; el 2 queda reservado para
BLAKE3) y abrir con otro hash falla con `Unsupported`. La implementación es
propia de este directorio (no incluye la de `mercury/`), para que el núcleo se
pueda mover entero.

**Página de 4096 bytes**, igual que los bloques de sotFS y que una página de
memoria de aarch64 y rv64: una página de sotDB es un bloque del driver y una
página de una región compartida.

**Espacio libre: una cadena de páginas inmutables + un cursor**, en lugar de un
segundo B-Tree de libres (como LMDB). Está explicado en
[`src/freelist.rs`](src/freelist.rs) y abajo. Se eligió por auditabilidad: no
hay recursión entre "modificar el árbol de libres" y "pedir páginas para
modificarlo". El costo es que no compacta y que recorrer la cadena es lineal.

**Sin caché de páginas sucias.** Cada `put`/`delete` reescribe su camino hoja a
raíz y lo manda al dispositivo en el momento. Es lento y simple.

## El borde con C

El PD que aloja a sotDB es C11 sin sistema operativo. `ffi/` arma una
biblioteca estática (`libsotdb_ffi.a`, `no_std`, sin `alloc`, `panic=abort`)
con la interfaz de [`ffi/sotdb.h`](ffi/sotdb.h): abrir y formatear, `put`,
`get`, `delete`, `scan`, `commit`, fijar una generación, verificar, y la
generación y la raíz confirmadas. Quien la enlaza pone cuatro funciones: las
tres primitivas del dispositivo y qué hacer ante un pánico.

- **`src/` no cambió de régimen**: sigue bajo `#![forbid(unsafe_code)]`.
- **Todo el `unsafe` está en `ffi/raw.rs`: ocho bloques**, cada uno con su
  comentario `SAFETY`. Son: las tres llamadas al dispositivo de quien aloja, la
  llamada de pánico, el acceso al estado estático, y tres conversiones de
  puntero a referencia (bytes de entrada, bytes de salida, un parámetro de
  salida). Los símbolos exportados no tienen bloques propios: convierten sus
  argumentos con esas tres funciones y llaman a `ffi/api.rs`, que es Rust
  seguro y es donde está lo que decide algo (códigos de error, la tabla de
  generaciones fijadas). `tests/check_unsafe.py` cuenta los bloques y falla si
  dejan de ser ocho o si aparece `unsafe` en otro archivo.
- De qué depende que esos ocho bloques sean correctos, y **no lo comprueba
  nadie más que quien lee**: que el llamador cumpla el contrato de `sotdb.h`
  (punteros válidos para la longitud que dice, buffers de salida que no se
  pisan, un solo hilo). Un indicador atómico hace que una llamada que entra
  mientras hay otra en curso (el dispositivo volviendo a llamar a sotDB) se
  rechace en vez de producir dos referencias al estado.
- **Una base por programa.** El estado es una variable estática de la
  biblioteca (unos 34 KiB en `.data`): el `Db` se arma en tiempo de compilación
  (`Db::unopened` es `const`) y se abre en el lugar. No pasa por la pila: la
  prueba de host corre el camino entero en un hilo con la pila del PD (64 KiB)
  y mide unos 10 KiB usados. Es una medición en x86-64, no del binario del PD.
- **Pánico.** Con `panic=abort` no hay desenrollado: el manejador llama a
  `sotdb_host_panic(archivo, línea)`, que no debe volver; si vuelve, la
  biblioteca se queda en un bucle y no sigue ejecutando el motor. La biblioteca
  se compila con comprobación de desbordes aritméticos, como en las pruebas:
  un desborde es un pánico, no un resultado silencioso.
- Lo que el borde agrega a lo que hay que creer: `raw.rs` y `api.rs` (unas 570
  líneas), más `core`, `compiler_builtins` y el generador de código de `rustc`
  1.97 para `aarch64-unknown-none` y `riscv64gc-unknown-none-elf`.

## Formato en disco

Enteros little-endian, sin alineación. Todo byte que el formato no usa vale
cero **y se verifica**: cada página tiene una única forma válida. Las páginas 0
y 1 son los superbloques; los datos van de la 2 en adelante.

### Superbloque (páginas 0 y 1)

| Offset | Tamaño | Campo |
|---:|---:|---|
| 0 | 8 | magia `"SOTDB\0SB"` |
| 8 | 4 | versión del formato = 1 |
| 12 | 4 | tamaño de página = 4096 |
| 16 | 2 | identificador del hash (1 = SHA-256) |
| 18 | 2 | longitud del hash = 32 |
| 20 | 2 | longitud máxima de clave = 128 |
| 22 | 2 | longitud máxima de valor = 1024 |
| 24 | 8 | `gen`: generación. Vive en la ranura `gen % 2` |
| 32 | 8 | `page_count`: primera página nunca usada |
| 40 | 8 | página raíz del árbol (0 = árbol vacío) |
| 48 | 32 | hash de la página raíz |
| 80 | 4 | niveles del árbol (0 = vacío) |
| 84 | 4 | reservado = 0 |
| 88 | 8 | cantidad de claves |
| 96 | 8 | tope de la cadena de libres (0 = no hay) |
| 104 | 32 | hash de esa página |
| 136 | 8 | `fl_next_seq`: entradas de libres escritas en toda la historia |
| 144 | 8 | `fl_consumed`: entradas de libres ya reutilizadas |
| 152 | 3912 | ceros |
| 4064 | 32 | suma: hash de los bytes `[0, 4064)` |

### Nodo del árbol

| Offset | Tamaño | Campo |
|---:|---:|---|
| 0 | 1 | tipo: 1 = hoja, 2 = interno |
| 1 | 1 | nivel: 0 en las hojas, +1 por nivel hacia la raíz |
| 2 | 2 | cantidad de entradas (hoja >= 1, interno >= 2) |
| 4 | 4 | `used`: offset del primer byte libre |
| 8 | 8 | generación que escribió la página |
| 16 | … | entradas, una atrás de otra, por clave estrictamente creciente |
| `used` | … | ceros |

- Entrada de **hoja**: `klen` u16, `vlen` u16, clave, valor.
- Entrada de **interno**: `klen` u16, página hija u64, hash de la hija (32),
  clave. La clave es **exactamente la primera clave de la página hija**. Para
  buscar se toma el último hijo cuya clave es menor o igual (o el primero).
- Todo nodo que no es la raíz tiene al menos 816 bytes de entradas (un quinto
  de la capacidad, 4080).

Las páginas de nodo no llevan suma propia: el hash está en quien las apunta.

### Página de la cadena de libres

| Offset | Tamaño | Campo |
|---:|---:|---|
| 0 | 1 | tipo = 3 |
| 1 | 1 | reservado = 0 |
| 2 | 2 | cantidad de entradas (1 a 504) |
| 4 | 4 | reservado = 0 |
| 8 | 8 | generación de la transacción que liberó estas páginas |
| 16 | 8 | número de secuencia de la primera entrada |
| 24 | 8 | página anterior (más vieja) de la cadena; 0 solo si la secuencia es 0 |
| 32 | 32 | hash de esa página |
| 64 | 8 × n | números de página liberados |
| … | … | ceros |

## El commit, y por qué es atómico

Nunca se sobrescribe una página que alcance una generación vigente. Lo único
que se sobrescribe es un superbloque, y siempre el que **no** es el vigente.

1. Durante la transacción, las páginas nuevas se escriben en lugares que
   ninguna generación vigente alcanza (reciclados según la regla de abajo, o
   sin estrenar). Al confirmar se vuelcan las páginas liberadas a la cadena.
2. `barrier`. Todo lo anterior está en medio estable.
3. Se escribe el superbloque nuevo (generación `g`) en la ranura `g % 2`. La
   otra ranura, con `g - 1`, no se toca.
4. `barrier`. Recién acá `commit` devuelve `Ok`.

Qué queda según dónde caiga un corte:

- **Antes de 3**: el superbloque vigente y páginas sueltas que nadie apunta.
  Vale `g - 1`.
- **Entre 3 y 4**: el superbloque nuevo llegó entero (vale `g`, y sus datos ya
  eran estables por el paso 2) o llegó roto (su suma no cierra; vale `g - 1`,
  que nadie tocó).
- **Después de 4**: vale `g`.

**Abrir no recupera nada**: lee las dos ranuras y elige la válida de mayor
generación. No recorre el árbol ni hay bitácora que reproducir. Las páginas que
dejó una transacción cortada no se pierden: `page_count` y el cursor de libres
son los del superbloque elegido, así que la próxima transacción las vuelve a
usar.

Esto es un argumento, comprobado con pruebas (abajo). **No está demostrado
formalmente.**

## Espacio libre y reciclado

Cada página que una transacción deja de usar se anota en la **cadena de
libres**: páginas inmutables, cada una con el hash de la anterior, cuyo tope
guarda el superbloque (queda autenticada igual que el árbol). Se reutilizan en
orden, de la más vieja a la más nueva; el superbloque guarda cuántas entradas
se reutilizaron ya. Una página de cadena que el cursor terminó de pasar se
libera como cualquier otra.

Lo liberado por la transacción `F` se puede usar en la transacción `T` solo si:

- `F <= T - 2`. Lo que liberó `F` se vio por última vez en `F-1`, así que `T`
  no pisa nada de `T-1` ni de `T-2`, que son los dos superbloques que hay en
  disco mientras `T` escribe. Para sobrevivir a un corte alcanzaría `T - 1`.
  El margen cubre una **falla doble**: `T` se corta a medio escribir *y* el
  superbloque de `T-1` está dañado; entonces vale `T-2`, y está entero. Con la
  base en reposo los dos superbloques apuntan a árboles sanos con cualquiera
  de las dos reglas. El precio: lo liberado tarda una generación más en volver.
- `F <= S` para todo snapshot fijado `S`: lo que se liberó después de `S`
  todavía se ve desde `S`.

Consecuencias: un snapshot que no se suelta hace crecer la base; `page_count`
no baja nunca; nada se compacta.

## Modelo de fallos

**Lo que se asume del dispositivo:**

- `read_page` devuelve lo último escrito en esa página.
- Entre dos `barrier`, ante un corte, cada escritura pendiente puede perderse,
  llegar entera o llegar rota, en cualquier orden y de forma independiente.
- Cuando `barrier` devuelve `Ok`, lo escrito antes es estable.

**Lo que sotDB detecta:** una página de datos cuyo contenido no es el que se
escribió (bits cambiados, ceros, basura, el contenido viejo de esa misma
página, el contenido de otra página) da `Error::Corrupt` al leerla; nunca se
devuelve un dato dudoso. Un superbloque dañado se descarta y se usa el otro.

**Lo que NO cubre:**

- **Un disco que miente sobre `barrier`** (devuelve `Ok` y después pierde lo
  anterior): se puede perder una transacción confirmada, o quedar un
  superbloque que apunta a datos que no están (esto último se detecta al leer;
  lo primero no).
- **Volver el disco entero a un estado anterior coherente.** No se detecta: no
  hay contador monótono ni ancla fuera del disco. `tests/corruption.rs` lo deja
  asentado en una prueba.
- **Un adversario que escribe el disco.** El Merkle detecta accidentes y
  manipulación parcial, pero la raíz no está firmada: quien reescribe todo con
  hashes coherentes arma una base válida. Frente a eso lo único que se probó es
  que el motor no entra en pánico ni se cuelga (`tests/fuzz_engine.rs`).
- **Daño en las dos ranuras de superbloque a la vez**: no hay base.
- **Daño en una página estable del árbol**: se detecta, no se repara. Lo que
  cuelga de esa página queda ilegible. No hay redundancia.
- **Formatear no es atómico**: tras un corte hay que volver a formatear.
- **Un error de E/S al escribir el superbloque** deja al manejador sin saber
  qué generación quedó: devuelve `NeedsReopen` y hay que abrir de nuevo.
- Confidencialidad: nada se cifra.

## Límites

- Clave <= 128 bytes, valor <= 1024. No hay páginas de desborde.
- Árbol de hasta 12 niveles (no se alcanza en un disco real).
- 8 snapshots fijados a la vez, solo en memoria.
- El tamaño del dispositivo (`max_pages`) lo da quien abre; no está en el formato.
- `Db` ocupa unos 33 KiB (cinco páginas de trabajo y la memoria del asignador).
  `Db::format` y `Db::open` lo devuelven por valor (así lo usan las pruebas);
  sin sistema operativo se usa `Db::unopened` en una variable estática y las
  variantes `_in_place`, que son las mismas funciones por dentro.
- Rendimiento: **no se midió**. Cada escritura cuesta `altura` lecturas y
  `altura` escrituras con sus hashes; buscar dentro de una página es lineal;
  recorrer un rango baja desde la raíz por cada clave.

## Fuera de alcance

Nada de esto existe ni está simulado. Cada punto es un `TODO(clementina)`, y
están listados en `docs/MIGRATION_REPORT.md` (7.3 y 7.9):

- `TODO(clementina):` capabilities por prefijo de clave, derivadas de la
  identidad que seL4 le da a cada cliente. Hoy sotDB tiene un solo cliente, el
  PD que lo aloja, y lo único que hay es el manejador `Snapshot` de solo lectura.
- `TODO(clementina):` bytecode de operaciones tipado entre clientes y núcleo.
- `TODO(clementina):` escritores concurrentes y SSI. Hoy hay un escritor.
- `TODO(clementina):` lectores concurrentes de verdad (otro hilo u otro PD
  leyendo un snapshot mientras se escribe).
- `TODO(clementina):` firma Ed25519 de la raíz y ancla contra el retroceso del
  disco entero.
- `TODO(clementina):` BLAKE3 como hash 2, contra los vectores oficiales.
- `TODO(clementina):` valores largos (páginas de desborde) y compactación.
- `TODO(clementina):` caché de páginas sucias para no reescribir el camino en
  cada operación; medir.
- `TODO(clementina):` `io_uring` / `O_DIRECT` en el adaptador de host.
- `TODO(clementina):` replicación.
- `TODO(clementina):` parser y optimizador de consultas: irían fuera del
  núcleo, y no hay plan.
- `TODO(clementina):` verificación acotada de lo que quedó afuera en v0.7
  (la lista está en "Verificación acotada"): `db.rs` entero, y volcar libres
  con sobrante.
- `TODO(clementina):` un `verify` que también recorra la cadena de libres y
  que no baje desde la raíz por cada clave.

## Pruebas

```sh
make -C core/sotdb test         # la batería (unos 2 minutos en 22 núcleos); la corre `make test` de la raíz
make -C core/sotdb test-long    # lo mismo con SOTDB_SCALE=10 (unos 50 minutos)
make -C core/sotdb mutants      # defectos plantados (unos 20 minutos)
make -C core/sotdb test FILTER=crash    # una parte
make -C core/sotdb kani         # verificación acotada (alrededor de un minuto; pide third_party/fetch_verify.sh)
make -C core/sotdb check-unsafe         # dónde hay `unsafe`, contado
make -C core/sotdb check-freestanding   # el motor y el borde compilan para los dos destinos sin SO
```

`test-long` y `mutants` no están en `make test`: hay que correrlos a mano
cuando se toca `src/`. El borde con C y el almacén que lo usa se prueban desde
la raíz (`tests/host/store_test.c`, `tests/sotdb_image_check.py`,
`tests/persist_two_boots.py`, `tests/sotdb_faults_qemu.py`).

Se compila con `rustc` a secas, sin cargo. El `Makefile` busca el compilador
en `third_party/_cache/`; en un worktree sin esa carpeta se le pasa con
`RUSTC=/ruta/a/rustc`. Las pruebas corren con comprobación de desbordes
aritméticos y aserciones de depuración encendidas.

| Archivo | Qué prueba |
|---|---|
| `tests/simdisk.rs` | el **disco hostil**: entre barreras, las escrituras pendientes se pierden, llegan o se rompen (sectores mezclados, prefijo, basura), en orden mezclado |
| `tests/verify.rs` | el **verificador de invariantes**, con decodificador propio escrito desde las tablas de arriba: hashes, forma canónica, niveles, orden y límites de claves, relleno mínimo, conteo, cadena de libres, y que cada página sea exactamente una de árbol / cadena / libre (sin ciclos, sin doble referencia, sin huérfanas) |
| `tests/crash.rs` | **cortes**: para cada guion, un corte en *cada* operación de disco (exhaustivo); en cada corte, las pendientes se resuelven de 6 formas (todas perdidas, todas llegadas y 4 sorteos; los subconjuntos son un *muestreo con semilla*, no una enumeración). Al reabrir: invariantes, contenido igual al confirmado o al que se estaba confirmando (y esto solo si su superbloque ya se había pedido), y tres transacciones más |
| `tests/differential.rs` | **modelo de referencia**: operaciones aleatorias contra un `BTreeMap` (put, delete, get, seek, commit, abort, snapshot, release, reabrir), con el verificador en cada commit y cada snapshot releído entero |
| `tests/corruption.rs` | **corrupción**: cada página del dispositivo, dañada de 8 formas. Nunca un dato incorrecto; daño en el árbol siempre detectado; daño en el superbloque nuevo cae al anterior, que tiene que estar entero, también si había una transacción a medio escribir |
| `tests/fuzz_decode.rs` | **fuzzing del deserializado** de nodos, cadena y superbloque: sin pánicos, el núcleo y el decodificador independiente aceptan y rechazan lo mismo, y lo aceptado se reemite idéntico |
| `tests/fuzz_engine.rs` | **fuzzing del motor sin hash**: con un hash que no verifica nada, discos dañados y 60 operaciones sobre cada uno; sin pánicos, cuelgues ni `Error::Internal` |
| `tests/space.rs` | forma y espacio: inserción ordenada, entradas de tamaño máximo, meseta al reescribir, snapshot que retiene espacio, cadena de libres de varias páginas |
| `tests/basic.rs`, `tests/sha256_test.rs`, `tests/file_backend.rs` | interfaz (incluido abrir y formatear en el lugar, y `verify`), SHA-256 contra vectores de FIPS 180-4 y contra `hashlib`, y el adaptador de archivo |
| `tests/check_unsafe.py` | **dónde hay `unsafe`**: ninguno en `src/` ni en `ffi/api.rs`; ocho bloques en `ffi/raw.rs`, cada uno con su `SAFETY` |
| `tests/kani/` | **verificación acotada** con Kani (abajo); no la corre `make test` |
| `tests/mutants.py` | **defectos plantados**: 15 mutaciones del núcleo, una por vez; cada una tiene que hacer fallar la batería |

### Qué se corrió y qué dio

Los números de las tablas de abajo son de la fase 1 (antes de v0.6), en una
máquina x86-64 de 22 núcleos, `rustc` 1.97.0, con
`-C opt-level=2 -C overflow-checks=on -C debug-assertions=on`: 29 pruebas en
150 segundos.

**Con los cambios de v0.6** (abrir y formatear en el lugar, `verify`,
`needs_reopen`; `format` y `open` pasan ahora por las variantes en el lugar,
así que toda la batería las ejercita) se volvieron a correr las tres cosas, en
la misma máquina: `make -C core/sotdb test`, **32 pruebas, 32 en verde**, 131
segundos (las 29 de antes y tres nuevas; la de corrupción exige además que
`verify` detecte cada página del árbol dañada y dé bien con las demás);
`make -C core/sotdb mutants`, **15 de 15** detectados (16 de 16 desde v0.7, que
agregó `pedir_no_vuelca`); y `test-long`, cuyo
resultado, con una salvedad, está más abajo.

| Prueba | Números de esa corrida |
|---|---|
| cortes | 6 guiones (2 de ellos grandes; el árbol llega a 3 niveles); **3.981 puntos de corte, todos los posibles**; 6 resoluciones de las escrituras pendientes por corte = **23.886 recuperaciones verificadas**. 286 cortes cayeron dentro de un `commit`; 177 recuperaciones quedaron en la transacción nueva y el resto en la anterior |
| diferencial | 12 semillas, 112.000 pasos, **8.845 commits** con el verificador completo en cada uno; árbol de hasta 3 niveles |
| corrupción | 65 páginas × 8 daños = 512 casos (los que no cambian la página se saltean): 159 en páginas del árbol, **los 159 detectados al leer**; 8 en el superbloque nuevo, los 8 caen al anterior y lo encuentran entero; 24 en la cadena de libres, detectados al escribir; 321 en páginas libres o en el superbloque viejo, sin efecto. Ningún dato incorrecto en ningún caso |
| fuzz del deserializado | 400.000 páginas de nodo mutadas (119.534 aceptadas, 280.466 rechazadas), 400.000 de cadena (133.155 / 266.845), 100.000 superbloques (8.255 / 91.745). Ningún pánico, ningún desacuerdo entre los dos decodificadores, toda página aceptada se reemite idéntica |
| fuzz del motor sin hash | 6.000 discos dañados; 5.996 abrieron y recibieron 60 operaciones cada uno (80.804 terminaron en error); ningún pánico, cuelgue ni `Error::Internal` |
| el núcleo sin sistema operativo | compila para `aarch64-unknown-none` (`make check-freestanding`); ahí no se ejecutó |

`make -C core/sotdb mutants`: **16 de 16 defectos plantados detectados**. Cada
uno se compiló aparte y se corrió contra la batería entera:

| Defecto plantado | Qué archivos de prueba fallan |
|---|---|
| commit no hace barrier antes de escribir el superbloque (`sin_barrera_de_datos`) | `basic`, `crash` |
| commit devuelve Ok sin barrier después del superbloque (`sin_barrera_final`) | `basic`, `corruption`, `crash` |
| el superbloque se escribe en la misma tanda que los datos, antes de la primera barrera (`superbloque_antes_que_los_datos`) | `crash` |
| trata toda página como propia de la transacción: no hay copy-on-write (`sobrescribe_en_el_lugar`) | `basic`, `corruption`, `crash`, `differential`, `space` |
| read_verified acepta cualquier contenido (`sin_verificar_hash`) | `corruption` |
| se acepta un superbloque cuya suma no cierra (`sin_suma_del_superbloque`) | `corruption`, `crash`, `fuzz_decode` |
| el límite de reutilización ignora los snapshots fijados (`recicla_lo_que_ve_un_snapshot`) | `basic`, `differential`, `space` |
| reutiliza lo liberado por la transacción anterior (T-1 en vez de T-2) (`recicla_una_generacion_antes`) | `corruption` |
| al copiar un nodo no anota la página vieja como libre (fuga) (`no_libera_la_pagina_vieja`) | `basic`, `corruption`, `crash`, `differential`, `fuzz_decode`, `space` |
| al fusionar no anota la página del hermano como libre (fuga) (`no_libera_al_hermano`) | `corruption`, `crash`, `differential`, `fuzz_decode`, `space` |
| un nodo que queda chico no se junta con un hermano (`no_fusiona`) | `corruption`, `crash`, `differential`, `fuzz_decode`, `fuzz_engine`, `space` |
| al partir un nodo, la mitad derecha sube al padre con la clave de la izquierda (`separador_equivocado`) | `basic`, `corruption`, `crash`, `differential`, `file_backend`, `fuzz_decode`, `fuzz_engine`, `space` |
| validar un nodo no exige claves estrictamente crecientes (`sin_orden_de_claves`) | `fuzz_decode` |
| validar un nodo no exige ceros después de las entradas (`sin_ceros_al_final`) | `fuzz_decode` |
| reutilizar una página libre no avanza fl_consumed: se entrega dos veces (`cursor_de_libres_no_avanza`) | `corruption`, `crash`, `differential`, `fuzz_decode`, `fuzz_engine`, `space` |

Varios de estos defectos los detecta **un solo archivo de prueba**: la
verificación de hash solo la cubre `corruption`, el orden de claves y los ceros
finales solo `fuzz_decode`, el orden de escritura del superbloque solo `crash`,
y la regla de dos generaciones una única prueba de `corruption`. Esa prueba se
agregó porque en la primera corrida ese mutante sobrevivía: la batería no
ejercitaba lo que el README afirmaba.

`make -C core/sotdb test-long` (`SOTDB_SCALE=10`), vuelta a correr con los
cambios de v0.6: 37 minutos, **31 de 32 en verde en la corrida entera, y la
que falló era un defecto de la prueba, no del motor**: una de las tres pruebas
nuevas de `basic.rs` reabría la base sin devolverle antes la energía al disco
simulado (esa prueba no depende de la escala, y en la corrida corta anterior
todavía no tenía esa parte). Corregida, pasa con la misma escala, y con ella
`make test` da 32 de 32; la batería larga entera no se volvió a correr después
de esa corrección. Los números de las otras 31 son los mismos de la fase 1,
con una prueba de corrupción más exigente: 60 guiones de cortes, **40.175 puntos de corte (todos)** y 42
resoluciones por corte = 1.687.350 recuperaciones verificadas; diferencial de
120 semillas, 1.120.000 pasos y 87.758 commits verificados; 5.111 casos de
corrupción (1.587 en el árbol, todos detectados); 4.000.000 de páginas de nodo
y 4.000.000 de cadena mutadas, 1.000.000 de superbloques; 60.000 discos
dañados contra el motor sin hash.

La batería, hasta v0.6, no encontró ningún defecto en el motor. Eso decía tanto
de la batería como del motor: en v0.7 Kani encontró uno en el asignador (más
abajo) que ella no veía, y ahora lo busca. Lo que la respalda son los 16
defectos plantados de arriba, y el que al principio sobrevivió.


### Verificación acotada

Desde v0.7, `tests/kani/` corre [Kani](https://github.com/model-checking/kani)
0.69.0 sobre el código real de `src/`. Para **todas** las entradas dentro de una
cota, busca un pánico, un desborde, una lectura fuera de un objeto o una
aserción violada. **No es una prueba formal**: fuera de la cota no dice nada, y
cada arnés mira una pieza, no el motor.

```sh
third_party/fetch_verify.sh         # una vez: baja las herramientas a third_party/_cache/
make -C core/sotdb kani             # 26 arneses, unos 70 segundos con 5 procesos de 2 GB
make -C core/sotdb kani-mutants     # 16 defectos plantados, uno por vez; 16 detectados
```

Un arnés que vence por tiempo o memoria es NO CONCLUYENTE y hace fallar la
corrida. Los tiempos son de una corrida, en una máquina con otras cosas andando.

| Arnés | Qué comprueba | Cotas | s |
|---|---|---|---:|
| `format::reads_ok_iff_in_range` | `rd_*` sin pánico; `Ok` si y solo si el rango entra | buffer <= 40, offset cualquiera | 7 |
| `format::writes_ok_iff_in_range` | `wr_*` igual; se relee lo escrito y no cambia nada más | buffer <= 40, offset cualquiera | 7 |
| `format::is_zero_from_is_exact` | la función real, que otros arneses reemplazan | buffer <= 16 | 5 |
| `io::only_data_pages_reach_the_device` | al disco no llega un número de página fuera de rango | todos los valores, cualquier hash | 1 |
| `node::leaf_entry_stays_inside`, `node::branch_entry_stays_inside` | una entrada `Ok` está entera adentro | payload <= 8192, offset cualquiera | 7, 6 |
| `node::walks_on_any_bytes` | recorridos y búsquedas sin pánico sobre bytes sin validar | payload <= 11 (hojas de hasta 2 entradas; en internos, solo que rechazan) | 35 |
| `node::validate_any_page` | si `validate` acepta: cabecera coherente, ceros al final, entradas revisadas | página entera cualquiera; `check_entries` abstraída | 4 |
| `node::leaf_accepts_only_well_formed` | `check_entries` acepta solo claves crecientes y final justo | 3 entradas, payload <= 16 | 17 |
| `node::branch_accepts_only_well_formed` | igual, y ningún hijo es un superbloque | 2 entradas, payload <= 87 | 18 |
| `node::leaf_search_finds_the_slot` | la búsqueda en hojas es correcta | 2 entradas, payload <= 13, clave <= 2 | 16 |
| `node::branch_search_finds_the_child` | la búsqueda en internos es correcta | 2 entradas, payload <= 86, clave <= 1 | 26 |
| `wide::leaf_halves_are_valid`, `wide::branch_halves_are_valid` | las dos mitades entran en una página y superan el relleno mínimo | cualquier cantidad de entradas, total <= 5236 | 5, 4 |
| `wide::leaf_page_round_trip` | armar, validar y leer una hoja devuelve lo mismo | 2 entradas de longitud fija | 31 |
| `wide::branch_entries_round_trip` | `push_branch` y leer devuelve lo mismo | 2 entradas de longitud fija | 27 |
| `freelist::reuse_limit_follows_both_rules` | las dos reglas de reciclado | todos los valores de 64 bits | 1 |
| `freelist::validate_any_chain_page` | si `validate` acepta, valen los invariantes | página cualquiera con <= 3 entradas (de 504) | 18 |
| `freelist::chain_page_round_trip` | `encode` y `validate` devuelven lo mismo | 2 entradas | 11 |
| `freelist::next_page_keeps_invariant` | `next_page` (el cuerpo de `alloc`) entrega una página de datos, a tiempo, y conserva el invariante | cualquier estado que lo cumpla, <= 2 entradas por reciclar | 16 |
| `freelist::alloc_without_flush`, `freelist::alloc_with_flush` | `alloc` nunca se queda sin lugar donde anotar lo liberado | 503 y 504 pendientes; `next_page` abstraído | 4, 6 |
| `freelist::free_without_flush`, `freelist::free_with_flush` | `free` conserva el invariante y vuelca una página bien enlazada | 503 y 504 pendientes; `next_page` abstraído | 4, 7 |
| `superblock::decode_any_page` | si `decode` acepta, valen las relaciones y el relleno es cero | página entera cualquiera, cualquier hash | 20 |
| `superblock::encode_then_decode` | devuelve el mismo superbloque | todos los valores, hash de juguete | 14 |

Varios reemplazan una función por otra que permite lo mismo o más (recorrer
4096 bytes no entra). Que el reemplazo sea válido es un argumento escrito al
lado de cada uno, no algo que Kani compruebe.

**Lo que quedó sin verificar:**

- `db.rs` entero (transacciones, commit, propagación), SHA-256 y `ffi/`.
- Más entradas o claves más largas que las de la tabla.
- `free` cuando al volcar sobran liberadas (505 o más): no se llega al final
  del camino, así que el resultado es vacío y no se cuenta. `flush_all`: no se
  escribió arnés.
- La página interna entera (`emit` y `validate`): no entra en 2 GB.

**Un defecto del motor, corregido en v0.7.** El arnés de `alloc` tenía que
suponer que en la lista de liberadas quedaba lugar, y el motor no lo
garantizaba: pedir una página anota ahí cada página de cadena que termina de
pasar, pero solo `free` volcaba. Con la cadena llena de páginas de una entrada
(520 transacciones chicas con un snapshot fijado, que después se suelta), una
transacción que agregaba unas 1500 claves de 1 KiB recibía `Error::Internal`
con el disco casi vacío, y había que abortarla. No entraba en pánico ni dañaba
lo confirmado. Ahora `alloc` vuelca igual que `free`; lo comprueban
`alloc_with_flush` y `alloc_without_flush`, y la regresión con el motor entero
está en `tests/space.rs`.

### Lo que las pruebas no son

- **No hay verificación formal** de nada. La acotada (arriba) cubre piezas
  sueltas, no el motor. Miri no está instalado y no se corrió.
- El fuzzer es propio, por mutación, con semillas fijas y **sin guía de
  cobertura**. No se midió cobertura de código.
- El disco hostil es un modelo: no miente sobre `barrier` y no daña páginas
  estables durante un corte (eso se prueba aparte y sin cortes).
- No se probó sobre hardware. Sobre el driver de bloques del sistema se prueba
  desde v0.6, en QEMU y a través del PD `sotfs` (qué se prueba ahí y qué no:
  `core/sotfs/README.md`); el adaptador de archivo se probó solo en el camino
  feliz.
- El borde con C no tiene más verificación que sus pruebas y la lectura de
  `raw.rs`: Miri no está instalado y no se corrió.
- El argumento de partición de `wide.rs` lo comprueba Kani con tres supuestos
  que no comprueba (están en `tests/kani/wide.rs`); no es una demostración.
