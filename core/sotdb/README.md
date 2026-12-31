# sotDB · fase 1: el motor, solo

Un almacén clave-valor ordenado y transaccional, pensado como **micro-DB**: un
núcleo chico y auditable que solo sabe tres cosas (gestionar páginas, confirmar
transacciones de forma atómica y verificar lo que lee) y nada de SQL, JSON,
red ni usuarios.

Esto es la **fase 1 de tres**: el motor como biblioteca pura, probado en el
host. **No está en el sistema que arranca**: no hay PD, no está en ningún
`.system`, y `make test` de la raíz todavía no lo corre. Las fases 2 y 3 están
en [docs/ROADMAP.md](../../docs/ROADMAP.md).

| Dónde | Qué es |
|---|---|
| `src/` | **el núcleo**. Rust `no_std`, sin `alloc`, sin `unsafe`, sin recursión, sin dependencias |
| `src/format.rs` | el formato en disco, byte a byte (es la referencia; este README lo repite) |
| `src/superblock.rs` | el superbloque dual |
| `src/node.rs`, `src/wide.rs` | nodos del árbol: validar y leer; armar y partir |
| `src/freelist.rs` | espacio libre: la cadena de libres y la regla de reciclado |
| `src/db.rs` | transacciones, snapshots, `get`/`seek`/`put`/`delete` |
| `src/sha256.rs`, `src/hash.rs` | el hash de página, detrás de una interfaz |
| `src/blockdev.rs`, `src/io.rs` | las tres primitivas de bloque y los dos únicos caminos de E/S de datos |
| `adapters/file_dev.rs` | adaptador de host: un archivo como dispositivo (acá sí hay `std` y `fdatasync`) |
| `adapters/cli.rs` | `sotdb-cli`, para tocar una base a mano |
| `tests/` | la batería: disco hostil, modelo, verificador, corrupción, fuzzing, defectos plantados |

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
db.release(foto);
```

- **Un solo escritor, un solo hilo.** Todo método toma `&mut self`.
- **Claves** de 0 a 128 bytes, **valores** de 0 a 1024, ordenados byte a byte.
- **Los errores son valores** (`Error`). El núcleo no imprime ni asigna memoria.
- `Snapshot` es un manejador de solo lectura, no clonable, que vive en memoria:
  no sobrevive a cerrar la base. Hasta 8 a la vez.

## Decisiones, y por qué

**Lenguaje: Rust `no_std`, con `#![forbid(unsafe_code)]`.** El árbol ya tiene C
y Rust (1.97, con el destino `aarch64-unknown-none` instalado). Se eligió por
lo que deja comprobar *con lo que hay en esta máquina*: no están instalados
Kani, CBMC, Miri, clang/libFuzzer, AFL ni cargo-fuzz, y no se instaló nada. Sin
esas herramientas, en C lo único disponible era ASan/UBSan de gcc, que
comprueba solo las ejecuciones que uno corre. En Rust sin `unsafe`, "nunca leer
fuera de rango" vale para todas las ejecuciones por construcción del lenguaje:
el peor caso de un defecto en el deserializado es un pánico, no una lectura
indebida, y los pánicos sí se pueden buscar con fuzzing. Lo que se pierde: los
PDs del sistema son C11; la fase 2 tendrá que escribir el borde con Microkit
(en C, enlazando esta biblioteca, o en Rust).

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
- `Db` ocupa unos 33 KiB (cinco páginas de trabajo y la memoria del asignador)
  y hoy se construye por valor: en un PD tendrá que vivir en memoria estática.
- Rendimiento: **no se midió**. Cada escritura cuesta `altura` lecturas y
  `altura` escrituras con sus hashes; buscar dentro de una página es lineal;
  recorrer un rango baja desde la raíz por cada clave.

## Fuera de alcance en esta fase

Nada de esto existe ni está simulado. Cada punto es un `TODO(clementina)`:

- `TODO(clementina):` enganchar `make -C core/sotdb test` al `make test` de la
  raíz y listar estas marcas en `docs/MIGRATION_REPORT.md` (no se tocaron
  desde esta rama para no chocar con v0.4).
- `TODO(clementina):` el PD `sotdb` de Microkit y su cliente de bloques (fase 2).
- `TODO(clementina):` capabilities por prefijo de clave, derivadas de la
  identidad que seL4 le da a cada cliente (fase 3). Hoy lo único que hay es el
  manejador `Snapshot` de solo lectura.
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
- `TODO(clementina):` verificación acotada (Kani) del deserializado y de la
  regla de partición de `wide.rs`, cuando la herramienta esté disponible.

## Pruebas

```sh
make -C core/sotdb test         # la batería (unos 2 minutos y medio en 22 núcleos)
make -C core/sotdb test-long    # lo mismo con SOTDB_SCALE=10 (unos 50 minutos)
make -C core/sotdb mutants      # defectos plantados (unos 20 minutos)
make -C core/sotdb test FILTER=crash    # una parte
```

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
| `tests/basic.rs`, `tests/sha256_test.rs`, `tests/file_backend.rs` | interfaz, SHA-256 contra vectores de FIPS 180-4 y contra `hashlib`, y el adaptador de archivo |
| `tests/mutants.py` | **defectos plantados**: 15 mutaciones del núcleo, una por vez; cada una tiene que hacer fallar la batería |

### Qué se corrió y qué dio

Sobre el último commit de esta rama, en una máquina x86-64 de 22 núcleos,
`rustc` 1.97.0, con `-C opt-level=2 -C overflow-checks=on -C debug-assertions=on`.

`make -C core/sotdb test`: **29 pruebas, 29 en verde**, 150 segundos.

| Prueba | Números de esa corrida |
|---|---|
| cortes | 6 guiones (2 de ellos grandes; el árbol llega a 3 niveles); **3.981 puntos de corte, todos los posibles**; 6 resoluciones de las escrituras pendientes por corte = **23.886 recuperaciones verificadas**. 286 cortes cayeron dentro de un `commit`; 177 recuperaciones quedaron en la transacción nueva y el resto en la anterior |
| diferencial | 12 semillas, 112.000 pasos, **8.845 commits** con el verificador completo en cada uno; árbol de hasta 3 niveles |
| corrupción | 65 páginas × 8 daños = 512 casos (los que no cambian la página se saltean): 159 en páginas del árbol, **los 159 detectados al leer**; 8 en el superbloque nuevo, los 8 caen al anterior y lo encuentran entero; 24 en la cadena de libres, detectados al escribir; 321 en páginas libres o en el superbloque viejo, sin efecto. Ningún dato incorrecto en ningún caso |
| fuzz del deserializado | 400.000 páginas de nodo mutadas (119.534 aceptadas, 280.466 rechazadas), 400.000 de cadena (133.155 / 266.845), 100.000 superbloques (8.255 / 91.745). Ningún pánico, ningún desacuerdo entre los dos decodificadores, toda página aceptada se reemite idéntica |
| fuzz del motor sin hash | 6.000 discos dañados; 5.996 abrieron y recibieron 60 operaciones cada uno (80.804 terminaron en error); ningún pánico, cuelgue ni `Error::Internal` |
| el núcleo sin sistema operativo | compila para `aarch64-unknown-none` (`make check-freestanding`); ahí no se ejecutó |

`make -C core/sotdb mutants`: **15 de 15 defectos plantados detectados**. Cada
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

`make -C core/sotdb test-long` (`SOTDB_SCALE=10`): **29 de 29 en verde**, 48
minutos. 60 guiones de cortes, **40.175 puntos de corte (todos)** y 42
resoluciones por corte = 1.687.350 recuperaciones verificadas; diferencial de
120 semillas, 1.120.000 pasos y 87.758 commits verificados; 5.111 casos de
corrupción (1.587 en el árbol, todos detectados); 4.000.000 de páginas de nodo
y 4.000.000 de cadena mutadas, 1.000.000 de superbloques; 60.000 discos
dañados contra el motor sin hash.

La batería, tal como quedó, no encontró ningún defecto en el motor. Eso dice
tanto de la batería como del motor: lo que la respalda son los 15 defectos
plantados de arriba, y el que al principio sobrevivió.


### Lo que las pruebas no son

- **No hay verificación formal ni acotada** de nada. Kani, CBMC y Miri no están
  instalados y no se instalaron.
- El fuzzer es propio, por mutación, con semillas fijas y **sin guía de
  cobertura**. No se midió cobertura de código.
- El disco hostil es un modelo: no miente sobre `barrier` y no daña páginas
  estables durante un corte (eso se prueba aparte y sin cortes).
- No se probó sobre hardware ni sobre el driver de bloques del sistema; el
  adaptador de archivo se probó solo en el camino feliz.
- El argumento de partición de `wide.rs` está ejercitado con entradas de
  tamaño máximo, no demostrado.
