/*
 * daVE · almacen de archivos · Hito 4 (la parte de archivos) y el CRITERIO
 * GLOBAL: una muestra que cifra archivos tiene que tener archivos que cifrar.
 *
 * QUE ES Y QUE NO ES
 *
 * Es el respaldo de los objetos FILE: contenido, tamaño, nombre, borrado.
 * NO es el Object Manager — la resolucion del namespace NT completo
 * (`\??\C:\...`, directorios como objetos, enlaces simbolicos) es el resto del
 * Hito 4.  Aqui los nombres son planos y se normalizan en la entrada, y eso
 * esta dicho y no disimulado.
 *
 * LA IDENTIDAD ES EL id, NO EL PUNTERO · NI EL NOMBRE
 *
 * Un archivo que se RENOMBRA sigue siendo el mismo objeto: si la identidad
 * fuera el nombre, un `rename` se leeria como «murio uno y nacio otro» y el
 * grafo de procedencia perderia justo la arista que delata al ransomware —
 * leer X, escribir X, renombrar X a X.cifrado ES una cadena, no tres hechos
 * sueltos.
 *
 * Y la ranura se reusa, asi que el id lleva GENERACION, por la misma razon que
 * en la tabla de handles y en el almacen de objetos: una referencia vieja no
 * puede resolver a lo que ocupe la ranura despues.
 *
 * BORRAR NO ES OLVIDAR
 *
 * Un archivo borrado deja una LAPIDA con su nombre y su id.  Dos motivos:
 * abrirlo despues tiene que decir OBJECT_NAME_NOT_FOUND (y no "no existe, te
 * lo creo"), y el grafo tiene que poder contar cuantos archivos desaparecieron
 * — que es la otra mitad de la firma del ransomware.
 */
#ifndef DAVE_FS_STORE_H
#define DAVE_FS_STORE_H

#include <stdint.h>
#include <stddef.h>

/* SESENTA Y CUATRO, Y EL NUMERO SE MIDIO · no se eligio.
 *
 * Con 32 el oraculo se quedaba sin ranuras a mitad de `file.c`: `CreateFileW`
 * devolvia 1450 (ERROR_NO_SYSTEM_RESOURCES) y a partir de ahi bloques enteros
 * median sobre un handle invalido — `test_file_mode` fallaba sus quince
 * vueltas porque el archivo que iban a abrir nunca llego a existir.
 *
 * El reciclado de lapidas ya estaba y no alcanza: solo recupera ranuras de
 * BORRADOS, y la suite deja temporales VIVOS a proposito (parte de lo que
 * prueba es que sobreviven al cierre del handle).
 *
 * Cuesta 32 × sizeof(dave_fs_file_t) ≈ 266 KiB de .bss en la caja.  Eso entra
 * en las 1024 paginas de holgura que dejo bajar ALLOCATOR_STATIC_POOL_SIZE de
 * 16 a 12 MiB — y esa holgura se midio, no se supuso: 600 bytes de relleno
 * muerto bastaban para colgar el arranque antes de bajarla. */
#define DAVE_FS_MAX_FILES   64
#define DAVE_FS_MAX_BYTES   8192
/* DOSCIENTOS SESENTA · MAX_PATH.  El nombre es la RUTA COMPLETA (`C:\dir\sub\a.txt`): con un almacen plano alcanzaba
 * el nombre base y 96 sobraban; con un arbol, una ruta de usuario (`C:\Users\user\AppData\Local\Microsoft\...`)
 * pasa de 96 en la tercera componente.  Un nombre que no entra se RECHAZA (OBJECT_NAME_INVALID) y no se trunca: dos
 * rutas largas que colapsaran al mismo prefijo serian el mismo archivo. */
#define DAVE_FS_NAME_MAX    260
/* El area grande · lo justo para el ntdll sintetizado, con holgura.  Ver
 * `big` en la entrada. */
#define DAVE_FS_BIG_BYTES   (256u * 1024u)
#define DAVE_FS_MAX_ALIAS   16

typedef struct {
    int      in_use;
    int      deleted;          /* lapida · el nombre y el id siguen ahi */
    char     name[DAVE_FS_NAME_MAX];
    uint32_t size;
    uint32_t generation;
    uint64_t obj_id;
    uint8_t  data[DAVE_FS_MAX_BYTES];
    /* Telemetria POR ARCHIVO · es lo que permite decir «este archivo se leyo
     * entero y despues se sobreescribio entero», que es distinto de «se
     * escribio». */
    uint32_t n_reads, n_writes, n_renames;
    /* UN DIRECTORIO NO ES UN ARCHIVO VACIO.
     *
     * NT los distingue y las dos direcciones son observables: abrir un
     * directorio con `FILE_NON_DIRECTORY_FILE` da STATUS_FILE_IS_A_DIRECTORY,
     * y abrir un archivo con `FILE_DIRECTORY_FILE` da STATUS_NOT_A_DIRECTORY.
     * Sin este bit las dos llamadas tienen exito y el programa sigue creyendo
     * que tiene lo que pidio.
     *
     * VA AQUI Y NO ARRIBA · entre `n_renames` y los dos `uint64_t` ya habia
     * cuatro bytes de relleno, asi que puesto aqui la estructura NO CRECE.
     * Puesto arriba crecia ocho bytes, que por 32 entradas son 256 — y eso
     * alcanzo para que la imagen dejara de arrancar, en un subsistema que no
     * tiene nada que ver con daVE.  El sistema esta asi de ajustado, y el
     * sintoma no se parecia en nada a la causa: un demo de red que se colgaba
     * al arrancar. */
    uint32_t is_dir;
    /* ── EL RESPALDO GRANDE · para los archivos que son MODULOS ───────────
     *
     * El almacen da `DAVE_FS_MAX_BYTES` por archivo, que alcanza de sobra
     * para los documentos que una muestra cifra.  No alcanza para un modulo:
     * el ntdll sintetizado mide casi 200 KiB, y daVE lo NOMBRA
     * (`C:\windows\system32\ntdll.dll` en la entrada del LDR), asi que tiene
     * que poder abrirlo.
     *
     * Guardarlo TRUNCADO seria peor que no tenerlo: un archivo cuyos primeros
     * bytes son los del modulo de verdad pasa cualquier comprobacion de
     * cabecera y despues no tiene el codigo.  Lo vio el oraculo — virtual.c
     * mapea su propio ntdll, compara la primera pagina, la da por buena y
     * salta al codigo mapeado; el fallo aparece dentro del modulo, a
     * kilometros de la causa.
     *
     * UNA sola ranura grande, y esta dicho.  Un segundo archivo que la pida
     * se queda sin ella y se comporta como cualquier otro.  El dia que haya
     * mas modulos, esto se vuelve un arena con indice — no dos ranuras.
     *
     * NO SE COPIA EL ALMACEN · el puntero apunta DENTRO de la misma
     * estructura, asi que un `dave_fs_t` copiado por valor dejaria a la
     * entrada mirando el area del original.  El almacen es un global de la
     * maquina y no se copia; queda dicho para que siga siendo cierto. */
    uint8_t *big;                /* NULL = el `data` de aqui al lado */
    /* ── LOS ATRIBUTOS · no son adorno, son superficie de analisis ────────
     *
     * `FILE_ATTRIBUTE_READONLY` es lo PRIMERO que limpia un ransomware antes
     * de cifrar, y `HIDDEN|SYSTEM` es como una muestra esconde lo que deja.
     * Un sistema que no los modela no puede ver ninguno de los dos gestos.
     *
     * El bit de DIRECTORIO no vive aqui · vive en `is_dir`, que es lo que
     * `NtCreateFile` comprueba.  Tenerlo en los dos sitios seria el defecto
     * de siempre: se informaria uno y se comprobaria el otro.  Al leer, el de
     * directorio se DERIVA. */
    uint32_t attrs;
    /* ── MARCADO PARA BORRAR · EL ARCHIVO TODAVIA ESTA ───────────────────
     *
     * `FileDispositionInformation` no borra: MARCA.  El archivo desaparece
     * cuando se cierra el ULTIMO handle, y hasta entonces sigue ocupando su
     * nombre — pero ya no se puede volver a abrir: `STATUS_DELETE_PENDING`.
     *
     * daVE borraba en el acto, y eso no es un atajo: cambia lo que ve el
     * programa.  El oraculo lo mide con dos handles abiertos y comprobando
     * que el archivo sigue ahi despues de cerrar el primero (file.c:3291 y
     * :3318).  Y no es un detalle academico — es EXACTAMENTE como un
     * instalador se borra a si mismo y como una muestra se queda con el
     * nombre de un archivo que nadie mas puede abrir. */
    uint32_t delete_pending;
    /* Y LA OTRA PROMESA · `FILE_DELETE_ON_CLOSE`.
     *
     * Tambien borra cuando se va el ultimo handle, pero NO bloquea las
     * aperturas: el oraculo abre el archivo dos veces despues de crearlo con
     * la bandera y las dos entran (file.c:3325-3331).  Son dos hechos y por
     * eso son dos campos — fundirlos hace que un archivo abierto con la
     * bandera deje de poder abrirse, que es lo contrario de lo que pasa.
     *
     * Es del ARCHIVO y no del handle: la promesa la hace una apertura pero
     * la cumple el ULTIMO cierre, sea de quien sea (file.c:3338-3341). */
    uint32_t delete_on_close;
    uint64_t bytes_read, bytes_written;
    /* ── EL ARBOL DEBAJO · ver wintree.h ─────────────────────────────────
     *
     * `tree` es el indice+1 de la entrada del arbol de Windows a la que ESTA ranura da la cara (0 = es un archivo
     * del almacen, de los que el programa crea).  Una ranura asi es una SOMBRA: nace al abrir la entrada del arbol
     * (o al pedir su FileId), no guarda bytes —la lectura sale del generador de contenido— y se puede soltar en
     * cuanto nadie la tiene abierta, que es lo que permite abrir cuatro mil archivos de System32 con sesenta y
     * cuatro ranuras.  Es de SOLO LECTURA: Windows no deja a un administrador escribir en System32 sin elevar, y
     * las muestras que lo intentan tienen que verlo. */
    /* ── NO SALE EN UN LISTADO ───────────────────────────────────────────
     *
     * Los dos directorios del ARNES (`C:\sotOs`, el actual de la caja, y `C:\temp`, el de la suite de Wine) existen para que se pueda abrir lo que daVE
     * mismo nombra, pero NO son de Windows: un reconocimiento que lista `C:\` y ve `sotOs` sabe donde esta sin buscar nada.  Se abren, se consultan y se
     * crea adentro como en cualquier carpeta; lo unico que no hacen es aparecer al enumerar su padre.  No es un atributo (`HIDDEN` SI se lista): es
     * una promesa de que ningun listado la nombra, y por eso es un campo propio y no un bit de `attrs`, que se informa tal cual. */
    uint32_t unlisted;
    int32_t  tree;
    /* ── LAS FECHAS · FILETIME, 100 ns desde 1601 ─────────────────────────
     *
     * Estaban en CERO en todas las respuestas (`FileBasicInformation`, el listado de directorio): un archivo sin
     * fecha es un archivo que nadie toco, y una muestra que ordena por fecha o busca «lo ultimo que escribi» no
     * encuentra nada.  Las de una sombra salen del arbol; las de un archivo creado, del reloj de la caja.
     * `t_change` es el cambio de metadatos (atributos, renombrado), distinto de la ultima escritura. */
    uint64_t t_create, t_access, t_write, t_change;
    /* LA IMAGEN QUE CORRE · bytes de fuera (el .exe que la caja cargo), de solo lectura y sin copiar: el almacen da 8 KiB por archivo
     * y un ejecutable pesa cientos.  Escribirlo o borrarlo no se puede —en Windows la imagen esta mapeada—.  Ver dave_fs_put_image. */
    const uint8_t *ext;
} dave_fs_file_t;

typedef struct dave_fs {
    dave_fs_file_t f[DAVE_FS_MAX_FILES];
    uint32_t       gen[DAVE_FS_MAX_FILES];
    uint32_t       n_live, n_deleted, n_exhausted;
    /* Cuantas veces se reuso la ranura de un muerto · aparte de
     * `n_exhausted` porque son dos hechos distintos: «no habia sitio y se
     * reciclo» y «no habia sitio NI muertos que reciclar».  Juntarlos daria
     * un numero que no distingue un almacen que se las arregla de uno que se
     * quedo sin nada. */
    uint32_t       n_recycled;
    /* ── LOS ENLACES DUROS · UN ARCHIVO, VARIOS NOMBRES ──────────────────
     *
     * Un enlace duro no es una copia ni un acceso directo: es OTRO NOMBRE
     * para el mismo contenido, con el mismo id.  Escribir por uno se ve por
     * el otro, y el archivo no desaparece hasta que se borra el ultimo.
     *
     * Importa para lo que daVE cuenta.  Enlazar antes de cifrar es una
     * tecnica real: la muestra crea un segundo nombre, cifra por ahi, y un
     * analisis que mire solo el nombre original ve un archivo que nadie
     * toco.  Con el id compartido, el grafo ve las dos escrituras sobre el
     * MISMO nodo, que es exactamente lo que hay que ver.
     *
     * Los alias viven en una tabla APARTE y no como un segundo `name` en la
     * entrada: un archivo puede tener cero o muchos, y un campo fijo obligaria
     * a elegir un maximo por archivo en vez de uno global. */
    struct { char name[DAVE_FS_NAME_MAX]; uint64_t obj_id; } alias[DAVE_FS_MAX_ALIAS];
    uint32_t       n_alias;
    /* El area grande · el DUEÑO la apunta con `f[i].big`, y `big_taken` dice
     * si esta ocupada.  Un solo hecho en dos sitios seria lo de siempre, asi
     * que `dave_fs_want_big` es la unica que los toca, y juntos. */
    uint8_t        big[DAVE_FS_BIG_BYTES];
    int            big_taken;    /* 0/1 · una sola ranura grande */
} dave_fs_t;

void dave_fs_init(dave_fs_t *s);

/* Normaliza un camino de NT a un nombre plano · `\??\C:\docs\a.txt` → `a.txt`.
 *
 * Se queda con la ultima componente A PROPOSITO y esta dicho: sin Object
 * Manager no hay arbol donde poner el resto, y fingir que lo hay haria que dos
 * archivos de directorios distintos con el mismo nombre colapsen en uno — que
 * es peor que no tener directorios. */
void dave_fs_basename(const char *path, char *out, size_t cap);

/* ── RUTAS · el nombre de un archivo es su RUTA COMPLETA ───────────────────
 *
 * `dave_fs_canon` convierte una RUTA DE NT (`\??\C:\a\b`, `\??\C:\\a`, `\DosDevices\C:\a`, `\Device\HarddiskVolume1\a`) en la forma con la que se
 * guarda y se compara: `C:\a\b`, con el caso que puso el que lo escribio.  Es la resolucion del Object Manager y no la de Win32: un nombre sin la
 * barra inicial (`C:\a`, `a`) es OBJECT_PATH_SYNTAX_BAD, que es lo que Windows contesta (ver el comentario de la implementacion).  `*trail`
 * (opcional) dice si el nombre terminaba en UNA barra: quien abre decide si eso es una afirmacion de directorio.
 *
 * Devuelve 0 o un DAVE_FS_E_*.  NO resuelve `.` ni `..` (NT no lo hace aqui). */
#define DAVE_FS_E_BADNAME       (-1)   /* OBJECT_NAME_INVALID */
#define DAVE_FS_E_NOVOLUME      (-2)   /* OBJECT_PATH_NOT_FOUND · un componente del dispositivo no existe y le sigue algo */
#define DAVE_FS_E_TOOLONG       (-3)   /* OBJECT_NAME_INVALID */
#define DAVE_FS_E_SYNTAX        (-4)   /* OBJECT_PATH_SYNTAX_BAD */
#define DAVE_FS_E_NOVOLUME_LAST (-5)   /* OBJECT_NAME_NOT_FOUND · no existe y es el ULTIMO componente */
int dave_fs_canon(const char *nt_path, char *out, size_t cap, int *trail);

/* Lo que se ve de un nombre SIN abrirlo ni ocupar una ranura: es lo que contestan NtQueryAttributesFile y compañia.
 * `exists` es 0 si no esta ni en el almacen ni en el arbol (o su lapida lo tapa). */
typedef struct {
    int      exists, is_dir, from_tree, delete_pending;
    uint32_t attrs;                 /* los de NT, con DIRECTORY derivado, y NORMAL si no queda ninguno */
    uint64_t size;
    uint64_t ctime, atime, wtime, chtime;
    uint64_t file_id;
} dave_fs_stat_t;
int dave_fs_stat(const dave_fs_t *s, const char *canon, dave_fs_stat_t *out);

/* ¿El directorio `canon_dir` existe?  1 si, 0 si no esta, -1 si el nombre existe pero es un ARCHIVO (NT contesta
 * distinto a «el camino no existe» y a «no es un directorio»).  La raiz `C:\` siempre existe. */
int dave_fs_dirkind(const dave_fs_t *s, const char *canon_dir);

/* ¿`name` esta DEBAJO de `dir`, a cualquier profundidad?  Sin distinguir mayusculas; `C:\\a\\b` esta bajo `C:\\a` y no bajo `C:\\ab`. */
int dave_fs_is_under(const char *name, const char *dir);

/* ¿Tiene hijos?  Lo necesita borrar un directorio (STATUS_DIRECTORY_NOT_EMPTY): los del almacen vivos y los del arbol. */
int dave_fs_has_children(const dave_fs_t *s, const char *canon_dir);

/* Abre `canon` para quien la va a USAR: la entrada del almacen, o —si no esta— una SOMBRA de la del arbol (ver `tree`).
 * Devuelve NULL si no existe (y `*err` queda en 0), o si no hay ranura que dar (y `*err` = 1: el que llama contesta
 * INSUFFICIENT_RESOURCES).  `busy(ctx, obj_id)` dice si una ranura tiene handles abiertos: sin sitio, se suelta una
 * sombra que no lo este; con `busy == NULL` no se suelta ninguna. */
typedef int (*dave_fs_busy_fn)(void *ctx, uint64_t obj_id);
dave_fs_file_t *dave_fs_resolve(dave_fs_t *s, const char *canon, dave_fs_busy_fn busy, void *ctx, int *err);

/* Cuanto ocupa lo que el programa CREO · la suma de sus archivos (redondeados al cluster).  Es lo que baja el espacio libre del volumen: una
 * muestra que escribe un gigabyte y mide el disco antes y despues tiene que ver la diferencia. */
uint64_t dave_fs_used_bytes(const dave_fs_t *s);

/* El tamaño RESERVADO · el de un archivo del arbol sale redondeado al cluster de 4 KiB, como en NTFS; el de uno que el programa
 * creo es el real (el almacen no reserva de mas), y esa diferencia esta dicha.  Un directorio no reserva nada. */
uint64_t dave_fs_alloc_size(uint64_t size, int is_dir, int from_tree);

/* El tamaño de verdad (64 bits: pagefile.sys no cabe en `size`) y el FileId estable (el de una sombra sale de la entrada
 * del arbol, no de la ranura, que se reusa). */
uint64_t dave_fs_fsize(const dave_fs_file_t *f);
uint64_t dave_fs_fileid(const dave_fs_file_t *f);

/* Suelta una SOMBRA (no un archivo del almacen: esos mueren con dave_fs_delete y dejan lapida). */
void dave_fs_drop(dave_fs_t *s, dave_fs_file_t *f);

/* Enumeracion de UN directorio, mezclando el arbol y el almacen en el orden de NTFS.  Devuelve la entrada numero `n`
 * (0 = la primera) que cumple `pat`, o 1 si ya no hay mas (0 = hay entrada).  `pat` es un patron de NT YA en mayusculas
 * (o NULL = todo).  Los directorios que no son la raiz empiezan por `.` y `..`, como en NTFS. */
typedef struct {
    char     name[DAVE_FS_NAME_MAX];
    int      is_dir, from_tree;
    uint32_t attrs;
    uint64_t size, ctime, atime, wtime, chtime, file_id;
} dave_fs_dirent_t;
int dave_fs_dir_nth(const dave_fs_t *s, const char *canon_dir, const char *pat, int n, dave_fs_dirent_t *out);

/* Los directorios que NO son de Windows y el arnes necesita: el directorio actual de la caja (`C:\sotOs`, ver DAVE_NT_WIN32_PREFIX) y el
 * temporal de la suite de Wine (`C:\temp`).  Viven en el ALMACEN —no en el arbol— porque el arbol es lo que una instalacion de Windows
 * trae y esto no lo es; y viven en una funcion que llaman la caja y las pruebas, porque sembrarlos en dos sitios ya fallo una vez (ver
 * `fs_seed_system` en dave_box.c: el otro llegaba primero y el directorio no se sembraba nunca). */
void dave_fs_seed_harness(dave_fs_t *s);

/* `now` · el reloj con el que se sellan los archivos que se crean y se escriben (FILETIME).  Lo fija quien tiene el
 * reloj de la caja; con 0 las fechas nuevas quedan en 0, que es lo que habia.  Es UNO para todo el almacen —el almacen
 * es de la maquina—, y por eso no vive en `dave_fs_t`: `dave_fs_write` no recibe el almacen. */
void dave_fs_set_clock(uint64_t now);

dave_fs_file_t *dave_fs_open(dave_fs_t *s, const char *name);
dave_fs_file_t *dave_fs_create(dave_fs_t *s, const char *name, int *existed);
dave_fs_file_t *dave_fs_by_id(dave_fs_t *s, uint64_t obj_id);

/* Lee/escribe en `off`.  Devuelven cuantos bytes movieron.  Escribir mas alla
 * del tope disponible escribe lo que cabe y lo DICE con el conteo: un write
 * que dice haber escrito mas de lo que escribio deja al programa creyendo que
 * su archivo esta completo. */
uint32_t dave_fs_read(dave_fs_file_t *f, uint64_t off, void *dst, uint32_t n);
uint32_t dave_fs_write(dave_fs_file_t *f, uint64_t off, const void *src, uint32_t n);

/* Le da a `f` el area grande, si esta libre.  Devuelve 1 si la tiene.
 * Se pide EXPLICITAMENTE: un archivo no crece a 256 KiB por accidente. */
int dave_fs_want_big(dave_fs_t *s, dave_fs_file_t *f);

/* Los bytes y la capacidad de `f` · quien los lea NO tiene que saber si el
 * archivo es grande.  Dos formas de llegar al contenido serian dos formas de
 * leer el archivo equivocado. */
static inline uint8_t *dave_fs_data(dave_fs_file_t *f)
{ return f->big ? f->big : f->data; }
static inline uint32_t dave_fs_cap(const dave_fs_file_t *f)
{ return f->big ? DAVE_FS_BIG_BYTES : DAVE_FS_MAX_BYTES; }

/* Lee SIN contar: no toca `n_reads` ni `bytes_read`.  Es lo que necesita quien mapea un archivo (una seccion): ver los bytes no es una
 * lectura con NtReadFile, y contarla inflaria justo los contadores que delatan a un cifrador.  Sirve igual para un archivo del almacen y
 * para una sombra del arbol (cuyo contenido se genera). */
uint32_t dave_fs_peek(const dave_fs_file_t *f, uint64_t off, void *dst, uint32_t n);

int dave_fs_rename(dave_fs_t *s, dave_fs_file_t *f, const char *newname);

/* ENLAZA `f` con un nombre MAS · devuelve 1 si lo consiguio, 0 si el nombre
 * ya esta tomado o no queda sitio.  No copia nada: el id es el mismo. */
int dave_fs_link(dave_fs_t *s, dave_fs_file_t *f, const char *newname);

/* Cuantos nombres tiene `f` · uno el suyo, mas sus alias.  Es el
 * `NumberOfLinks` que informa `FileStandardInformation`, y un uno fijo ahi
 * dice que no hay enlaces cuando puede haberlos. */
uint32_t dave_fs_links(const dave_fs_t *s, const dave_fs_file_t *f);
void dave_fs_delete(dave_fs_t *s, dave_fs_file_t *f);

/* El ejecutable de la caja EN SU RUTA · un programa que se lee a si mismo (el dropper que saca su carga del overlay, la muestra que
 * verifica su suma) abre GetModuleFileName y antes recibia «no existe» —un delator—.  `bytes` tienen que vivir hasta
 * dave_fs_drop_image, que libera la ranura sin dejar lapida (la proxima caja puede ser otro binario con el mismo nombre). */
dave_fs_file_t *dave_fs_put_image(dave_fs_t *s, const char *name, const void *bytes, uint32_t n);
void dave_fs_drop_image(dave_fs_t *s, dave_fs_file_t *f);

/* Enumeracion · devuelve el indice del siguiente archivo VIVO a partir de
 * `from`, o -1.  Los borrados no se enumeran (su lapida sigue para que
 * abrirlos falle con el error correcto). */
int dave_fs_next(const dave_fs_t *s, int from);

/* Invariante ejecutable · nombres unicos entre los vivos, ids sin repetir,
 * tamaños dentro del tope. */
int dave_fs_check(const dave_fs_t *s);

/* Los totales del almacen · `ProcessIoCounters` los informa, y salen de
 * SUMAR los contadores por archivo en vez de llevar un segundo juego global.
 * Dos contadores del mismo hecho se separan en cuanto uno de los caminos
 * olvide incrementar el suyo, y el sintoma seria un proceso que dice haber
 * leido mas bytes de los que ningun archivo entrego. */
void dave_fs_totals(const dave_fs_t *s, uint64_t *rd_ops, uint64_t *wr_ops,
                    uint64_t *rd_bytes, uint64_t *wr_bytes);

#endif /* DAVE_FS_STORE_H */
