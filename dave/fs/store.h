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
#define DAVE_FS_NAME_MAX    96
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

int dave_fs_rename(dave_fs_t *s, dave_fs_file_t *f, const char *newname);

/* ENLAZA `f` con un nombre MAS · devuelve 1 si lo consiguio, 0 si el nombre
 * ya esta tomado o no queda sitio.  No copia nada: el id es el mismo. */
int dave_fs_link(dave_fs_t *s, dave_fs_file_t *f, const char *newname);

/* Cuantos nombres tiene `f` · uno el suyo, mas sus alias.  Es el
 * `NumberOfLinks` que informa `FileStandardInformation`, y un uno fijo ahi
 * dice que no hay enlaces cuando puede haberlos. */
uint32_t dave_fs_links(const dave_fs_t *s, const dave_fs_file_t *f);
void dave_fs_delete(dave_fs_t *s, dave_fs_file_t *f);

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
