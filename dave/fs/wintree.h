/*
 * daVE · el ARBOL de archivos de Windows · de solo lectura, con el contenido sintetizado.
 *
 * QUE ES Y POR QUE EXISTE
 *
 * El almacen (store.h) son 64 archivos planos de 8 KiB: lo que una muestra CREA.  No tiene un Windows
 * debajo.  Preguntar por `C:\Windows\System32\kernel32.dll` daba «no existe», y eso delata la caja sin que
 * la muestra use ninguna tecnica de evasion: un reconocimiento que cuenta los archivos de System32, busca
 * `drivers\etc\hosts` o se fija si hay un `Program Files` ya sabe que no esta en una maquina real.
 *
 * Este modulo es el LECHO que le falta: un manifiesto de NOMBRES, TAMAÑOS, ATRIBUTOS y FECHAS (el dato lo
 * genera tools/dave-gen-wintree.py, y de donde sale cada cosa esta dicho en la cabecera de
 * wintree_data.h) y un generador de CONTENIDO que contesta cualquier lectura en cualquier desplazamiento sin
 * guardar los bytes.  No guarda 4.000 archivos: guarda lo que hace falta para CONTESTAR por ellos.
 *
 * LO QUE NO ES
 *
 *  · No escribe.  Es el piso: lo que el usuario crea, cambia o borra vive en el almacen y TAPA al piso.
 *  · No es Windows.  Los nombres, tamaños y fechas son los de una instalacion de verdad; los BYTES no: un
 *    PE generado tiene la cabecera y la tabla de secciones coherentes con su tamaño y un cuerpo que no es
 *    codigo.  Una muestra que lo mapee y salte adentro no encuentra lo que busca — eso esta dicho en
 *    docs/dave-oracle.md y no se disimula con un cuerpo «plausible».
 *  · No es el Object Manager.  Resuelve rutas de ARCHIVO; los dispositivos y las tuberias los sigue
 *    resolviendo om.c antes de llegar aqui.
 *
 * LA IDENTIDAD ES EL INDICE · y el arbol no cambia
 *
 * Las entradas son const y estan ordenadas: los hijos de cada directorio son contiguos y estan en el orden
 * en que NTFS los enumera (mayusculas, comparando por valor).  Eso hace que enumerar sea recorrer un rango
 * y que buscar un nombre sea una biseccion, sin indice ni tabla hash que mantener coherentes con el dato.
 */
#ifndef DAVE_FS_WINTREE_H
#define DAVE_FS_WINTREE_H

#include <stdint.h>
#include <stddef.h>

/* Resultados de resolver una ruta.  Un indice >= 0 es una entrada del arbol. */
#define DAVE_WT_NOENT      (-1)   /* el ultimo componente no existe (y su padre si) */
#define DAVE_WT_NOPATH     (-2)   /* falta un directorio intermedio, o un archivo hace de directorio */
#define DAVE_WT_BADNAME    (-3)   /* la ruta no es una ruta de NT: sin unidad, componente vacio, `.`/`..` */
#define DAVE_WT_NOVOLUME   (-4)   /* una unidad que no es C: */

#define DAVE_WT_ROOT       0      /* `C:\` */

/* Atributos · los de FILE_ATTRIBUTE_*, y el de directorio SE DERIVA del tipo: tenerlo en dos sitios seria
 * informar uno y comprobar el otro (ver `attrs` en store.h). */
#define DAVE_WT_ATTR_READONLY   0x0001u
#define DAVE_WT_ATTR_HIDDEN     0x0002u
#define DAVE_WT_ATTR_SYSTEM     0x0004u
#define DAVE_WT_ATTR_DIRECTORY  0x0010u
#define DAVE_WT_ATTR_ARCHIVE    0x0020u

/* Como se genera el contenido de un archivo. */
enum {
    DAVE_WT_C_ZERO = 0,   /* ceros: un archivo vacio de verdad (size 0) o un relleno reservado (pagefile.sys) */
    DAVE_WT_C_TEXT = 1,   /* un texto conocido (hosts, win.ini…) · `aux` elige cual */
    DAVE_WT_C_PE   = 2,   /* una imagen PE64: cabecera coherente con el tamaño y cuerpo pseudoaleatorio */
    DAVE_WT_C_RAND = 3    /* bytes pseudoaleatorios deterministas: lo que es opaco (.dat, .mui, .cat) */
};

typedef struct {
    uint32_t name_off;     /* en dave_wt_names[], con terminador */
    uint32_t size_lo;      /* EndOfFile, 32 bits bajos · un directorio, 0 */
    uint32_t mtime;        /* escritura · segundos desde 1970 */
    uint32_t ctime;        /* creacion · idem */
    uint16_t parent;       /* indice del directorio padre (la raiz es su propio padre) */
    uint16_t first_child;  /* los hijos de un directorio son [first_child, first_child + n_children) */
    uint16_t n_children;
    uint16_t attrs;        /* FILE_ATTRIBUTE_* sin el bit de directorio */
    uint8_t  is_dir;
    uint8_t  kind;         /* DAVE_WT_C_* */
    uint8_t  aux;          /* el texto elegido, o el tipo de PE */
    uint8_t  size_hi;      /* bits 32..39 del tamaño · pagefile.sys y hiberfil.sys no caben en 32 */
} dave_wt_entry_t;

/* El dato generado.  `dave_wt_n` es la cantidad de entradas; la 0 es la raiz. */
extern const dave_wt_entry_t dave_wt_ent[];
extern const char            dave_wt_names[];
extern const uint32_t        dave_wt_n;
extern const uint32_t        dave_wt_newest;     /* la fecha mas nueva del arbol, en segundos desde 1970 */

/* ── resolucion ─────────────────────────────────────────────────────────── */

/* Resuelve una ruta de NT (`\??\C:\Windows`, `\\?\C:\x`, `C:\x`) sin distinguir mayusculas.  Devuelve el
 * indice o uno de los DAVE_WT_* negativos.  Una barra final se ignora: quien la considera una afirmacion
 * («esto es un directorio») es el que abre, que es quien conoce las opciones. */
int dave_wt_resolve(const char *path);

/* Como resolve, pero se detiene en el PADRE: devuelve el indice del directorio que contendria a la ultima
 * componente y la deja en `leaf` (sin copiar).  Es lo que necesita CREAR: la ruta tiene que existir hasta el
 * penultimo componente aunque el ultimo no exista, y `NOPATH` y `NOENT` son errores DISTINTOS en NT
 * (OBJECT_PATH_NOT_FOUND vs OBJECT_NAME_NOT_FOUND).  `leaf` apunta DENTRO de `path`, al comienzo de la ultima
 * componente, y `leaf_len` dice cuanto mide (no esta terminada en NUL: puede seguirle una barra). */
int dave_wt_resolve_parent(const char *path, const char **leaf, size_t *leaf_len);

/* Un hijo por nombre dentro de un directorio · -1 si no esta. */
int dave_wt_find(int dir, const char *name, size_t nlen);

/* ── lectura de una entrada ─────────────────────────────────────────────── */

static inline const char *dave_wt_name(int i) { return dave_wt_names + dave_wt_ent[i].name_off; }
static inline int      dave_wt_is_dir(int i)  { return dave_wt_ent[i].is_dir; }
static inline uint64_t dave_wt_size(int i)
{ return (uint64_t)dave_wt_ent[i].size_lo | ((uint64_t)dave_wt_ent[i].size_hi << 32); }
/* Atributos como los informa NT: los del dato mas DIRECTORY derivado, y NORMAL (0x80) si no queda ninguno. */
uint32_t dave_wt_attrs(int i);
/* FILETIME (100 ns desde 1601) · acceso = escritura: el sistema no actualiza el ultimo acceso por omision. */
void dave_wt_times(int i, uint64_t *creation, uint64_t *access, uint64_t *write);
/* La ruta completa `C:\a\b` (con el caso del dato) · devuelve la longitud, o 0 si no cabe. */
size_t dave_wt_path(int i, char *out, size_t cap);

/* El contenido · lee `n` bytes desde `off`; devuelve cuantos entrego (0 pasado el final).  Es una FUNCION de
 * (entrada, desplazamiento): el mismo byte sale siempre igual, lea quien lea y como lo trocee. */
uint32_t dave_wt_read(int i, uint64_t off, void *dst, uint32_t n);

/* CONTENIDO REAL para una entrada del arbol · en vez del generado, los bytes de verdad del archivo (whoami.exe, su .mui), que se
 * usan para PROBAR y no se exponen: los escenifica tools/dave-stage-winbins.sh fuera del repo y la caja los registra al arrancar.
 * El tamaño tiene que ser el MEDIDO (el del arbol): si no coincide, es otro archivo y se rechaza (0).  `data` es del llamador y
 * tiene que vivir mientras dure el arbol.  Hasta 16. */
int dave_wt_set_real(int i, const uint8_t *data, uint64_t len);

/* ── comparacion de nombres ─────────────────────────────────────────────── */

/* Mayuscula de UN caracter de los que el almacen sabe guardar: ASCII y Latin-1 (`é` → `É`).  Los nombres se guardan un byte por caracter UTF-16 (cualquier
 * unidad menor que 0x100) y NO se admite uno que pase de ahi: el dia que haga falta Unicode entero esto se vuelve la tabla de `$UpCase`, y es esta funcion
 * la que cambia — la usan la comparacion de nombres, el orden de un directorio y los comodines. */
unsigned char dave_wt_upcase(unsigned char c);

/* Compara como NTFS ordena un directorio: mayusculas, byte a byte.  Los nombres del arbol son ASCII (el
 * generador lo exige), asi que no hay tabla $UpCase que consultar. */
int dave_wt_namecmp(const char *a, size_t alen, const char *b, size_t blen);

/* `FsRtlIsNameInExpression` / `RtlIsNameInExpression` · ¿el nombre cumple el patron?
 *
 *   `*` cero o mas caracteres          `?` exactamente uno
 *   `<` (DOS_STAR) cero o mas, pero no cruza el ULTIMO punto
 *   `>` (DOS_QM) uno, o ninguno si esta en un punto o al final
 *   `"` (DOS_DOT) un punto, o el final
 *
 * Los patrones y los nombres son ASCII.  Con `ignore_case` se mayuscula el NOMBRE y el PATRON tiene que venir
 * ya en mayusculas (es lo que exige NT, y por eso `NtQueryDirectoryFile` mayuscula el patron antes de
 * enumerar); sin el, los dos se comparan tal cual. */
int dave_name_in_expression(const char *expr, const char *name, int ignore_case);

/* Invariantes del dato · devuelve 0 si estan, o el numero (>0) de la primera que falla.  Se corre en el test
 * y no en el arranque: el dato es const y lo valida el generador, pero un indice mal ordenado haria que una
 * biseccion mienta sin dar error. */
int dave_wt_check(void);

#endif /* DAVE_FS_WINTREE_H */
