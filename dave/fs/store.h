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

int dave_fs_rename(dave_fs_t *s, dave_fs_file_t *f, const char *newname);
void dave_fs_delete(dave_fs_t *s, dave_fs_file_t *f);

/* Enumeracion · devuelve el indice del siguiente archivo VIVO a partir de
 * `from`, o -1.  Los borrados no se enumeran (su lapida sigue para que
 * abrirlos falle con el error correcto). */
int dave_fs_next(const dave_fs_t *s, int from);

/* Invariante ejecutable · nombres unicos entre los vivos, ids sin repetir,
 * tamaños dentro del tope. */
int dave_fs_check(const dave_fs_t *s);

#endif /* DAVE_FS_STORE_H */
