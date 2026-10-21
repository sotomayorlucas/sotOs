/*
 * daVE · Nt* de archivos · Hito 4 (la parte de archivos)
 *
 * Es lo que hace falta para el CRITERIO GLOBAL del goal: una muestra que cifra
 * archivos necesita archivos que abrir, leer, sobreescribir y renombrar — y
 * cada uno de esos pasos tiene que dejar su arista en el grafo.
 *
 * LO QUE ESTA Y LO QUE NO
 *
 * Esta: abrir con disposicion, leer, escribir, renombrar, borrar, enumerar un
 * directorio.  No esta el Object Manager — el namespace NT como arbol de STOs
 * con directorios y enlaces es el resto del Hito 4.  Aqui los caminos se
 * normalizan a la ultima componente, y esta dicho: fingir un arbol haria que
 * dos archivos de directorios distintos con el mismo nombre colapsen en uno,
 * que es peor que no tener directorios.
 *
 * CONSTANTES VERIFICADAS
 *
 *   FILE_SUPERSEDE=0 · FILE_OPEN=1 · FILE_CREATE=2 · FILE_OPEN_IF=3 ·
 *   FILE_OVERWRITE=4 · FILE_OVERWRITE_IF=5           (um/winternl.h:989)
 *   FILE_SUPERSEDED=0 · FILE_OPENED=1 · FILE_CREATED=2 ·
 *   FILE_OVERWRITTEN=3                                (um/winternl.h:1039)
 *   FileDirectoryInformation = 1                      (um/winternl.h:349)
 *   FILE_DIRECTORY_INFORMATION · cabecera de 64 B     (ddk/ntifs.h:2941)
 *   FILE_RENAME_INFORMATION · nombre en +20           (ddk/ntifs.h:3125)
 *
 * FileRenameInformation (10) y FileDispositionInformation (13) NO estan en las
 * cabeceras de este disco · llevan su marca.
 */
#include "../fs/store.h"
#include "../fs/wintree.h"
#include "../deception/hw_persona.h"
#include "io.h"
#include "object.h"
#include "../nt_table.h"
#include <string.h>
#include <stdio.h>

/* um/winternl.h:989 */
#define DAVE_FILE_SUPERSEDE     0u
#define DAVE_FILE_OPEN          1u
#define DAVE_FILE_CREATE        2u
#define DAVE_FILE_OPEN_IF       3u
#define DAVE_FILE_OVERWRITE     4u
#define DAVE_FILE_OVERWRITE_IF  5u
/* um/winternl.h:1039 · lo que va en IoStatusBlock.Information */
#define DAVE_FILE_DIRECTORY_FILE      0x00000001u
#define DAVE_FILE_NON_DIRECTORY_FILE  0x00000040u

#define DAVE_FILE_SUPERSEDED    0u
#define DAVE_FILE_OPENED        1u
#define DAVE_FILE_CREATED       2u
#define DAVE_FILE_OVERWRITTEN   3u
/* um/winternl.h:349 */
#define DAVE_FileDirectoryInformation 1
/* ── VERIFICADOS CONTANDO EL ENUM DE `winternl.h` ────────────────────────
 *
 * Decian «SIN VERIFICAR en este disco».  Ahora lo estan: el enum
 * `FILE_INFORMATION_CLASS` de external/wine-tests/include/winternl.h:1290
 * arranca en `FileDirectoryInformation = 1` y sigue sin saltos, asi que el
 * valor de cada clase es su POSICION.  Se contaron.
 *
 * UNO ESTABA MAL · `FileIoCompletionNotificationInformation` es 41 y estaba
 * escrito 32.  El 32 no es un hueco: es OTRA clase, asi que daVE contestaba
 * por la equivocada y devolvia NOT_IMPLEMENTED por la que le pedian.  Un
 * numero mal en una tabla de constantes no falla donde esta — falla catorce
 * aserciones mas abajo, sobre tuberias y mailslots, diciendo «no
 * implementada» de algo que si lo estaba. */
#define DAVE_FileBasicInformation        4
#define DAVE_FileStandardInformation     5
#define DAVE_FileInternalInformation     6
#define DAVE_FileEaInformation           7
#define DAVE_FileAccessInformation       8
#define DAVE_FileNameInformation         9
#define DAVE_FileRenameInformation      10
#define DAVE_FileRenameInformationEx    65
#define DAVE_FileLinkInformation        11
#define DAVE_FileLinkInformationEx      72
#define DAVE_FilePositionInformation    14
#define DAVE_FileModeInformation        16
#define DAVE_FileAlignmentInformation   17
#define DAVE_FileAllInformation         18
#define DAVE_FileIoCompletionNotificationInformation 41
#define DAVE_FileAttributeTagInformation 35
#define DAVE_FileEndOfFileInformation   20
#define DAVE_FileAllocationInformation  19
#define DAVE_FileDispositionInformation 13

/* ── LOS ATRIBUTOS QUE `NtCreateFile` FIJA · y el unico que PROHIBE ──────
 *
 * Crear, sobreescribir o suplantar un archivo le pone ARCHIVE SIEMPRE, ademas
 * de lo que pida el llamador: es la marca de «esto cambio desde el ultimo
 * respaldo» y la pone el sistema de archivos, no el programa.  ABRIR no toca
 * nada — los `FileAttributes` de un open se IGNORAN, y devolverlos aplicados
 * haria que el segundo open de un archivo cambie lo que informa el primero.
 *
 * Y READONLY no es una etiqueta: un archivo de solo lectura NO se puede
 * sobreescribir.  daVE lo truncaba igual y contestaba SUCCESS — que es
 * exactamente el gesto que un ransomware hace primero (limpiar READONLY) y
 * que aqui no hacia falta ni limpiar. */
#define DAVE_FILE_ATTRIBUTE_READONLY  0x00000001u
#define DAVE_FILE_ATTRIBUTE_ARCHIVE   0x00000020u

#define DAVE_STATUS_DISK_FULL             0xC000007Fu
#define DAVE_STATUS_INVALID_DEVICE_REQUEST 0xC0000010u
/* ── UN BUFFER NULO NO ES UNA DIRECCION MALA ─────────────────────────────
 *
 * `NtWriteFile(…, Buffer=NULL, Length=n, …)` con `n` distinto de cero es
 * INVALID_USER_BUFFER, no ACCESS_VIOLATION.  La diferencia importa: la
 * segunda dice «esa direccion no se puede tocar» y manda a mirar el mapa de
 * memoria; la primera dice «ese parametro no vale», que es donde esta el
 * problema.  El oraculo las separa (file.c:4938). */
#define DAVE_STATUS_INVALID_USER_BUFFER   0xC00000E8u
#define DAVE_STATUS_CANNOT_DELETE         0xC0000121u
/* `STATUS_SHARING_VIOLATION` · la apertura contradice el contrato de otra
 * que ya esta abierta.  No es ACCESS_DENIED: el permiso esta, lo que falta es
 * que el otro lo comparta, y el que reintenta necesita saber cual de las dos
 * cosas le pasa. */
#define DAVE_STATUS_SHARING_VIOLATION   0xC0000043u
/* `STATUS_DELETE_PENDING` · el nombre sigue ocupado, pero el objeto se esta
 * yendo.  NO es «no existe»: el que recibe NOT_FOUND se va a crearlo y choca;
 * el que recibe esto sabe que el nombre se libera solo. */
#define DAVE_STATUS_DELETE_PENDING      0xC0000056u
#define DAVE_STATUS_OBJECT_NAME_INVALID   0xC0000033u
#define DAVE_STATUS_OBJECT_NAME_COLLISION 0xC0000035u
#define DAVE_STATUS_END_OF_FILE           0xC0000011u
#define DAVE_STATUS_NO_MORE_FILES         0x80000006u
#ifndef DAVE_STATUS_BUFFER_OVERFLOW
#define DAVE_STATUS_BUFFER_OVERFLOW       0x80000005u
#endif

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static void file_prov(dave_io_ctx_t *c, uint8_t pred, const char *name,
                      uint64_t obj_id, uint64_t cap, uint32_t st, uint64_t extra)
{
    if (!c->prov) return;
    dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.subj_pid = c->pid; ev.subj_tid = c->tid;
    ev.nt_id = id_of(name);
    ev.pred = pred;
    /* El OBJETO es el id del archivo, NO el handle · un handle es un nombre
     * local y efimero, y el grafo tiene que poder decir «este proceso leyo y
     * despues sobreescribio EL MISMO archivo» aunque lo abriera dos veces. */
    ev.objkind = DAVE_OBJK_STO;
    ev.object = obj_id;
    ev.status = st;
    ev.extra = extra;
    ev.capset = cap ? dave_prov_capset(c->prov, &cap, 1) : DAVE_CAPSET_NONE;
    ev.timestamp = c->prov->next_seq;
    dave_prov_emit(c->prov, &ev);
}

/* Lee un nombre de OBJECT_ATTRIBUTES · mismo layout verificado que en sync.c.
 * Vive aqui otra vez a proposito NO: se comparte.  Ver dave_nt_read_oa_name. */
extern int dave_nt_read_oa_name(dave_io_ctx_t *c, uint64_t oa, char *out, size_t cap);

/* EL IO_STATUS_BLOCK NO MIDE LO MISMO PARA LOS DOS ANCHOS · ver `is32` en
 * io.h.  Son 8 bytes para un llamador de 32 y 16 para uno de 64, y el campo
 * `Information` esta en +4 o en +8 segun cual sea.
 *
 * Escribir siempre el de 64 pisa ocho bytes de la pila de un PE32 —lo que
 * haya despues del hueco que reservo— y deja `Information` fuera de su
 * estructura.  No falla en el momento: el programa lee cero bytes
 * transferidos de una escritura que si ocurrio, y se rompe despues. */
static uint32_t iosb2(dave_io_ctx_t *c, uint64_t iosb, uint32_t st, uint64_t info)
{
    if (!iosb) return DAVE_STATUS_SUCCESS;
    return dave_nt_iosb_write(c, iosb, st, info) == 0
         ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

/* ── EL ALMACEN TIENE RUTAS · y debajo, un Windows ───────────────────────
 *
 * Los archivos se identifican por su RUTA COMPLETA (`C:\Windows\System32\x.dll`) y no por el nombre base, y debajo del
 * almacen hay un arbol de solo lectura (fs/wintree.h): lo que el programa crea tapa a lo que el arbol trae, y lo que el
 * arbol trae se abre como una SOMBRA que no ocupa lugar mientras nadie la tenga abierta.  Todo lo que sigue —abrir,
 * preguntar atributos, enumerar, renombrar— pasa por una sola funcion que convierte lo que paso el programa en la ruta
 * canonica (`fs_oa_canon`), porque dos sitios que normalicen por su cuenta son dos nombres para el mismo archivo. */
#ifndef DAVE_STATUS_OBJECT_PATH_NOT_FOUND
#define DAVE_STATUS_OBJECT_PATH_NOT_FOUND  0xC000003Au
#endif
#ifndef DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD
#define DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD 0xC000003Bu
#endif
#ifndef DAVE_STATUS_DIRECTORY_NOT_EMPTY
#define DAVE_STATUS_DIRECTORY_NOT_EMPTY    0xC0000101u
#endif
#ifndef DAVE_STATUS_NO_SUCH_FILE
#define DAVE_STATUS_NO_SUCH_FILE           0xC000000Fu
#endif

/* El reloj de la caja sella los archivos que se crean y se escriben · es el MISMO que contesta NtQuerySystemTime. */
static void fs_clock(const dave_io_ctx_t *c)
{ if (c) dave_fs_set_clock(c->boot_time_100ns + c->uptime_100ns); }

/* ¿Tiene handles abiertos este archivo?  Es lo que decide si una sombra se puede soltar. */
static int fs_busy(void *ctx, uint64_t id)
{
    const dave_io_ctx_t *c = ctx;
    return c && dave_ht_count_obj(c->ht, DAVE_OBJ_FILE, id) > 0;
}

/* De los OBJECT_ATTRIBUTES a la ruta canonica.  Devuelve un NTSTATUS (SUCCESS si `canon` quedo lista).
 *
 *   · `RootDirectory` (+8) con un handle de directorio: el nombre es RELATIVO a el, y uno con barra inicial es
 *     OBJECT_PATH_SYNTAX_BAD — la raiz y un nombre absoluto se contradicen.  Un nombre VACIO con raiz es la raiz misma
 *     (reabrir el directorio).
 *   · una unidad que no es C: es OBJECT_PATH_NOT_FOUND (NT no encuentra el vinculo `\??\D:`), no un nombre invalido.
 *   · `*trail` dice si el nombre terminaba en barra: quien abre decide si eso es una afirmacion de directorio. */
/* El nombre `raw` (con `root`, un handle de directorio, o sin el) a ruta canonica · el nucleo de fs_oa_canon, que tambien usan renombrar y
 * enlazar: su `FILE_RENAME_INFORMATION` trae el mismo par raiz+nombre.
 *
 * Las reglas son las de la tabla que midio Windows (`test_nt_names` de path.c), y por eso no son las de Win32:
 *   · SIN raiz el nombre empieza por `\` (si no, OBJECT_PATH_SYNTAX_BAD) y lo resuelve el Object Manager (`\??\C:\...`, `\Device\HarddiskVolume1\...`);
 *   · CON raiz es RELATIVO a ese directorio, y uno que empieza por `\` es STATUS_INVALID_PARAMETER (no SYNTAX_BAD: la raiz y un nombre
 *     absoluto se contradicen, y Windows lo dice asi); un nombre VACIO con raiz es la raiz misma (reabrir el directorio);
 *   · un nombre vacio SIN raiz es OBJECT_PATH_SYNTAX_BAD. */
static uint32_t fs_canon_in(dave_io_ctx_t *c, uint64_t root, const char *raw, char *canon, size_t cap, int *trail)
{
    size_t n = strlen(raw);
    if (trail) *trail = 0;

    char joined[DAVE_FS_NAME_MAX * 2 + 60];
    const char *name = raw;
    if (root) {
        const dave_handle_entry_t *re = dave_ht_lookup(c->ht, (dave_handle_t)root);
        if (!re) return DAVE_STATUS_INVALID_HANDLE;
        const dave_fs_file_t *rf = re->type == DAVE_OBJ_FILE ? dave_fs_by_id(c->fs, re->obj_id) : NULL;
        if (!rf) return DAVE_STATUS_INVALID_HANDLE;
        if (raw[0] == '\\') return DAVE_STATUS_INVALID_PARAMETER;
        /* LA RAIZ ES UN ARCHIVO · con el nombre VACIO es volver a abrir ese mismo archivo (file.c:542-548: otro handle, con su propio puntero);
         * con un nombre, lo que falta es un directorio del camino: OBJECT_PATH_NOT_FOUND (file.c:538-540). */
        if (!rf->is_dir) {
            if (n) return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
            size_t rl = strlen(rf->name);
            if (rl >= cap) return DAVE_STATUS_OBJECT_NAME_INVALID;
            memcpy(canon, rf->name, rl + 1);
            return DAVE_STATUS_SUCCESS;
        }
        size_t rl = strlen(rf->name), w = 0;
        if (rl + n + 8 >= sizeof(joined)) return DAVE_STATUS_OBJECT_NAME_INVALID;
        memcpy(joined, "\\??\\", 4); w = 4;
        memcpy(joined + w, rf->name, rl); w += rl;
        if (n) { if (joined[w - 1] != '\\') joined[w++] = '\\'; memcpy(joined + w, raw, n + 1); }
        else joined[w] = 0;
        name = joined;
    } else if (!n) {
        return DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD;
    }
    int r = dave_fs_canon(name, canon, cap, trail);
    switch (r) {
    case 0:                          return DAVE_STATUS_SUCCESS;
    case DAVE_FS_E_SYNTAX:           return DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD;
    case DAVE_FS_E_NOVOLUME:         return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
    case DAVE_FS_E_NOVOLUME_LAST:    return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    default:                         return DAVE_STATUS_OBJECT_NAME_INVALID;
    }
}

/* Lee `chars` unidades UTF-16 de la memoria del programa a un nombre de UN BYTE POR CARACTER (Latin-1).  Cualquier unidad por encima de 0xFF —o un NUL en
 * medio— no se puede guardar: se rechaza (-2) y NO se sustituye por `?`, que ademas es un comodin y haria que un nombre distinto casara con otro.  -1 es un
 * fallo de memoria.  Es una divergencia dicha: el almacen no guarda Unicode entero, solo lo que cabe en un byte (`é`, `ñ`, `ü`: el oeste de Europa). */
static int fs_wide_to_latin1(dave_io_ctx_t *c, uint64_t buf, size_t chars, char *out, size_t cap)
{
    if (chars >= cap) return -2;
    for (size_t i = 0; i < chars; ++i) {
        uint16_t wc = 0;
        if (c->mem.read(c->mem.user, buf + i * 2, &wc, 2) != 0) return -1;
        if (wc == 0 || wc > 0xFF) return -2;
        out[i] = (char)wc;
    }
    out[chars] = 0;
    return (int)chars;
}

static uint32_t fs_oa_canon(dave_io_ctx_t *c, uint64_t oa, char *canon, size_t cap, int *trail)
{
    char raw[DAVE_FS_NAME_MAX + 40];
    if (trail) *trail = 0;
    raw[0] = 0;
    uint64_t root = 0;
    if (oa) {
        if (c->mem.read(c->mem.user, oa + 8, &root, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        uint64_t us = 0;
        if (c->mem.read(c->mem.user, oa + 16, &us, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        if (us) {
            uint16_t len = 0; uint64_t buf = 0;
            if (c->mem.read(c->mem.user, us, &len, 2) != 0 || c->mem.read(c->mem.user, us + 8, &buf, 8) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            if (buf && len) {
                int r = fs_wide_to_latin1(c, buf, len / 2, raw, sizeof(raw));
                if (r == -1) return DAVE_STATUS_ACCESS_VIOLATION;
                if (r < 0) return DAVE_STATUS_OBJECT_NAME_INVALID;
            }
        }
    }
    uint32_t st = fs_canon_in(c, root, raw, canon, cap, trail);
    /* Con el eco de syscalls encendido (PE con DLL) se dice QUE nombre se abrio · los argumentos crudos son punteros. */
    { extern int dave_prov_echo_on(void);
      if (dave_prov_echo_on()) printf("[dave] nt ·   nombre «%s»%s → «%s»\n", raw, root ? " (relativo)" : "", st == DAVE_STATUS_SUCCESS ? canon : "?"); }
    return st;
}

/* El PADRE de una ruta canonica · `C:\a\b` → `C:\a`, `C:\a` → `C:\`.  La raiz no tiene. */
static int fs_parent(const char *canon, char *out, size_t cap)
{
    size_t n = strlen(canon), k = n;
    if (n <= 3) return 0;
    while (k > 3 && canon[k - 1] != '\\') --k;
    if (k <= 3) { if (cap < 4) return 0; strcpy(out, "C:\\"); return 1; }
    if (k - 1 >= cap) return 0;
    memcpy(out, canon, k - 1);
    out[k - 1] = 0;
    return 1;
}

/* La ruta como la informan FileNameInformation y compañia · sin la unidad (`\Windows\System32`), y `\` para la raiz. */
static const char *fs_volrel(const char *canon)
{ return (canon[0] && canon[1] == ':' && canon[2] == '\\' && canon[3]) ? canon + 2 : "\\"; }

/* Derechos que modifican un archivo · el arbol de Windows no los concede (ver `tree` en store.h).  Los GENERIC_* se
 * expanden antes de mirar: GENERIC_WRITE es escribir aunque nadie haya dicho FILE_WRITE_DATA. */
#define DAVE_FS_MODIFY_BITS (0x00000002u | 0x00000004u | 0x00000010u | 0x00000100u | 0x00010000u | 0x00040000u | 0x00080000u)

/* ¿Hay algun archivo del almacen DEBAJO de este directorio con handles abiertos? */
static int fs_dir_has_open_children(dave_io_ctx_t *c, const char *dir)
{
    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        const dave_fs_file_t *g = &c->fs->f[i];
        if (g->in_use && !g->deleted && dave_fs_is_under(g->name, dir) &&
            dave_ht_count_obj(c->ht, DAVE_OBJ_FILE, g->obj_id) > 0) return 1;
    }
    return 0;
}

/* NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
 *              AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
 *              CreateOptions, EaBuffer, EaLength) */
/* ── LOS BITS DE `CreateOptions` QUE SON *MODO* ──────────────────────────
 *
 * `FILE_MODE_INFORMATION` no devuelve las opciones con las que se abrio: de
 * las diecisiete banderas de `CreateOptions`, solo estas cinco describen COMO
 * se hace la E/S y son las unicas que NT informa.
 *
 *   0x02 FILE_WRITE_THROUGH              0x04 FILE_SEQUENTIAL_ONLY
 *   0x08 FILE_NO_INTERMEDIATE_BUFFERING  0x10 FILE_SYNCHRONOUS_IO_ALERT
 *   0x20 FILE_SYNCHRONOUS_IO_NONALERT
 *
 * El oraculo lo mide abriendo el MISMO archivo nueve veces con opciones
 * distintas y exigiendo el modo exacto cada vez (file.c:4616-4624):
 * `FILE_DELETE_ON_CLOSE` y `FILE_RANDOM_ACCESS|FILE_NO_COMPRESSION` tienen que
 * dar modo CERO.  Devolver las opciones enteras le diria al programa que pidio
 * cosas que no pidio; devolver siempre cero —que es lo que habia— le dice que
 * no pidio ninguna. */
/* La mascara vive en io.h · la comparten este camino y el de los
 * dispositivos del gestor de objetos. */

/* El cuerpo COMPARTIDO de `NtCreateFile` y `NtOpenFile`.
 *
 * `NtOpenFile` es `NtCreateFile` con la disposicion fija en FILE_OPEN y sin
 * tamanio de reserva, atributos ni EA — asi es en NT y asi se implementa aqui,
 * con UNA copia de las reglas.  Dos cuerpos paralelos serian el defecto de
 * siempre: dos registros del mismo hecho que se separan en cuanto uno se
 * arregla.
 *
 * `who` viaja como parametro porque la PROCEDENCIA tiene que decir por cual de
 * las dos puertas entro cada apertura: emitir "NtCreateFile" para un
 * `NtOpenFile` haria que el grafo describa una creacion que nunca ocurrio. */
static uint32_t file_open_common(dave_io_ctx_t *c, const uint64_t *args,
                                 const char *who)
{
    if (c) c->n_io_other++;      /* abrir es E/S · ver `n_io_other` en io.h */
    /* El handle de salida en CERO antes de nada · mismo criterio que
     * `om_clear_out` en om.c, y por el mismo motivo: un llamador que mire el
     * handle en vez del NTSTATUS usaria lo que tenia en la variable. */
    { dave_handle_t z = 0;
      if (!args[0]) return DAVE_STATUS_ACCESS_VIOLATION;
      if (c->mem.write(c->mem.user, args[0], &z, sizeof(z)) != 0)
          return DAVE_STATUS_ACCESS_VIOLATION; }
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    char canon[DAVE_FS_NAME_MAX];
    fs_clock(c);

    /* ── UN DISPOSITIVO SE ABRE ANTES QUE UN ARCHIVO ────────────────────
     *
     * `\\.\pipe\algo` no es un nombre de archivo: es un objeto del espacio
     * de nombres, y quien sabe resolverlo es el Object Manager.  Preguntarle
     * PRIMERO evita el desenlace absurdo de que abrir una tuberia termine
     * creando un archivo llamado como ella en el almacen de documentos. */
    { uint32_t dv = dave_om_open_device(c, args);
      if (dv != DAVE_OM_NOT_DEVICE) return dv; }

    uint32_t disp = DAVE_ARG_U32(args[7]);
    uint32_t opts = DAVE_ARG_U32(args[8]);
    if ((opts & DAVE_FILE_DIRECTORY_FILE) && (opts & DAVE_FILE_NON_DIRECTORY_FILE))
        return DAVE_STATUS_INVALID_PARAMETER;

    /* UNA BARRA FINAL ES UNA AFIRMACION, NO UN ADORNO · y su significado depende de lo que haya.
     *
     * `C:\tmp\foo\` dice «foo es un DIRECTORIO».  Lo que Windows contesta (path.c, medido) es:
     *   · si existe y es un directorio, se abre como cualquier directorio (y con FILE_NON_DIRECTORY_FILE es FILE_IS_A_DIRECTORY);
     *   · si existe y es un ARCHIVO, OBJECT_NAME_INVALID: el nombre se contradice con lo que hay;
     *   · si no existe, OBJECT_NAME_NOT_FOUND al abrir, y al CREAR sin `FILE_DIRECTORY_FILE` OBJECT_NAME_INVALID (file.c:4877-4882) — no «no
     *     existe», que mandaria al programa a crearlo como archivo.
     * Antes se rechazaba toda barra final sin FILE_DIRECTORY_FILE, y eso confundia las tres. */
    int trail = 0;
    { uint32_t cst = fs_oa_canon(c, args[2], canon, sizeof(canon), &trail);
      if (cst != DAVE_STATUS_SUCCESS) return cst; }

    uint32_t attr_in = DAVE_ARG_U32(args[5]);
    /* ── UN DIRECTORIO NO SE SOBREESCRIBE ───────────────────────────────
     *
     * `FILE_SUPERSEDE`, `FILE_OVERWRITE` y `FILE_OVERWRITE_IF` significan
     * «trunca el contenido».  Un directorio no tiene contenido que truncar, y
     * NT lo rechaza en los DOS sentidos con codigos distintos, porque son dos
     * errores distintos:
     *
     *   · pedir esas disposiciones CON `FILE_DIRECTORY_FILE` es
     *     INVALID_PARAMETER · la peticion se contradice a si misma antes de
     *     mirar el disco;
     *   · pedirlas sin la bandera sobre algo que resulta ser un directorio es
     *     OBJECT_NAME_COLLISION · la peticion tiene sentido, lo que pasa es
     *     que el nombre esta ocupado por otra cosa.
     *
     * daVE truncaba el directorio y devolvia exito — o sea que un programa
     * podia «vaciar» una carpeta con una llamada que en Windows falla. */
    int sobreescribe = (disp == DAVE_FILE_SUPERSEDE ||
                        disp == DAVE_FILE_OVERWRITE ||
                        disp == DAVE_FILE_OVERWRITE_IF);
    if (sobreescribe && (opts & DAVE_FILE_DIRECTORY_FILE))
        return DAVE_STATUS_INVALID_PARAMETER;

    int rerr = 0;
    dave_fs_file_t *f = dave_fs_resolve(c->fs, canon, fs_busy, c, &rerr);
    if (rerr) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    uint64_t info = 0;
    /* `kernel32.dll\` · el nombre se contradice con lo que hay: NAME_INVALID; pero si ADEMAS se pidio un directorio (FILE_DIRECTORY_FILE), lo que
     * Windows contesta es NOT_A_DIRECTORY (file.c:419-424): la opcion gana sobre la barra. */
    if (f && trail && !f->is_dir) return (opts & DAVE_FILE_DIRECTORY_FILE) ? DAVE_STATUS_NOT_A_DIRECTORY : DAVE_STATUS_OBJECT_NAME_INVALID;
    if (!f && trail && !(opts & DAVE_FILE_DIRECTORY_FILE) && disp != DAVE_FILE_OPEN) {
        char par0[DAVE_FS_NAME_MAX];
        if (!fs_parent(canon, par0, sizeof(par0)) || dave_fs_dirkind(c->fs, par0) == 1)
            return DAVE_STATUS_OBJECT_NAME_INVALID;                                /* crear `foo\` sin pedir un directorio */
    }
    if (!f) {
        /* ── «FALTA EL NOMBRE» NO ES «FALTA UN DIRECTORIO DEL CAMINO» ───────
         *
         * NT contesta OBJECT_NAME_NOT_FOUND si el ultimo componente no existe y su padre si, y OBJECT_PATH_NOT_FOUND
         * si lo que falta es un directorio de en medio — o si ese «directorio» es un archivo.  Es lo que decide si el
         * programa crea el archivo o primero crea la carpeta, y los dos errores no se pueden fundir. */
        char par[DAVE_FS_NAME_MAX];
        if (fs_parent(canon, par, sizeof(par)) && dave_fs_dirkind(c->fs, par) != 1)
            return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
    }

    if (f) {
        /* ── ¿ENTRA ESTA APERTURA JUNTO A LAS QUE YA HAY? ────────────────
         *
         * `ShareAccess` es la mitad del contrato de apertura: el que abre
         * declara lo que QUIERE hacer y lo que le DEJA hacer a los demas, y
         * NT rechaza con SHARING_VIOLATION toda apertura posterior que
         * contradiga a alguna de las dos partes.
         *
         * daVE no lo modelaba, y eso es justo lo que hace que un archivo
         * abierto en exclusiva —el truco de siempre para que nadie, ni el
         * analisis, lo toque— se dejara abrir igual.
         *
         * Se mira ANTES que nada porque en NT el arbitraje de comparticion
         * va antes que la disposicion: un `FILE_CREATE` sobre un archivo que
         * alguien tiene abierto en exclusiva da SHARING_VIOLATION y no
         * COLLISION (file.c:3333). */
        /* UN ARCHIVO MARCADO PARA BORRAR YA NO SE ABRE · el nombre sigue
         * ocupado pero el objeto se esta yendo.  `STATUS_DELETE_PENDING` es
         * un estado propio y no «no existe»: el que lo recibe sabe que el
         * nombre se va a liberar solo, y el que recibe NOT_FOUND se va a
         * crearlo y choca.
         *
         * VA ANTES DE LA COMPARTICION · el oraculo abre un archivo marcado
         * con comparticion CERO y espera el codigo del borrado pendiente, no
         * el del contrato (file.c:3312-3315).  Tiene sentido: el objeto ya no
         * esta disponible para nadie, asi que no hay contrato que arbitrar. */
        if (f->delete_pending) return DAVE_STATUS_DELETE_PENDING;
        if (!dave_ht_share_ok(c->ht, DAVE_OBJ_FILE, f->obj_id,
                              (uint32_t)args[1], DAVE_ARG_U32(args[6])))
            return DAVE_STATUS_SHARING_VIOLATION;
        if (sobreescribe && f->is_dir)
            return DAVE_STATUS_OBJECT_NAME_COLLISION;
        if ((opts & DAVE_FILE_DIRECTORY_FILE) && !f->is_dir)
            return DAVE_STATUS_NOT_A_DIRECTORY;
        if ((opts & DAVE_FILE_NON_DIRECTORY_FILE) && f->is_dir)
            return DAVE_STATUS_FILE_IS_A_DIRECTORY;
        /* Sobreescribir un READONLY se rechaza ANTES de truncar nada · ver
         * arriba.  `FILE_OPEN`/`FILE_OPEN_IF` no cuentan: abrir no escribe. */
        /* ── EL ARBOL DE WINDOWS NO SE MODIFICA ─────────────────────────────
         *
         * Un archivo de System32 pertenece a TrustedInstaller: ni un administrador sin elevar puede abrirlo para
         * escribir, borrarlo ni sobreescribirlo.  Un directorio del arbol SI se abre (hay que poder crear adentro);
         * lo que no se puede es borrarlo ni renombrarlo, y eso se decide en NtSetInformationFile. */
        /* LA IMAGEN QUE CORRE · esta mapeada: abrirla para escribir (o sobreescribirla) es SHARING_VIOLATION, como en Windows. */
        if (f->ext) {
            uint32_t want = (uint32_t)dave_ht_expand_generic(DAVE_OBJ_FILE, (dave_access_t)args[1]);
            if ((want & DAVE_FS_MODIFY_BITS) || (opts & 0x00001000u) ||
                disp == DAVE_FILE_OVERWRITE || disp == DAVE_FILE_OVERWRITE_IF || disp == DAVE_FILE_SUPERSEDE)
                return DAVE_STATUS_SHARING_VIOLATION;
        }
        if (f->tree && !f->is_dir) {
            uint32_t want = (uint32_t)dave_ht_expand_generic(DAVE_OBJ_FILE, (dave_access_t)args[1]);
            if ((want & DAVE_FS_MODIFY_BITS) || (opts & 0x00001000u) ||
                disp == DAVE_FILE_OVERWRITE || disp == DAVE_FILE_OVERWRITE_IF || disp == DAVE_FILE_SUPERSEDE)
                return DAVE_STATUS_ACCESS_DENIED;
        }
        if ((disp == DAVE_FILE_OVERWRITE || disp == DAVE_FILE_OVERWRITE_IF ||
             disp == DAVE_FILE_SUPERSEDE) &&
            (f->attrs & DAVE_FILE_ATTRIBUTE_READONLY))
            return DAVE_STATUS_ACCESS_DENIED;
        /* UN READONLY NO SE ABRE PARA ESCRIBIR, Y NO SE PROMETE BORRARLO · file.c:5853-5879, medido: pedir FILE_WRITE_DATA o APPEND_DATA es
         * ACCESS_DENIED (los GENERIC_* se expanden antes de mirar), pedir solo DELETE se concede, y DELETE con FILE_DELETE_ON_CLOSE es
         * CANNOT_DELETE — la promesa no se puede cumplir y Windows lo dice al abrir, no al cerrar.  FILE_WRITE_ATTRIBUTES solo SI entra:
         * es como SetFileAttributes le quita el bit. */
        if (!f->is_dir && (f->attrs & DAVE_FILE_ATTRIBUTE_READONLY)) {
            uint32_t want = (uint32_t)dave_ht_expand_generic(DAVE_OBJ_FILE, (dave_access_t)args[1]);
            if (want & (DAVE_FILE_WRITE_DATA | DAVE_FILE_APPEND_DATA)) return DAVE_STATUS_ACCESS_DENIED;
            if (opts & 0x00001000u) return DAVE_STATUS_CANNOT_DELETE;
        }
    }

    switch (disp) {
    case DAVE_FILE_OPEN:
        if (!f) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
        info = DAVE_FILE_OPENED;
        break;
    case DAVE_FILE_CREATE:
        /* CREATE exige que NO exista · devolver el que hay seria pisar un
         * archivo del usuario sin que ningun evento lo diga. */
        if (f) return DAVE_STATUS_OBJECT_NAME_COLLISION;
        f = dave_fs_create(c->fs, canon, NULL);
        if (f) f->is_dir = (opts & DAVE_FILE_DIRECTORY_FILE) ? 1u : 0u;
        info = DAVE_FILE_CREATED;
        break;
    case DAVE_FILE_OPEN_IF:
        if (f) info = DAVE_FILE_OPENED;
        else { f = dave_fs_create(c->fs, canon, NULL);
               if (f) f->is_dir = (opts & DAVE_FILE_DIRECTORY_FILE) ? 1u : 0u;
               info = DAVE_FILE_CREATED; }
        break;
    case DAVE_FILE_OVERWRITE:
        if (!f) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
        f->size = 0; info = DAVE_FILE_OVERWRITTEN;
        break;
    case DAVE_FILE_OVERWRITE_IF:
    case DAVE_FILE_SUPERSEDE:
        if (f) { f->size = 0; info = (disp == DAVE_FILE_SUPERSEDE)
                                     ? DAVE_FILE_SUPERSEDED : DAVE_FILE_OVERWRITTEN; }
        else { f = dave_fs_create(c->fs, canon, NULL);
               if (f) f->is_dir = (opts & DAVE_FILE_DIRECTORY_FILE) ? 1u : 0u;
               info = DAVE_FILE_CREATED; }
        break;
    default:
        return DAVE_STATUS_INVALID_PARAMETER;
    }
    if (!f) return DAVE_STATUS_INSUFFICIENT_RESOURCES;

    /* Los atributos se fijan solo cuando el contenido CAMBIA · un open los
     * ignora.  El bit de directorio se filtra porque ese hecho vive en
     * `is_dir` y tenerlo en dos sitios es como se separan. */
    if (info != DAVE_FILE_OPENED)
        f->attrs = (attr_in & ~0x10u) | DAVE_FILE_ATTRIBUTE_ARCHIVE;

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_FILE, f->obj_id, f->obj_id,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    dave_ht_set_file_mode(c->ht, h, opts & DAVE_FILE_MODE_MASK);
    dave_ht_set_file_share(c->ht, h, DAVE_ARG_U32(args[6]));
    /* `FILE_DELETE_ON_CLOSE` NO es la disposicion · ver `delete_on_close` en
     * fs/store.h.  Borra igual al cerrar el ultimo handle, pero no bloquea
     * las aperturas de por medio. */
    if (opts & 0x00001000u) f->delete_on_close = 1;
    st = iosb2(c, args[3], DAVE_STATUS_SUCCESS, info);
    if (st != DAVE_STATUS_SUCCESS) return st;

    file_prov(c, (info == DAVE_FILE_CREATED) ? DAVE_PRED_CREATE : DAVE_PRED_OPEN,
              who, f->obj_id, f->obj_id, DAVE_STATUS_SUCCESS, info);
    return DAVE_STATUS_SUCCESS;
}

/* ── PREGUNTAR POR UN NOMBRE, SIN ABRIRLO ────────────────────────────────
 *
 * `NtQueryAttributesFile` y su hermana COMPLETA son la forma de NT de mirar
 * un archivo sin pedirle un handle, y son lo que hay debajo de
 * `GetFileAttributes`.  Importan por lo que se usan: casi todo programa
 * pregunta «¿existe esto?» muchas mas veces de las que abre nada, y una
 * muestra pregunta por rutas que delatan lo que busca — el antivirus
 * instalado, la carpeta de una sandbox, su propia copia anterior.  Sin
 * modelo, daVE contestaba NOT_IMPLEMENTED y el programa no encontraba nunca
 * nada, ni siquiera lo que el mismo acababa de crear.
 *
 * Las dos comparten la resolucion de nombre y difieren SOLO en la forma de
 * la respuesta, asi que comparten el cuerpo.  Escribirlas separadas dejaria
 * que una aprendiera algo que la otra no.
 *
 * NO HAY HANDLE, asi que tampoco hay derechos que comprobar: NT solo pide
 * poder RECORRER el camino.  Y no se toca ningun IOSB — estas dos no lo
 * llevan, que es la razon de que tengan dos argumentos y no cuatro. */
static uint32_t file_query_attrs(dave_io_ctx_t *c, const uint64_t *args,
                                 int full)
{
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* Preguntar NO abre ni ocupa una ranura: se mira el almacen y el arbol sin materializar nada.  Una barra final aqui NO
     * se rechaza · preguntar por `C:\tmp\` es preguntar por el directorio, y es lo que hace todo el mundo. */
    char canon[DAVE_FS_NAME_MAX];
    fs_clock(c);
    { uint32_t cst = fs_oa_canon(c, args[0], canon, sizeof(canon), NULL);
      if (cst != DAVE_STATUS_SUCCESS) return cst; }

    dave_fs_stat_t st;
    if (!dave_fs_stat(c->fs, canon, &st)) {
        char par[DAVE_FS_NAME_MAX];
        if (fs_parent(canon, par, sizeof(par)) && dave_fs_dirkind(c->fs, par) != 1)
            return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
        return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    /* UN ARCHIVO MARCADO PARA BORRAR TODAVIA ESTA, PERO NO SE PUEDE USAR ·
     * `STATUS_DELETE_PENDING` es un estado propio y no «no existe»: el
     * programa que lo reciba sabe que el nombre sigue ocupado y que se va a
     * liberar solo.  Decirle NOT_FOUND lo mandaria a crearlo y a chocar. */
    if (st.delete_pending) return DAVE_STATUS_DELETE_PENDING;

    uint32_t at = st.attrs;
    if (!full) {
        /* FILE_BASIC_INFORMATION · cuatro LARGE_INTEGER y un ULONG · 40 B con el relleno de alineacion. */
        uint8_t b[40];
        memset(b, 0, sizeof(b));
        memcpy(b + 0, &st.ctime, 8); memcpy(b + 8, &st.atime, 8);
        memcpy(b + 16, &st.wtime, 8); memcpy(b + 24, &st.chtime, 8);
        memcpy(b + 32, &at, 4);
        return c->mem.write(c->mem.user, args[1], b, sizeof(b)) == 0
             ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
    }
    /* FILE_NETWORK_OPEN_INFORMATION · los mismos cuatro tiempos, mas AllocationSize y EndOfFile, mas los atributos · 56 B.
     * El tamaño RESERVADO y el REAL son dos hechos distintos: el de un archivo del arbol sale redondeado al cluster
     * (4 KiB), como en NTFS; el de uno que el programa creo es el real, y esta dicho. */
    uint8_t b[56];
    memset(b, 0, sizeof(b));
    uint64_t sz = st.size;
    uint64_t al = dave_fs_alloc_size(sz, st.is_dir, st.from_tree);
    memcpy(b + 0, &st.ctime, 8); memcpy(b + 8, &st.atime, 8);
    memcpy(b + 16, &st.wtime, 8); memcpy(b + 24, &st.chtime, 8);
    memcpy(b + 32, &al, 8);
    memcpy(b + 40, &sz, 8);
    memcpy(b + 48, &at, 4);
    return c->mem.write(c->mem.user, args[1], b, sizeof(b)) == 0
         ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

static uint32_t nt_query_attrs_file(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return file_query_attrs(ctx, args, 0); }
static uint32_t nt_query_full_attrs_file(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return file_query_attrs(ctx, args, 1); }

/* Anota la apertura que fallo · ver `n_open_failed` en io.h.  La ruta se vuelve a leer del OBJECT_ATTRIBUTES (no es la canonica si fallo antes de canonizar). */
static uint32_t note_open(dave_io_ctx_t *c, const uint64_t *args, uint32_t st)
{
    if (st == DAVE_STATUS_SUCCESS || !c) return st;
    c->n_open_failed++;
    c->last_open_status = st;
    char tmp[DAVE_FS_NAME_MAX];
    int tr = 0;
    uint32_t r = fs_oa_canon(c, args[2], tmp, sizeof(tmp), &tr);
    const char *src = r == DAVE_STATUS_SUCCESS ? tmp : "(sin ruta canonica)";
    size_t n = 0;
    while (src[n] && n + 1 < sizeof(c->last_open_path)) { c->last_open_path[n] = src[n]; ++n; }
    c->last_open_path[n] = 0;
    return st;
}

static uint32_t nt_create_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    if (!ctx || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return note_open(ctx, args, file_open_common(ctx, args, "NtCreateFile"));
}

/* NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
 *            ShareAccess, OpenOptions) · seis argumentos que se reordenan a
 * los once de `NtCreateFile`.  La traduccion esta aqui y no en el cuerpo
 * comun para que el cuerpo comun tenga UNA sola forma de argumentos. */
static uint32_t nt_open_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    if (!ctx || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint64_t a[11];
    a[0] = args[0];          /* FileHandle       */
    a[1] = args[1];          /* DesiredAccess    */
    a[2] = args[2];          /* ObjectAttributes */
    a[3] = args[3];          /* IoStatusBlock    */
    a[4] = 0;                /* AllocationSize · no existe en el open */
    a[5] = 0;                /* FileAttributes  · idem                */
    a[6] = args[4];          /* ShareAccess      */
    a[7] = DAVE_FILE_OPEN;   /* la disposicion es FIJA · abrir o fallar */
    a[8] = args[5];          /* OpenOptions == CreateOptions */
    a[9] = 0; a[10] = 0;     /* EaBuffer/EaLength · no existen en el open */
    return note_open(ctx, a, file_open_common(ctx, a, "NtOpenFile"));
}

/* NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
 *            Length, ByteOffset, Key) */
/* ── UN `ByteOffset` NEGATIVO CASI SIEMPRE ES UN ERROR ───────────────────
 *
 * NT reserva DOS valores negativos y rechaza el resto:
 *
 *   -1  FILE_WRITE_TO_END_OF_FILE        · escribe al final
 *   -2  FILE_USE_FILE_POINTER_POSITION   · usa el puntero del handle
 *
 * Cualquier otro —de -3 para abajo— es INVALID_PARAMETER.  Y hay una segunda
 * mitad que importa igual: EL IOSB NO SE TOCA.
 *
 * El oraculo lo mide dejando `Status` e `Information` en -1 antes de llamar y
 * comprobando que siguen en -1 despues (file.c:5035).  Escribir ahi sobre un
 * error de parametro haria que el llamador crea que la operacion ocurrio y
 * movio cero bytes — que es una respuesta, no un fallo.
 *
 * `off` viene sin signo, asi que se compara el patron de bits. */
#define DAVE_FILE_WRITE_TO_END        0xFFFFFFFFFFFFFFFFull
#define DAVE_FILE_USE_FILE_POINTER    0xFFFFFFFFFFFFFFFEull

/* ── UN HANDLE ASINCRONO NO TIENE PUNTERO, ASI QUE NO PUEDE OMITIR EL
 *    DESPLAZAMIENTO ──────────────────────────────────────────────────────
 *
 * En un handle sincrono el sistema lleva la posicion por el llamador, y por
 * eso `ByteOffset` puede faltar (NULL) o ser `-2`: las dos formas quieren
 * decir «desde donde quedo».  En uno abierto con `FILE_FLAG_OVERLAPPED` no
 * hay ninguna posicion que llevar —la lleva el `OVERLAPPED` de cada
 * operacion— asi que pedir «desde donde quedo» es una peticion que se
 * contradice: `STATUS_INVALID_PARAMETER`.
 *
 * Y NO SE TOCA EL IOSB.  Es una validacion de parametros, no una E/S que
 * fallo; NT deja el bloque como estaba, y el oraculo lo comprueba dejandolo
 * en -1 antes de llamar (file.c:5306).  Escribirlo le diria al programa que
 * hubo una operacion.
 *
 * Costaba caro callarlo: daVE hacia la E/S «desde el puntero» y ADEMAS lo
 * avanzaba, asi que tres llamadas que en Windows no escriben nada le dejaban
 * el puntero en 42 — y el fallo se reportaba mucho mas abajo, en un
 * `SetFilePointer` que no tiene nada que ver (file.c:5335). */
static int pide_puntero(const dave_io_ctx_t *c, const uint64_t *args,
                        uint64_t off)
{
    (void)c;
    return !args[7] || off == DAVE_FILE_USE_FILE_POINTER;
}


/* `escribe` distingue las dos direcciones, y NO es un detalle.
 *
 * `-1` es FILE_WRITE_TO_END_OF_FILE · «al final».  Eso solo significa algo
 * cuando se ESCRIBE: leer al final es leer cero bytes, que no es una
 * operacion util sino una peticion sin sentido, y NT la rechaza.
 *
 * El oraculo lo mide con dos bucles casi identicos: el de escritura salta el
 * `-1` y el `-2` (file.c:5025), el de lectura salta SOLO el `-2`
 * (file.c:5179).  Un `offset_invalido` sin esta distincion hace pasar uno de
 * los dos y fallar el otro, y la diferencia es de una sola linea. */
static int offset_invalido(uint64_t off, int escribe)
{
    if (!(off & 0x8000000000000000ull)) return 0;      /* positivo · vale */
    if (off == DAVE_FILE_USE_FILE_POINTER) return 0;
    if (escribe && off == DAVE_FILE_WRITE_TO_END) return 0;
    return 1;
}

static uint32_t nt_read_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    dave_handle_t h = (dave_handle_t)args[0];
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    /* ── LEER `NUL` ES LEER CERO BYTES, Y ES UN EXITO ────────────────────
     *
     * El dispositivo nulo esta SIEMPRE en el fin de archivo.  No es un error
     * ni un handle de otro tipo: es la respuesta correcta y completa, y un
     * programa que redirija su entrada ahi tiene que verla. */
    if (e->type == DAVE_OBJ_NULLDEV) {
        (void)iosb2(c, args[4], DAVE_STATUS_END_OF_FILE, 0);
        return DAVE_STATUS_END_OF_FILE;
    }
    /* Y un dispositivo SIN modelo de E/S lo dice · ver el mismo caso en el
     * camino de escritura.  No es TYPE_MISMATCH: el handle es perfectamente
     * de esta familia, lo que falta es el modelo. */
    if (e->type == DAVE_OBJ_DEVICE) {
        dave_nt_unmodeled(c, "NtReadFile · dispositivo", e->type);
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }
    if (e->type != DAVE_OBJ_FILE) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    uint32_t st = dave_ht_check_access(c->ht, h, DAVE_FILE_READ_DATA);
    if (st != DAVE_STATUS_SUCCESS) return st;

    { uint32_t nst = dave_nt_io_notify_check(c, args);
      if (nst != DAVE_STATUS_SUCCESS) return nst; }
    dave_fs_file_t *f = dave_fs_by_id(c->fs, e->obj_id);
    if (!f) return DAVE_STATUS_INVALID_HANDLE;
    /* UN DIRECTORIO NO SE LEE CON `NtReadFile` · se enumera con
     * `NtQueryDirectoryFile`.  NT lo dice con INVALID_DEVICE_REQUEST, que no
     * es «no hay datos» sino «este objeto no atiende esta operacion».
     * Devolver END_OF_FILE —que es lo que hacia daVE— le dice al llamador que
     * la carpeta esta vacia. */
    if (f->is_dir) return DAVE_STATUS_INVALID_DEVICE_REQUEST;

    /* SIN `ByteOffset` SE USA EL PUNTERO DEL HANDLE · igual que `-2`.
     *
     * Un puntero NULL no es «desde cero»: es «desde donde quedo esta lectura
     * la vez anterior».  Tratarlos igual hacia que dos lecturas seguidas
     * devolvieran lo mismo — el archivo se leia entero cada vez y el
     * llamador nunca avanzaba. */
    uint64_t off;
    if (!args[7]) off = DAVE_FILE_USE_FILE_POINTER;
    else if (c->mem.read(c->mem.user, args[7], &off, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    /* Sin tocar el IOSB · ver `offset_invalido`. */
    if (offset_invalido(off, 0)) return DAVE_STATUS_INVALID_PARAMETER;
    if (!(e->file_mode & DAVE_FILE_MODE_SYNC) && pide_puntero(c, args, off))
        return DAVE_STATUS_INVALID_PARAMETER;   /* ver `pide_puntero` */
    int usa_puntero = (off == DAVE_FILE_USE_FILE_POINTER);
    if (usa_puntero) off = e->file_pos;

    uint32_t len = DAVE_ARG_U32(args[6]);
    /* EL BUFFER SE PRUEBA ANTES QUE NADA · leer a NULL o a una direccion que no esta mapeada es ACCESS_VIOLATION (no INVALID_USER_BUFFER, que es
     * lo de escribir) y se decide ANTES del fin de archivo y sin tocar el IOSB ni el evento (file.c:4951-4973, medido).  La sonda lee un byte
     * de donde se va a escribir: si no se puede leer, tampoco se podra escribir. */
    if (len) {
        uint8_t probe;
        if (!args[5] || c->mem.read(c->mem.user, args[5], &probe, 1) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    }
    /* Un archivo del arbol puede medir megabytes y una lectura de 64 KiB no es una lectura corta: se llena el buffer del
     * programa por tramos de la ranura de paso, hasta `len` o hasta el final.  El tope (4 MiB) acota lo que una sola
     * llamada hace trabajar al almacen.  La escritura al programa va tramo a tramo: un fallo de memoria a mitad corta. */
    if (len > 4u * 1024u * 1024u) len = 4u * 1024u * 1024u;
    static uint8_t tmp[DAVE_FS_MAX_BYTES];
    uint32_t got = 0;
    while (got < len) {
        uint32_t want = len - got;
        if (want > DAVE_FS_MAX_BYTES) want = DAVE_FS_MAX_BYTES;
        uint32_t m = dave_fs_read(f, off + got, tmp, want);
        if (m == 0) break;
        if (c->mem.write(c->mem.user, args[5] + got, tmp, m) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        got += m;
        if (m < want) break;
    }
    if (got == 0 && len > 0) {
        /* EL FIN DE ARCHIVO NO MUEVE EL PUNTERO · dejarlo avanzar haria que
         * una lectura fallida corra el puntero de la siguiente.
         *
         * Y EL IOSB SOLO SE TOCA EN UN HANDLE SINCRONO.  En uno sincrono la
         * operacion termino aqui mismo y su resultado es este (file.c:5116,
         * donde el oraculo lee `ovl.Internal`).  En uno asincrono el bloque
         * lo llena la FINALIZACION de la E/S, y una peticion que no llego a
         * empezar no tiene finalizacion: NT lo deja como estaba y el oraculo
         * lo comprueba poniendolo en -1 antes de llamar (file.c:5469). */
        if (e->file_mode & DAVE_FILE_MODE_SYNC)
            (void)iosb2(c, args[4], DAVE_STATUS_END_OF_FILE, 0);
        /* EL FIN DE ARCHIVO TAMBIEN ES UNA FINALIZACION · la E/S TERMINO,
         * solo que sin datos.  El evento se señala y la APC se encola igual;
         * no hacerlo dejaria al programa esperando para siempre un aviso de
         * una operacion que ya acabo (file.c:694-699). */
        dave_nt_io_complete_ex(c, args, 0);          /* fin de archivo: evento si, APC no (ver io.c) */
        return DAVE_STATUS_END_OF_FILE;
    }
    /* El puntero avanza SOLO cuando la lectura fue por el puntero · una
     * lectura con desplazamiento explicito no lo toca, que es lo que hace NT
     * en los handles sincronos. */
    /* ── UN HANDLE SINCRONO MUEVE EL PUNTERO SIEMPRE ────────────────────
     *
     * Aunque la lectura traiga un desplazamiento EXPLICITO.  Es lo que
     * distingue un handle sincrono de uno asincrono: en el sincrono el
     * sistema lleva la posicion por el llamador, y por eso un `ReadFile` con
     * OVERLAPPED sobre un handle sincrono deja el puntero al final de lo
     * leido (file.c:5265).  En el asincrono no hay posicion que llevar.
     *
     * Tratarlos igual hace que una lectura con offset explicito deje el
     * puntero quieto, y la siguiente lectura sin offset repita lo mismo. */
    /* EL PUNTERO ES DEL HANDLE SINCRONO Y DE NADIE MAS · en uno asincrono
     * no hay posicion que llevar, y la E/S no la toca ni siquiera cuando el
     * desplazamiento fue implicito.  Como un handle asincrono ya no PUEDE
     * omitir el desplazamiento, `usa_puntero` solo pasa en los sincronos y
     * la condicion se queda en una. */
    if (e->file_mode & DAVE_FILE_MODE_SYNC)
        dave_ht_set_file_pos(c->ht, h, off + got);
    st = iosb2(c, args[4], DAVE_STATUS_SUCCESS, got);
    if (st != DAVE_STATUS_SUCCESS) return st;

    file_prov(c, DAVE_PRED_READ, "NtReadFile", f->obj_id, e->cap,
              DAVE_STATUS_SUCCESS, got);
    dave_nt_io_complete_ex(c, args, !(e->file_mode & DAVE_FILE_MODE_SYNC));   /* un handle sincrono no encola la APC (ver io.c) */
    return DAVE_STATUS_SUCCESS;
}

/* La escritura a un archivo · la llama io.c cuando el handle no es la consola.
 * UNA sola NtWriteFile, dos respaldos: tener dos entradas en la tabla para la
 * misma funcion de NT seria mentir sobre la superficie. */
uint32_t dave_file_write(dave_io_ctx_t *c, const dave_handle_entry_t *e,
                         const uint64_t *args)
{
    dave_fs_file_t *f = dave_fs_by_id(c->fs, e->obj_id);
    if (!f) return DAVE_STATUS_INVALID_HANDLE;
    if (f->is_dir) return DAVE_STATUS_INVALID_DEVICE_REQUEST;   /* ver la lectura */

    uint64_t off;
    if (!args[7]) off = DAVE_FILE_USE_FILE_POINTER;
    else if (c->mem.read(c->mem.user, args[7], &off, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (offset_invalido(off, 1)) return DAVE_STATUS_INVALID_PARAMETER;
    if (!(e->file_mode & DAVE_FILE_MODE_SYNC) && pide_puntero(c, args, off))
        return DAVE_STATUS_INVALID_PARAMETER;   /* ver `pide_puntero` */

    /* ── UN HANDLE DE SOLO AGREGAR NO PUEDE PISAR NADA ───────────────────
     *
     * `FILE_APPEND_DATA` sin `FILE_WRITE_DATA` es el `O_APPEND` de POSIX: el
     * desplazamiento que traiga la llamada SE IGNORA y todo va al final.  No
     * es una comodidad — es la propiedad entera del permiso.
     *
     * Y es exactamente la que hace que un registro de eventos abierto asi sea
     * a prueba de manipulacion: una muestra que consiga el handle puede
     * agregar, pero NO puede reescribir lo que ya esta.  daVE honraba el
     * desplazamiento y le daba justo lo que el permiso existe para negar.
     *
     * El oraculo lo mide escribiendo en el desplazamiento 1 de un archivo de
     * dos bytes y comprobando que el archivo queda en CUATRO (file.c:828). */
    if ((e->access & DAVE_FILE_APPEND_DATA) &&
        !(e->access & DAVE_FILE_WRITE_DATA))
        off = DAVE_FILE_WRITE_TO_END;
    /* `-1` es ESCRIBIR AL FINAL · no es lo mismo que el desplazamiento cero,
     * y confundirlos hace que una escritura en modo anexar PISE el principio
     * del archivo.  `-2` —y la ausencia de `ByteOffset`— usan el puntero.
     *
     * Las DOS mueven el puntero al final de lo escrito: despues de anexar,
     * `SetFilePointer(FILE_CURRENT)` tiene que dar el tamanio nuevo
     * (file.c:4993). */
    if (off == DAVE_FILE_WRITE_TO_END)          off = f->size;
    else if (off == DAVE_FILE_USE_FILE_POINTER) off = e->file_pos;

    uint32_t len = DAVE_ARG_U32(args[6]);
    if (len && !args[5]) { dave_nt_io_event_reset(c, args[1]); return DAVE_STATUS_INVALID_USER_BUFFER; }   /* el evento se apaga al ARRANCAR (ver io.c) */
    if (len > DAVE_FS_MAX_BYTES) len = DAVE_FS_MAX_BYTES;
    static uint8_t tmp[DAVE_FS_MAX_BYTES];
    if (len && c->mem.read(c->mem.user, args[5], tmp, len) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t put = dave_fs_write(f, off, tmp, len);
    /* Igual que en la lectura: SOLO el sincrono.  `-1`
     * (FILE_WRITE_TO_END_OF_FILE) sobre un handle asincrono escribe al final
     * y NO mueve nada — el oraculo lo mide justo despues (file.c:5548). */
    if (e->file_mode & DAVE_FILE_MODE_SYNC)
        dave_ht_set_file_pos(c->ht, (dave_handle_t)args[0], off + put);
    uint32_t st = iosb2(c, args[4], DAVE_STATUS_SUCCESS, put);
    if (st != DAVE_STATUS_SUCCESS) return st;

    file_prov(c, DAVE_PRED_WRITE, "NtWriteFile", f->obj_id, e->cap,
              DAVE_STATUS_SUCCESS, put);
    dave_nt_io_complete(c, args);
    return DAVE_STATUS_SUCCESS;
}

/* NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length,
 *                      FileInformationClass) */
static uint32_t nt_set_info_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;

    dave_handle_t h = (dave_handle_t)args[0];
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_FILE) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    dave_fs_file_t *f = dave_fs_by_id(c->fs, e->obj_id);
    if (!f) return DAVE_STATUS_INVALID_HANDLE;

    switch (DAVE_ARG_U32(args[4])) {
    case DAVE_FileBasicInformation: {
        /* FILE_BASIC_INFORMATION · cuatro LARGE_INTEGER de tiempo y un ULONG
         * de atributos en +32 · winternl.h:1456.
         *
         * PONER ATRIBUTOS ES LO QUE HACE `SetFileAttributesW`, y era el
         * hueco mas grande de `file.c`: ciento cincuenta y cuatro aserciones
         * fallando con «SetFileAttribute failed with 120» — una sola funcion.
         *
         * No es conformidad de adorno: `FILE_ATTRIBUTE_READONLY` es lo
         * PRIMERO que limpia un ransomware antes de cifrar, y `HIDDEN|SYSTEM`
         * es como una muestra esconde lo que deja.  Sin modelarlos daVE no
         * puede ver ninguno de los dos gestos.
         *
         * Un CERO en `FileAttributes` significa «no los cambies», no «ponlos
         * todos en cero» · tratarlo como un valor mas le borraria los
         * atributos a cualquiera que solo queria tocar las fechas. */
        if (DAVE_ARG_U32(args[3]) < 40) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint32_t at = 0;
        if (c->mem.read(c->mem.user, args[2] + 32, &at, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (f->tree || f->ext) return DAVE_STATUS_ACCESS_DENIED;         /* el arbol de Windows es de solo lectura */
        fs_clock(c);
        /* LAS FECHAS · un cero es «no la toques» y un -1 es «no la actualices mas»: ninguno es una fecha.  Cualquier otro
         * valor SI lo es, y es lo primero que cambia una muestra que quiere que sus archivos parezcan viejos (timestomping). */
        { uint64_t tv[4];
          if (c->mem.read(c->mem.user, args[2], tv, sizeof(tv)) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
          int any = 0;
          if (tv[0] && tv[0] != ~0ull) { f->t_create = tv[0]; any = 1; }
          if (tv[1] && tv[1] != ~0ull) { f->t_access = tv[1]; any = 1; }
          if (tv[2] && tv[2] != ~0ull) { f->t_write  = tv[2]; any = 1; }
          if (tv[3] && tv[3] != ~0ull) { f->t_change = tv[3]; any = 1; }
          if (any || at) { if (!(tv[3] && tv[3] != ~0ull)) f->t_change = c->boot_time_100ns + c->uptime_100ns; }
          if (any) file_prov(c, DAVE_PRED_WRITE, "NtSetInformationFile", f->obj_id, e->cap, DAVE_STATUS_SUCCESS, 0x54494D45u /* 'TIME' */); }
        if (at) {
            /* El bit de DIRECTORIO no se acepta de afuera · lo decide
             * `NtCreateFile` y vive en `is_dir`.  Dejar que una llamada lo
             * ponga haria que un archivo se anuncie como carpeta y que la
             * comprobacion de tipo diga lo contrario. */
            f->attrs = at & ~(uint32_t)0x10u;
            file_prov(c, DAVE_PRED_WRITE, "NtSetInformationFile",
                      f->obj_id, e->cap, DAVE_STATUS_SUCCESS, at);
        }
        (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_FilePositionInformation: {
        /* Mover el puntero · es lo que hace `SetFilePointer` por debajo.
         *
         * Un desplazamiento NEGATIVO es INVALID_PARAMETER: el puntero es un
         * offset sin signo, y aceptarlo lo dejaria en un numero gigante que
         * despues se lee como «mas alla del final» en vez de como un error. */
        if (DAVE_ARG_U32(args[3]) < 8) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint64_t pos = 0;
        if (c->mem.read(c->mem.user, args[2], &pos, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (pos & 0x8000000000000000ull) return DAVE_STATUS_INVALID_PARAMETER;
        dave_ht_set_file_pos(c->ht, h, pos);
        (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_FileEndOfFileInformation: {
        /* FILE_END_OF_FILE_INFORMATION · un LARGE_INTEGER EndOfFile.
         *
         * Es `SetEndOfFile`: RECORTA o EXTIENDE.  Extender rellena con ceros
         * —es lo que hace NTFS— y por eso el relleno se escribe de verdad en
         * vez de solo mover `size`: un `size` mayor que los bytes validos
         * deja al lector viendo lo que hubiera quedado de un archivo anterior
         * en la misma ranura reciclada. */
        if (DAVE_ARG_U32(args[3]) < 8) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint64_t eof = 0;
        if (c->mem.read(c->mem.user, args[2], &eof, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (eof & 0x8000000000000000ull) return DAVE_STATUS_INVALID_PARAMETER;
        if (f->tree || f->ext) return DAVE_STATUS_ACCESS_DENIED;         /* el arbol de Windows es de solo lectura */
        if (eof > dave_fs_cap(f)) return DAVE_STATUS_DISK_FULL;
        if (eof > f->size) memset(dave_fs_data(f) + f->size, 0,
                                  (size_t)(eof - f->size));
        f->size = (uint32_t)eof;
        (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
        file_prov(c, DAVE_PRED_WRITE, "NtSetInformationFile", f->obj_id,
                  e->cap, DAVE_STATUS_SUCCESS, eof);
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_FileLinkInformation:
    case DAVE_FileLinkInformationEx:
    case DAVE_FileRenameInformation:
    case DAVE_FileRenameInformationEx: {
        /* FILE_RENAME_INFORMATION · ddk/ntifs.h:3125 · en x64:
         *   ReplaceIfExists(1) pad(7) RootDirectory(8)@8 FileNameLength(4)@16
         *   FileName@20, en UTF-16 y con el largo en BYTES.
         *
         * La version `Ex` es LA MISMA ESTRUCTURA · el primer campo pasa de ser
         * un BOOLEAN a un ULONG de banderas, y el bit 0 sigue siendo
         * «reemplaza si existe».  Por eso comparten cuerpo: darles dos seria
         * garantizar que se separen, y el unico dia en que se note sera
         * cuando una acepte una bandera que la otra ignora. */
        if (DAVE_ARG_U32(args[3]) < 20) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint32_t nlen = 0;
        if (c->mem.read(c->mem.user, args[2] + 16, &nlen, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        size_t chars = nlen / 2;
        char path[DAVE_FS_NAME_MAX + 40];
        if (chars == 0) return DAVE_STATUS_INVALID_PARAMETER;
        { int r = fs_wide_to_latin1(c, args[2] + 20, chars, path, sizeof(path));
          if (r == -1) return DAVE_STATUS_ACCESS_VIOLATION;
          if (r < 0) return DAVE_STATUS_OBJECT_NAME_INVALID; }
        /* El destino es una RUTA · absoluta, o relativa al directorio `RootDirectory` (+8) de la estructura. */
        char name[DAVE_FS_NAME_MAX];
        { uint64_t rootdir = 0;
          if (c->mem.read(c->mem.user, args[2] + 8, &rootdir, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
          uint32_t cst = fs_canon_in(c, rootdir, path, name, sizeof(name), NULL);
          if (cst != DAVE_STATUS_SUCCESS) return cst; }
        fs_clock(c);
        /* El arbol de Windows no se renombra ni se enlaza: son archivos de sistema. */
        if (f->tree || f->ext) return DAVE_STATUS_ACCESS_DENIED;
        { char par[DAVE_FS_NAME_MAX];
          if (fs_parent(name, par, sizeof(par)) && dave_fs_dirkind(c->fs, par) != 1)
              return DAVE_STATUS_OBJECT_PATH_NOT_FOUND; }
        uint64_t oid = f->obj_id;

        /* ── EL DESTINO QUE YA EXISTE · TRES RESPUESTAS, NO UNA ───────────
         *
         * `ReplaceIfExists` no es un permiso genérico.  El oraculo separa los
         * tres casos (file.c:1660-1760) y cada uno es un estado distinto:
         *
         *   sin reemplazar          → OBJECT_NAME_COLLISION
         *   reemplazando, ABIERTO   → ACCESS_DENIED
         *   reemplazando, cerrado   → se borra el destino y se renombra
         *
         * El del medio es el que importa fuera de la conformidad: es como un
         * ransomware que renombra su salida encima del original se entera de
         * que el original sigue en uso.  Fundirlo con el primero le diria
         * «ya hay uno» cuando lo que pasa es «hay uno y esta ocupado».
         *
         * Y EL IOSB NO SE TOCA EN NINGUNO DE LOS DOS ERRORES · misma regla
         * que el `ByteOffset` negativo: escribirlo convierte «no ocurrio» en
         * «ocurrio y no movio nada». */
        uint8_t replace = 0;
        if (c->mem.read(c->mem.user, args[2], &replace, 1) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        uint32_t klass = DAVE_ARG_U32(args[4]);
        int enlazar = (klass == DAVE_FileLinkInformation ||
                       klass == DAVE_FileLinkInformationEx);

        /* ── UN DIRECTORIO NO SE ENLAZA ─────────────────────────────────
         *
         * Un enlace duro apunta a CONTENIDO, y un directorio no lo es: NT
         * contesta FILE_IS_A_DIRECTORY.  Renombrarlo SI se puede, y por eso
         * la regla es solo para el enlace.
         *
         * Y VA ANTES QUE TODO LO DEMAS.  Lo que esta mal es la PETICION, no
         * el mundo: comprobar primero si el destino esta ocupado hace que una
         * peticion imposible conteste ACCESS_DENIED —«hay algo en el camino»—
         * cuando la verdad es que nunca podria haber funcionado.  El oraculo
         * lo separa poniendo un destino abierto delante de un origen que es
         * directorio (file.c:2784) y exigiendo el codigo del origen. */
        if (enlazar && f->is_dir) return DAVE_STATUS_FILE_IS_A_DIRECTORY;

        int derr = 0;
        dave_fs_file_t *dst = dave_fs_resolve(c->fs, name, fs_busy, c, &derr);
        if (derr) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
        if (dst && dst->tree && dst != f) return (replace & 1u) ? DAVE_STATUS_ACCESS_DENIED : DAVE_STATUS_OBJECT_NAME_COLLISION;

        /* ── ENLAZAR O RENOMBRAR UN ARCHIVO A SU PROPIO NOMBRE ───────────
         *
         * El destino ES el origen.  Sin reemplazar, el nombre esta ocupado y
         * la respuesta es COLLISION como con cualquier otro; CON reemplazar,
         * la operacion es un no-op y tiene EXITO — no hay nada que borrar ni
         * nada que mover.
         *
         * Cuenta tambien cuando solo cambia la caja de las letras, porque los
         * nombres no distinguen mayusculas: `Foo.tmp` y `foo.tmp` son el
         * mismo archivo (file.c:3052-3075). */
        /* RENOMBRAR A SU PROPIO NOMBRE ES EXITO, con o sin reemplazo (file.c:2224-2228, medido).  ENLAZAR a un nombre que ya es suyo, no: el
         * enlace pide crear un nombre, y ese nombre esta tomado (COLLISION sin reemplazo). */
        if (dst && dst == f) {
            if (enlazar && !(replace & 1u)) return DAVE_STATUS_OBJECT_NAME_COLLISION;
            (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
            return DAVE_STATUS_SUCCESS;
        }
        /* UN DIRECTORIO CON ALGO ABIERTO ADENTRO NO SE MUEVE · ACCESS_DENIED (file.c:1829-1831): el hijo abierto tiene una ruta y moverle el
         * padre se la cambiaria por debajo. */
        if (!enlazar && f->is_dir && fs_dir_has_open_children(c, f->name)) return DAVE_STATUS_ACCESS_DENIED;
        if (dst && dst != f) {
            if (!(replace & 1u)) return DAVE_STATUS_OBJECT_NAME_COLLISION;
            /* ── REEMPLAZAR SOLO FUNCIONA ENTRE ARCHIVOS LLANOS ──────────
             *
             * `ReplaceIfExists` borra el destino y pone el origen en su
             * lugar.  Eso solo tiene sentido si el destino se puede borrar y
             * si lo que lo sustituye es de la misma clase:
             *
             *   · un DIRECTORIO de destino → ACCESS_DENIED (no se pisa un
             *     arbol); un directorio de ORIGEN sobre un archivo SI se
             *     acepta: file.c:1938-1943 lo mide, el archivo desaparece y
             *     el directorio toma su nombre;
             *   · un destino de SOLO LECTURA → ACCESS_DENIED · es la misma
             *     regla que impide sobreescribirlo con `FILE_OVERWRITE`, y
             *     tiene que dar el mismo codigo por los dos caminos;
             *   · un destino ABIERTO → ACCESS_DENIED · ver arriba.
             *
             * Las tres dan el MISMO codigo a proposito: desde fuera son la
             * misma respuesta —«ese destino no se puede reemplazar»— y NT no
             * las distingue.  Inventarles codigos distintos seria decir mas
             * de lo que se sabe. */
            if (dst->is_dir) return DAVE_STATUS_ACCESS_DENIED;
            if (dst->attrs & DAVE_FILE_ATTRIBUTE_READONLY)
                return DAVE_STATUS_ACCESS_DENIED;
            if (dave_ht_count_obj(c->ht, DAVE_OBJ_FILE, dst->obj_id) > 0)
                return DAVE_STATUS_ACCESS_DENIED;
            /* El destino DESAPARECE · y se cuenta como borrado, porque lo
             * es: el grafo tiene que poder decir cuantos archivos del usuario
             * dejaron de existir, y uno pisado por un rename cuenta igual que
             * uno borrado a mano. */
            dave_fs_delete(c->fs, dst);
        }

        /* ── ENLAZAR NO ES RENOMBRAR · EL VIEJO NOMBRE SE QUEDA ──────────
         *
         * `FileLinkInformation` agrega un nombre; `FileRenameInformation` lo
         * cambia.  Todo lo de arriba —la colision, el destino abierto, el
         * reemplazo— es identico, y por eso comparten cuerpo: la unica
         * diferencia es esta linea.
         *
         * Y es una diferencia con filo.  Enlazar antes de cifrar es una
         * tecnica real: la muestra crea un segundo nombre, cifra por ahi, y
         * un analisis que mire solo el nombre original ve un archivo que
         * nadie toco.  Como el id es EL MISMO, el grafo ve las dos escrituras
         * sobre un solo nodo. */
        if (enlazar) {
            if (!dave_fs_link(c->fs, f, name))
                return DAVE_STATUS_OBJECT_NAME_COLLISION;
        } else if (!dave_fs_rename(c->fs, f, name)) {
            return DAVE_STATUS_OBJECT_NAME_COLLISION;
        }
        (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
        /* El id NO cambia · por eso el evento habla del MISMO objeto, y el
         * grafo puede encadenar leer→escribir→renombrar sobre un solo nodo. */
        file_prov(c, DAVE_PRED_DUPLICATE, "NtSetInformationFile", oid, e->cap,
                  DAVE_STATUS_SUCCESS, chars);
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_FileDispositionInformation: {
        /* FILE_DISPOSITION_INFORMATION · un BOOLEAN DeleteFile. */
        if (DAVE_ARG_U32(args[3]) < 1) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint8_t del = 0;
        if (c->mem.read(c->mem.user, args[2], &del, 1) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        /* DESMARCAR TAMBIEN ES UNA OPERACION · `DoDeleteFile = FALSE` quita la marca, y la marca es DEL ARCHIVO: la ve y la quita cualquier handle
         * (file.c:3786-3800).  Antes un FALSE devolvia exito sin tocar nada, y un archivo marcado por un handle y desmarcado por otro se borraba
         * igual al cerrar. */
        if (!del) {
            f->delete_pending = 0;
            (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
            return DAVE_STATUS_SUCCESS;
        }

        /* ── DOS RAZONES DISTINTAS PARA NO BORRAR, DOS CODIGOS ───────────
         *
         *   sin permiso DELETE en el handle → ACCESS_DENIED
         *   archivo de SOLO LECTURA         → CANNOT_DELETE
         *
         * El primero es del HANDLE y el segundo del ARCHIVO, y el llamador
         * hace cosas distintas con cada uno: reabrir pidiendo DELETE arregla
         * el primero y no el segundo.  Fundirlos manda a reintentar por un
         * camino que no lleva a ningun lado.
         *
         * Y el de solo lectura TIENE que ser el mismo criterio que impide
         * sobreescribirlo (ver `NtCreateFile`): limpiar ese bit es lo primero
         * que hace un ransomware, y si daVE lo respetara por un camino y no
         * por el otro, la muestra borraria por el que no mira. */
        if (dave_ht_check_access(c->ht, h, 0x00010000u /*DELETE*/)
            != DAVE_STATUS_SUCCESS)
            return DAVE_STATUS_ACCESS_DENIED;
        if (f->attrs & DAVE_FILE_ATTRIBUTE_READONLY)
            return DAVE_STATUS_CANNOT_DELETE;
        /* Ni un archivo ni un directorio del arbol de Windows se borran · son de TrustedInstaller. */
        if (f->tree || f->ext) return DAVE_STATUS_ACCESS_DENIED;
        /* UN ARCHIVO MAPEADO NO SE PUEDE BORRAR · STATUS_CANNOT_DELETE mientras viva una seccion respaldada por el, tenga handle o solo vistas
         * (file.c:3697-3745).  Es como un ejecutable en uso se defiende de su propio borrado. */
        if (!f->is_dir && c->objs && dave_objs_file_mapped(c->objs, f->obj_id)) return DAVE_STATUS_CANNOT_DELETE;
        /* Un directorio con algo adentro NO se borra: STATUS_DIRECTORY_NOT_EMPTY, no un exito que dejaria a sus hijos
         * sin padre. */
        if (f->is_dir && dave_fs_has_children(c->fs, f->name)) return DAVE_STATUS_DIRECTORY_NOT_EMPTY;

        /* NO SE BORRA: SE MARCA · el archivo desaparece cuando se cierra el
         * ultimo handle.  Borrar aqui cambia lo que ve el programa: el
         * oraculo abre dos handles, marca por uno, cierra ese, y comprueba
         * que el archivo SIGUE (file.c:3291-3321).  Es como un instalador se
         * borra a si mismo — con el archivo todavia en uso. */
        f->delete_pending = 1;
        (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
        file_prov(c, DAVE_PRED_DELETE, "NtSetInformationFile", f->obj_id,
                  e->cap, DAVE_STATUS_SUCCESS, 0);
        return DAVE_STATUS_SUCCESS;
    }
    default:
        dave_nt_unmodeled(c, "NtSetInformationFile", DAVE_ARG_U32(args[4]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
 *                      IoStatusBlock, FileInformation, Length,
 *                      FileInformationClass, ReturnSingleEntry, FileName,
 *                      RestartScan)
 *
 * UN LISTADO DE DIRECTORIO ES UN CONTRATO MUY ESTRECHO, y casi todo lo que sigue sale de lo que midio Windows (la suite
 * directory.c de Wine corre contra una maquina Windows de verdad, y daVE la corre a su vez):
 *
 *   · seis clases, cada una con su cabecera: FileDirectory(1) 64 bytes, FileFullDirectory(2) 68, FileBothDirectory(3) 94,
 *     FileNames(12) 12, FileIdBothDirectory(37) 104 y FileIdFullDirectory(38) 80; el nombre va justo despues.
 *   · cada entrada empieza alineada a 8; `NextEntryOffset` es el tamaño alineado y la ULTIMA lo lleva en 0.  Se escriben
 *     tantas como quepan: una entrada que no cabe ENTERA no se escribe (salvo la primera, ver abajo).
 *   · `IoStatusBlock.Information` es donde termina el ultimo nombre, SIN el relleno de alineacion.
 *   · un buffer menor que cabecera+un caracter (redondeado a 8) es INFO_LENGTH_MISMATCH y no se toca nada; uno que da para la
 *     cabecera pero no para la primera entrada escribe esa primera TRUNCADA (con el largo de nombre completo) y contesta
 *     STATUS_BUFFER_OVERFLOW con Information = Length.  La entrada NO se consume: reintentar con mas sitio la devuelve.
 *   · la PRIMERA llamada sobre un handle fija el patron (los siguientes se ignoran) y, si nada casa, es STATUS_NO_SUCH_FILE sin
 *     tocar el IOSB; despues, sin mas entradas, es STATUS_NO_MORE_FILES y SI se escribe el IOSB.
 *   · un handle que no es de directorio es INVALID_PARAMETER; uno que no existe, INVALID_HANDLE; los dos sin tocar el IOSB.
 *
 * El orden es el de NTFS: `.` y `..` primero (salvo en la raiz) y despues los nombres por valor en mayusculas, mezclando el
 * arbol de Windows con lo que el almacen tenga en ese directorio.
 *
 * LO QUE NO HAY, DICHO: nombres cortos 8.3 (`ShortNameLength` es 0 y el patron no se compara contra uno) y un FileIndex
 * (siempre 0, que es lo que NTFS pone).  El estado del listado (patron y posicion) vive por handle y NO se hereda al duplicarlo:
 * NtDuplicateObject todavia no existe en daVE. */
#define DIRSTATE_N 16
static struct dirstate {
    const void   *ht;
    uint32_t      epoch;             /* de que INICIALIZACION de la tabla de handles · una caja nueva puede ocupar la misma direccion */
    dave_handle_t h;
    uint32_t      gen;
    int           used;
    uint32_t      cursor;            /* cuantas entradas que casan ya se entregaron */
    int           has_pat;
    char          pat[DAVE_FS_NAME_MAX];
} g_ds[DIRSTATE_N];
static unsigned g_ds_rr;

static struct dirstate *dirstate_for(const dave_io_ctx_t *c, dave_handle_t h, uint32_t gen, int create)
{
    for (int i = 0; i < DIRSTATE_N; ++i)
        if (g_ds[i].used && g_ds[i].ht == c->ht && g_ds[i].epoch == c->ht->epoch && g_ds[i].h == h && g_ds[i].gen == gen) return &g_ds[i];
    if (!create) return NULL;
    int at = -1;
    for (int i = 0; i < DIRSTATE_N; ++i) if (!g_ds[i].used) { at = i; break; }
    if (at < 0) at = (int)(g_ds_rr++ % DIRSTATE_N);        /* lleno: se pisa uno · un listado viejo que nadie sigue */
    memset(&g_ds[at], 0, sizeof(g_ds[at]));
    g_ds[at].used = 1; g_ds[at].ht = c->ht; g_ds[at].epoch = c->ht->epoch; g_ds[at].h = h; g_ds[at].gen = gen;
    return &g_ds[at];
}

/* NtDuplicateObject pasa aqui para que la COPIA de un handle de directorio siga el listado donde iba el original · el estado del listado es
 * del objeto-archivo y no del nombre del handle, y NT lo comparte entre las copias.  Es lo que hace directory.c: abre, enumera una vez,
 * duplica, CIERRA el original y sigue con la copia. */
void dave_file_dup_state(dave_io_ctx_t *c, dave_handle_t src, uint32_t src_gen, dave_handle_t dst)
{
    struct dirstate *s = dirstate_for(c, src, src_gen, 0);
    if (!s) return;
    const dave_handle_entry_t *d = dave_ht_lookup(c->ht, dst);
    if (!d) return;
    struct dirstate local = *s;                  /* se copia ANTES de pedir sitio: pedirlo podria pisar el original */
    struct dirstate *n = dirstate_for(c, dst, d->generation, 1);
    if (!n) return;
    *n = local;
    n->h = dst; n->gen = d->generation; n->ht = c->ht; n->epoch = c->ht->epoch; n->used = 1;
}

/* Donde empieza el nombre en cada clase · -1 si no es una clase de directorio. */
static int dir_name_off(uint32_t cls)
{
    switch (cls) {
    case 1:  return 64;     /* FileDirectoryInformation */
    case 2:  return 68;     /* FileFullDirectoryInformation */
    case 3:  return 94;     /* FileBothDirectoryInformation */
    case 12: return 12;     /* FileNamesInformation */
    case 37: return 104;    /* FileIdBothDirectoryInformation */
    case 38: return 80;     /* FileIdFullDirectoryInformation */
    default: return -1;
    }
}

static void put_u32(uint8_t *b, size_t o, uint32_t v) { memcpy(b + o, &v, 4); }
static void put_u64(uint8_t *b, size_t o, uint64_t v) { memcpy(b + o, &v, 8); }

/* Arma UNA entrada de la clase `cls` en `b` (a cero antes) y devuelve su tamaño SIN alinear.  `room` acota cuantos bytes
 * del nombre se escriben (para la entrada truncada); el largo que se informa es siempre el del nombre completo. */
static size_t build_dirent(uint8_t *b, size_t room, uint32_t cls, const dave_fs_dirent_t *d)
{
    int off = dir_name_off(cls);
    size_t nch = strlen(d->name);
    size_t full = (size_t)off + nch * 2;
    memset(b, 0, full < room ? full : room);
    if (cls == 12) {
        put_u32(b, 8, (uint32_t)(nch * 2));
    } else {
        uint64_t alloc = dave_fs_alloc_size(d->size, d->is_dir, d->from_tree);
        put_u64(b, 8, d->ctime); put_u64(b, 16, d->atime); put_u64(b, 24, d->wtime); put_u64(b, 32, d->chtime);
        put_u64(b, 40, d->size); put_u64(b, 48, alloc);
        put_u32(b, 56, d->attrs);
        put_u32(b, 60, (uint32_t)(nch * 2));
        if (cls == 37) put_u64(b, 96, d->file_id);
        if (cls == 38) put_u64(b, 72, d->file_id);
    }
    for (size_t k = 0; k < nch && (size_t)off + k * 2 + 2 <= room; ++k) {
        b[off + k * 2] = (uint8_t)d->name[k];
        b[off + k * 2 + 1] = 0;
    }
    return full;
}

static uint32_t nt_query_dir(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;
    fs_clock(c);

    uint32_t cls = DAVE_ARG_U32(args[7]);
    int name_off = dir_name_off(cls);
    uint32_t length = DAVE_ARG_U32(args[6]);
    if (name_off < 0) {
        /* Tres clases que Windows RECONOCE como validas para un directorio y despues rechaza: con un buffer menor que su estructura es
         * INFO_LENGTH_MISMATCH, y con uno que le da cabida, INVALID_INFO_CLASS.  Tamaños: FILE_OBJECTID_INFORMATION 72, FILE_QUOTA_INFORMATION
         * 56 (con el SID de un elemento y la alineacion de los LARGE_INTEGER) y FILE_REPARSE_POINT_INFORMATION 16 (directory.c:451-459). */
        uint32_t need = cls == 29 ? 72u : cls == 32 ? 56u : cls == 33 ? 16u : 0u;
        if (need && length < need) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        dave_nt_unmodeled(c, "NtQueryDirectoryFile", cls);
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }

    dave_handle_t h = (dave_handle_t)args[0];
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_FILE) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    dave_fs_file_t *f = dave_fs_by_id(c->fs, e->obj_id);
    if (!f) return DAVE_STATUS_INVALID_HANDLE;
    if (!f->is_dir) return DAVE_STATUS_INVALID_PARAMETER;
    if (length < (((uint32_t)name_off + 2u + 7u) & ~7u)) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    { uint32_t ast = dave_ht_check_access(c->ht, h, 0x00000001u /* FILE_LIST_DIRECTORY */);
      if (ast != DAVE_STATUS_SUCCESS) return ast; }
    { uint32_t nst = dave_nt_io_notify_check(c, args);
      if (nst != DAVE_STATUS_SUCCESS) return nst; }

    /* El patron se fija en la PRIMERA llamada · y es el de NTFS: sin distinguir mayusculas, que se consigue poniendolo en
     * mayusculas (ver dave_name_in_expression).  Un nombre sin comodines es una busqueda exacta, y `*` casa todo. */
    struct dirstate *ds = dirstate_for(c, h, e->generation, 0);
    int first_ever = (ds == NULL);
    if (!ds) {
        ds = dirstate_for(c, h, e->generation, 1);
        if (args[9]) {
            uint16_t plen = 0; uint64_t pbuf = 0;
            if (c->mem.read(c->mem.user, args[9], &plen, 2) != 0 || c->mem.read(c->mem.user, args[9] + 8, &pbuf, 8) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            size_t n = plen / 2;
            if (n >= sizeof(ds->pat)) n = sizeof(ds->pat) - 1;
            if (pbuf && n) {
                { int r = fs_wide_to_latin1(c, pbuf, n, ds->pat, sizeof(ds->pat));
                  if (r == -1) return DAVE_STATUS_ACCESS_VIOLATION;
                  if (r < 0) { ds->pat[0] = 1; ds->pat[1] = 0; }       /* un patron con un caracter que no se guarda no casa NADA (nombre de un byte 0x01 no existe) */
                  else for (size_t i = 0; i < (size_t)r; ++i) ds->pat[i] = (char)dave_wt_upcase((unsigned char)ds->pat[i]); }
                ds->has_pat = 1;
            }
        }
    }
    if (DAVE_ARG_BOOL(args[10])) ds->cursor = 0;          /* RestartScan · el patron NO cambia */
    const char *pat = ds->has_pat ? ds->pat : NULL;

    static uint8_t scr[65536];
    uint32_t limit = length > sizeof(scr) ? (uint32_t)sizeof(scr) : length;
    size_t pos = 0, last_start = 0, last_size = 0;
    int count = 0;
    int single = DAVE_ARG_BOOL(args[8]);
    dave_fs_dirent_t d;
    for (;;) {
        if (dave_fs_dir_nth(c->fs, f->name, pat, (int)ds->cursor + count, &d) != 0) break;
        size_t nch = strlen(d.name);
        size_t full = (size_t)name_off + nch * 2;
        if (pos + full > limit) {
            if (count == 0) {
                /* La primera ni cabe truncada con el nombre entero: se escribe lo que entre y se avisa. */
                memset(scr, 0, limit);
                (void)build_dirent(scr, limit, cls, &d);
                if (c->mem.write(c->mem.user, args[5], scr, limit) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
                (void)iosb2(c, args[4], DAVE_STATUS_BUFFER_OVERFLOW, limit);
                dave_nt_io_complete(c, args);
                return DAVE_STATUS_BUFFER_OVERFLOW;
            }
            break;
        }
        memset(scr + pos, 0, (full + 7) & ~(size_t)7);
        (void)build_dirent(scr + pos, full, cls, &d);
        if (count > 0) put_u32(scr + last_start, 0, (uint32_t)(pos - last_start));   /* la anterior apunta a esta */
        last_start = pos; last_size = full;
        ++count;
        pos += (full + 7) & ~(size_t)7;
        if (single) break;
        if (pos >= limit) break;
    }

    if (count == 0) {
        if (first_ever) return DAVE_STATUS_NO_SUCH_FILE;                       /* sin tocar el IOSB */
        (void)iosb2(c, args[4], DAVE_STATUS_NO_MORE_FILES, 0);
        dave_nt_io_complete(c, args);
        return DAVE_STATUS_NO_MORE_FILES;
    }
    size_t info = last_start + last_size;
    if (c->mem.write(c->mem.user, args[5], scr, info) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    ds->cursor += (uint32_t)count;
    { uint32_t st = iosb2(c, args[4], DAVE_STATUS_SUCCESS, info);
      if (st != DAVE_STATUS_SUCCESS) return st; }
    dave_nt_io_complete(c, args);
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationFile(Handle, IoStatusBlock, Buffer, Length, Class)
 *
 * EL TIPO DEL HANDLE SE MIRA ANTES QUE LA CLASE, y ese orden es lo que el
 * oraculo mide.
 *
 * `test_no_file_info` (om.c:1560) llama a esta funcion sobre handles que NO
 * son archivos —un evento, una seccion, un proceso— y exige
 * OBJECT_TYPE_MISMATCH.  daVE no la tenia y contestaba NOT_IMPLEMENTED a
 * todo, que es el codigo de «daVE no sabe» y no el de «ese handle no es un
 * archivo».  Son 54 aserciones, y la diferencia importa: un programa que
 * recibe TYPE_MISMATCH sabe que se equivoco de handle; uno que recibe
 * NOT_IMPLEMENTED concluye que el sistema no soporta la llamada y toma otro
 * camino.
 *
 * Con una CLASE invalida sobre un handle valido, NT contesta
 * INVALID_INFO_CLASS.  O sea que hay tres respuestas distintas y ninguna es
 * la misma: mal handle, mal tipo, mala clase. */
static uint32_t nt_query_info_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;

    /* Un PSEUDO-HANDLE de proceso o hilo NO es un archivo, y esa es toda la
     * respuesta · lo que el oraculo comprueba es que conteste
     * OBJECT_TYPE_MISMATCH y no INVALID_HANDLE (om.c:1976), porque son dos
     * cosas distintas: «ese handle no existe» y «ese handle existe pero no es
     * de los que atienden esto». */
    if (dave_nt_pseudo_type(args[0]) != DAVE_OBJ_NONE) {
        uint32_t k = DAVE_ARG_U32(args[4]);
        if (k == 0 || k > 80) return DAVE_STATUS_INVALID_INFO_CLASS;
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    }
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    uint32_t cls = DAVE_ARG_U32(args[4]);
    /* La clase se valida DESPUES del tipo · om.c:1567 pasa 0xdeadbeef sobre
     * un handle que tampoco es archivo y acepta las dos respuestas, pero
     * :1571 pasa una clase VALIDA y exige TYPE_MISMATCH.  Mirar la clase
     * primero daria INVALID_INFO_CLASS en el primer caso y nada en el
     * segundo. */
    if (e->type != DAVE_OBJ_FILE && e->type != DAVE_OBJ_NAMEDPIPE
        && e->type != DAVE_OBJ_MAILSLOT && e->type != DAVE_OBJ_NULLDEV
        && e->type != DAVE_OBJ_DEVICE) {
        if (cls == 0 || cls > 80) return DAVE_STATUS_INVALID_INFO_CLASS;
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (!c->fs) return DAVE_STATUS_INVALID_HANDLE;
    /* El dispositivo nulo no vive en el almacen de archivos · su `obj_id` es
     * del almacen de OBJETOS, y buscarlo aqui cruzaria dos espacios de
     * identificadores. */
    /* Lo mismo vale para TUBERIAS y BUZONES: los crea om.c (om_create_file_obj, el dispositivo a secas) y su `obj_id` es del almacen de
     * objetos.  Buscarlo en el de archivos encontraba el archivo que tuviera el mismo id: `\\.\mailslot` a secas contestaba
     * FileNameInformation con el nombre de OTRO archivo (file.c:5950), y si pasaba o no dependia de cuantos archivos se hubieran
     * abierto antes (se destapo al cambiar la disposicion del blob de ntdll). */
    dave_fs_file_t *f = (e->type == DAVE_OBJ_NULLDEV || e->type == DAVE_OBJ_DEVICE ||
                         e->type == DAVE_OBJ_NAMEDPIPE || e->type == DAVE_OBJ_MAILSLOT)
                          ? NULL : dave_fs_by_id(c->fs, e->obj_id);
    /* UN HANDLE A UN ARCHIVO QUE YA NO ESTA NO CONTESTA POR DEFECTO.
     *
     * `dave_fs_by_id` devuelve NULL cuando la ranura se reuso —el id lleva la
     * generacion— y seguir adelante con `f == NULL` contestaba tamaño 0,
     * atributos NORMAL y nombre vacio: un informe completo sobre un archivo
     * que no existe.  Es el stub silencioso mas caro que quedaba aqui, y se
     * volvio alcanzable en cuanto el almacen empezo a reciclar lapidas.
     *
     * Las TUBERIAS y los BUZONES si pueden no tener entrada en el almacen —
     * son objetos, no archivos— asi que la regla es por TIPO y no «si f es
     * NULL, fallar». */
    if (!f && e->type == DAVE_OBJ_FILE) return DAVE_STATUS_INVALID_HANDLE;

    uint64_t buf = args[2], blen = DAVE_ARG_U32(args[3]);
    uint8_t b[64];
    memset(b, 0, sizeof(b));
    uint32_t need = 0;

    switch (cls) {
    case DAVE_FileBasicInformation:
        /* Los mismos 40 bytes · las cuatro marcas de tiempo quedan en cero,
         * que es la divergencia ya anotada (daVE no las lleva), y los
         * atributos salen de donde se guardaron.
         *
         * El bit de DIRECTORIO se DERIVA de `is_dir` y no se guarda con los
         * demas · un solo registro del hecho, comprobado por `NtCreateFile` e
         * informado aqui. */
        need = 40;
        { uint32_t at = f ? (f->tree ? dave_wt_attrs(f->tree - 1) : f->attrs) : 0;
          if (f && f->is_dir) at |= 0x10u;       /* FILE_ATTRIBUTE_DIRECTORY */
          if (!at) at = 0x80u;                   /* FILE_ATTRIBUTE_NORMAL    */
          memcpy(b + 32, &at, 4);
          if (f) { memcpy(b + 0, &f->t_create, 8); memcpy(b + 8, &f->t_access, 8);
                   memcpy(b + 16, &f->t_write, 8); memcpy(b + 24, &f->t_change, 8); } }
        break;
    case 34: /* FileNetworkOpenInformation · lo que GetFileAttributesEx pregunta: cuatro fechas, reservado, real y atributos */
        need = 56;
        if (f) {
            uint32_t at = f->tree ? dave_wt_attrs(f->tree - 1) : f->attrs;
            if (f->is_dir) at |= 0x10u;
            if (!at) at = 0x80u;
            uint64_t sz = dave_fs_fsize(f), al = dave_fs_alloc_size(sz, f->is_dir, f->tree != 0);
            memcpy(b + 0, &f->t_create, 8); memcpy(b + 8, &f->t_access, 8);
            memcpy(b + 16, &f->t_write, 8); memcpy(b + 24, &f->t_change, 8);
            memcpy(b + 32, &al, 8); memcpy(b + 40, &sz, 8); memcpy(b + 48, &at, 4);
        }
        break;
    case DAVE_FileAccessInformation:
        /* FILE_ACCESS_INFORMATION · un solo ACCESS_MASK: el que CONCEDIO la
         * tabla, no el que pidio el llamante. */
        need = 4;
        { uint32_t a = e->access; memcpy(b, &a, 4); }
        break;
    case DAVE_FileStandardInformation:
        /* AllocationSize(8) EndOfFile(8) NumberOfLinks(4) DeletePending(1)
         * Directory(1) pad(2) · ntifs.h. */
        need = 24;
        if (f) { uint64_t sz = f->size;
                 memcpy(b + 0, &sz, 8); memcpy(b + 8, &sz, 8); }
        /* `NumberOfLinks` DE VERDAD · un uno fijo dice que no hay enlaces
         * duros cuando puede haberlos, y ese es justo el dato que delata la
         * tecnica de enlazar-y-cifrar. */
        { uint32_t nl = (f && c->fs) ? dave_fs_links(c->fs, f) : 1u;
          memcpy(b + 16, &nl, 4); }
        /* `DeletePending` · el archivo esta MARCADO y se ira cuando cierre
         * el ultimo handle.  Antes se informaba `deleted`, que es la lapida
         * —el archivo YA no esta— y sobre una lapida nadie consulta nada: el
         * campo salia siempre en cero justo en el unico momento en que
         * importa, que es mientras el archivo todavia se puede ver
         * (file.c:3286). */
        if (f && (f->delete_pending || f->deleted)) b[20] = 1;
        /* `Directory` · el dato existe desde que NtCreateFile distingue los
         * dos tipos, y no informarlo aqui seria tenerlo y no decirlo: un
         * programa que recorre un arbol usa ESTE campo para saber en cual
         * bajar. */
        if (f && f->is_dir) b[21] = 1;
        break;
    case DAVE_FilePositionInformation:
        /* FILE_POSITION_INFORMATION · un LARGE_INTEGER CurrentByteOffset.
         *
         * Dejo de ser la divergencia declarada: el puntero vive en la entrada
         * de la tabla de handles y esto lo LEE de ahi.  Antes se contestaba
         * NOT_IMPLEMENTED —honesto, pero caro: `SetFilePointer` de Win32 se
         * construye sobre esta clase y sin ella no existe. */
        need = 8;
        { uint64_t pos = e->file_pos; memcpy(b, &pos, 8); }
        break;
    case DAVE_FileInternalInformation:
        need = 8;
        { uint64_t id = e->obj_id; memcpy(b, &id, 8); }
        break;
    case DAVE_FileEaInformation:
        need = 4;   /* EaSize = 0 · daVE no modela atributos extendidos */
        break;
    case DAVE_FileAlignmentInformation:
        need = 4;   /* FILE_BYTE_ALIGNMENT */
        break;
    case DAVE_FileModeInformation:
        /* Del HANDLE, no del archivo · ver `file_mode` en handle_table.h. */
        need = 4;
        { uint32_t m = e->file_mode; memcpy(b, &m, 4); }
        break;
    case DAVE_FileIoCompletionNotificationInformation:
        need = 4;
        break;
    case DAVE_FileAttributeTagInformation:
        /* FILE_ATTRIBUTE_TAG_INFORMATION · FileAttributes(4) ReparseTag(4).
         *
         * Los atributos son LOS MISMOS que informa `FileBasicInformation` —
         * una sola lectura de `f->attrs`, con el bit de directorio derivado
         * igual que alla.  Dos caminos que calculan el mismo campo por su
         * cuenta es como empiezan a discrepar.
         *
         * `ReparseTag` es CERO y es la verdad, no un relleno: daVE no modela
         * puntos de reanalisis, asi que ningun archivo tiene uno. */
        need = 8;
        { uint32_t at = f ? f->attrs : 0;
          if (f && f->is_dir) at |= 0x10u;
          if (!at) at = 0x80u;
          memcpy(b, &at, 4); }
        break;
    case DAVE_FileAllInformation: {
        /* ── LA CLASE COMPUESTA · NUEVE ESTRUCTURAS PEGADAS ───────────────
         *
         * `FILE_ALL_INFORMATION` no es una estructura mas: es la
         * concatenacion de las nueve que ya se piden sueltas, y su tamanio
         * NO es la suma de los `need` de cada una.
         *
         * Los desplazamientos estan MEDIDOS compilando la definicion de
         * `external/wine-tests/include/winternl.h`, no deducidos:
         *
         *   Basic 0 · Standard 40 · Internal 64 · Ea 72 · Access 76 ·
         *   Position 80 · Mode 88 · Alignment 92 · Name 96   →  104 bytes
         *
         * `Ea` y `Access` quedan en 72 y 76 —pegados, sin relleno— porque los
         * dos son un solo ULONG.  Deducirlo «alineando todo a ocho» da 120 y
         * corre el nombre 16 bytes, que es la clase de error que produce un
         * informe perfectamente formado sobre los campos equivocados.
         *
         * Y el LARGO tiene tres tramos, que el oraculo mide uno por uno:
         *   · menos de 104            → INFO_LENGTH_MISMATCH, no se escribe;
         *   · exactamente 104         → BUFFER_OVERFLOW, se escribe la
         *                               cabecera y lo que quepa del nombre;
         *   · 104 + el nombre entero  → SUCCESS.
         * En los tres, `FileNameLength` lleva el largo COMPLETO: es como el
         * llamador sabe cuanto pedir en la segunda vuelta. */
        const uint32_t HDR = 104u;
        const char *nm = f ? fs_volrel(f->name) : "";     /* la ruta SIN la unidad, como la informa NT */
        size_t n = 0; while (nm[n]) n++;
        need = (uint32_t)(HDR + n * 2);

        if (blen < HDR) {
            if (args[1]) { uint64_t io[2] = { DAVE_STATUS_INFO_LENGTH_MISMATCH, 0 };
                           c->mem.write(c->mem.user, args[1], io, sizeof(io)); }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }

        uint8_t a[104];
        memset(a, 0, sizeof(a));
        /* Basic · daVE no lleva marcas de tiempo y quedan en cero, que es la
         * divergencia ya anotada.  Lo que SI sabe es el atributo: el bit de
         * directorio, que acaba de dejar de ser una suposicion. */
        { uint32_t attr = f ? (f->tree ? dave_wt_attrs(f->tree - 1) : f->attrs) : 0;
          if (f && f->is_dir) attr |= 0x10u;     /* DIRECTORY */
          if (!attr) attr = 0x80u;               /* NORMAL    */
          memcpy(a + 32, &attr, 4);              /* FILE_BASIC_INFORMATION.FileAttributes · va en +32 (estaba en +36, en el relleno) */
          if (f) { memcpy(a + 0, &f->t_create, 8); memcpy(a + 8, &f->t_access, 8);
                   memcpy(a + 16, &f->t_write, 8); memcpy(a + 24, &f->t_change, 8); } }
        /* Standard · los mismos valores que la clase suelta, para que las dos
         * no puedan separarse. */
        if (f) { uint64_t sz = dave_fs_fsize(f), al = dave_fs_alloc_size(sz, f->is_dir, f->tree != 0);
                 memcpy(a + 40, &al, 8); memcpy(a + 48, &sz, 8); }
        { uint32_t one = 1; memcpy(a + 56, &one, 4); }
        if (f && f->deleted) a[60] = 1;
        if (f && f->is_dir)  a[61] = 1;
        /* Internal · el numero de indice ES el obj_id del almacen · es lo
         * unico que daVE tiene que identifique al archivo y no al handle, que
         * es justo para lo que se usa este campo (ver si dos handles miran el
         * mismo archivo). */
        { uint64_t id = f ? dave_fs_fileid(f) : 0; memcpy(a + 64, &id, 8); }
        /* Ea = 0 · no hay atributos extendidos, y el cero es la verdad. */
        /* Access · lo CONCEDIDO, no lo pedido. */
        { uint32_t ac = e->access; memcpy(a + 76, &ac, 4); }
        /* Position · cero, y no es un dato: daVE no lleva puntero por handle
         * —sus lecturas traen el desplazamiento explicito— y esa divergencia
         * ya esta declarada en `FilePositionInformation`.  Devolver la clase
         * entera como no implementada por este campo perderia los ocho que si
         * lo estan. */
        /* Mode y Alignment · cero · sin E/S asincrona y sin requisitos de
         * alineacion, que es literalmente cierto en esta caja. */
        { uint32_t nl = (uint32_t)(n * 2); memcpy(a + 96, &nl, 4); }

        if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;
        if (c->mem.write(c->mem.user, buf, a, sizeof(a)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        /* El nombre empieza en +100 y se copia SOLO lo que quepa · sin
         * terminador: el oraculo comprueba que el byte siguiente al nombre
         * sigue siendo su relleno (0xcccc). */
        uint32_t fit = (blen > 100u) ? (uint32_t)((blen - 100u) / 2u) : 0u;
        for (uint32_t i = 0; i < n && i < fit; ++i) {
            uint16_t wc = (uint16_t)(uint8_t)nm[i];
            if (c->mem.write(c->mem.user, buf + 100 + i * 2, &wc, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }

        uint32_t st = (blen < need) ? DAVE_STATUS_BUFFER_OVERFLOW
                                    : DAVE_STATUS_SUCCESS;
        if (args[1]) { uint64_t io[2] = { st, blen < need ? blen : need };
                       if (c->mem.write(c->mem.user, args[1], io, sizeof(io)) != 0)
                           return DAVE_STATUS_ACCESS_VIOLATION; }
        return st;
    }
    case DAVE_FileNameInformation: {
        /* FILE_NAME_INFORMATION · FileNameLength(4) + FileName[] en UTF-16.
         * NO es una UNICODE_STRING: el largo va suelto y el texto detras. */
        const char *nm = f ? fs_volrel(f->name) : "";
        /* UNA TUBERIA O UN MAILSLOT TAMBIEN TIENEN NOMBRE · el suyo bajo el dispositivo (`\\winetest` para `\\\\.\\mailslot\\winetest`), y el
         * dispositivo a secas no tiene ninguno: INVALID_PARAMETER (file.c:5903-5950). */
        if (!f && (e->type == DAVE_OBJ_MAILSLOT || e->type == DAVE_OBJ_NAMEDPIPE) && c->objs) {
            const dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
            static const char *const DEV[] = { "\\device\\mailslot", "\\device\\namedpipe" };
            for (unsigned k = 0; o && k < 2; ++k) {
                size_t dl = strlen(DEV[k]);
                if (o->name_stored < dl) continue;
                int same = 1;
                for (size_t i = 0; i < dl && same; ++i) {
                    char a = o->name[i]; if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                    if (a != DEV[k][i]) same = 0;
                }
                if (same) { nm = o->name + dl; break; }
            }
            if (!nm[0]) return blen < 4 ? DAVE_STATUS_INFO_LENGTH_MISMATCH : DAVE_STATUS_INVALID_PARAMETER;
        }     /* la ruta SIN la unidad (`\\Windows\\x`), como la informa NT */
        size_t n = 0; while (nm[n]) n++;
        need = (uint32_t)(4 + n * 2);
        if (blen < 4) {
            if (args[1]) { uint64_t io[2] = { DAVE_STATUS_INFO_LENGTH_MISMATCH, 0 };
                           c->mem.write(c->mem.user, args[1], io, sizeof(io)); }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        uint32_t nl = (uint32_t)(n * 2);
        if (c->mem.write(c->mem.user, buf, &nl, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        uint32_t fit = (uint32_t)((blen - 4) / 2);
        for (uint32_t i = 0; i < n && i < fit; ++i) {
            uint16_t wc = (uint16_t)(uint8_t)nm[i];
            if (c->mem.write(c->mem.user, buf + 4 + i * 2, &wc, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        uint32_t st = (blen < need) ? DAVE_STATUS_BUFFER_OVERFLOW : DAVE_STATUS_SUCCESS;
        if (args[1]) { uint64_t io[2] = { st, blen < need ? blen : need };
                       if (c->mem.write(c->mem.user, args[1], io, sizeof(io)) != 0)
                           return DAVE_STATUS_ACCESS_VIOLATION; }
        return st;
    }
    default:
        /* CERO STUBS SILENCIOSOS · la clase se cuenta, se DICE cual, y se
         * rechaza.  Ver `unmodeled` en io.h: el total solo no alcanza para
         * trabajar. */
        dave_nt_unmodeled(c, "NtQueryInformationFile", cls);
        return (cls == 0 || cls > 80) ? DAVE_STATUS_INVALID_INFO_CLASS
                                      : DAVE_STATUS_NOT_IMPLEMENTED;
    }

    if (blen < need) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, buf, b, need) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[1]) {
        uint64_t io[2] = { 0, need };
        if (c->mem.write(c->mem.user, args[1], io, sizeof(io)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtDeleteFile(ObjectAttributes)
 *
 * La puerta que Win32 NO usa (DeleteFile abre con DELETE y marca), y por eso casi nadie la modela — y por eso una muestra que la use a
 * proposito distingue una caja.  Lo que midio Windows (file.c:613-630):
 *   · un directorio VACIO se borra; uno con algo adentro contesta EXITO y no borra nada (es «abrir con DELETE_ON_CLOSE y cerrar», y el borrado
 *     al cerrar falla en silencio);
 *   · lo demas sigue las reglas de la disposicion: solo lectura es CANNOT_DELETE, mapeado es CANNOT_DELETE, el arbol de Windows es
 *     ACCESS_DENIED, y un archivo abierto por otro sin compartir el borrado es SHARING_VIOLATION.
 * Con handles abiertos que si lo comparten, se MARCA y desaparece al cerrar el ultimo. */
static uint32_t nt_delete_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;
    fs_clock(c);
    char canon[DAVE_FS_NAME_MAX];
    { uint32_t cst = fs_oa_canon(c, args[0], canon, sizeof(canon), NULL);
      if (cst != DAVE_STATUS_SUCCESS) return cst; }
    int rerr = 0;
    dave_fs_file_t *f = dave_fs_resolve(c->fs, canon, fs_busy, c, &rerr);
    if (rerr) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    if (!f) {
        char par[DAVE_FS_NAME_MAX];
        if (fs_parent(canon, par, sizeof(par)) && dave_fs_dirkind(c->fs, par) != 1) return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
        return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (f->tree || f->ext) return DAVE_STATUS_ACCESS_DENIED;
    if (f->delete_pending) return DAVE_STATUS_DELETE_PENDING;
    if (f->attrs & DAVE_FILE_ATTRIBUTE_READONLY) return DAVE_STATUS_CANNOT_DELETE;
    if (!f->is_dir && c->objs && dave_objs_file_mapped(c->objs, f->obj_id)) return DAVE_STATUS_CANNOT_DELETE;
    if (!dave_ht_share_ok(c->ht, DAVE_OBJ_FILE, f->obj_id, 0x00010000u /*DELETE*/, 0x7u /*comparte todo*/))
        return DAVE_STATUS_SHARING_VIOLATION;
    if (f->is_dir && dave_fs_has_children(c->fs, f->name)) return DAVE_STATUS_SUCCESS;   /* medido: exito y no borra */
    if (dave_ht_count_obj(c->ht, DAVE_OBJ_FILE, f->obj_id) > 0) {
        f->delete_pending = 1;
    } else {
        dave_fs_delete(c->fs, f);
    }
    file_prov(c, DAVE_PRED_DELETE, "NtDeleteFile", f->obj_id, 0, DAVE_STATUS_SUCCESS, 0);
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryEaFile(FileHandle, IoStatusBlock, Buffer, Length, ReturnSingleEntry, EaList, EaListLength, EaIndex, RestartScan)
 *
 * Los atributos extendidos existen en NTFS y casi nadie los usa; lo que un programa ve en un archivo cualquiera es STATUS_NO_EAS_ON_FILE, con
 * el IOSB sin tocar, sea cual sea el buffer (file.c:5776-5798).  Y los dos errores de handle de siempre: el pseudo-handle -1 es un PROCESO
 * (OBJECT_TYPE_MISMATCH) y uno que no existe es INVALID_HANDLE. */
#define DAVE_STATUS_NO_EAS_ON_FILE 0xC0000052u
static uint32_t nt_query_ea_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;
    if (args[0] == ~0ull || args[0] == 0xFFFFFFFFull) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_FILE) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    return DAVE_STATUS_NO_EAS_ON_FILE;
}

/* NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FsControlCode, InBuffer, InLength, OutBuffer, OutLength)
 *
 * Sobre un ARCHIVO del volumen (los codigos de tuberia van por su objeto, y siguen sin modelar):
 *   · FSCTL_GET_REPARSE_POINT · sin buffer de salida es INVALID_USER_BUFFER; con uno, NOT_A_REPARSE_POINT: nada de este volumen es un punto
 *     de reanalisis (file.c:5965-5978);
 *   · cualquier otro codigo es INVALID_DEVICE_REQUEST, sin tocar el IOSB (file.c:5655-5667).
 * El evento se APAGA al aceptar la peticion, aunque despues falle: es la misma regla que NtWriteFile (ver io.c). */
#define DAVE_FSCTL_GET_REPARSE_POINT   0x000900A8u
#define DAVE_STATUS_NOT_A_REPARSE_POINT 0xC0000275u
static uint32_t nt_fs_control_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (args[1]) {
        const dave_handle_entry_t *ev = dave_ht_lookup(c->ht, (dave_handle_t)args[1]);
        if (!ev) return DAVE_STATUS_INVALID_HANDLE;
        if (ev->type != DAVE_OBJ_EVENT) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (e->type != DAVE_OBJ_FILE) {
        dave_nt_unmodeled(c, "NtFsControlFile", DAVE_ARG_U32(args[5]));
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }
    dave_nt_io_event_reset(c, args[1]);
    uint32_t code = DAVE_ARG_U32(args[5]);
    if (code == DAVE_FSCTL_GET_REPARSE_POINT) {
        if (!args[8] || DAVE_ARG_U32(args[9]) == 0) return DAVE_STATUS_INVALID_USER_BUFFER;
        return DAVE_STATUS_NOT_A_REPARSE_POINT;
    }
    dave_nt_unmodeled(c, "NtFsControlFile", code);
    return DAVE_STATUS_INVALID_DEVICE_REQUEST;
}

/* NtQueryVolumeInformationFile(FileHandle, IoStatusBlock, FsInformation, Length, FsInformationClass)
 *
 * `GetDiskFreeSpaceEx`, `GetVolumeInformation` y `GetDriveType` caen aqui, y «¿cuanto disco tiene esta maquina?» es de las preguntas mas viejas de
 * una muestra evasiva: una caja de analisis tiene veinte o sesenta gigas.  Las respuestas salen de UN sitio, la persona de hardware
 * (dave/deception/hw_persona.h): un SSD de 500 GB con NTFS de 4 KiB por cluster, que es la geometria que mide la suite de Wine (512 × 8).  El libre
 * BAJA con lo que la muestra escribe en el almacen: medir el disco antes y despues de escribir tiene que dar una diferencia.
 *
 * Clases: Volume(1), Size(3), Device(4), Attribute(5), Control(6), FullSize(7), ObjectId(8), SectorSize(11).  La de etiqueta (2) solo se ESCRIBE, y
 * las demas no son de un volumen NTFS: INVALID_INFO_CLASS.  Un buffer menor que la parte fija es INFO_LENGTH_MISMATCH y no se toca nada; en las dos
 * de longitud variable (Volume y Attribute), uno que da para la cabecera pero no para el texto recibe lo que cabe y STATUS_BUFFER_OVERFLOW. */
static void put_wstr(uint8_t *b, const char *a, size_t chars) { for (size_t i = 0; i < chars; ++i) { b[i * 2] = (uint8_t)a[i]; b[i * 2 + 1] = 0; } }

static uint32_t nt_query_volume_info(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_FILE && e->type != DAVE_OBJ_DEVICE) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    uint32_t cls = DAVE_ARG_U32(args[4]), len = DAVE_ARG_U32(args[3]);

    const uint64_t UNIT = 4096, total_u = DHW_VOL_TOTAL_BYTES / UNIT;
    uint64_t used_u = dave_fs_used_bytes(c->fs) / UNIT;
    uint64_t free_u = DHW_VOL_FREE_BYTES / UNIT;
    free_u = free_u > used_u ? free_u - used_u : 0;

    uint8_t b[160];
    memset(b, 0, sizeof(b));
    size_t fixed = 0, total = 0;           /* la parte fija y el tamaño completo que pide la clase */
    switch (cls) {
    case 1: {                              /* FILE_FS_VOLUME_INFORMATION */
        uint64_t ct = 0; dave_wt_times(DAVE_WT_ROOT, &ct, NULL, NULL);
        size_t ll = strlen(DHW_VOL_LABEL);
        fixed = 18; total = 18 + ll * 2;
        memcpy(b + 0, &ct, 8);
        { uint32_t v = DHW_VOL_SERIAL; memcpy(b + 8, &v, 4); }
        { uint32_t v = (uint32_t)(ll * 2); memcpy(b + 12, &v, 4); }
        b[16] = 1;                         /* SupportsObjects */
        put_wstr(b + 18, DHW_VOL_LABEL, ll);
        break; }
    case 3:                                /* FILE_FS_SIZE_INFORMATION */
        fixed = total = 24;
        memcpy(b + 0, &total_u, 8); memcpy(b + 8, &free_u, 8);
        { uint32_t v = 8; memcpy(b + 16, &v, 4); v = 512; memcpy(b + 20, &v, 4); }
        break;
    case 4:                                /* FILE_FS_DEVICE_INFORMATION · FILE_DEVICE_DISK montado */
        fixed = total = 8;
        { uint32_t v = 7; memcpy(b + 0, &v, 4); v = 0x20; memcpy(b + 4, &v, 4); }
        break;
    case 5: {                              /* FILE_FS_ATTRIBUTE_INFORMATION */
        size_t nl = strlen(DHW_VOL_FS);
        fixed = 12; total = 12 + nl * 2;
        { uint32_t v = DHW_VOL_FS_FLAGS; memcpy(b + 0, &v, 4); }
        { uint32_t v = DHW_VOL_MAX_COMPONENT; memcpy(b + 4, &v, 4); }
        { uint32_t v = (uint32_t)(nl * 2); memcpy(b + 8, &v, 4); }
        put_wstr(b + 12, DHW_VOL_FS, nl);
        break; }
    case 6: {                              /* FILE_FS_CONTROL_INFORMATION · sin cuotas */
        fixed = total = 48;
        uint64_t none = ~0ull;
        memcpy(b + 24, &none, 8); memcpy(b + 32, &none, 8);
        { uint32_t v = 0; memcpy(b + 40, &v, 4); }
        break; }
    case 7:                                /* FILE_FS_FULL_SIZE_INFORMATION · sin cuotas, asi que «de quien llama» y «real» coinciden */
        fixed = total = 32;
        memcpy(b + 0, &total_u, 8); memcpy(b + 8, &free_u, 8); memcpy(b + 16, &free_u, 8);
        { uint32_t v = 8; memcpy(b + 24, &v, 4); v = 512; memcpy(b + 28, &v, 4); }
        break;
    case 8: {                              /* FILE_FS_OBJECTID_INFORMATION · el id del volumen, derivado del numero de serie */
        fixed = total = 64;
        uint32_t ser = DHW_VOL_SERIAL;
        for (int k = 0; k < 16; ++k) b[k] = (uint8_t)(ser >> ((k & 3) * 8)) ^ (uint8_t)(0x5A + k);
        break; }
    case 11:                               /* FILE_FS_SECTOR_SIZE_INFORMATION · un SSD de 512 logicos y 512 fisicos */
        fixed = total = 28;
        { uint32_t v = 512; memcpy(b + 0, &v, 4); memcpy(b + 4, &v, 4); memcpy(b + 8, &v, 4); memcpy(b + 12, &v, 4); }
        { uint32_t v = 0x00000003u; memcpy(b + 16, &v, 4); }          /* ALIGNED_DEVICE | PARTITION_ALIGNED */
        break;
    default:
        dave_nt_unmodeled(c, "NtQueryVolumeInformationFile", cls);
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
    if (len < fixed) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (!args[2]) return DAVE_STATUS_ACCESS_VIOLATION;
    size_t put = total < len ? total : len;
    if (c->mem.write(c->mem.user, args[2], b, put) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t st = put < total ? DAVE_STATUS_BUFFER_OVERFLOW : DAVE_STATUS_SUCCESS;
    { uint32_t ist = iosb2(c, args[1], st, put);
      if (ist != DAVE_STATUS_SUCCESS) return ist; }
    return st;
}

int dave_file_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtQueryAttributesFile",     nt_query_attrs_file },
        { "NtQueryFullAttributesFile", nt_query_full_attrs_file },
        { "NtCreateFile",          nt_create_file },
        { "NtOpenFile",            nt_open_file },
        { "NtReadFile",            nt_read_file },
        { "NtSetInformationFile",  nt_set_info_file },
        { "NtQueryDirectoryFile",  nt_query_dir },
        { "NtQueryInformationFile", nt_query_info_file },
        { "NtQueryVolumeInformationFile", nt_query_volume_info },
        { "NtDeleteFile",          nt_delete_file },
        { "NtQueryEaFile",         nt_query_ea_file },
        { "NtFsControlFile",       nt_fs_control_file },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
