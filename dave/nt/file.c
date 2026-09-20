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
#include "io.h"
#include "../nt_table.h"
#include <string.h>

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

    char path[DAVE_FS_NAME_MAX], name[DAVE_FS_NAME_MAX];
    if (dave_nt_read_oa_name(c, args[2], path, sizeof(path)) < 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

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

    /* UNA BARRA FINAL ES UNA AFIRMACION, NO UN ADORNO.
     *
     * `C:\tmp\foo\` dice «foo es un DIRECTORIO».  Si el llamador no pidio
     * `FILE_DIRECTORY_FILE`, el nombre y las opciones se contradicen y NT lo
     * rechaza con OBJECT_NAME_INVALID (file.c:4877-4882) — no con «no existe»,
     * que mandaria al programa a crearlo.  Recortarla y seguir seria dejar que
     * un nombre signifique dos cosas segun quien lo lea. */
    size_t plen = strlen(path);
    while (plen > 1 && path[plen - 1] == '\\') {
        if (!(opts & DAVE_FILE_DIRECTORY_FILE))
            return DAVE_STATUS_OBJECT_NAME_INVALID;
        path[--plen] = 0;
    }

    dave_fs_basename(path, name, sizeof(name));
    if (!name[0]) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;

    /* ── HAY CARACTERES QUE UN NOMBRE DE ARCHIVO NO PUEDE LLEVAR ─────────
     *
     * `" * / : < > ? |` estan prohibidos en una componente de nombre, y la
     * barra invertida es el separador.  NT contesta OBJECT_NAME_INVALID —
     * «ese nombre no es un nombre»— y no OBJECT_NAME_NOT_FOUND, que diria
     * que podria existir.
     *
     * No es cosmetico: `?` y `*` son COMODINES.  Aceptarlos como texto
     * literal hace que daVE guarde un archivo que ningun sistema de archivos
     * real podria tener, y que despues aparezca en una enumeracion como si
     * alguien lo hubiera creado a proposito. */
    for (const char *q = name; *q; ++q)
        if (*q == '"' || *q == '*' || *q == '/' || *q == ':' ||
            *q == '<' || *q == '>' || *q == '?' || *q == '|')
            return DAVE_STATUS_OBJECT_NAME_INVALID;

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

    dave_fs_file_t *f = dave_fs_open(c->fs, name);
    uint64_t info = 0;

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
        if ((disp == DAVE_FILE_OVERWRITE || disp == DAVE_FILE_OVERWRITE_IF ||
             disp == DAVE_FILE_SUPERSEDE) &&
            (f->attrs & DAVE_FILE_ATTRIBUTE_READONLY))
            return DAVE_STATUS_ACCESS_DENIED;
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
        f = dave_fs_create(c->fs, name, NULL);
        if (f) f->is_dir = (opts & DAVE_FILE_DIRECTORY_FILE) ? 1u : 0u;
        info = DAVE_FILE_CREATED;
        break;
    case DAVE_FILE_OPEN_IF:
        if (f) info = DAVE_FILE_OPENED;
        else { f = dave_fs_create(c->fs, name, NULL);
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
        else { f = dave_fs_create(c->fs, name, NULL);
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

    char path[DAVE_FS_NAME_MAX], name[DAVE_FS_NAME_MAX];
    if (dave_nt_read_oa_name(c, args[0], path, sizeof(path)) < 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* Una barra final aqui NO se rechaza · preguntar por `C:\tmp\` es
     * preguntar por el directorio, y es lo que hace todo el mundo. */
    size_t plen = strlen(path);
    while (plen > 1 && path[plen - 1] == '\\') path[--plen] = 0;

    dave_fs_basename(path, name, sizeof(name));
    if (!name[0]) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;

    dave_fs_file_t *f = dave_fs_open(c->fs, name);
    if (!f) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    /* UN ARCHIVO MARCADO PARA BORRAR TODAVIA ESTA, PERO NO SE PUEDE USAR ·
     * `STATUS_DELETE_PENDING` es un estado propio y no «no existe»: el
     * programa que lo reciba sabe que el nombre sigue ocupado y que se va a
     * liberar solo.  Decirle NOT_FOUND lo mandaria a crearlo y a chocar. */
    if (f->delete_pending) return DAVE_STATUS_DELETE_PENDING;

    uint32_t at = f->attrs;
    if (f->is_dir) at |= 0x10u;                 /* FILE_ATTRIBUTE_DIRECTORY */
    if (!at) at = 0x80u;                        /* FILE_ATTRIBUTE_NORMAL    */

    if (!full) {
        /* FILE_BASIC_INFORMATION · cuatro LARGE_INTEGER y un ULONG · 40 B
         * con el relleno de alineacion. */
        uint8_t b[40];
        memset(b, 0, sizeof(b));
        memcpy(b + 32, &at, 4);
        return c->mem.write(c->mem.user, args[1], b, sizeof(b)) == 0
             ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
    }
    /* FILE_NETWORK_OPEN_INFORMATION · los mismos cuatro tiempos, mas
     * AllocationSize y EndOfFile, mas los atributos · 56 B.  El tamaño
     * RESERVADO y el REAL son dos hechos distintos y daVE no reserva de mas,
     * asi que aqui son el mismo numero — dicho, no inventado. */
    uint8_t b[56];
    memset(b, 0, sizeof(b));
    uint64_t sz = f->size;
    memcpy(b + 32, &sz, 8);
    memcpy(b + 40, &sz, 8);
    memcpy(b + 48, &at, 4);
    return c->mem.write(c->mem.user, args[1], b, sizeof(b)) == 0
         ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

static uint32_t nt_query_attrs_file(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return file_query_attrs(ctx, args, 0); }
static uint32_t nt_query_full_attrs_file(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return file_query_attrs(ctx, args, 1); }

static uint32_t nt_create_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    if (!ctx || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return file_open_common(ctx, args, "NtCreateFile");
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
    return file_open_common(ctx, a, "NtOpenFile");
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
    if (len && !args[5]) return DAVE_STATUS_INVALID_USER_BUFFER;
    if (len > DAVE_FS_MAX_BYTES) len = DAVE_FS_MAX_BYTES;
    static uint8_t tmp[DAVE_FS_MAX_BYTES];
    uint32_t got = dave_fs_read(f, off, tmp, len);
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
        dave_nt_io_complete(c, args);
        return DAVE_STATUS_END_OF_FILE;
    }
    if (got && c->mem.write(c->mem.user, args[5], tmp, got) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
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
    dave_nt_io_complete(c, args);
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
    if (len && !args[5]) return DAVE_STATUS_INVALID_USER_BUFFER;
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
        if (chars == 0 || chars >= DAVE_FS_NAME_MAX) return DAVE_STATUS_INVALID_PARAMETER;
        char path[DAVE_FS_NAME_MAX];
        for (size_t i = 0; i < chars; ++i) {
            uint16_t wc = 0;
            if (c->mem.read(c->mem.user, args[2] + 20 + i * 2, &wc, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            path[i] = (wc < 0x80) ? (char)wc : '?';
        }
        path[chars] = 0;
        char name[DAVE_FS_NAME_MAX];
        dave_fs_basename(path, name, sizeof(name));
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

        dave_fs_file_t *dst = dave_fs_open(c->fs, name);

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
        if (dst && dst == f) {
            if (!(replace & 1u)) return DAVE_STATUS_OBJECT_NAME_COLLISION;
            (void)iosb2(c, args[1], DAVE_STATUS_SUCCESS, 0);
            return DAVE_STATUS_SUCCESS;
        }
        if (dst && dst != f) {
            if (!(replace & 1u)) return DAVE_STATUS_OBJECT_NAME_COLLISION;
            /* ── REEMPLAZAR SOLO FUNCIONA ENTRE ARCHIVOS LLANOS ──────────
             *
             * `ReplaceIfExists` borra el destino y pone el origen en su
             * lugar.  Eso solo tiene sentido si el destino se puede borrar y
             * si lo que lo sustituye es de la misma clase:
             *
             *   · un DIRECTORIO de cualquiera de los dos lados → ACCESS_DENIED
             *     (no se pisa un arbol con un archivo ni al reves);
             *   · un destino de SOLO LECTURA → ACCESS_DENIED · es la misma
             *     regla que impide sobreescribirlo con `FILE_OVERWRITE`, y
             *     tiene que dar el mismo codigo por los dos caminos;
             *   · un destino ABIERTO → ACCESS_DENIED · ver arriba.
             *
             * Las tres dan el MISMO codigo a proposito: desde fuera son la
             * misma respuesta —«ese destino no se puede reemplazar»— y NT no
             * las distingue.  Inventarles codigos distintos seria decir mas
             * de lo que se sabe. */
            if (dst->is_dir || f->is_dir) return DAVE_STATUS_ACCESS_DENIED;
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
        if (!del) return DAVE_STATUS_SUCCESS;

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
 * FILE_DIRECTORY_INFORMATION · ddk/ntifs.h:2941 · cabecera de 64 bytes y el
 * nombre en UTF-16 detras.  `NextEntryOffset` 0 marca la ultima entrada. */
#define DAVE_FDI_HDR 64
static uint32_t nt_query_dir(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->fs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_io_other++;
    if (args[1] || args[2]) return DAVE_STATUS_NOT_IMPLEMENTED;
    if (DAVE_ARG_U32(args[7]) != DAVE_FileDirectoryInformation) {
        dave_nt_unmodeled(c, "NtQueryDirectoryFile", DAVE_ARG_U32(args[7]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }

    /* El cursor vive en la ENTRADA DE HANDLE, no en el almacen · dos handles
     * al mismo directorio enumeran por separado, que es lo que hace NT.  Un
     * cursor global haria que dos enumeraciones simultaneas se coman entradas
     * la una a la otra, y el sintoma seria "a veces faltan archivos". */
    dave_handle_t h = (dave_handle_t)args[0];
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (DAVE_ARG_BOOL(args[10])) dave_ht_set_cursor(c->ht, h, 0);  /* RestartScan */
    int from = (int)dave_ht_get_cursor(c->ht, h);

    int i = dave_fs_next(c->fs, from);
    if (i < 0) {
        (void)iosb2(c, args[4], DAVE_STATUS_NO_MORE_FILES, 0);
        return DAVE_STATUS_NO_MORE_FILES;
    }
    const dave_fs_file_t *f = &c->fs->f[i];
    size_t nlen = strlen(f->name);
    uint64_t need = DAVE_FDI_HDR + nlen * 2;
    if (DAVE_ARG_U32(args[6]) < need) return DAVE_STATUS_INFO_LENGTH_MISMATCH;

    uint8_t hdr[DAVE_FDI_HDR];
    memset(hdr, 0, sizeof(hdr));
    { uint32_t z = 0;  memcpy(hdr + 0, &z, 4); }          /* NextEntryOffset */
    { uint32_t ix = (uint32_t)i; memcpy(hdr + 4, &ix, 4); }
    { uint64_t sz = f->size; memcpy(hdr + 40, &sz, 8); }  /* EndOfFile */
    { uint64_t al = f->size; memcpy(hdr + 48, &al, 8); }  /* AllocationSize */
    { uint32_t at = 0x80;    memcpy(hdr + 56, &at, 4); }  /* FILE_ATTRIBUTE_NORMAL */
    { uint32_t nl = (uint32_t)(nlen * 2); memcpy(hdr + 60, &nl, 4); }
    if (c->mem.write(c->mem.user, args[5], hdr, sizeof(hdr)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    for (size_t k = 0; k < nlen; ++k) {
        uint16_t wc = (uint16_t)(unsigned char)f->name[k];
        if (c->mem.write(c->mem.user, args[5] + DAVE_FDI_HDR + k * 2, &wc, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    dave_ht_set_cursor(c->ht, h, (uint32_t)(i + 1));
    (void)iosb2(c, args[4], DAVE_STATUS_SUCCESS, need);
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
    dave_fs_file_t *f = (e->type == DAVE_OBJ_NULLDEV ||
                         e->type == DAVE_OBJ_DEVICE)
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
        { uint32_t at = f ? f->attrs : 0;
          if (f && f->is_dir) at |= 0x10u;       /* FILE_ATTRIBUTE_DIRECTORY */
          if (!at) at = 0x80u;                   /* FILE_ATTRIBUTE_NORMAL    */
          memcpy(b + 32, &at, 4); }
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
        const char *nm = f ? f->name : "";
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
        { uint32_t attr = f ? f->attrs : 0;
          if (f && f->is_dir) attr |= 0x10u;     /* DIRECTORY */
          if (!attr) attr = 0x80u;               /* NORMAL    */
          memcpy(a + 36, &attr, 4); }
        /* Standard · los mismos valores que la clase suelta, para que las dos
         * no puedan separarse. */
        if (f) { uint64_t sz = f->size;
                 memcpy(a + 40, &sz, 8); memcpy(a + 48, &sz, 8); }
        { uint32_t one = 1; memcpy(a + 56, &one, 4); }
        if (f && f->deleted) a[60] = 1;
        if (f && f->is_dir)  a[61] = 1;
        /* Internal · el numero de indice ES el obj_id del almacen · es lo
         * unico que daVE tiene que identifique al archivo y no al handle, que
         * es justo para lo que se usa este campo (ver si dos handles miran el
         * mismo archivo). */
        { uint64_t id = f ? f->obj_id : 0; memcpy(a + 64, &id, 8); }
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
        const char *nm = f ? f->name : "";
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
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
