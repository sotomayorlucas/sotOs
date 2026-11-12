/*
 * daVE · el ESPACIO DE NOMBRES del Object Manager · Hito 4, la mitad que faltaba
 *
 * LO QUE ESTE ARCHIVO ARREGLA, Y POR QUE ES UN SOLO SITIO
 *
 * El oraculo (wine/dlls/ntdll/tests/om.c) dedica `test_name_limits` a una
 * sola pregunta, repetida 109 veces sobre CATORCE tipos de objeto: dado un
 * OBJECT_ATTRIBUTES, ¿que NTSTATUS sale?  Antes de este archivo daVE fallaba
 * ~2100 de esas aserciones, y NO por los tipos que le faltaban: fallaba 102
 * veces en NtCreateEvent, que lleva implementado desde el Hito 2.
 *
 * El defecto era el de siempre con otra cara.  Cada Nt* leia el nombre por su
 * cuenta con `dave_nt_read_oa_name`, que solo sabia sacar caracteres — no
 * validaba `Length`, no miraba `RootDirectory`, no distinguia un puntero malo
 * de un nombre vacio.  Catorce sitios con catorce ideas parciales de la misma
 * regla; ninguno equivocado del todo, y el conjunto sin una sola respuesta
 * correcta.
 *
 * Aqui la regla se escribe UNA VEZ, en orden, y ese orden es observable:
 *
 *   1. atributos NULL          → crear: anonimo · abrir: INVALID_PARAMETER
 *   2. Length != sizeof(OA)    → INVALID_PARAMETER
 *   3. ObjectName NULL         → con raiz: NAME_INVALID
 *                                sin raiz: crear anonimo · abrir PATH_SYNTAX_BAD
 *   4. UNICODE_STRING ilegible → ACCESS_VIOLATION
 *   5. Buffer desalineado      → DATATYPE_MISALIGNMENT   (ANTES que el largo:
 *                                om.c:757 pasa Length=3 y espera esto)
 *   6. Length impar o > 0xFFFC → OBJECT_NAME_INVALID
 *   7. Buffer ilegible         → ACCESS_VIOLATION
 *   8. nombre vacio            → el objeto ES la raiz (o anonimo si no hay)
 *   9. raiz != 0 y nombre abs. → OBJECT_PATH_SYNTAX_BAD
 *  10. raiz == 0 y nombre rel. → OBJECT_PATH_SYNTAX_BAD
 *  11. `\\` o `\` final        → OBJECT_NAME_INVALID
 *  12. el padre no existe      → OBJECT_PATH_NOT_FOUND
 *
 * El orden importa porque el test lo mide: cambiar 5 por 6 convierte
 * DATATYPE_MISALIGNMENT en OBJECT_NAME_INVALID en 109 aserciones.
 *
 * EL TRUNCADO Y LA IDENTIDAD
 *
 * El oraculo crea nombres de 32766 caracteres.  daVE guarda 127.  Que dos
 * nombres largos distintos colapsen al mismo objeto no seria un detalle de
 * compatibilidad: seria una muestra encontrando un mutex que no es el suyo, y
 * el analisis viendo «ya habia otra copia» donde no la habia.
 *
 * Por eso la identidad son TRES cosas —prefijo, largo entero y hash— y no
 * solo el texto guardado.  El hash se calcula sobre los primeros
 * DAVE_OM_HASH_MAX bytes y no sobre el nombre entero: leer 64 KB carácter a
 * carácter catorce veces por iteración por 109 iteraciones es tiempo de
 * QEMU que la puerta no tiene.  La divergencia queda ANOTADA aqui y es
 * estrecha: dos nombres del mismo largo que coincidan en sus primeros 4096
 * bytes y difieran despues.  No es «no puede pasar»; es «se sabe cual es».
 *
 * LOS DIRECTORIOS NO GUARDAN HIJOS
 *
 * La pertenencia se deriva del nombre completo.  Una lista de hijos ademas
 * del nombre serian dos registros del mismo hecho, y se separarian en cuanto
 * un objeto muera por refcount sin avisar al padre — que es el camino normal.
 */
#include "object.h"
#include "io.h"
#include "except.h"   /* la prioridad del APC sobre el aviso · ver abajo */
#include "../nt_table.h"
#include <string.h>

#ifndef DAVE_STATUS_OBJECT_NAME_INVALID
#define DAVE_STATUS_OBJECT_NAME_INVALID    0xC0000033u
#endif
#define DAVE_STATUS_OBJECT_PATH_NOT_FOUND  0xC000003Au
#define DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD 0xC000003Bu
#define DAVE_STATUS_DATATYPE_MISALIGNMENT  0x80000002u
#define DAVE_STATUS_OBJECT_NAME_COLLISION  0xC0000035u

/* sizeof(OBJECT_ATTRIBUTES) en x64 · Length(4) pad(4) RootDirectory(8)
 * ObjectName(8) Attributes(4) pad(4) SecurityDescriptor(8) QoS(8) = 48.
 * Verificado contra um/winternl.h:213.  NT lo COMPRUEBA: un valor distinto es
 * INVALID_PARAMETER, y el oraculo recorre los 97 valores de 0 a 96. */
#define DAVE_OA_SIZE 48u

/* Cuanto del nombre entra en el hash · ver la cabecera. */
#define DAVE_OM_HASH_MAX 4096
/* Y en caracteres, ya convertido a ASCII. */
#define DAVE_OM_ASCII_MAX (DAVE_OM_HASH_MAX / 2)

/* OBJ_OPENIF · crear sobre uno que ya existe no es colision, es abrirlo. */
#define DAVE_OBJ_OPENIF    0x00000080u
/* `OBJ_OPENLINK` · «dame el ENLACE, no su destino».  Es la misma bandera que
 * el registro ya honra (ver reg.c), y aqui decide si la hoja se sigue. */
#define DAVE_OBJ_OPENLINK  0x00000100u
#define DAVE_OBJ_PERMANENT 0x00000010u
#define DAVE_STATUS_PRIVILEGE_NOT_HELD 0xC0000061u
/* `OBJ_CASE_INSENSITIVE` · winternl.h:3383.  NT compara \BaseNamedObjects
 * SENSIBLE a mayusculas por DEFECTO — esta bandera es la que lo apaga, y
 * kernel32 la manda siempre.  Ver el comentario grande en object.c:
 * `dave_objs_open_any_cs`/`_open_long_cs`/`_create_long_cs`. */
#define DAVE_OBJ_CASE_INSENSITIVE 0x00000040u

static uint16_t om_id(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

/* ── lo que sale de resolver un OBJECT_ATTRIBUTES ─────────────────────────*/
typedef struct {
    char     name[DAVE_NT_OBJ_NAME_MAX];  /* ruta COMPLETA, truncada */
    uint32_t name_stored;                 /* bytes de verdad en `name` */
    uint32_t name_len;                    /* largo de la ruta COMPLETA */
    uint32_t name_hash;
    uint32_t attributes;                  /* OBJ_* del OBJECT_ATTRIBUTES */
    int      anonymous;                   /* 1 = sin nombre */
    /* El objeto que ES la raiz, cuando el nombre viene vacio · abrir con
     * nombre vacio y RootDirectory es «dame OTRO handle a esto mismo», y es
     * donde sale OBJECT_TYPE_MISMATCH si el tipo no cuadra. */
    dave_nt_obj_t *root_self;
} dave_om_oa_t;

/* ── SEGUIR LOS ENLACES EN MEDIO DE LA RUTA ───────────────────────────────
 *
 * Un enlace simbolico se sigue cuando esta EN EL CAMINO y NO cuando es la
 * hoja.  La distincion no es un detalle: `NtOpenSymbolicLinkObject` existe
 * justamente para abrir el enlace mismo, y seguirlo tambien al final haria
 * que devolviera el objeto apuntado — que es otro objeto, con otro tipo.
 *
 * Esto es lo que hace que `\??\GLOBALROOT\DosDevices` llegue a
 * `\DosDevices`, y que `\??\GLOBALROOT\??\GLOBALROOT\…` anidado
 * converja en vez de perderse.  El tope de vueltas no es paranoia: dos
 * enlaces que se apunten entre si son un bucle, y sin tope el resolvedor se
 * queda ahi para siempre — un cuelgue que se diagnostica como «el sandbox no
 * arranca».
 *
 * Devuelve 1 si hubo alguna sustitucion, 0 si no, -1 si se paso del tope. */
#define DAVE_OM_LINK_MAX 16
static int om_follow_links(dave_io_ctx_t *c, char *path, size_t *plen, size_t cap)
{
    int changed = 0;
    for (int round = 0; ; ++round) {
        if (round >= DAVE_OM_LINK_MAX) return -1;
        /* EL LARGO VIENE DADO, no se deduce con strlen · un nombre NT puede
         * llevar un NUL en medio, y `strlen` lo cortaria ahi.  La primera
         * version lo deducia, y eso hacia que `…\wine_test` y
         * `…\wine_test\0` volvieran del resolvedor con el mismo largo — o
         * sea, colapsados en un solo objeto. */
        size_t l = *plen;
        /* Cada prefijo que termina en separador · de izquierda a derecha, y
         * SIN incluir la ruta entera: la hoja no se sigue. */
        int hit = 0;
        for (size_t i = 1; i < l; ++i) {
            if (path[i] != '\\') continue;
            char pre[DAVE_NT_OBJ_NAME_MAX];
            if (i >= sizeof(pre)) break;
            memcpy(pre, path, i); pre[i] = 0;
            dave_nt_obj_t *o = dave_objs_open_any(c->objs, pre, (uint32_t)i,
                                                  (uint32_t)i,
                                                  dave_objs_name_hash(pre, i));
            if (!o || o->type != DAVE_OBJ_SYMLINK || !o->sym_set) continue;
            /* Sustituir el prefijo por el destino · el resto de la ruta se
             * conserva TAL CUAL, incluido su separador inicial. */
            size_t tl = strlen(o->sym_target);   /* los destinos SI son C */
            size_t rest = l - i;
            if (tl + rest + 1 > cap) return -1;
            char tmp[DAVE_NT_OBJ_NAME_MAX * 2 + 2];
            if (tl + rest + 1 > sizeof(tmp)) return -1;
            memcpy(tmp, o->sym_target, tl);
            memcpy(tmp + tl, path + i, rest);
            tmp[tl + rest] = 0;
            memcpy(path, tmp, tl + rest + 1);
            *plen = tl + rest;
            hit = 1; changed = 1;
            break;
        }
        if (!hit) return changed;
    }
}

/* ¿Existe el directorio padre de `full`?  Solo se puede comprobar cuando el
 * nombre NO vino truncado: de un nombre truncado no se sabe donde acaba el
 * padre, y decir que no existe rechazaria algo valido.  Se prefiere dejar
 * pasar, que es el error que NO inventa. */
static uint32_t om_parent_ok(dave_io_ctx_t *c, const char *n, uint32_t stored,
                             uint32_t name_len)
{
    if (name_len + 1 > DAVE_NT_OBJ_NAME_MAX) return DAVE_STATUS_SUCCESS;
    /* BAJO UN DISPOSITIVO DE TUBERIAS O MAILSLOTS NO HAY DIRECTORIOS · `\Device\MailSlot\R:\FRED` es un mailslot que se llama `R:\FRED`: el
     * nombre entero se lo queda el controlador y la barra de en medio no separa nada.  Es lo que mide file.c (nt_mailslot_test), y es tambien
     * como se nombran las tuberias con «carpeta» (`\\.\pipe\dir\x`).  El padre, entonces, es el dispositivo, y existe desde el arranque. */
    { static const char *const DEV[] = { "\\device\\namedpipe\\", "\\device\\mailslot\\" };
      for (unsigned k = 0; k < 2; ++k) {
          size_t dl = strlen(DEV[k]);
          if (stored <= dl) continue;
          int same = 1;
          for (size_t i = 0; i < dl && same; ++i) {
              char a = n[i], b = DEV[k][i];
              if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
              if (a != b) same = 0;
          }
          if (same) return DAVE_STATUS_SUCCESS;
      } }
    size_t l = stored;
    size_t cut = 0;
    for (size_t i = 0; i < l; ++i) if (n[i] == '\\') cut = i;
    if (cut == 0) return DAVE_STATUS_SUCCESS;     /* el padre es la raiz "\" */
    char parent[DAVE_NT_OBJ_NAME_MAX];
    memcpy(parent, n, cut); parent[cut] = 0;
    dave_nt_obj_t *d = dave_objs_open_any(c->objs, parent, (uint32_t)cut,
                                          (uint32_t)cut,
                                          dave_objs_name_hash(parent, cut));
    if (!d) return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
    /* Un enlace simbolico en mitad del camino SE SIGUE · es para lo que
     * existe.  Aqui basta con no rechazarlo: el nombre completo ya lleva el
     * texto del enlace y la identidad se decide por ese texto. */
    if (d->type != DAVE_OBJ_DIRECTORY && d->type != DAVE_OBJ_SYMLINK)
        return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
    return DAVE_STATUS_SUCCESS;
}

/* ── la escalera ──────────────────────────────────────────────────────────
 *
 * `for_open` vale 0 (crear), 1 (abrir) o 2 (abrir COMO ARCHIVO).  El tercero
 * existe por una sola diferencia y no es cosmetica: UNA BARRA FINAL.
 *
 * Para el gestor de objetos `\Device\NamedPipe\` es un nombre invalido — la
 * hoja esta vacia.  Para `NtOpenFile` es la forma NORMAL de nombrar un
 * directorio o un dispositivo, y el oraculo abre `\??\PIPE\` y
 * `\??\MAILSLOT\` asi (file.c:4675).  Son dos preguntas distintas sobre el
 * mismo nombre, igual que pasa con seguir o no el enlace de la hoja, y por eso
 * la diferencia viaja en el llamador. */
#define OM_FOR_CREATE 0
#define OM_FOR_OPEN   1
#define OM_FOR_FILE   2
static uint32_t om_resolve(dave_io_ctx_t *c, uint64_t oa, int for_open,
                           dave_om_oa_t *r)
{
    memset(r, 0, sizeof(*r));
    r->anonymous = 1;

    /* 1 · sin atributos. */
    if (!oa)
        return for_open ? DAVE_STATUS_INVALID_PARAMETER : DAVE_STATUS_SUCCESS;

    uint32_t oalen = 0;
    if (c->mem.read(c->mem.user, oa, &oalen, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    /* 2 · el tamaño declarado.  NT no lo usa para nada util: lo comprueba y
     * ya.  Aceptar cualquier valor es la clase de permisividad que hace que
     * un binario con una estructura mal armada «funcione» en daVE y se caiga
     * en Windows — el sentido contrario del que sirve. */
    if (oalen != DAVE_OA_SIZE) return DAVE_STATUS_INVALID_PARAMETER;

    uint64_t root = 0, us = 0;
    uint32_t attrs = 0;
    if (c->mem.read(c->mem.user, oa + 8,  &root,  8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, oa + 16, &us,    8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, oa + 24, &attrs, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    r->attributes = attrs;

    /* 3 · sin nombre. */
    if (!us) {
        if (root) return DAVE_STATUS_OBJECT_NAME_INVALID;
        return for_open ? DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD : DAVE_STATUS_SUCCESS;
    }

    /* 4 · la UNICODE_STRING. */
    uint16_t len = 0, maxlen = 0;
    uint64_t buf = 0;
    if (c->mem.read(c->mem.user, us,     &len,    2) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, us + 2, &maxlen, 2) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, us + 8, &buf,    8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    (void)maxlen;

    if (len) {
        /* 5 · ANTES que el largo.  om.c:757 pasa un Buffer desalineado CON
         * Length impar y espera DATATYPE_MISALIGNMENT, no NAME_INVALID: NT
         * mira la alineacion primero.  Al reves, la misma implementacion
         * devuelve el otro codigo en 109 aserciones. */
        if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;
        if (buf & 1u) return DAVE_STATUS_DATATYPE_MISALIGNMENT;
        /* 6 · el largo es en BYTES y de caracteres de 16 bits: impar es
         * imposible.  0xFFFC es el tope de NT (om.c:734 lo mide con 65532
         * valido y 65534 invalido). */
        if (len & 1u) return DAVE_STATUS_OBJECT_NAME_INVALID;
        if (len > 0xFFFCu) return DAVE_STATUS_OBJECT_NAME_INVALID;
    }

    /* 8 · nombre vacio · el objeto ES la raiz… AL ABRIR.
     *
     * AL CREAR, en cambio, un nombre vacio quiere decir ANONIMO, y entonces
     * la raiz NO SE MIRA SIQUIERA.  Tiene sentido: una raiz sirve para
     * resolver un nombre relativo, y aqui no hay nombre que resolver.
     *
     * El oraculo lo comprueba de la forma mas directa posible: crea catorce
     * tipos de objeto con nombre vacio y `RootDirectory` = 0xdeadbeef, y
     * espera EXITO en los catorce (om.c:646 y siguientes).  daVE validaba el
     * handle primero y contestaba INVALID_HANDLE — o sea que rechazaba por
     * una raiz que no iba a usar. */
    if (!len) {
        if (!for_open) return DAVE_STATUS_SUCCESS;   /* anonimo · sin raiz */
        if (!root) return DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD;
        const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)root);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        /* Y LA RAIZ SIGUE TENIENDO QUE SER UN DIRECTORIO · es la MISMA regla
         * que ya se aplica cuando hay nombre (mas abajo, al armar la ruta
         * completa), y aplicarla en un sitio y no en el otro es como una
         * regla se parte en dos.
         *
         * El efecto se ve: abrir un mutant con `RootDirectory` = el handle
         * de OTRO mutant y nombre vacio daba exito —«el objeto es la raiz, y
         * la raiz es un mutant, coincide»— cuando NT contesta
         * OBJECT_TYPE_MISMATCH porque ahi no puede ir un mutant
         * (om.c:651). */
        if (e->type != DAVE_OBJ_DIRECTORY)
            return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
        if (!o) return DAVE_STATUS_INVALID_HANDLE;
        r->root_self = o;
        r->anonymous = 0;
        return DAVE_STATUS_SUCCESS;
    }

    /* 7 · leer el texto.  De golpe y no caracter a caracter: el oraculo pasa
     * nombres de 65532 bytes y 14 tipos por 109 iteraciones son 200 millones
     * de lecturas de 2 bytes que la puerta no aguanta. */
    size_t nbytes = len;
    if (nbytes > DAVE_OM_HASH_MAX) nbytes = DAVE_OM_HASH_MAX;
    static uint8_t wbuf[DAVE_OM_HASH_MAX];
    if (c->mem.read(c->mem.user, buf, wbuf, nbytes) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    /* Y el ULTIMO caracter, aunque quede fuera del trozo leido: un puntero
     * que empieza bien y acaba en pagina no mapeada tiene que dar
     * ACCESS_VIOLATION, y leyendo solo el principio pasaria por bueno. */
    if ((size_t)len > nbytes) {
        uint16_t last = 0;
        if (c->mem.read(c->mem.user, buf + len - 2, &last, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }

    /* UTF-16 → ASCII · lo mismo que hacia sync.c, y por la misma razon: lo
     * unico que daVE hace con el nombre es compararlo.
     *
     * La conversion va a un buffer GRANDE y el truncado ocurre despues.  Al
     * reves —convertir directo al hueco de 128— el hash saldria del nombre
     * truncado, y dos rutas que difieren en el caracter 200 tendrian el mismo
     * hash Y el mismo largo guardado: exactamente la fusion de identidades
     * que el hash existe para impedir. */
    static char ascii[DAVE_OM_ASCII_MAX + 1];
    size_t chars = nbytes / 2;
    if (chars > DAVE_OM_ASCII_MAX) chars = DAVE_OM_ASCII_MAX;
    int abs_name = 0, bad_sep = 0;
    char prev = 0;
    for (size_t i = 0; i < chars; ++i) {
        uint16_t wc = (uint16_t)(wbuf[i*2] | ((uint16_t)wbuf[i*2+1] << 8));
        char ch = (wc < 0x80) ? (char)wc : '?';
        if (i == 0) abs_name = (ch == '\\');
        /* 11 · dos separadores seguidos.  Se detecta al VUELO y no despues:
         * el nombre truncado no llevaria la prueba. */
        if (ch == '\\' && prev == '\\') bad_sep = 1;
        prev = ch;
        ascii[i] = ch;
    }
    ascii[chars] = 0;

    /* El separador final · se mira sobre el ULTIMO caracter real, que con un
     * nombre truncado no es el ultimo convertido. */
    int trailing = 0;
    if ((size_t)len <= DAVE_OM_HASH_MAX) trailing = (chars && ascii[chars-1] == '\\');
    else {
        uint16_t last = 0;
        if (c->mem.read(c->mem.user, buf + len - 2, &last, 2) == 0)
            trailing = (last == '\\');
    }

    /* 9 y 10 · absoluto vs relativo.  UNA regla: el nombre es absoluto si y
     * solo si NO hay raiz.  Las dos violaciones dan el mismo codigo porque en
     * NT son el mismo error — la ruta no se puede empezar a andar. */
    if (root && abs_name)   return DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD;
    if (!root && !abs_name) return DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD;
    if (bad_sep) return DAVE_STATUS_OBJECT_NAME_INVALID;

    /* La RUTA COMPLETA · raiz + separador + nombre, armada ENTERA antes de
     * truncar.  El largo y el hash salen de aqui; `r->name` se queda con lo
     * que quepa.  Ver el comentario de arriba: armarla al reves funde
     * identidades. */
    static char full[DAVE_NT_OBJ_NAME_MAX + DAVE_OM_ASCII_MAX + 2];
    size_t nf = 0;
    if (root) {
        /* La raiz, si la hay · tiene que ser un DIRECTORIO.  Un handle a un
         * enlace simbolico no vale, y el oraculo lo mide explicitamente
         * (om.c:773): abrir CUALQUIER tipo bajo un symlink da
         * OBJECT_TYPE_MISMATCH. */
        const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)root);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        if (e->type != DAVE_OBJ_DIRECTORY) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        dave_nt_obj_t *d = dave_objs_by_id(c->objs, e->obj_id);
        if (!d) return DAVE_STATUS_INVALID_HANDLE;
        size_t dl = d->name_stored;
        memcpy(full, d->name, dl); nf = dl;
        /* La raiz "\" ya acaba en separador · meter otro haria "\\algo", que
         * es justo el nombre invalido que acabamos de rechazar arriba. */
        if (nf && full[nf-1] != '\\') full[nf++] = '\\';
    }
    memcpy(full + nf, ascii, chars); nf += chars;
    full[nf] = 0;

    /* Los enlaces del CAMINO se siguen antes de que el nombre tenga
     * identidad: el largo y el hash son de la ruta RESUELTA, no de la que
     * escribio el programa.  Al reves, `\??\GLOBALROOT\DosDevices` y
     * `\DosDevices` serian dos objetos distintos con el mismo destino, que
     * es justo la fusion que el oraculo comprueba que NO pasa. */
    if (nf + 1 <= sizeof(full)) {
        if (om_follow_links(c, full, &nf, sizeof(full)) < 0)
            return DAVE_STATUS_OBJECT_PATH_NOT_FOUND;
    }

    uint32_t full_len = (uint32_t)nf;
    uint32_t hash = dave_objs_name_hash(full, nf);
    /* El largo REAL cuando el nombre no cupo en el trozo leido · es la unica
     * parte de la identidad que sobrevive al truncado intacta. */
    if ((size_t)(len / 2) > chars) full_len += (uint32_t)((len / 2) - chars);

    size_t keep = nf;
    if (keep >= DAVE_NT_OBJ_NAME_MAX) keep = DAVE_NT_OBJ_NAME_MAX - 1;
    memcpy(r->name, full, keep); r->name[keep] = 0;
    r->name_stored = (uint32_t)keep;

    /* Abriendo un ARCHIVO, la barra final NO es un error: es como se nombra
     * un directorio o un dispositivo, y asi abre el oraculo `\??\PIPE\`.
     *
     * Solo cuando el nombre entero esta aqui · si se trunco, la barra que se
     * vio no es la que hay en el buffer y recortar a ciegas cambiaria OTRO
     * nombre, que es peor que no recortar ninguno. */
    if (trailing && for_open == OM_FOR_FILE && full_len == (uint32_t)nf) {
        while (nf > 1 && full[nf-1] == '\\') full[--nf] = 0;
        full_len = (uint32_t)nf;
        hash = dave_objs_name_hash(full, nf);
        keep = nf;
        if (keep >= DAVE_NT_OBJ_NAME_MAX) keep = DAVE_NT_OBJ_NAME_MAX - 1;
        memcpy(r->name, full, keep); r->name[keep] = 0;
        r->name_stored = (uint32_t)keep;
        trailing = 0;
    }
    if (trailing) {
        /* Un separador final es NAME_INVALID… salvo que el padre tampoco
         * exista, y entonces gana PATH_NOT_FOUND.  No es un capricho: NT anda
         * la ruta antes de mirar la hoja, y el oraculo lo mide con los dos
         * casos seguidos (om.c:1172 y :1173). */
        uint32_t pst = om_parent_ok(c, r->name, r->name_stored, full_len);
        if (pst != DAVE_STATUS_SUCCESS) return pst;
        return DAVE_STATUS_OBJECT_NAME_INVALID;
    }

    r->name_len  = full_len;
    r->name_hash = hash;
    r->anonymous = 0;
    return DAVE_STATUS_SUCCESS;
}

/* ── crear / abrir, para CUALQUIER tipo ───────────────────────────────────*/
uint32_t dave_om_create(dave_io_ctx_t *c, const uint64_t *args,
                        dave_obj_type_t type, const char *ntname,
                        dave_nt_obj_t **out_obj)
{ return dave_om_create_ex(c, args, type, ntname, 0, out_obj); }

/* `need_name` · los objetos del espacio de nombres de ARCHIVOS no pueden ser
 * anonimos.  Un evento sin nombre es normal —es el caso habitual—; una tuberia
 * sin nombre no existe, y NT contesta lo mismo que contestaria a un `open`:
 * PATH_SYNTAX_BAD si no hay por donde empezar la ruta, INVALID_PARAMETER si ni
 * siquiera hay atributos.
 *
 * Es UN parametro y no una segunda escalera: los doce peldaños son los mismos
 * y el unico que cambia es el octavo. */
/* ── UN OPEN QUE FALLA DEJA EL HANDLE EN CERO ────────────────────────────
 *
 * NT escribe el handle de salida ANTES de nada: cero primero, el valor real
 * al final.  Un llamador que mire el handle en vez del NTSTATUS —que es mas
 * comun de lo que deberia— usaria lo que tenia en la variable, y el oraculo
 * lo mide poniendo `0xdeadbeef` ahi a proposito (om.c:820).
 *
 * Y tiene un segundo efecto que NO es accidental: si el puntero de salida es
 * malo, se descubre AQUI, con ACCESS_VIOLATION, antes de crear nada.  Un
 * objeto creado y despues no entregable seria una fuga sin nombre. */
static uint32_t om_clear_out(dave_io_ctx_t *c, uint64_t out_ptr)
{
    dave_handle_t z = 0;
    if (!out_ptr) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, out_ptr, &z, sizeof(z)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_om_create_ex(dave_io_ctx_t *c, const uint64_t *args,
                           dave_obj_type_t type, const char *ntname,
                           int need_name, dave_nt_obj_t **out_obj)
{
    if (out_obj) *out_obj = NULL;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t st = om_clear_out(c, args[0]);   /* ver `om_clear_out` */
    if (st != DAVE_STATUS_SUCCESS) return st;

    dave_om_oa_t r;
    st = om_resolve(c, args[2], need_name, &r);
    if (st != DAVE_STATUS_SUCCESS) return st;
    /* NT compara sensible a mayusculas SALVO que el cliente pida lo
     * contrario · ver el comentario grande en object.c. */
    int cs = !(r.attributes & DAVE_OBJ_CASE_INSENSITIVE);

    /* ── UN OBJETO PERMANENTE NECESITA UN PRIVILEGIO ────────────────────
     *
     * `OBJ_PERMANENT` hace que el objeto sobreviva al cierre del ultimo
     * handle — o sea, que nadie pueda quitarlo del espacio de nombres.  NT lo
     * protege con `SeCreatePermanentPrivilege`, que un proceso normal tiene
     * DESHABILITADO.
     *
     * daVE no modela privilegios, y la respuesta honesta de un proceso que
     * nunca ajusto su token es exactamente esa: PRIVILEGE_NOT_HELD.  Darlo
     * por bueno seria dejar que una muestra plante un objeto que el sandbox
     * no puede limpiar, y que el analisis de la caja siguiente lo encuentre
     * sin saber de donde salio.
     *
     * El oraculo lo calcula igual: intenta habilitar el privilegio, no puede,
     * y espera PRIVILEGE_NOT_HELD en todas las filas (om.c:3276). */
    if (r.attributes & DAVE_OBJ_PERMANENT)
        return DAVE_STATUS_PRIVILEGE_NOT_HELD;

    /* Crear pidiendo CERO derechos sobre un nombre QUE YA EXISTE es lo mismo
     * que abrirlo — y abrir con cero es ACCESS_DENIED (ver `dave_om_open`).
     * Sobre un nombre LIBRE si funciona: ahi no hay nada que proteger
     * todavia, y el oraculo lo comprueba en la linea de al lado
     * (om.c:3507). */
    if (args[1] == 0 && !r.anonymous && !r.root_self && r.name_stored) {
        dave_nt_obj_t *prev = cs
            ? dave_objs_open_any_cs(c->objs, r.name, r.name_stored, r.name_len, r.name_hash)
            : dave_objs_open_any(c->objs, r.name, r.name_stored, r.name_len, r.name_hash);
        if (prev) return DAVE_STATUS_ACCESS_DENIED;
    }

    dave_nt_obj_t *o = NULL;
    int existed = 0;

    if (r.root_self) {
        /* Crear con nombre vacio sobre una raiz: es la raiz misma. */
        if (r.root_self->type != type) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        o = r.root_self; o->refs++; existed = 1;
    } else if (r.anonymous) {
        o = dave_objs_create(c->objs, type, NULL, &existed);
    } else {
        st = om_parent_ok(c, r.name, r.name_stored, r.name_len);
        if (st != DAVE_STATUS_SUCCESS) return st;
        /* Un nombre ya usado POR OTRO TIPO es una colision, no un objeto del
         * tipo pedido.  Sin esto, `\BaseNamedObjects\Local` —que es un
         * enlace— se dejaria crear otra vez como evento, y el enlace
         * desapareceria del namespace por debajo. */
        dave_nt_obj_t *other = cs
            ? dave_objs_open_any_cs(c->objs, r.name, r.name_stored, r.name_len, r.name_hash)
            : dave_objs_open_any(c->objs, r.name, r.name_stored, r.name_len, r.name_hash);
        if (other && other->type != type)
            return DAVE_STATUS_OBJECT_NAME_COLLISION;
        o = cs
            ? dave_objs_create_long_cs(c->objs, type, r.name, r.name_stored,
                                       r.name_len, r.name_hash, &existed)
            : dave_objs_create_long(c->objs, type, r.name, r.name_stored,
                                    r.name_len, r.name_hash, &existed);
    }
    if (!o) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    if (out_obj) *out_obj = o;

    /* LOS OBJ_* SE GUARDAN EN EL HANDLE, no se tiran.
     *
     * `NtQueryObject(ObjectBasicInformation)` los devuelve, y el oraculo los
     * compara contra lo que el programa paso (om.c:3309).  Pasar cero aqui
     * hacia que un handle heredable dijera que no lo era — y la herencia es
     * justo el mecanismo por el que un proceso hijo recibe un handle sin
     * pedirlo, que es algo que daVE existe para ver. */
    dave_handle_t h = 0;
    st = dave_ht_create(c->ht, type, (uint64_t)(uintptr_t)o, o->obj_id,
                        (dave_access_t)args[1], r.attributes, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    if (r.attributes & DAVE_OBJ_PERMANENT) o->permanent = 1;

    if (c->prov) {
        dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
        ev.subj_pid = c->pid; ev.subj_tid = c->tid;
        ev.nt_id = om_id(ntname);
        ev.pred = DAVE_PRED_CREATE;
        ev.objkind = DAVE_OBJK_STO;
        ev.object = o->obj_id;
        ev.status = existed ? DAVE_STATUS_OBJECT_NAME_EXISTS : DAVE_STATUS_SUCCESS;
        ev.extra = (uint64_t)existed;
        ev.timestamp = c->prov->next_seq;
        dave_prov_emit(c->prov, &ev);
    }
    return existed ? DAVE_STATUS_OBJECT_NAME_EXISTS : DAVE_STATUS_SUCCESS;
}

uint32_t dave_om_open(dave_io_ctx_t *c, const uint64_t *args,
                      dave_obj_type_t type, dave_nt_obj_t **out_obj)
{
    if (out_obj) *out_obj = NULL;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t st = om_clear_out(c, args[0]);   /* ver `om_clear_out` */
    if (st != DAVE_STATUS_SUCCESS) return st;

    dave_om_oa_t r;
    st = om_resolve(c, args[2], 1, &r);
    if (st != DAVE_STATUS_SUCCESS) return st;
    int cs = !(r.attributes & DAVE_OBJ_CASE_INSENSITIVE);

    dave_nt_obj_t *o = NULL;
    if (r.root_self) {
        if (r.root_self->type != type) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        o = r.root_self;
    } else if (r.anonymous) {
        return DAVE_STATUS_OBJECT_PATH_SYNTAX_BAD;
    } else {
        /* Se busca SIN filtrar por tipo y el tipo se comprueba despues.
         * Filtrando, un nombre que existe con otro tipo daria
         * OBJECT_NAME_NOT_FOUND —«no hay nada ahi»— cuando la verdad es que
         * hay algo y es de otra clase.  NT dice TYPE_MISMATCH, y la
         * diferencia es la que usa un programa para saber si el nombre esta
         * libre. */
        o = cs
            ? dave_objs_open_any_cs(c->objs, r.name, r.name_stored, r.name_len, r.name_hash)
            : dave_objs_open_any(c->objs, r.name, r.name_stored, r.name_len, r.name_hash);
        if (!o) {
            st = om_parent_ok(c, r.name, r.name_stored, r.name_len);
            if (st != DAVE_STATUS_SUCCESS) return st;
            return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        /* ── EL ENLACE DE LA HOJA SI SE SIGUE, SALVO QUE PIDAN LO
         *    CONTRARIO ────────────────────────────────────────────────────
         *
         * daVE no lo seguia NUNCA, y ese era el error: la regla «la hoja no
         * se sigue» es de `NtOpenSymbolicLinkObject`, que existe justamente
         * para abrir el enlace MISMO, y de `OBJ_OPENLINK`, que es la forma de
         * pedir lo mismo desde cualquier otra.  Para todo lo demas NT lo
         * sigue — es lo que hace que `\Sessions\N\BaseNamedObjects` y
         * `\BaseNamedObjects\Session\N` sean la misma carpeta.
         *
         * Aplicarlo a todo era, otra vez, una regla estirada mas alla de
         * donde valia: `dave_om_open_device` ya llevaba anotada la misma
         * excepcion para los archivos, y una excepcion que aparece dos veces
         * es la senal de que la regla estaba al reves. */
        if (o->type == DAVE_OBJ_SYMLINK && type != DAVE_OBJ_SYMLINK &&
            !(r.attributes & DAVE_OBJ_OPENLINK) && o->sym_set) {
            size_t tl = 0;
            while (o->sym_target[tl]) ++tl;
            if (tl) {
                dave_nt_obj_t *t = dave_objs_open_any(
                    c->objs, o->sym_target, (uint32_t)tl, (uint32_t)tl,
                    dave_objs_name_hash(o->sym_target, tl));
                if (!t) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
                o = t;
            }
        }
        if (o->type != type) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        /* ── ABRIR PIDIENDO CERO DERECHOS ES ACCESS_DENIED ───────────────
         *
         * `DesiredAccess == 0` no significa «dame lo que haya»: significa que
         * el llamador no pide NINGUN derecho, y la comprobacion de seguridad
         * de NT no concede un handle que no sirve para nada.
         *
         * La distincion importa porque un handle con acceso cero SI existe
         * como referencia —cuenta para que el objeto siga vivo— y devolverlo
         * le daria a una muestra una forma de mantener un objeto con nombre
         * sin pedir un solo permiso.  El oraculo lo comprueba sobre cinco
         * tipos distintos (om.c:3500 y siguientes). */
        if (args[1] == 0) return DAVE_STATUS_ACCESS_DENIED;
    }
    o->refs++;
    if (out_obj) *out_obj = o;

    dave_handle_t h = 0;
    st = dave_ht_create(c->ht, type, (uint64_t)(uintptr_t)o, o->obj_id,
                        (dave_access_t)args[1], r.attributes, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── `NtCreateFile` SOBRE UN DISPOSITIVO NO ABRE UN ARCHIVO ──────────────
 *
 * `CreateFileA("\\\\.\\pipe\\algo")` no busca nada en el sistema de archivos:
 * el nombre pasa por `\??\pipe\algo`, un enlace simbolico lo lleva a
 * `\Device\NamedPipe\algo` y el objeto que hay ahi es el que se abre.  En NT
 * eso lo hace la RUTINA DE ANALISIS del dispositivo; aqui lo hace esta
 * funcion, y vive en om.c A PROPOSITO.
 *
 * Podria haber vivido en file.c con un `if` sobre el prefijo, y habria sido
 * la segunda copia del mapa del espacio de nombres — el dia que el enlace
 * cambie, `NtCreateFile` seguiria creyendo lo de antes.  Aqui se resuelve con
 * el MISMO resolvedor que usa todo lo demas, enlaces incluidos.
 *
 * Devuelve:
 *   DAVE_STATUS_SUCCESS   · abierto, el handle ya esta escrito
 *   DAVE_OM_NOT_DEVICE    · el nombre no cae en un dispositivo · seguí con el
 *                           almacen de archivos
 *   cualquier otro        · era un dispositivo y fallo · ese es el estado */
#define DAVE_FILE_CREATED  2u
#define DAVE_FILE_OPENED   1u

static int om_prefix_is(const char *p, uint32_t n, const char *pre)
{
    uint32_t i = 0;
    for (; pre[i]; ++i) {
        if (i >= n) return 0;
        char a = p[i], b = pre[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
    }
    /* Tiene que terminar ahi o seguir con separador · si no, `\Device\NamedPipeX`
     * entraria por parecerse. */
    return i == n || p[i] == '\\';
}

uint32_t dave_om_open_device(dave_io_ctx_t *c, const uint64_t *args)
{
    if (!c || !c->objs || !args) return DAVE_OM_NOT_DEVICE;

    dave_om_oa_t r;
    if (om_resolve(c, args[2], OM_FOR_FILE, &r) != DAVE_STATUS_SUCCESS)
        return DAVE_OM_NOT_DEVICE;
    if (r.anonymous || r.root_self || !r.name_stored) return DAVE_OM_NOT_DEVICE;

    /* ── AQUI LA HOJA SI SE SIGUE ────────────────────────────────────────
     *
     * El resolvedor general NO sigue un enlace que sea la ultima componente,
     * y hace bien: `NtOpenSymbolicLinkObject` existe para abrir el enlace
     * MISMO.  Pero `NtCreateFile` no abre enlaces: abre lo que hay al final
     * del camino, y `\??\pipe` a secas tiene que llegar a
     * `\Device\NamedPipe`.
     *
     * Son dos preguntas distintas sobre el mismo nombre, y por eso la
     * diferencia vive en el llamador y no en el resolvedor. */
    {
        dave_nt_obj_t *lnk = dave_objs_open_any(c->objs, r.name, r.name_stored,
                                                r.name_len, r.name_hash);
        if (lnk && lnk->type == DAVE_OBJ_SYMLINK && lnk->sym_set) {
            size_t tl = 0;
            while (lnk->sym_target[tl]) ++tl;
            if (tl && tl < sizeof(r.name)) {
                memcpy(r.name, lnk->sym_target, tl);
                r.name[tl] = 0;
                r.name_stored = (uint32_t)tl;
                r.name_len    = (uint32_t)tl;
                r.name_hash   = dave_objs_name_hash(r.name, tl);
            }
        }
    }

    dave_obj_type_t want;
    if (om_prefix_is(r.name, r.name_stored, "\\device\\namedpipe"))
        want = DAVE_OBJ_NAMEDPIPE;
    else if (om_prefix_is(r.name, r.name_stored, "\\device\\mailslot"))
        want = DAVE_OBJ_MAILSLOT;
    else if (om_prefix_is(r.name, r.name_stored, "\\device\\null"))
        want = DAVE_OBJ_NULLDEV;
    else if (om_prefix_is(r.name, r.name_stored, "\\device\\mountpointmanager"))
        want = DAVE_OBJ_DEVICE;
    else
        return DAVE_OM_NOT_DEVICE;

    dave_nt_obj_t *o = dave_objs_open_any(c->objs, r.name, r.name_stored,
                                          r.name_len, r.name_hash);
    /* Un nombre bajo el dispositivo que NO existe es «no esta», no «no es un
     * dispositivo» · devolver NOT_DEVICE mandaria la busqueda al almacen de
     * archivos y ahi acabaria creando un archivo llamado como la tuberia. */
    if (!o) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;

    /* ── ABRIR EL DISPOSITIVO MISMO DA UN HANDLE DE ARCHIVO ──────────────
     *
     * `\??\pipe` a secas —sin nombre detras— abre `\Device\NamedPipe`, que
     * en el espacio de nombres es un DIRECTORIO.  Pero el handle que sale no
     * es de directorio: NT lo presenta como "File", igual que el de una
     * tuberia concreta, porque quien lo abrio fue `NtCreateFile`.
     *
     * El tipo del HANDLE y el tipo del OBJETO son dos cosas, y esta es
     * justamente la llamada donde se separan.  Por eso el handle se crea con
     * el tipo del dispositivo y no con el del objeto — y su nombre sigue
     * saliendo del almacen de objetos, que es donde esta. */
    dave_obj_type_t bind = o->type;
    if (o->type == DAVE_OBJ_DIRECTORY) bind = want;
    else if (o->type != want) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;

    o->refs++;
    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, bind, (uint64_t)(uintptr_t)o,
                                 o->obj_id, (dave_access_t)args[1],
                                 r.attributes, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    /* EL MODO SE GUARDA TAMBIEN AQUI · un dispositivo abierto con
     * `FILE_SYNCHRONOUS_IO_ALERT` tiene que contestar eso en
     * `FileModeInformation`, igual que un archivo (file.c:4681).  Olvidarlo
     * le decia al programa que su handle era asincrono cuando lo abrio
     * sincrono, que es la diferencia entre «la E/S avanza el puntero» y no. */
    dave_ht_set_file_mode(c->ht, h, DAVE_ARG_U32(args[8]) & DAVE_FILE_MODE_MASK);
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    /* El IO_STATUS_BLOCK · `NtCreateFile` lo lleva en args[3] y quien lo lea
     * tiene que ver FILE_OPENED, no la basura que traia. */
    if (args[3]) {
        uint64_t iosb[2] = { 0, DAVE_FILE_OPENED };
        if (c->mem.write(c->mem.user, args[3], iosb, sizeof(iosb)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* ── los handlers ─────────────────────────────────────────────────────────*/
#define OM_CREATE(fn, TYPE, NAME)                                            \
    static uint32_t fn(void *ctx, const uint64_t *args, uint64_t *out)       \
    { (void)out; return dave_om_create(ctx, args, TYPE, NAME, NULL); }
#define OM_OPEN(fn, TYPE)                                                    \
    static uint32_t fn(void *ctx, const uint64_t *args, uint64_t *out)       \
    { (void)out; return dave_om_open(ctx, args, TYPE, NULL); }

OM_CREATE(nt_create_directory, DAVE_OBJ_DIRECTORY, "NtCreateDirectoryObject")
OM_OPEN  (nt_open_directory,   DAVE_OBJ_DIRECTORY)
OM_CREATE(nt_create_job,       DAVE_OBJ_JOB,        "NtCreateJobObject")
OM_OPEN  (nt_open_job,         DAVE_OBJ_JOB)
OM_CREATE(nt_create_completion,DAVE_OBJ_COMPLETION, "NtCreateIoCompletion")
OM_OPEN  (nt_open_completion,  DAVE_OBJ_COMPLETION)
OM_CREATE(nt_create_keyed,     DAVE_OBJ_KEYEDEVENT, "NtCreateKeyedEvent")
OM_OPEN  (nt_open_keyed,       DAVE_OBJ_KEYEDEVENT)
OM_OPEN  (nt_open_symlink,     DAVE_OBJ_SYMLINK)

/* NtCreateTimer(TimerHandle, Access, ObjectAttributes, TimerType)
 *
 * El tipo se valida ANTES de crear nada · mismo hallazgo que en NtCreateEvent
 * (sync.c:77): un valor que no es Notification ni Synchronization es
 * INVALID_PARAMETER, y aceptarlo en silencio da un objeto con una semantica
 * que el programa no pidio. */
static uint32_t nt_create_timer(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t ttype = DAVE_ARG_U32(args[3]);
    if (ttype > 1) {
        /* Pero NO antes que el puntero malo: con un OBJECT_ATTRIBUTES
         * ilegible NT contesta ACCESS_VIOLATION aunque el tipo tambien sea
         * malo, y el oraculo lo mide (om.c:527 acepta AV cuando
         * create_expect lo es). */
        dave_om_oa_t r;
        uint32_t st = om_resolve(c, args[2], 0, &r);
        if (st == DAVE_STATUS_ACCESS_VIOLATION) return st;
        return DAVE_STATUS_INVALID_PARAMETER;
    }
    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_om_create(c, args, DAVE_OBJ_TIMER, "NtCreateTimer", &o);
    if (o && (st == DAVE_STATUS_SUCCESS)) {
        o->manual_reset = (ttype == 0);   /* NotificationTimer = manual */
        o->signaled = 0;
    }
    return st;
}
OM_OPEN(nt_open_timer, DAVE_OBJ_TIMER)

/* NtCreateSymbolicLinkObject(Handle, Access, ObjectAttributes, TargetName)
 *
 * El destino es una UNICODE_STRING y NT la valida: `MaximumLength` a cero con
 * `Length` no nulo es INVALID_PARAMETER (om.c:614).  Es la comprobacion que
 * distingue una cadena armada de una que solo apunta a algo. */
static uint32_t nt_create_symlink(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* El OBJECT_ATTRIBUTES manda · un puntero malo ahi gana sobre un destino
     * malo, igual que en NtCreateTimer. */
    dave_om_oa_t probe;
    uint32_t pst = om_resolve(c, args[2], 0, &probe);
    if (pst == DAVE_STATUS_ACCESS_VIOLATION) return pst;

    uint16_t tlen = 0, tmax = 0;
    uint64_t tbuf = 0;
    if (!args[3]) return DAVE_STATUS_INVALID_PARAMETER;
    if (c->mem.read(c->mem.user, args[3],     &tlen, 2) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[3] + 2, &tmax, 2) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[3] + 8, &tbuf, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (tlen == 0 || tmax < tlen || !tbuf) return DAVE_STATUS_INVALID_PARAMETER;

    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_om_create(c, args, DAVE_OBJ_SYMLINK,
                                 "NtCreateSymbolicLinkObject", &o);
    if (o && (st == DAVE_STATUS_SUCCESS || st == DAVE_STATUS_OBJECT_NAME_EXISTS)) {
        size_t n = tlen / 2;
        if (n >= DAVE_NT_OBJ_NAME_MAX) n = DAVE_NT_OBJ_NAME_MAX - 1;
        for (size_t i = 0; i < n; ++i) {
            uint16_t wc = 0;
            if (c->mem.read(c->mem.user, tbuf + i * 2, &wc, 2) != 0) break;
            o->sym_target[i] = (wc < 0x80) ? (char)wc : '?';
        }
        o->sym_target[n] = 0;
    }
    return st;
}

/* NtQuerySymbolicLinkObject(Handle, LinkTarget, ReturnedLength) */
static uint32_t nt_query_symlink(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_SYMLINK) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    uint32_t st = dave_ht_check_access(c->ht, (dave_handle_t)args[0],
                                       DAVE_SYMBOLIC_LINK_QUERY);
    if (st != DAVE_STATUS_SUCCESS) return st;
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) return DAVE_STATUS_INVALID_HANDLE;
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* El destino se escribe EN el Buffer que el llamante ya puso · no detras
     * de la estructura.  Es distinto de `dave_nt_put_unicode_string` a
     * proposito: aqui la cadena la arma el cliente y NT solo la rellena, y
     * escribir detras de la estructura pisaria memoria suya. */
    uint16_t maxlen = 0;
    uint64_t buf = 0;
    if (c->mem.read(c->mem.user, args[1] + 2, &maxlen, 2) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[1] + 8, &buf,    8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;

    size_t n = strlen(o->sym_target);
    uint32_t need = (uint32_t)(n * 2 + 2);       /* con el NUL, como NT */
    if (args[2]) {
        uint32_t rl = need;
        if (c->mem.write(c->mem.user, args[2], &rl, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    if (maxlen < n * 2) return DAVE_STATUS_BUFFER_TOO_SMALL;
    if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(uint8_t)o->sym_target[i];
        if (c->mem.write(c->mem.user, buf + i * 2, &wc, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    uint16_t z = 0;
    if (n * 2 + 2 <= maxlen) c->mem.write(c->mem.user, buf + n * 2, &z, 2);
    uint16_t wlen = (uint16_t)(n * 2);
    if (c->mem.write(c->mem.user, args[1], &wlen, 2) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtCreateDebugObject(Handle, Access, ObjectAttributes, Flags)
 *
 * Solo el bit 1 (DEBUG_KILL_ON_CLOSE) es valido · cualquier otro es
 * INVALID_PARAMETER, y el oraculo lo mide con 0xdead (om.c:620). */
static uint32_t nt_create_debug(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (DAVE_ARG_U32(args[3]) & ~1u) {
        dave_om_oa_t r;
        uint32_t st = om_resolve(c, args[2], 0, &r);
        if (st == DAVE_STATUS_ACCESS_VIOLATION) return st;
        return DAVE_STATUS_INVALID_PARAMETER;
    }
    return dave_om_create(c, args, DAVE_OBJ_DEBUG, "NtCreateDebugObject", NULL);
}

/* NtCompareObjects(FirstHandle, SecondHandle) · SUCCESS si los dos handles
 * nombran el MISMO objeto.  Se compara el obj_id y no el puntero: una ranura
 * reusada tendria el mismo puntero y otro objeto, que es el defecto que la
 * generacion existe para cortar. */
static uint32_t nt_compare_objects(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* Los PSEUDO-handles no estan en la tabla · -1 es «este proceso» y -2
     * «este hilo», y no son entradas: son constantes que el kernel entiende.
     * Buscarlos en la tabla daria INVALID_HANDLE sobre la comparacion mas
     * basica que hay — `NtCompareObjects(GetCurrentProcess(), self)` —, que
     * es la primera asercion de om.c:2560. */
    uint64_t ida = args[0], idb = args[1];
    int pseudo_a = (ida == DAVE_CURRENT_PROCESS || ida == DAVE_CURRENT_THREAD);
    int pseudo_b = (idb == DAVE_CURRENT_PROCESS || idb == DAVE_CURRENT_THREAD);
    uint64_t oa = 0, ob = 0;
    if (pseudo_a) oa = ida;
    else {
        const dave_handle_entry_t *a = dave_ht_lookup(c->ht, (dave_handle_t)ida);
        if (!a) return DAVE_STATUS_INVALID_HANDLE;
        oa = a->obj_id;
        /* Un handle real al proceso propio y el pseudo-handle nombran el
         * MISMO objeto · el test lo comprueba justo despues de duplicar
         * (om.c:2574).  Se normaliza al pseudo para que la comparacion sea
         * una sola igualdad y no una tabla de casos. */
        if (a->type == DAVE_OBJ_PROCESS && dave_nt_process_self(c, ida) == 1)
            oa = DAVE_CURRENT_PROCESS;
    }
    if (pseudo_b) ob = idb;
    else {
        const dave_handle_entry_t *b = dave_ht_lookup(c->ht, (dave_handle_t)idb);
        if (!b) return DAVE_STATUS_INVALID_HANDLE;
        ob = b->obj_id;
        if (b->type == DAVE_OBJ_PROCESS && dave_nt_process_self(c, idb) == 1)
            ob = DAVE_CURRENT_PROCESS;
    }
    return (oa == ob) ? DAVE_STATUS_SUCCESS : DAVE_STATUS_NOT_SAME_OBJECT;
}

/* ── NtQueryDirectoryObject ───────────────────────────────────────────────
 *
 * NtQueryDirectoryObject(DirectoryHandle, Buffer, Length, ReturnSingleEntry,
 *                        RestartScan, Context, ReturnLength)
 *
 * Es como un programa descubre QUE HAY en el espacio de nombres sin saber los
 * nombres de antemano.  Para daVE eso no es un accesorio: una muestra que
 * enumera `\BaseNamedObjects` esta buscando a las demas —o buscandose a si
 * misma—, y sin esta llamada el hecho no se observa, solo se pierde.
 *
 * LA PERTENENCIA SE DERIVA DEL NOMBRE.  Un directorio no guarda una lista de
 * hijos (ver object.h): es hijo lo que se llama `<dir>\<algo>` sin mas
 * separadores.  Por eso la enumeracion recorre el almacen y filtra, y por eso
 * no hay forma de que la lista y los objetos se separen.
 *
 * LO QUE NO SE TOCA CUANDO FALLA.  Con un handle invalido, `Context` y
 * `ReturnLength` quedan COMO ESTABAN — el oraculo lo comprueba dejandolos en
 * 0xdeadbeef y mirando que sigan ahi (om.c:2670).  Escribirlos igual parece
 * inofensivo; en el test de arriba fue lo que hizo que el programa leyera
 * `buffer[0x6f56df77]` y se llevara la corrida entera por delante. */
#define DAVE_DIRINFO_SIZE 32u   /* dos UNICODE_STRING de 16 en x64 */
#define DAVE_STATUS_NO_MORE_ENTRIES 0x8000001Au
/* MORE_ENTRIES es un EXITO (bit alto en 0), no un error · es la diferencia
 * entre «cabe a trozos» y «no cabe». */
#define DAVE_STATUS_MORE_ENTRIES    0x00000105u

/* La hoja de un nombre completo, o NULL si no es hijo DIRECTO de `dir`.
 *
 * `*leaflen` recibe cuantos bytes mide la hoja · un nombre con un NUL en
 * medio tiene una hoja mas larga que su `strlen`, y enumerarla corta la
 * mostraria truncada. */
static const char *om_child_leaf(const dave_nt_obj_t *o, const char *dir,
                                 size_t dl, size_t *leaflen)
{
    const char *full = o->name;
    size_t fl = o->name_stored;
    if (fl < dl) return NULL;
    if (memcmp(full, dir, dl) != 0) return NULL;
    /* La raiz "\" ya acaba en separador · sin este caso, "\Device" no seria
     * hijo de "\" porque se esperaria "\\Device". */
    const char *rest = full + dl;
    size_t rl = fl - dl;
    if (dl && dir[dl-1] != '\\') {
        if (!rl || *rest != '\\') return NULL;
        rest++; rl--;
    }
    if (!rl) return NULL;                    /* es el directorio mismo */
    for (size_t k = 0; k < rl; ++k) if (rest[k] == '\\') return NULL;  /* nieto */
    if (leaflen) *leaflen = rl;
    return rest;
}

/* Escribe una UNICODE_STRING que apunta a `str_at` · el texto va aparte. */
static int om_put_us(dave_io_ctx_t *c, uint64_t at, uint64_t str_at,
                     const char *txt, size_t n)
{
    uint16_t len = (uint16_t)(n * 2), maxl = (uint16_t)(n * 2 + 2);
    if (c->mem.write(c->mem.user, at + 0, &len,  2) != 0) return -1;
    if (c->mem.write(c->mem.user, at + 2, &maxl, 2) != 0) return -1;
    uint32_t pad = 0;
    if (c->mem.write(c->mem.user, at + 4, &pad, 4) != 0) return -1;
    if (c->mem.write(c->mem.user, at + 8, &str_at, 8) != 0) return -1;
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(uint8_t)txt[i];
        if (c->mem.write(c->mem.user, str_at + i * 2, &wc, 2) != 0) return -1;
    }
    uint16_t z = 0;
    return c->mem.write(c->mem.user, str_at + n * 2, &z, 2) != 0 ? -1 : 0;
}

static uint32_t nt_query_directory(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint64_t buf = args[1], blen = DAVE_ARG_U32(args[2]);
    int single = (int)(args[3] & 1), restart = (int)(args[4] & 1);
    uint64_t ctxp = args[5], rlp = args[6];

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;   /* sin tocar Context ni size */
    if (e->type != DAVE_OBJ_DIRECTORY) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    uint32_t st = dave_ht_check_access(c->ht, (dave_handle_t)args[0],
                                       DAVE_DIRECTORY_QUERY);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (!ctxp) return DAVE_STATUS_ACCESS_VIOLATION;  /* tampoco toca size */
    dave_nt_obj_t *d = dave_objs_by_id(c->objs, e->obj_id);
    if (!d) return DAVE_STATUS_INVALID_HANDLE;

    uint32_t pos = 0;
    if (!restart) {
        if (c->mem.read(c->mem.user, ctxp, &pos, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }

    size_t dl = d->name_stored;

    /* PRIMERA PASADA · cuantos hijos quedan y cuanto ocupa cada uno.
     *
     * Se cuenta ANTES de escribir porque los dos modos necesitan saberlo de
     * antemano: `ReturnSingleEntry` tiene que devolver el tamaño EXACTO con
     * un buffer de cero bytes (om.c:2726), y el modo multiple tiene que
     * decidir cuantas caben — y ninguna de las dos cosas se puede averiguar a
     * mitad de escribir. */
    int      idx[DAVE_NT_OBJ_MAX];
    uint32_t sz[DAVE_NT_OBJ_MAX];
    uint32_t n = 0, skipped = 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        if (!c->objs->o[i].in_use) continue;
        size_t ll = 0;
        const char *leaf = om_child_leaf(&c->objs->o[i], d->name, dl, &ll);
        if (!leaf) continue;
        if (skipped++ < pos) continue;
        const char *tn = dave_obj_type_name(c->objs->o[i].type);
        idx[n] = i;
        sz[n]  = (uint32_t)((ll + 1) * 2 + (strlen(tn) + 1) * 2);
        n++;
        if (single) break;
    }

    /* El terminador es UNA entrada a cero · va SIEMPRE, incluso cuando no hay
     * nada que enumerar.  Por eso «no queda nada» devuelve sizeof(info) y no
     * cero: el llamante necesita ver la entrada limpia para saber que paro. */
    if (!n) {
        if (rlp) { uint32_t r = DAVE_DIRINFO_SIZE;
                   if (c->mem.write(c->mem.user, rlp, &r, 4) != 0)
                       return DAVE_STATUS_ACCESS_VIOLATION; }
        if (blen >= DAVE_DIRINFO_SIZE && buf) {
            uint8_t zero[DAVE_DIRINFO_SIZE]; memset(zero, 0, sizeof(zero));
            c->mem.write(c->mem.user, buf, zero, sizeof(zero));
        }
        return DAVE_STATUS_NO_MORE_ENTRIES;
    }

    /* CUANTAS CABEN · y aqui los dos modos se separan de verdad.
     *
     * Con `ReturnSingleEntry`, que no quepa es un ERROR: BUFFER_TOO_SMALL con
     * el tamaño que haria falta, y Context SIN TOCAR.
     *
     * Sin el, que no quepa es NORMAL: se escriben las que entran y se
     * contesta STATUS_MORE_ENTRIES —un EXITO— con Context apuntando a la
     * siguiente.  Devolver BUFFER_TOO_SMALL en ese caso convierte una
     * enumeracion por trozos, que es como se enumera un directorio grande, en
     * un fallo duro; y el oraculo lo mide tres veces seguidas (om.c:2762,
     * :2773, :2785), incluido el caso de que NO quepa ni una. */
    uint32_t fit = 0, used = DAVE_DIRINFO_SIZE;   /* el terminador */
    for (uint32_t k = 0; k < n; ++k) {
        uint32_t next = used + DAVE_DIRINFO_SIZE + sz[k];
        if (next > blen) break;
        used = next; fit++;
    }

    if (single && fit < n) {
        if (rlp) { uint32_t r = 2 * DAVE_DIRINFO_SIZE + sz[0];
                   if (c->mem.write(c->mem.user, rlp, &r, 4) != 0)
                       return DAVE_STATUS_ACCESS_VIOLATION; }
        return DAVE_STATUS_BUFFER_TOO_SMALL;
    }

    /* Ni siquiera el terminador entra · se contesta igual con el tamaño que
     * haria falta para el, y sin escribir nada. */
    if (blen < DAVE_DIRINFO_SIZE) used = DAVE_DIRINFO_SIZE;

    /* SEGUNDA PASADA · escribir.  Los textos van DETRAS del arreglo de
     * entradas, que es donde los pone NT: el llamante recorre `info[i]` y el
     * terminador tiene que caer justo despues de la ultima. */
    if (fit && !buf) return DAVE_STATUS_ACCESS_VIOLATION;
    uint64_t slot = buf;
    uint64_t strp = buf + (uint64_t)(fit + 1) * DAVE_DIRINFO_SIZE;
    for (uint32_t k = 0; k < fit; ++k) {
        int i = idx[k];
        size_t nl = 0;
        const char *leaf = om_child_leaf(&c->objs->o[i], d->name, dl, &nl);
        const char *tn   = dave_obj_type_name(c->objs->o[i].type);
        size_t tl = strlen(tn);
        if (!leaf) continue;
        if (om_put_us(c, slot, strp, leaf, nl) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        strp += (nl + 1) * 2;
        if (om_put_us(c, slot + 16, strp, tn, tl) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        strp += (tl + 1) * 2;
        slot += DAVE_DIRINFO_SIZE;
    }
    if (blen >= DAVE_DIRINFO_SIZE && buf) {
        uint8_t zero[DAVE_DIRINFO_SIZE]; memset(zero, 0, sizeof(zero));
        if (c->mem.write(c->mem.user, slot, zero, sizeof(zero)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }

    uint32_t newpos = pos + fit;
    if (c->mem.write(c->mem.user, ctxp, &newpos, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (rlp) {
        if (c->mem.write(c->mem.user, rlp, &used, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return (fit < n) ? DAVE_STATUS_MORE_ENTRIES : DAVE_STATUS_SUCCESS;
}

/* NtMakePermanentObject / NtMakeTemporaryObject · las dos mitades del bit.
 *
 * Permanente = sobrevive al cierre de su ultimo handle.  Es como un programa
 * deja algo en el espacio de nombres para el que venga despues, y por eso se
 * modela de verdad en vez de contestar que si: un objeto que daVE destruya
 * cuando Windows lo habria dejado hace que la segunda copia de una muestra
 * crea que es la primera. */
/* Hacerlo permanente DESPUES pide el mismo privilegio · si una de las dos
 * puertas lo exigiera y la otra no, bastaria crear y despues marcar. */
static uint32_t om_set_permanent(dave_io_ctx_t *c, uint64_t h, int perm)
{
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) return DAVE_STATUS_INVALID_HANDLE;
    if (perm) return DAVE_STATUS_PRIVILEGE_NOT_HELD;   /* ver arriba */
    o->permanent = perm;
    /* Volverlo temporal NO lo destruye aqui aunque no queden handles: la
     * destruccion pasa por `dave_objs_release`, que es el unico sitio que
     * cuenta referencias.  Destruirlo desde aqui seria un SEGUNDO camino de
     * destruccion, y los dos caminos se separan. */
    return DAVE_STATUS_SUCCESS;
}
static uint32_t nt_make_permanent(void *ctx, const uint64_t *args, uint64_t *o)
{ (void)o; dave_io_ctx_t *c = ctx;
  if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
  return om_set_permanent(c, args[0], 1); }
static uint32_t nt_make_temporary(void *ctx, const uint64_t *args, uint64_t *o)
{ (void)o; dave_io_ctx_t *c = ctx;
  if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
  return om_set_permanent(c, args[0], 0); }

/* NtAllocateReserveObject(Handle, ObjectAttributes, Type)
 *
 * Aparta de antemano el hueco para UN APC o UNA entrada de completado, para
 * que encolarlo despues no pueda fallar por falta de memoria.  daVE no tiene
 * ese problema —su cola es un arreglo fijo— pero el OBJETO tiene que existir
 * igual: el programa se guarda el handle y lo pasa a NtQueueApcThreadEx, y un
 * handle que no existe convierte una ruta de exito en un error.
 *
 * NO ACEPTA NOMBRE.  Un objeto reservado es del proceso que lo pidio y no se
 * pone en el espacio de nombres; con `ObjectName` puesto NT contesta
 * OBJECT_NAME_INVALID aunque el nombre sea perfectamente valido. */
static uint32_t nt_alloc_reserve(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t kind = DAVE_ARG_U32(args[2]);
    if (kind > 1) return DAVE_STATUS_INVALID_PARAMETER;

    if (args[1]) {
        uint64_t us = 0;
        if (c->mem.read(c->mem.user, args[1] + 16, &us, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (us) return DAVE_STATUS_OBJECT_NAME_INVALID;
    }

    dave_obj_type_t t = kind ? DAVE_OBJ_IOC_RESERVE : DAVE_OBJ_APC_RESERVE;
    dave_nt_obj_t *o = dave_objs_create(c->objs, t, NULL, NULL);
    if (!o) return DAVE_STATUS_INSUFFICIENT_RESOURCES;

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, t, (uint64_t)(uintptr_t)o, o->obj_id,
                                 DAVE_STANDARD_RIGHTS_ALL, 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtCreateNamedPipeFile / NtCreateMailslotFile
 *
 * Los dos crean un objeto EN EL ESPACIO DE NOMBRES —`\Device\NamedPipe\…` y
 * `\Device\MailSlot\…`— y los dos devuelven un handle que NT presenta como
 * tipo "File".  daVE no modela todavia la SEMANTICA de una tuberia (el
 * tránsito de bytes, los modos de mensaje, el bloqueo del otro extremo): lo
 * que modela es su EXISTENCIA con nombre, que es la mitad observable.
 *
 * Y la mitad observable no es poca: `\\.\pipe\<algo>` es como una muestra
 * habla con su segunda etapa, y el NOMBRE de la tuberia es una firma tan
 * buena como la de un mutex.  Que exista en el namespace hace que se pueda
 * abrir, enumerar y contar; lo que no hace queda dicho aqui.
 *
 * El IO_STATUS_BLOCK se rellena · un programa que lee `iosb.Information` para
 * saber si creo o abrio recibe FILE_CREATED, y dejarlo sin tocar le da la
 * basura que traia. */
/* `disp` es la DISPOSICION · `FILE_OPEN` (1) exige que ya exista.  Un
 * mailslot no la lleva (siempre se crea) y por eso el llamador pasa 0.
 *
 * Sin esto, `NtCreateNamedPipeFile(FILE_OPEN)` sobre una tuberia que no
 * existe la CREABA y devolvia exito — el oraculo pide ahi
 * OBJECT_NAME_NOT_FOUND (om.c:382), y un programa que sondea si su segunda
 * etapa ya esta escuchando recibiria «si» siempre. */
static uint32_t om_create_file_obj(dave_io_ctx_t *c, const uint64_t *args,
                                   dave_obj_type_t type, const char *ntname,
                                   uint32_t disp)
{
    dave_nt_obj_t *o = NULL;
    if (disp == 1u /*FILE_OPEN*/) {
        /* Abrir y no crear · se resuelve el nombre y si no hay nada, se dice.
         * La ruta la arma el mismo resolvedor que usa el camino de creacion,
         * asi que los dos ven el mismo espacio de nombres. */
        (void)ntname;
        uint32_t st2 = dave_om_open(c, args, type, &o);
        if (st2 != DAVE_STATUS_SUCCESS) return st2;
        if (args[3]) {
            uint64_t iosb[2] = { 0, DAVE_FILE_OPENED };
            if (c->mem.write(c->mem.user, args[3], iosb, sizeof(iosb)) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        return DAVE_STATUS_SUCCESS;
    }
    /* El OBJECT_ATTRIBUTES va en args[2] y el IO_STATUS_BLOCK en args[3] ·
     * `dave_om_create_ex` mira args[0..2], que es el mismo layout que los
     * NtCreate* de objeto.  Coincide a proposito y esta escrito aqui. */
    uint32_t st = dave_om_create_ex(c, args, type, ntname, 1, &o);
    if (st != DAVE_STATUS_SUCCESS && st != DAVE_STATUS_OBJECT_NAME_EXISTS)
        return st;
    if (args[3]) {
        uint64_t iosb[2];
        iosb[0] = 0;                                   /* Status = SUCCESS */
        iosb[1] = (st == DAVE_STATUS_OBJECT_NAME_EXISTS) ? DAVE_FILE_OPENED
                                                         : DAVE_FILE_CREATED;
        if (c->mem.write(c->mem.user, args[3], iosb, sizeof(iosb)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    /* Crear una tuberia que ya existe es SUCCESS, no NAME_EXISTS · una
     * tuberia admite varias instancias del mismo nombre, que es como un
     * servidor atiende a mas de un cliente.  Devolver el bit de «ya existia»
     * le diria al programa que hay otra copia SUYA corriendo, que es otra
     * cosa. */
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_create_pipe(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return om_create_file_obj(ctx, args, DAVE_OBJ_NAMEDPIPE,
                                       "NtCreateNamedPipeFile",
                                       DAVE_ARG_U32(args[5])); }
/* El mailslot NO lleva disposicion · su quinto argumento es `CreateOptions`.
 * Pasarle ese valor como si fuera una disposicion es el defecto de siempre —
 * el mismo indice con dos significados— y daria «abrir» cuando el llamador
 * pidio E/S sincrona. */
static uint32_t nt_create_mailslot(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return om_create_file_obj(ctx, args, DAVE_OBJ_MAILSLOT,
                                       "NtCreateMailslotFile", 0); }

/* ── el DEPURADOR QUE NO HAY ──────────────────────────────────────────────
 *
 * NtSystemDebugControl(Command, InBuf, InLen, OutBuf, OutLen, RetLen)
 *
 * Es la puerta al depurador de KERNEL: leer memoria fisica, leer MSRs, pedir
 * la version del kernel.  En una maquina sin depurador conectado Windows
 * contesta STATUS_DEBUGGER_INACTIVE a todas, y eso es EXACTAMENTE lo que daVE
 * tiene que contestar — porque es la verdad.
 *
 * No es un stub disfrazado.  `NtSystemDebugControl` es una SONDA: una muestra
 * la llama para saber si esta en una maquina instrumentada, y la diferencia
 * entre «no hay depurador» y «esta syscall no existe» le dice cosas
 * distintas.  La segunda no ocurre en ningun Windows.
 *
 * Y por eso lleva gancho de deception (DAVE_HOOK_SYSINFO): una politica que
 * quiera parecer una maquina con depurador conectado tiene aqui su punto. */
#define DAVE_STATUS_DEBUGGER_INACTIVE 0xC0000354u
#define DAVE_SYSDBG_MAX_CLASS 39u

static uint32_t nt_system_debug_control(void *ctx, const uint64_t *args,
                                        uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t cmd = DAVE_ARG_U32(args[0]);
    if (cmd >= DAVE_SYSDBG_MAX_CLASS) return DAVE_STATUS_INVALID_INFO_CLASS;
    /* La CUENTA de sondas queda · «cuantas veces pregunto si hay un
     * depurador de kernel» es una señal por si sola. */
    c->n_dbg_probes++;
    return DAVE_STATUS_DEBUGGER_INACTIVE;
}

/* NtSetInformationDebugObject(Handle, Class, Buffer, Length, ReturnLength)
 *
 * Una sola clase util —KillProcessOnExit— y un solo bit valido.  Lo que el
 * oraculo mide no es la clase: es el ORDEN y el LARGO.
 *
 *   clase invalida            → INVALID_PARAMETER
 *   handle invalido           → INVALID_HANDLE
 *   Length != 4               → INFO_LENGTH_MISMATCH *y* ReturnLength = 4
 *   cualquier bit que no sea 1→ INVALID_PARAMETER
 *   si sale bien              → ReturnLength = 0
 *
 * El `ReturnLength = 4` del caso de largo malo es la mitad que importa: es
 * como el llamante averigua cuanto tiene que pasar.  Devolverlo sin escribir
 * nada lo deja adivinando. */
#define DAVE_DBGOBJ_KILL_ON_EXIT 1u
#define DAVE_DEBUG_KILL_ON_CLOSE 1u

static uint32_t nt_set_info_debug(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t cls = DAVE_ARG_U32(args[1]);
    /* La CLASE se mira antes que el handle · el oraculo pasa un handle bueno
     * con clase 0 y espera INVALID_PARAMETER (info.c:3617), y un handle malo
     * con la clase buena esperando INVALID_HANDLE (:3622).  Al reves, el
     * primero daria INVALID_HANDLE sobre un handle que es correcto. */
    if (cls != DAVE_DBGOBJ_KILL_ON_EXIT) return DAVE_STATUS_INVALID_PARAMETER;

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_DEBUG) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;

    if (DAVE_ARG_U32(args[3]) != 4) {
        if (args[4]) {
            uint32_t four = 4;
            if (c->mem.write(c->mem.user, args[4], &four, 4) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    uint32_t flag = 0;
    if (!args[2]) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[2], &flag, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (flag & ~DAVE_DEBUG_KILL_ON_CLOSE) return DAVE_STATUS_INVALID_PARAMETER;

    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (o) o->signaled = (int)(flag & DAVE_DEBUG_KILL_ON_CLOSE);
    if (args[4]) {
        uint32_t z = 0;
        if (c->mem.write(c->mem.user, args[4], &z, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* ── EL PUERTO DE COMPLETADO ──────────────────────────────────────────────
 *
 * Es como funciona TODO el trabajo asincrono moderno de Windows —los thread
 * pools, los sockets, las tuberias— y por eso es como funciona el malware
 * moderno: encolar trabajo sin crear un hilo por tarea.  Un sandbox que no lo
 * modela ve un proceso que «no hace nada» mientras hace todo.
 *
 * LA PRIORIDAD DEL APC, Y POR QUE NO ES UN DETALLE
 *
 * Una espera alertable sobre un puerto tiene DOS cosas que la pueden
 * despertar: un aviso en la cola y un APC pendiente.  NT las ordena asi:
 *
 *   · si el hilo NO esta asociado al puerto todavia, el APC gana;
 *   · una vez asociado, el AVISO gana y el APC queda para la proxima.
 *
 * Y el hilo se asocia con el primer `remove` que sale bien — no con el que
 * devuelve STATUS_USER_APC.  El oraculo lo mide con cuatro llamadas seguidas
 * (file.c:984-1013) y el orden importa: es la diferencia entre un APC de
 * inyeccion que corre y uno que se queda en la cola detras del trabajo.
 *
 * daVE lo modela con una bandera en el OBJETO DEL HILO · es estado del hilo,
 * no del puerto, y ponerlo en el puerto haria que dos hilos compartieran una
 * asociacion que en NT es de cada uno. */
static dave_nt_obj_t *om_ioc_from_handle(dave_io_ctx_t *c, uint64_t h,
                                         dave_access_t want, uint32_t *err)
{
    *err = DAVE_STATUS_SUCCESS;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) { *err = DAVE_STATUS_INVALID_HANDLE; return 0; }
    if (e->type != DAVE_OBJ_COMPLETION) { *err = DAVE_STATUS_OBJECT_TYPE_MISMATCH; return 0; }
    if (want) {
        uint32_t st = dave_ht_check_access(c->ht, (dave_handle_t)h, want);
        if (st != DAVE_STATUS_SUCCESS) { *err = st; return 0; }
    }
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) { *err = DAVE_STATUS_INVALID_HANDLE; return 0; }
    return o;
}

/* El objeto del hilo que esta llamando, o NULL · lleva la asociacion. */
static dave_nt_obj_t *om_self_thread(dave_io_ctx_t *c)
{
    if (!c->objs) return 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        dave_nt_obj_t *o = &c->objs->o[i];
        if (o->in_use && o->type == DAVE_OBJ_THREAD && !o->thr_exited
            && o->thr_tid == (uint64_t)c->tid) return o;
    }
    return 0;
}

/* NtSetIoCompletion(Port, KeyContext, ApcContext, IoStatus, Information) */
static uint32_t nt_set_completion(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t err;
    dave_nt_obj_t *o = om_ioc_from_handle(c, args[0], DAVE_IO_COMPLETION_MODIFY_STATE, &err);
    if (!o) return err;
    if (!dave_ioc_push(c->objs, o->obj_id, args[1], args[2],
                       DAVE_ARG_U32(args[3]), args[4]))
        return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    return DAVE_STATUS_SUCCESS;
}

/* NtSetIoCompletionEx(CompletionHandle, ReserveHandle, Key, Value, Status, Information)
 *
 * La misma cola que NtSetIoCompletion, con un OBJETO DE RESERVA (NtAllocateReserveObject) que garantiza que el aviso tiene sitio aunque no
 * quede memoria.  Aqui la reserva no reserva nada —la cola es fija— pero el CONTRATO de los dos handles se mide (file.c, test_set_io_completion_ex)
 * y es de tres respuestas: NULL es INVALID_HANDLE, el pseudo-handle -1 (un proceso) y un objeto de otro tipo —incluida una reserva de APC— son
 * OBJECT_TYPE_MISMATCH, y solo una reserva DE PUERTO sirve. */
static uint32_t om_handle_of_type(dave_io_ctx_t *c, uint64_t h, dave_obj_type_t want)
{
    if (!h) return DAVE_STATUS_INVALID_HANDLE;
    if (h == ~0ull || h == 0xFFFFFFFFull) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != want) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_set_completion_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = om_handle_of_type(c, args[0], DAVE_OBJ_COMPLETION);
    if (st != DAVE_STATUS_SUCCESS) return st;
    st = om_handle_of_type(c, args[1], DAVE_OBJ_IOC_RESERVE);
    if (st != DAVE_STATUS_SUCCESS) return st;
    uint32_t err;
    dave_nt_obj_t *o = om_ioc_from_handle(c, args[0], DAVE_IO_COMPLETION_MODIFY_STATE, &err);
    if (!o) return err;
    if (!dave_ioc_push(c->objs, o->obj_id, args[2], args[3], DAVE_ARG_U32(args[4]), args[5]))
        return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    return DAVE_STATUS_SUCCESS;
}

/* Saca UNO · comun a las dos formas de quitar. */
static uint32_t om_ioc_remove_one(dave_io_ctx_t *c, dave_nt_obj_t *o,
                                  int alertable, uint64_t timeout_ptr,
                                  dave_ioc_entry_t *e, int *got_apc)
{
    *got_apc = 0;
    dave_nt_obj_t *th = om_self_thread(c);
    int assoc = th && th->thr_ioc_assoc == o->obj_id;

    /* EL APC GANA MIENTRAS EL HILO NO ESTE ASOCIADO · ver la cabecera. */
    if (alertable && !assoc && c->exc) {
        dave_apc_t a;
        if (dave_apc_take((dave_exc_t *)c->exc, c->tid, &a)) {
            c->pending_apc = a; c->apc_pending = 1;
            *got_apc = 1;
            return DAVE_STATUS_USER_APC;
        }
    }
    if (dave_ioc_pop(c->objs, o->obj_id, e)) {
        /* Sacar un aviso ASOCIA al hilo con el puerto · es lo que hace que la
         * proxima vez el aviso gane sobre el APC. */
        if (th) th->thr_ioc_assoc = o->obj_id;
        return DAVE_STATUS_SUCCESS;
    }
    /* Vacio · con un APC pendiente y el hilo ya asociado, el APC despierta
     * la espera igual: no hay trabajo que devolver. */
    if (alertable && c->exc) {
        dave_apc_t a;
        if (dave_apc_take((dave_exc_t *)c->exc, c->tid, &a)) {
            c->pending_apc = a; c->apc_pending = 1;
            *got_apc = 1;
            return DAVE_STATUS_USER_APC;
        }
    }
    /* daVE no BLOQUEA aqui · el bucle de faults es quien sabe dormir un hilo.
     * Con timeout cero la respuesta es la misma que daria NT, y con timeout
     * distinto de cero se DICE que no se espera (y se cuenta) en vez de
     * mentir con un exito. */
    if (timeout_ptr) {
        int64_t t = 0;
        if (c->mem.read(c->mem.user, timeout_ptr, &t, 8) == 0 && t != 0)
            c->n_alertable_ignored++;
    }
    return DAVE_STATUS_TIMEOUT;
}

/* NtRemoveIoCompletion(Port, *Key, *Value, *IoStatusBlock, *Timeout) */
static uint32_t nt_remove_completion(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t err;
    dave_nt_obj_t *o = om_ioc_from_handle(c, args[0], DAVE_IO_COMPLETION_QUERY_STATE, &err);
    if (!o) return err;

    dave_ioc_entry_t e; int apc = 0;
    /* Esta forma NO es alertable · la alertabilidad vive en la Ex. */
    uint32_t st = om_ioc_remove_one(c, o, 0, args[4], &e, &apc);
    if (st != DAVE_STATUS_SUCCESS) return st;

    if (args[1] && c->mem.write(c->mem.user, args[1], &e.key, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[2] && c->mem.write(c->mem.user, args[2], &e.value, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[3]) {
        uint64_t io[2] = { e.status, e.info };
        if (c->mem.write(c->mem.user, args[3], io, sizeof(io)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtRemoveIoCompletionEx(Port, Info[], Count, *Removed, *Timeout, Alertable)
 *
 * FILE_IO_COMPLETION_INFORMATION · CompletionKey(8) CompletionValue(8)
 * IoStatusBlock(16) = 32 bytes en x64 (winternl.h:3688). */
#define DAVE_FIOCI 32u
static uint32_t nt_remove_completion_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t err;
    dave_nt_obj_t *o = om_ioc_from_handle(c, args[0], DAVE_IO_COMPLETION_QUERY_STATE, &err);
    if (!o) return err;
    uint32_t cap = DAVE_ARG_U32(args[2]);
    if (!cap) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t n = 0;
    for (; n < cap; ++n) {
        dave_ioc_entry_t e; int apc = 0;
        uint32_t st = om_ioc_remove_one(c, o, n == 0 ? (int)(args[5] & 1) : 0,
                                        n == 0 ? args[4] : 0, &e, &apc);
        if (st != DAVE_STATUS_SUCCESS) {
            if (n) break;          /* ya sacamos algo · eso es un exito */
            /* NUMERO DE ENTRADAS SIN TOCAR cuando no sale nada · el llamante
             * lo usa como indice, y escribir cero seria decirle que mire un
             * arreglo que no se lleno. */
            /* Sin nada que sacar, la CUENTA se escribe igual (cero): file.c:1113-1118 la pone en 0xdeadbeef antes de llamar y exige <= 1. */
            if (args[3]) { uint32_t z = 0; if (c->mem.write(c->mem.user, args[3], &z, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION; }
            return st;
        }
        uint64_t rec[4] = { e.key, e.value, e.status, e.info };
        if (c->mem.write(c->mem.user, args[1] + (uint64_t)n * DAVE_FIOCI,
                         rec, sizeof(rec)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    if (args[3]) {
        uint32_t r = n;
        if (c->mem.write(c->mem.user, args[3], &r, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryIoCompletion(Port, Class, Buffer, Length, *ReturnLength)
 *
 * Una sola clase: IoCompletionBasicInformation = 0, que es un ULONG con
 * CUANTOS avisos esperan.  Es el numero con el que un programa decide si le
 * queda trabajo — y con el que un analisis ve cuanto encolo una muestra sin
 * llegar a sacarlo. */
static uint32_t nt_query_completion(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (DAVE_ARG_U32(args[1]) != 0) {
        dave_nt_unmodeled(c, "NtQueryDirectoryObject", 0);
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
    uint32_t err;
    dave_nt_obj_t *o = om_ioc_from_handle(c, args[0], DAVE_IO_COMPLETION_QUERY_STATE, &err);
    if (!o) return err;
    if (DAVE_ARG_U32(args[3]) < 4) {
        if (args[4]) { uint32_t four = 4;
                       c->mem.write(c->mem.user, args[4], &four, 4); }
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    uint32_t depth = dave_ioc_depth(c->objs, o->obj_id);
    if (!args[2]) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[2], &depth, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[4]) {
        uint32_t four = 4;
        if (c->mem.write(c->mem.user, args[4], &four, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

int dave_om_register(void)
{
    int n = 0;
    struct { const char *name; dave_nt_handler_t fn; } t[] = {
        { "NtCreateDirectoryObject",    nt_create_directory },
        { "NtOpenDirectoryObject",      nt_open_directory   },
        { "NtQueryDirectoryObject",     nt_query_directory  },
        { "NtMakePermanentObject",      nt_make_permanent   },
        { "NtAllocateReserveObject",    nt_alloc_reserve    },
        { "NtSetIoCompletion",          nt_set_completion   },
        { "NtSetIoCompletionEx",        nt_set_completion_ex },
        { "NtRemoveIoCompletion",       nt_remove_completion },
        { "NtRemoveIoCompletionEx",     nt_remove_completion_ex },
        { "NtQueryIoCompletion",        nt_query_completion },
        { "NtSystemDebugControl",       nt_system_debug_control },
        { "NtSetInformationDebugObject", nt_set_info_debug  },
        { "NtCreateNamedPipeFile",      nt_create_pipe      },
        { "NtCreateMailslotFile",       nt_create_mailslot  },
        { "NtMakeTemporaryObject",      nt_make_temporary   },
        { "NtCreateSymbolicLinkObject", nt_create_symlink   },
        { "NtOpenSymbolicLinkObject",   nt_open_symlink     },
        { "NtQuerySymbolicLinkObject",  nt_query_symlink    },
        { "NtCreateJobObject",          nt_create_job       },
        { "NtOpenJobObject",            nt_open_job         },
        { "NtCreateIoCompletion",       nt_create_completion},
        { "NtOpenIoCompletion",         nt_open_completion  },
        { "NtCreateKeyedEvent",         nt_create_keyed     },
        { "NtOpenKeyedEvent",           nt_open_keyed       },
        { "NtCreateTimer",              nt_create_timer     },
        { "NtOpenTimer",                nt_open_timer       },
        { "NtCreateDebugObject",        nt_create_debug     },
        { "NtCompareObjects",           nt_compare_objects  },
    };
    for (size_t i = 0; i < sizeof(t)/sizeof(t[0]); ++i) {
        uint16_t id = om_id(t[i].name);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, t[i].fn)) n++;
    }
    return n;
}
