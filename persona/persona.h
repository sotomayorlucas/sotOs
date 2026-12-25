/*
 * sotOs · Persona · LOS HECHOS DE UNA MAQUINA, Y NADA MAS.
 *
 * Esta estructura describe QUE ES la maquina: como se llama, quien la usa,
 * desde cuando esta encendida, que tiene conectado, que programas corren y
 * que archivos hay.  Nada mas.
 *
 * NO dice como se le contesta eso a nadie.  Ni por que puerta se pregunta, ni
 * en que formato se responde, ni que capa lo proyecta.  Esa separacion es el
 * punto entero del modulo: un hecho que vive en un solo lugar no se puede
 * contradecir consigo mismo, y quien lo proyecta no puede inventarlo.
 *
 * La disciplina se verifica y no se promete: hay un porton que rastrilla estos
 * archivos buscando cualquier mencion de los mecanismos de presentacion —las
 * puertas del sistema operativo, sus tablas de configuracion, o el nombre de
 * las capas que proyectan— y falla si encuentra una.  Ver tests/persona_purity.
 *
 * Si alguien escribe aqui COMO se sirve un dato, esa linea lo delata.
 */
#ifndef SOTOS_PERSONA_H
#define SOTOS_PERSONA_H

#include <stdint.h>

/* ── LOS TOPES, Y POR QUE SON CHICOS ──────────────────────────────────────
 *
 * Cada persona ocupa espacio estatico en la caja, y la caja arranca con un
 * presupuesto ajustado: con 32 programas y 32 archivos por persona, mas un
 * catalogo de 8, el arranque se colgaba antes de llegar a la consola.  No dio
 * un error de memoria — se quedo quieto, que es peor.
 *
 * Los topes son los que hacen falta para describir una maquina creible, no los
 * que entrarian «por las dudas».  Subieron una vez, medido: 12 programas y 8
 * señuelos para las personas que se diseñan fuera del arbol (seis personas,
 * ~41 KB, contra los ~116 KB del catalogo que colgaba). */
#define PERSONA_STR_MAX     96
/* Lo mas largo que puede llamarse una maquina Linux: `utsname.nodename` mide 65 con su cero (__NEW_UTS_LEN = 64). */
#define PERSONA_HOSTNAME_MAX 64
#define PERSONA_MAX_IFACES   2
#define PERSONA_MAX_PROCS   12
#define PERSONA_MAX_FILES    8
#define PERSONA_MAX_DECOYS   8

/* Una interfaz de red · direccion, salida y resolutor. */
typedef struct {
    char name[PERSONA_STR_MAX];
    char ip[PERSONA_STR_MAX];
    char gw[PERSONA_STR_MAX];
    char dns[PERSONA_STR_MAX];
    char netmask[PERSONA_STR_MAX];
} PersonaIface;

/* Un programa en ejecucion.  `start_time` es absoluto (segundos desde la
 * epoca), no relativo al arranque: relativo obliga a recalcular en cada
 * proyeccion, y dos recalculos se separan. */
typedef struct {
    int32_t  pid;
    int32_t  ppid;
    int64_t  start_time;
    char     cmd[PERSONA_STR_MAX];
    char     owner[PERSONA_STR_MAX];
} PersonaProc;

/* Un archivo que existe en la maquina. */
typedef struct {
    char    path[PERSONA_STR_MAX];
    char    owner[PERSONA_STR_MAX];
    int64_t mtime;
    int64_t size;
} PersonaFile;

/* Un archivo que existe PARA SER ENCONTRADO.  Misma forma que un archivo
 * cualquiera: si tuviera una forma distinta, la diferencia seria el rastro. */
typedef struct {
    char    path[PERSONA_STR_MAX];
    char    owner[PERSONA_STR_MAX];
    int64_t mtime;
    int64_t size;
} PersonaDecoy;

typedef struct {
    char name[PERSONA_STR_MAX];        /* como se llama ESTA persona */
    char os[PERSONA_STR_MAX];          /* "windows" para la que proyecta daVE · vacio = Linux */
    char distro[PERSONA_STR_MAX];      /* de que distro es la maquina («debian», «fedora»…) · vacio = la que corresponda al nombre */

    /* identidad */
    char hostname[PERSONA_STR_MAX];
    char user[PERSONA_STR_MAX];
    int32_t uid;
    int32_t gid;
    char home[PERSONA_STR_MAX];
    char shell[PERSONA_STR_MAX];

    /* tiempo · dos instantes absolutos, no una duracion */
    int64_t boot_time;
    int64_t wall_clock;
    char timezone[PERSONA_STR_MAX];    /* la zona de Windows por su nombre de clave («Central Standard Time (Mexico)») · vacio = UTC */

    /* maquina */
    int32_t  ncpu;
    uint64_t affinity_mask;            /* un bit por procesador presente */
    int64_t  ram_bytes;

    PersonaIface iface[PERSONA_MAX_IFACES];   int32_t n_iface;
    PersonaProc  proc[PERSONA_MAX_PROCS];     int32_t n_proc;
    PersonaFile  file[PERSONA_MAX_FILES];     int32_t n_file;
    PersonaDecoy decoy[PERSONA_MAX_DECOYS];   int32_t n_decoy;
} Persona;

/* Lee una persona de un texto en memoria.  Devuelve 0 si pudo.  No abre
 * archivos: quien la llama decide de donde salen los bytes. */
int persona_parse(const char *text, uint32_t len, Persona *out);

/* Lo que la validacion rechaza · ver invariants.c */
typedef enum {
    PERSONA_OK = 0,
    PERSONA_ERR_PROC_BEFORE_BOOT,   /* un programa arrancado antes que la maquina */
    PERSONA_ERR_FILE_IN_FUTURE,     /* un archivo modificado despues de ahora     */
    PERSONA_ERR_OWNER_MISMATCH,     /* el hogar del usuario es de otro            */
    PERSONA_ERR_NET_SPLIT,          /* salida o resolutor fuera de la propia red  */
    PERSONA_ERR_CPU_MASK,           /* la cuenta de procesadores no coincide      */
    PERSONA_ERR_CLOCK_ORDER,        /* la maquina arranco despues de ahora        */
    PERSONA_ERR_EMPTY,              /* sin nombre de maquina o sin usuario        */
    PERSONA_ERR_HOSTNAME_LONG,      /* nombre de maquina de mas de 64 bytes       */
    PERSONA_ERR__N
} PersonaVerdict;

/* Devuelve PERSONA_OK, o el PRIMER motivo por el que estos hechos no pueden
 * ser todos ciertos a la vez. */
PersonaVerdict persona_validate(const Persona *p);

/* El motivo, en palabras. */
const char *persona_verdict_str(PersonaVerdict v);

/* ¿`path` es un señuelo DECLARADO por esta persona (seccion [[decoys]])?  Ruta exacta, sin globs: la
 * pregunta que hace el camino de lectura para decidir si tocarlo es un hallazgo.  Pura, para poder
 * probarla en el host sin levantar el servidor lucAs. */
int persona_is_decoy(const Persona *p, const char *path);

/* ── EL CATALOGO · cual esta puesta ahora ────────────────────────────────
 * Ver catalog.c.  La eleccion vive en un solo lugar a proposito: si cada
 * consumidor eligiera por su cuenta, dos podrian proyectar personas distintas
 * al mismo tiempo, y esa contradiccion es lo primero que encuentra un
 * reconocimiento cruzado. */
int            persona_load(const char *text, uint32_t len);
/* La que eligio quien despliega · mismas reglas que persona_load, y queda puesta (o es LA Windows). */
int            persona_load_preferred(const char *text, uint32_t len);
const Persona *persona_preferred(void);
const char    *persona_load_err(int rc);
int            persona_select(const char *name);
const Persona *persona_active(void);
/* La persona WINDOWS (os = "windows") · la que proyecta daVE: usuario, maquina, dominio, perfil.  NULL si no hay.  No es nunca la
 * activa por defecto: las sesiones Linux no la ven. */
const Persona *persona_windows(void);
int            persona_count(void);
const Persona *persona_at(int i);

#endif /* SOTOS_PERSONA_H */
