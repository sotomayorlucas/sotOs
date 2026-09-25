/*
 * daVE · HITO 8 · el lector del encabezado .NET.
 *
 * DE «ES .NET» A «QUE .NET ES»
 *
 * La tanda anterior dejaba el Hito 8 en «reconocido y declarado»: daVE veia el
 * directorio COM (indice 14), decia que era un ensamblado y explicaba que su
 * punto de entrada nativo es un trampolin de tres instrucciones al CLR.
 *
 * Eso es cierto y se queda corto.  «Es .NET» no distingue un troyano de 2012
 * de uno compilado la semana pasada, ni un ensamblado firmado de uno que no,
 * ni uno de IL puro de uno con codigo nativo adentro.  Y las tres cosas estan
 * escritas en la misma cabecera de 72 bytes que ya se estaba leyendo a medias.
 *
 * QUE SE LEE, Y POR QUE ESO
 *
 *   · la VERSION DEL RUNTIME · la cadena del encabezado de metadatos —
 *     "v4.0.30319", "v2.0.50727"— dice contra que .NET se compilo.  Es lo
 *     primero que un analista quiere y lo que decide que herramientas sirven;
 *
 *   · las BANDERAS · `ILONLY` separa un ensamblado puro de uno mixto (que
 *     lleva codigo NATIVO adentro y por lo tanto puede hacer cosas que el IL
 *     no); `STRONGNAMESIGNED` dice si esta firmado; `NATIVE_ENTRYPOINT` dice
 *     que el punto de entrada NO es IL;
 *
 *   · el TOKEN DEL PUNTO DE ENTRADA · su byte alto es la tabla de metadatos
 *     (0x06 = MethodDef) y el resto la fila.  Un token de tabla 0x23
 *     (AssemblyRef) significa que el entry point esta en OTRO ensamblado;
 *
 *   · los FLUJOS DE METADATOS · `#~` (tablas), `#Strings`, `#US` (las cadenas
 *     de usuario, donde vive medio IOC de un ensamblado), `#Blob`, `#GUID`.
 *     Sus tamaños solos ya dicen si el ensamblado es un stub o algo grande.
 *
 * LO QUE SIGUE SIN HACERSE, Y ESTA DICHO: ejecutar el IL.  Eso pide CoreCLR
 * entero —un JIT, un GC, y la superficie de Win32 que el framework usa— y no
 * cabe detras de un lector de cabeceras.  Lo que este archivo cambia es que
 * daVE deje de decir «no puedo» y empiece a decir «esto es, y esto falta».
 */
#ifndef DAVE_CLR_H
#define DAVE_CLR_H

#include <stdint.h>
#include <stddef.h>

/* COMIMAGE_FLAGS_* · corhdr.h. */
#define DAVE_COMIMAGE_ILONLY            0x00000001u
#define DAVE_COMIMAGE_32BITREQUIRED     0x00000002u
#define DAVE_COMIMAGE_IL_LIBRARY        0x00000004u
#define DAVE_COMIMAGE_STRONGNAMESIGNED  0x00000008u
#define DAVE_COMIMAGE_NATIVE_ENTRYPOINT 0x00000010u
#define DAVE_COMIMAGE_TRACKDEBUGDATA    0x00010000u
#define DAVE_COMIMAGE_32BITPREFERRED    0x00020000u

#define DAVE_CLR_MAX_STREAMS 8
#define DAVE_CLR_VER_MAX     32

typedef struct {
    uint32_t cb;                 /* tiene que ser 72 · si no, no es un COR20 */
    uint16_t runtime_major, runtime_minor;
    uint32_t meta_rva, meta_size;
    uint32_t flags;
    uint32_t entry_token;        /* o RVA, si NATIVE_ENTRYPOINT */
    uint32_t resources_rva, resources_size;
    uint32_t strongname_rva, strongname_size;
    uint32_t vtfixups_rva, vtfixups_size;

    /* Del encabezado de metadatos (BSJB). */
    int      meta_ok;
    char     version[DAVE_CLR_VER_MAX];   /* "v4.0.30319" */
    uint32_t n_streams;
    struct { char name[12]; uint32_t off, size; } stream[DAVE_CLR_MAX_STREAMS];
} dave_clr_t;

/* Lee el encabezado COR20 y, si se puede, el de metadatos.  `rva_to_off`
 * traduce RVA a offset de archivo (la da el lector de PE, que es quien tiene
 * la tabla de secciones).  Devuelve 0 si el COR20 es coherente.
 *
 * Se le pasa la funcion en vez de la imagen a proposito: asi el mismo lector
 * sirve para un archivo en disco y para una imagen ya mapeada, que son los
 * dos casos, y no hay una segunda version para el segundo. */
int dave_clr_parse(const uint8_t *buf, size_t len, uint32_t clr_rva,
                   size_t (*rva_to_off)(void *, uint32_t, uint32_t), void *user,
                   dave_clr_t *out);

/* El nombre de la tabla de metadatos de un token · "MethodDef", "File"…
 * Nunca NULL. */
const char *dave_clr_token_table(uint32_t token);

/* Una frase con lo que hace falta para EJECUTARLO · nunca NULL. */
const char *dave_clr_verdict(const dave_clr_t *c);

/* ── LAS TABLAS DE METADATOS · lo que el `#~` contiene ────────────────────
 *
 * El `#~` es un indice de tablas: Module, TypeRef, TypeDef, MethodDef,
 * AssemblyRef…  Cada tabla tiene filas de tamano fijo, y muchas columnas son
 * indices al flujo `#Strings` (los nombres) o `#Blob` (las firmas).
 *
 * Leerlas es la diferencia entre «es un ensamblado .NET» y «es un ensamblado
 * que define estos tipos, tiene estos metodos y referencia estas
 * bibliotecas».  Para un sandbox de malware eso es la mitad del IOC: las
 * referencias dicen que APIs usa, los tipos dicen que hace.
 *
 * Lo que NO se hace aqui es ejecutar IL · eso es CoreCLR (JIT + GC + la
 * superficie de Win32 del framework) y es el hito QUE SIGUE, no este. */
#define DAVE_CLR_MAX_ROWS    128
#define DAVE_CLR_NAME_MAX    128
#define DAVE_CLR_US_MAX      128
#define DAVE_CLR_US_STR_MAX  256

typedef struct {
    /* TypeDef · los tipos que este ensamblado DEFINE. */
    uint32_t n_typedefs;
    struct {
        char name[DAVE_CLR_NAME_MAX];
        char ns[DAVE_CLR_NAME_MAX];
    } typedefs[DAVE_CLR_MAX_ROWS];

    /* MethodDef · los metodos que este ensamblado DEFINE. */
    uint32_t n_methods;
    struct {
        char name[DAVE_CLR_NAME_MAX];
        uint32_t rva;            /* donde esta el cuerpo IL (0 = abstract/PInvoke) */
        uint32_t code_size;      /* tamano del IL en bytes */
        uint16_t max_stack;      /* profundidad maxima de la pila */
    } methods[DAVE_CLR_MAX_ROWS];

    /* AssemblyRef · las bibliotecas que este ensamblado REFERENCIA.
     * Es el IOC mas directo: un ensamblado que referencia
     * `System.Management` esta haciendo WMI, y uno que referencia
     * `System.Net.HttpWebRequest` esta haciendo red. */
    uint32_t n_assemblyrefs;
    struct {
        char name[DAVE_CLR_NAME_MAX];
        char culture[64];
    } assemblyrefs[DAVE_CLR_MAX_ROWS];

    /* MemberRef · las APIs que este ensamblado LLAMA (via metodos externos).
     * Es el segundo IOC mas directo: `CreateFile`, `RegOpenKey`,
     * `VirtualAlloc` — los nombres dicen que hace el binario. */
    uint32_t n_memberrefs;
    struct {
        char name[DAVE_CLR_NAME_MAX];
    } memberrefs[DAVE_CLR_MAX_ROWS];

    /* #US · las cadenas de USUARIO del ensamblado.  Aqui vive el IOC mas
     * rico: URLs, rutas de archivo, claves de registro, nombres de mutex,
     * cadenas de ofuscacion.  Un ensamblado con 200 cadenas de usuario y 5
     * tipos es un stub con un payload; uno con 5 cadenas y 50 tipos es una
     * aplicacion. */
    uint32_t n_us_strings;
    struct {
        char str[DAVE_CLR_US_STR_MAX];
    } us_strings[DAVE_CLR_US_MAX];

    /* Conteos de TODAS las tablas presentes · solo los numeros, sin filas.
     * Sirven para decir «esto es un stub» o «esto es grande» sin parsear
     * todo. */
    uint32_t table_rows[64];   /* indexado por el id de tabla (0x00..0x3F) */
} dave_clr_tables_t;

/* Lee las tablas del flujo `#~` y resuelve los nombres contra `#Strings`.
 * Ademas extrae `#US` (cadenas de usuario) y MemberRef (APIs llamadas).
 * Requiere que `dave_clr_parse` haya corrido antes (para tener los streams).
 * Devuelve 0 si las tablas se leyeron, -1 si no se pudo. */
int dave_clr_parse_tables(const uint8_t *buf, size_t len,
                          const dave_clr_t *clr,
                          size_t (*rva_to_off)(void *, uint32_t, uint32_t),
                          void *user, dave_clr_tables_t *out);

/* ── EL DECODER DE IL · lo que el método hace ──────────────────────────────
 *
 * El IL es una máquina de pila: cada instrucción empuja o saca valores de
 * una pila virtual.  Un decodificador NO ejecuta — solo dice qué instrucción
 * hay en cada offset y qué tokens referencia.  Eso es lo que un analista
 * necesita para saber qué hace un método sin correrlo.
 *
 * Formato de instrucción IL (ECMA-335 III):
 *   · opcode de 1 byte (0x00–0xFF) + operando de 0/1/2/4/8 bytes
 *   · opcode de 2 bytes (0xFE 0x00–0x1F) + operando
 *   · el operando puede ser un token (4 bytes), un offset relativo (1/4 bytes),
 *     un entero (1/4/8 bytes), o una tabla de offsets (switch) */
#define DAVE_IL_MAX_INSTRS  256

typedef struct {
    uint32_t offset;     /* offset desde el inicio del IL */
    uint8_t  opcode;     /* opcode de 1 byte, o 0xFE para los de 2 */
    uint8_t  opcode2;    /* segundo byte del opcode (0xFE xx) */
    uint8_t  operand_size; /* tamano del operando en bytes (0/1/2/4/8) */
    int32_t  operand_i32;  /* operando entero con signo (br, ldc.i4.s) */
    uint32_t operand_token; /* token de metadatos (ldstr, call, newobj…) */
    const char *name;     /* nombre de la instruccion ("ldstr", "call", …) */
} dave_il_instr_t;

/* Decodifica el IL de un método.  `code` son los bytes del IL (después del
 * header tiny/fat), `code_size` su largo.  Escribe en `out` hasta
 * `DAVE_IL_MAX_INSTRS` instrucciones y devuelve cuántas se decodificaron.
 * Devuelve -1 si el IL está corrupto (opcode desconocido, operando fuera de
 * rango, etc.). */
int dave_il_decode(const uint8_t *code, uint32_t code_size,
                   dave_il_instr_t *out, int max_out);

/* El nombre de un opcode IL · "ldstr", "call", "ret"…  Nunca NULL. */
const char *dave_il_opcode_name(uint8_t op1, uint8_t op2);

/* Categoría de operando para un opcode · cuántos bytes tiene y qué es. */
typedef enum {
    DAVE_IL_OP_NONE = 0,   /* sin operando */
    DAVE_IL_OP_TOKEN,      /* token de metadatos (4 bytes) */
    DAVE_IL_OP_BR1,        /* offset relativo de 1 byte (br.s, brtrue.s…) */
    DAVE_IL_OP_BR4,        /* offset relativo de 4 bytes (br, brtrue…) */
    DAVE_IL_OP_I32,        /* entero de 4 bytes (ldc.i4, switch) */
    DAVE_IL_OP_I64,        /* entero de 8 bytes (ldc.i8) */
    DAVE_IL_OP_I8,         /* entero de 1 byte (ldc.i4.s, ldarg.s…) */
    DAVE_IL_OP_SWITCH,     /* tabla de offsets (switch) */
    DAVE_IL_OP_U16,        /* entero de 2 bytes (ldarg, ldloc sin .s) */
} dave_il_operand_kind_t;

dave_il_operand_kind_t dave_il_operand_kind(uint8_t op1, uint8_t op2);

/* ── EL EVALUATOR DE IL · una máquina de pila que ejecuta ──────────────────
 *
 * El IL es una máquina de pila: cada instrucción empuja o saca valores de
 * una pila virtual.  El evaluator ejecuta las instrucciones decodificadas y
 * devuelve el resultado.
 *
 * NO es CoreCLR — no hay JIT, ni GC, ni tipos del framework.  Es un
 * intérprete de pila para las instrucciones aritméticas y de control de flujo
 * básicas.  Las instrucciones que tocan objetos (call, newobj, box, etc.)
 * se saltan y devuelven un valor sintético.
 *
 * La pila es de enteros de 64 bits · el IL no distingue tipos en la pila
 * (el CLR lo hace en tiempo de compilación), así que un `int` y un `long`
 * ocupan el mismo slot. */
#define DAVE_IL_STACK_MAX   64
#define DAVE_IL_LOCALS_MAX  32
#define DAVE_IL_ARGS_MAX    16

typedef struct {
    /* La pila de operandos · LIFO de enteros de 64 bits. */
    int64_t  stack[DAVE_IL_STACK_MAX];
    int      sp;             /* puntero de pila (número de elementos) */

    /* Variables locales y argumentos. */
    int64_t  locals[DAVE_IL_LOCALS_MAX];
    int64_t  args[DAVE_IL_ARGS_MAX];
    int      n_args;

    /* Resultado de `ret`. */
    int64_t  result;
    int      returned;       /* 1 si se ejecutó `ret` */

    /* Estado de ejecución. */
    uint32_t ip;             /* instruction pointer (índice en las instrs) */
    uint32_t steps;          /* cuántas instrucciones se ejecutaron */
    uint32_t max_steps;      /* límite para evitar bucles infinitos */
} dave_il_eval_t;

/* Inicializa el evaluator con los argumentos dados. */
void dave_il_eval_init(dave_il_eval_t *e, const int64_t *args, int n_args);

/* ── RESOLUCIÓN DE TOKENS · de número a nombre ─────────────────────────────
 *
 * Un token IL de 4 bytes tiene el byte alto = tabla (0x00–0x70) y los 3
 * bajos = fila.  Resolverlo es la diferencia entre ver `0x0A000005` y ver
 * `CreateFile`.  Para un analista de malware, los tokens que un método
 * resuelve son la mitad del IOC. */
#define DAVE_CLR_TOKEN_MODULE       0x00
#define DAVE_CLR_TOKEN_TYPEREF      0x01
#define DAVE_CLR_TOKEN_TYPEDEF      0x02
#define DAVE_CLR_TOKEN_FIELD        0x04
#define DAVE_CLR_TOKEN_METHODDEF    0x06
#define DAVE_CLR_TOKEN_MEMBERREF    0x0A
#define DAVE_CLR_TOKEN_STANDALONESIG 0x11
#define DAVE_CLR_TOKEN_TYPESPEC     0x1B
#define DAVE_CLR_TOKEN_ASSEMBLY     0x20
#define DAVE_CLR_TOKEN_ASSEMBLYREF  0x23
#define DAVE_CLR_TOKEN_USERSTRING   0x70

/* Resuelve un token a un nombre legible.  Escribe en `out` (max `cap` bytes)
 * y devuelve 0 si se resolvió, -1 si no. */
int dave_clr_resolve_token(uint32_t token,
                           const dave_clr_tables_t *tabs,
                           char *out, size_t cap);

/* Ejecuta las instrucciones decodificadas.  `ins` es el array de
 * `dave_il_decode`, `n_ins` cuántas hay.  Devuelve 0 si terminó con `ret`,
 * -1 si hubo un error (stack underflow, división por cero, etc.),
 * -2 si se alcanzó `max_steps`. */
int dave_il_eval_run(dave_il_eval_t *e, const dave_il_instr_t *ins, int n_ins);

#endif /* DAVE_CLR_H */
