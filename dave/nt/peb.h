/*
 * daVE · PEB y TEB · Hito 1/3, y la superficie de deception del Hito 5
 *
 * LOS OFFSETS NO SE INVENTAN · Y AQUI HAY DOS FUENTES QUE COINCIDEN
 *
 * El goal exige que los offsets esten verificados.  Estos salen de dos sitios
 * independientes de este disco:
 *
 *   1 · um/winternl.h del Windows Kit 10.0.26100, que declara los campos
 *       publicos con `Reserved` alrededor:
 *
 *         _PEB { BYTE Reserved1[2]; BYTE BeingDebugged; ... }
 *             → PEB.BeingDebugged en el offset 2
 *
 *         _TEB { PVOID Reserved1[12]; PPEB ProcessEnvironmentBlock; ... }
 *             → TEB.ProcessEnvironmentBlock en 12*8 = 0x60
 *
 *   2 · KernelBase.dll, que lo USA:
 *
 *         mov %gs:0x60,%r13     (en WaitForMultipleObjectsEx, 0x1800226f8)
 *
 *       En x64 el TEB esta en `gs:0`, asi que gs:0x60 ES
 *       TEB.ProcessEnvironmentBlock.  La cabecera y el binario dicen lo mismo.
 *
 * `BeingDebugged` ES el anti-debug clasico: `IsDebuggerPresent()` no hace una
 * syscall, LEE ESE BYTE.  Un sandbox que solo enganche `Nt*` no ve la
 * comprobacion pasar — es el mismo agujero que KUSER_SHARED_DATA (ver
 * docs/dave-findings.md F1), y por eso la pagina del PEB es superficie de
 * deception aunque no haya ninguna syscall de por medio.
 *
 * LO QUE NO ESTA VERIFICADO, LO DICE
 *
 * `NtGlobalFlag` (el otro tell clasico, en 0xBC en x64) cae dentro de un
 * `Reserved9[45]` de winternl.h, asi que la cabecera NO lo confirma.  Se
 * declara con su marca de NO VERIFICADO y el campo se deja en cero — que es el
 * valor que tiene un proceso normal, o sea que la politica limpia acierta por
 * defecto y la honey tendria que ponerlo a proposito.
 */
#ifndef DAVE_PEB_H
#define DAVE_PEB_H

#include <stdint.h>
#include "io.h"

/* VERIFICADOS · um/winternl.h:178-198 y :200-202 */
#define DAVE_PEB_BEING_DEBUGGED_OFF   0x02
#define DAVE_PEB_LDR_OFF              0x18   /* Reserved1[2]+BeingDebugged+
                                              * Reserved2[1] = 4, pad a 8,
                                              * Reserved3[2] = 8..24, Ldr @24 */
#define DAVE_PEB_PROCESS_PARAMS_OFF   0x20
#define DAVE_TEB_PEB_OFF              0x60   /* Reserved1[12] * 8 */

/* PEB_LDR_DATA · um/winternl.h:140
 *   BYTE Reserved1[8]; PVOID Reserved2[3]; LIST_ENTRY InMemoryOrderModuleList;
 *   → la lista en 8 + 3*8 = 0x20
 *
 * LDR_DATA_TABLE_ENTRY · um/winternl.h:146
 *   PVOID Reserved1[2]; LIST_ENTRY InMemoryOrderLinks; PVOID Reserved2[2];
 *   PVOID DllBase; PVOID Reserved3[2]; UNICODE_STRING FullDllName;
 *   → InMemoryOrderLinks en 0x10 · DllBase en 0x30 · FullDllName en 0x40
 *
 * Este recorrido NO es un detalle de compatibilidad: es como una muestra
 * encuentra ntdll o kernel32 sin importar nada, y como GetModuleHandleA hace
 * su trabajo.  Un PEB sin lista de modulos deja ciegas a las dos. */
#define DAVE_LDR_MODULE_LIST_OFF      0x20
#define DAVE_LDRE_LINKS_OFF           0x10
#define DAVE_LDRE_DLLBASE_OFF         0x30

/* ── `FullDllName` ESTA EN 0x48, NO EN 0x40 · y estuvo mal ───────────────
 *
 * La cuenta, sobre `_LDR_DATA_TABLE_ENTRY` de
 * `external/wine-tests/include/winternl.h:3853`:
 *
 *   InLoadOrderLinks           0x00   (16)
 *   InMemoryOrderLinks         0x10   (16)
 *   InInitializationOrderLinks 0x20   (16)
 *   DllBase                    0x30   (8)
 *   EntryPoint                 0x38   (8)
 *   SizeOfImage                0x40   (4 + 4 de relleno)
 *   FullDllName                0x48   (UNICODE_STRING, 16)
 *   BaseDllName                0x58   (UNICODE_STRING, 16)
 *
 * daVE escribia `FullDllName` en 0x40, o sea OCHO BYTES ANTES.  Lo que caia
 * ahi era `SizeOfImage`: el largo del nombre se escribia encima del tamaño de
 * la imagen, y el PUNTERO al texto caia donde viven los dos USHORT del
 * `UNICODE_STRING`.  Un programa que recorra el PEB con el layout de verdad
 * lee basura en los tres campos.
 *
 * Y NADIE LO CAZO PORQUE EL ARNES COPIABA EL MISMO ERROR · el shim leia el
 * largo en 0x40 y el buffer en 0x48, asi que los dos se entendian
 * perfectamente entre ellos.  Dos registros del mismo hecho que coinciden…
 * con un tercero —Windows— que no.  Un oraculo que comparta la equivocacion
 * del sistema que mide no mide nada, y por eso los offsets salen de la
 * CABECERA y no del codigo que ya estaba.
 *
 * Esto NO es cosmetico: recorrer la lista del PEB es como una muestra
 * encuentra `ntdll` y `kernel32` sin importar nada, y `BaseDllName` es el
 * campo con el que compara.  Sin el, ninguna muestra real encuentra un modulo.
 */
#define DAVE_LDRE_SIZEOFIMAGE_OFF     0x40
#define DAVE_LDRE_FULLNAME_OFF        0x48
#define DAVE_LDRE_BASENAME_OFF        0x58
#define DAVE_LDRE_SIZE                0x80
#define DAVE_LDRE_ENTRY_OFF           0x38
#define DAVE_LDRE_FLAGS_OFF           0x68
#define DAVE_LDRE_LOADCOUNT_OFF       0x6C
/* PEB_LDR_DATA · Length 0 · Initialized 4 · SsHandle 8 · InLoadOrderModuleList
 * 0x10 · InMemoryOrderModuleList 0x20 · InInitializationOrderModuleList 0x30 */
#define DAVE_LDR_LOAD_LIST_OFF        0x10
#define DAVE_LDR_INIT_LIST_OFF        0x30
#define DAVE_LDR_DATA_LEN             0x58
/* La region del LDR es UNA pagina: 0x100 de cabecera, 16 entradas de 0x80 y
 * 16 nombres de 0x60 (47 caracteres: «C:\\windows\\system32\\» mas el nombre). */
#define DAVE_PEB_MAX_DLL              14
#define DAVE_LDR_NAME_SLOT            0x60

/* NO VERIFICADO contra las cabeceras de este disco · cae dentro de un
 * Reserved9[45].  El valor por defecto (0) es el de un proceso normal. */
#define DAVE_PEB_NT_GLOBAL_FLAG_OFF   0xBC   /* SIN VERIFICAR */

/* PEB.SessionId · x64.  Cae dentro de un Reserved de winternl.h, asi que la
 * cabecera no lo nombra; se escribe porque kernel32 lo lee para armar el
 * nombre de \Sessions\<id>\BaseNamedObjects.  El VALOR sale de
 * DAVE_SESSION_ID (io.h), que es el mismo que usa el espacio de nombres. */
#define DAVE_PEB_SESSION_ID_OFF       0x2C0

/* ── EL TEB Y EL PEB DE 32 BITS · daVE Hito 7 ─────────────────────────────
 *
 * No son los de 64 bits con otro tamaño: son OTRA estructura, con los mismos
 * campos en otros offsets y con punteros de cuatro bytes.  Y el camino para
 * llegar a ellos tambien es otro — `fs:[0x30]` en vez de `gs:[0x60]`.
 *
 * Esto importa mas de lo que parece: `mov eax, fs:[0x30]` seguido de
 * `movzx eax, byte [eax+2]` ES la comprobacion anti-depurador mas comun que
 * existe en codigo de 32 bits.  Sin un PEB32, una muestra que la haga lee la
 * direccion cero y se muere — y el analisis registra «se rompio» en vez de
 * «pregunto si la estaban mirando».
 *
 * Offsets verificados contra la definicion de WOW64 de winternl.h y contra
 * lo que el propio codigo de 32 bits espera. */
#define DAVE_TEB32_SELF_OFF        0x18   /* NT_TIB32.Self            */
#define DAVE_TEB32_CLIENTID_OFF    0x20   /* UniqueProcess, +4 Thread */
#define DAVE_TEB32_PEB_OFF         0x30   /* → PEB32 · fs:[0x30]      */
#define DAVE_TEB32_LASTERROR_OFF   0x34
/* WOW32Reserved · HITO 7 · `fs:[0xC0]`.
 *
 * Bajo WoW64 aqui vive la direccion del trampolin de transicion, y es EL
 * camino por el que un stub de syscall de 32 bits llega al kernel:
 *
 *     call dword ptr fs:[0xC0]
 *
 * Tambien es el camino que una muestra usa para ejecutar codigo de 64 bits
 * desde un proceso de 32 («Heaven's Gate»), y por eso importa que este: un
 * binario que LEE `fs:[0xC0]` esta haciendo algo que un programa normal no
 * hace nunca, y dejarlo en cero hace que se muera antes de exhibirlo — el
 * analisis registra «se rompio» en vez de «busco la puerta de WoW64», que son
 * dos hechos distintos.  Es el mismo argumento que ya se hizo con el PEB32. */
#define DAVE_TEB32_WOW32RESERVED_OFF 0xC0
#define DAVE_TEB32_SIZE            0x1000

#define DAVE_PEB32_BEINGDEBUGGED_OFF   0x02
#define DAVE_PEB32_IMAGEBASE_OFF       0x08
#define DAVE_PEB32_LDR_OFF             0x0C
#define DAVE_PEB32_NTGLOBALFLAG_OFF    0x68
#define DAVE_PEB32_SESSIONID_OFF       0x1D4
#define DAVE_PEB32_SIZE                0x400

/* Escribe los dos · `teb32`/`peb32` tienen que estar POR DEBAJO de 4 GiB, que
 * es todo lo que un puntero de 32 bits alcanza.  Devuelve un NTSTATUS. */
uint32_t dave_peb32_write(dave_io_ctx_t *c, uint64_t teb32, uint64_t peb32,
                          uint32_t pid, uint32_t tid, uint64_t image_base,
                          uint64_t stack_base, uint64_t stack_limit,
                          uint8_t being_debugged, uint32_t wow64_transition);

/* ── `RTL_USER_PROCESS_PARAMETERS` · lo que el PEB APUNTA en +0x20 ───────
 *
 * Estaba en CERO.  El campo existia —el offset lleva tiempo escrito aqui—
 * pero nadie lo llenaba, asi que `PEB->ProcessParameters` era un puntero nulo
 * y cualquiera que lo siguiera moria: la linea de comandos, el directorio
 * actual, los tres handles estandar y el BLOQUE DE ENTORNO viven todos ahi.
 * Es por donde entra el arranque de la CRT de un PE de verdad.
 *
 * Offsets VERIFICADOS contra external/wine-tests/include/winternl.h:167-202
 * midiendo la estructura con el compilador, no contandolos a ojo. */
#define DAVE_RUPP_ALLOC_SIZE_OFF   0x000
#define DAVE_RUPP_SIZE_OFF         0x004
#define DAVE_RUPP_FLAGS_OFF        0x008
#define DAVE_RUPP_CONSOLE_OFF      0x010
#define DAVE_RUPP_STDIN_OFF        0x020
#define DAVE_RUPP_STDOUT_OFF       0x028
#define DAVE_RUPP_STDERR_OFF       0x030
#define DAVE_RUPP_CURDIR_OFF       0x038   /* UNICODE_STRING + HANDLE */
/* Cuanto se le reserva a CurrentDirectory MAS ALLA de su valor inicial —
 * es el UNICO de estos campos que SetCurrentDirectoryA vuelve a escribir,
 * asi que necesita margen para crecer.  260 WCHAR · el mismo MAX_PATH que
 * usa el propio Windows para este campo. */
#define DAVE_RUPP_CURDIR_RESERVE   0x208
#define DAVE_RUPP_DLLPATH_OFF      0x050
#define DAVE_RUPP_IMAGEPATH_OFF    0x060
#define DAVE_RUPP_CMDLINE_OFF      0x070
#define DAVE_RUPP_ENVIRONMENT_OFF  0x080
#define DAVE_RUPP_WINDOWTITLE_OFF  0x0B0
#define DAVE_RUPP_DESKTOP_OFF      0x0C0
#define DAVE_RUPP_ENVSIZE_OFF      0x3F0
#define DAVE_RUPP_SIZE             0x410

/* `PROCESS_PARAMS_FLAG_NORMALIZED` · dice que los punteros de las cadenas son
 * ABSOLUTOS y no desplazamientos desde el principio del bloque.  Sin el, quien
 * lo lea los suma a la base y se va a cualquier lado. */
#define DAVE_RUPP_FLAG_NORMALIZED  0x00000001u

#define DAVE_PEB_SIZE   0x400
/* EL TEB DE x64 MIDE 0x1818, NO UNA PAGINA.
 *
 * Que «una pagina» alcanzara era una coincidencia de que nada leia mas alla
 * de 0x1000.  `LastStatusValue` esta en +0x1250 (winternl.h:552) y es lo que
 * lee `RtlGetLastNtStatus`: con un TEB de una pagina, escribirlo cae en el
 * TEB DEL HILO SIGUIENTE — el error de un hilo aparece en otro, que es la
 * clase de defecto que solo se ve con varios hilos y se diagnostica como
 * cualquier otra cosa.
 *
 * Se redondea a dos paginas porque el fondo de TEBs va de 0x1000 en 0x1000 y
 * el paso tiene que seguir cubriendo el tramo entero. */
#define DAVE_TEB_SIZE   0x2000
#define DAVE_TEB_STATIC_UNICODE_OFF      0x1258   /* UNICODE_STRING StaticUnicodeString · winternl.h */
#define DAVE_TEB_STATIC_UNICODE_BUF_OFF  0x1268   /* WCHAR StaticUnicodeBuffer[261] */
/* Los dos campos que el codigo de usuario escribe por su cuenta · el resto
 * del TEB lo arma dave_teb_write.  Verificados en winternl.h:502 y :552. */
#define DAVE_TEB_LAST_ERROR_OFF   0x0068
#define DAVE_TEB_LAST_STATUS_OFF  0x1250
/* `DeallocationStack` · winternl.h:555 · 0x1478 en x64.
 *
 * Es el fondo de la RESERVA, no del compromiso: en una pila que crece hacia
 * abajo, `StackBase - StackLimit` es lo COMPROMETIDO y `StackBase -
 * DeallocationStack` lo RESERVADO.  Sin escribirlo, un hilo que mide su propia
 * reserva (como hace test_stack_size) resta un cero y lee un numero del tamaño
 * de la direccion de su pila, que es un tell. */
#define DAVE_TEB_DEALLOC_STACK_OFF 0x1478

/* Lo que daVE PRESENTA en el PEB.  Es un registro de decisiones, no una copia
 * del PEB de Windows: solo estan los campos que daVE sabe rellenar y que algo
 * mira.  Un campo que nadie mira y nadie rellena seria ruido con forma de dato. */
typedef struct {
    uint64_t peb_base;
    uint64_t teb_base;
    uint64_t ldr_base;       /* PEB_LDR_DATA + las entradas de modulo */
    uint8_t  being_debugged;
    uint32_t nt_global_flag;
    uint64_t image_base;
    uint64_t ntdll_base;
    /* Las DLL cargadas (K1) · en orden de carga, que es el de inicializacion:
     * dependencias primero.  Van a las tres listas del LDR y es por
     * InInitializationOrder que LdrInitializeThunk llama a cada DllMain. */
    struct { uint64_t base, entry; uint32_t size; const char *name; } dll[DAVE_PEB_MAX_DLL];
    uint32_t n_dll;
    /* Las tablas NLS que el nucleo de NT le pone al proceso: PEB->AnsiCodePageData (+0xA0), OemCodePageData (+0xA8) y
     * UnicodeCaseTableData (+0xB0), apuntando a c_<ANSI>.nls, c_<OEM>.nls y l_intl.nls ya mapeados.  kernelbase saca de aca
     * GetACP/GetOEMCP; en NULL cae a UTF-8 (65001), que es lo que contestaba daVE hasta que k1hello.exe lo midio. */
    uint64_t ansi_cp_data, oem_cp_data, case_table_data;
    /* `SizeOfImage` de cada modulo · va en la entrada del LDR, y un cero ahi
     * hace que quien recorra la lista crea que el modulo mide nada.  Es el
     * campo que el largo del nombre estaba pisando cuando `FullDllName` se
     * escribia ocho bytes antes de donde va. */
    uint32_t image_size;
    uint32_t ntdll_size;
    uint32_t pid, tid;
    /* La pila del hilo PRINCIPAL · `stack_base` es el TOPE y `stack_limit` el
     * fondo, que es al reves de lo que los nombres sugieren.  Es el convenio
     * de NT y cambiarlo «porque suena mejor» hace que un sondeo de pila mire
     * al lado equivocado. */
    uint64_t stack_base, stack_limit;
    /* El bloque de parametros · 0 lo deja sin escribir (y `ProcessParameters`
     * en cero, que es lo que habia).  Necesita DOS paginas: la estructura son
     * 0x410 bytes y detras van las cadenas y el entorno. */
    uint64_t params_base;
} dave_peb_t;

/* Escribe UN TEB · lo usan el hilo principal y cada hilo nuevo.  Ver el
 * comentario en peb.c: dos escritores se separan, y separarse aqui significa
 * que el hilo principal y los demas tengan TEBs distintos. */
uint32_t dave_teb_write(dave_io_ctx_t *c, uint64_t teb_base, uint64_t peb_base,
                        uint32_t pid, uint32_t tid,
                        uint64_t stack_base, uint64_t stack_limit,
                        uint64_t dealloc_stack);

/* Escribe el PEB y el TEB en la memoria de la caja.  La cadena que un binario
 * recorre es TEB(gs:0) → +0x60 → PEB → +2, asi que los dos tienen que estar y
 * el enlace tiene que ser correcto: un PEB sin TEB que lo apunte no lo
 * encuentra nadie. */
uint32_t dave_peb_write(dave_io_ctx_t *c, const dave_peb_t *p);

/* PEB_LDR_DATA + las entradas de modulo.  La llama dave_peb_write cuando hay
 * `ldr_base`; esta aparte para poder probarla sola. */
uint32_t dave_peb_write_ldr(dave_io_ctx_t *c, const dave_peb_t *p);

/* `RTL_USER_PROCESS_PARAMETERS` + las cadenas + el entorno.  La llama
 * `dave_peb_write` cuando hay `params_base`; esta aparte para probarla sola.
 * Devuelve cuantos bytes ocupo en total, o 0 si fallo. */
uint32_t dave_peb_write_params(dave_io_ctx_t *c, const dave_peb_t *p);

#endif /* DAVE_PEB_H */
