#include "../../dave/deception/hw_persona.h"
#include <lucas/gt.h>
#include <lucas/gm.h>
#include <sot/ipc.h>
/*
 * daVE · la caja de ABI NT dentro de orch · Hito 1a
 *
 * UNA SOLA MAQUINARIA, RAMIFICADA POR ABI
 *
 * Una caja daVE usa la MISMA ranura de sotbox, la misma arena, el mismo vspace
 * de cliente, el mismo TCB, el mismo endpoint de fault badgeado y el mismo
 * bucle.  Lo unico distinto son tres cosas:
 *
 *   · como se carga la imagen  (PE32+ en vez de ELF);
 *   · como arranca la pila     (ms_abi: sin argv/envp/auxv);
 *   · a donde sale el despacho (tabla Nt* en vez de lucas_dispatch).
 *
 * El documento compartido (§1.1) lo dice sin adornos: lo que NO hay que hacer
 * es un segundo bucle de faults.  Dos caminos para el mismo hecho, y solo uno
 * recibe los arreglos — es el defecto que este arbol lleva toda la sesion
 * pagando en otras formas.
 *
 * LA CONSOLA DE HOY
 *
 * El sink es la consola del operador (el printf de orch, que sale por serie y
 * por framebuffer).  El objeto de consola ya tiene su `obj_id` y su cap, que
 * es la mitad de "identidad" de la decision §3.3; la mitad transaccional —el
 * STO de verdad— llega con el Object Manager del Hito 4.  Esta escrito asi y
 * no disimulado: un andamio que se presenta como terminado no se quita nunca.
 */
#include "../lucas/state.h"
#include "../../dave/pe/pe.h"
#include "../../dave/pe/clr.h"
#include "../../dave/vm/mapper_sot.h"
#include "../../dave/nt/frame.h"
#include "../../dave/nt/kuser.h"
#include "../../dave/nt/io.h"
#include "../../dave/nt/object.h"
#include "../../dave/nt/token.h"
#include "../../dave/nt/module.h"
#include "../../dave/nt/peb.h"
#include "../../dave/vm/vad.h"
#include <persona/persona.h>
#include "../../dave/nt/dave_persona.h"
#include "../../dave/nt/tz.h"
#include "../../dave/nt/nls.h"
#include "dave_dll.h"
#include <sotfs/binstore.h>
#include "../../dave/fs/store.h"
#include "../../dave/reg/store.h"
#include "../../dave/nt/except.h"
#include "../../dave/nt/win.h"
#include "../../dave/nt/native/ntdll_native_blob.h"
#include "../../dave/telemetry/detect.h"
#include "../../dave/deception/policy.h"
#include <sottrace/trace.h>   /* sottrace_set_slot_os */
#include <mgmt/ro_wire.h>      /* RO_DAVE_* · la cadena de engaño vista por mgmtd (solo lectura) */
#include "../../dave/nt_table.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DAVE_BUILD          26100      /* el build cuya tabla de numeros usamos */
#define DAVE_STACK_PAGES    64         /* 256 KiB · de sobra para el Hito 1a */

/* El almacen de objetos NT es de la MAQUINA, no de la caja.
 *
 * Un mutex con nombre existe para todos los procesos · si cada caja tuviera el
 * suyo, dos copias de una muestra no se verian entre si y el analisis mostraria
 * un comportamiento que en una maquina real no ocurre.  La tabla de handles SI
 * es por caja: el nombre es global, el handle no. */
static dave_nt_objstore_t g_objs;
static int                g_objs_inited;

/* Los archivos tambien son de la MAQUINA, no de la caja · que dos procesos
 * vean los mismos es justo lo que hace observable a un ransomware. */
static dave_fs_t g_fs;
static int       g_fs_inited;

/* LA HORA A LA QUE «ARRANCO» LA MAQUINA · FILETIME (100 ns desde 1601).
 *
 * Sale del ARBOL: tiene que ser POSTERIOR a la fecha mas nueva de todo lo que el arbol de Windows trae, o los archivos son del FUTURO — el
 * reloj estaba en ~2022 y un Windows 11 build 26100 (que salio en 2024) lleva archivos de 2025 y 2026.  Era la misma incoherencia que ya habia
 * entre el build que KUSER_SHARED_DATA anuncia y un reloj anterior a ese build; el arbol la volvio visible, y es lo primero que mira quien
 * ordena por fecha.  Se arranca dos dias y ocho horas despues de lo ultimo que se escribio (una maquina que se reinicia tras actualizar).
 * Un solo sitio: lo usan el reloj de la caja y el sello de los archivos que se siembran. */
#include "../../dave/fs/wintree.h"
static uint64_t dave_boot_filetime(void)
{ return ((uint64_t)dave_wt_newest + 2ull * 86400ull + 8ull * 3600ull + 11644473600ull) * 10000000ull; }
#define DAVE_BOOT_FILETIME (dave_boot_filetime())

/* EL DIRECTORIO DE SISTEMA EXISTE PORQUE daVE LO NOMBRA.
 *
 * El arnes contesta `C:\windows\system32` a `GetSystemDirectoryW`, y un
 * sistema que NOMBRA un directorio y despues no lo puede abrir tiene dos
 * registros del mismo hecho que no coinciden.  Lo encontro el oraculo: file.c
 * pide el directorio de sistema, lo abre con `FILE_FLAG_BACKUP_SEMANTICS` y
 * sigue usando el handle sin mirar si fallo.
 *
 * VA EN UNA FUNCION Y SE LLAMA DESDE LOS DOS SITIOS QUE INICIALIZAN EL
 * ALMACEN.  Ponerlo en uno solo ya fallo: el otro llegaba primero, marcaba
 * `g_fs_inited` y el directorio no se sembraba nunca — el mismo hecho escrito
 * en dos sitios y solo uno completo.
 *
 * El almacen indexa por NOMBRE BASE —simplificacion ya anotada— asi que la
 * entrada se llama `system32`.  Es una divergencia y esta dicha: dos
 * directorios con ese nombre base en ramas distintas serian el mismo. */
/* Los binarios de Windows escenificados LOCALMENTE (tools/dave-stage-winbins.sh, nunca en el repo) que existen en el arbol medido
 * con este mismo tamaño: se sirven con sus bytes reales.  Sin el binstore no hay nada que registrar y el arbol sigue generado. */
static const struct { const char *bin, *path; } WT_REAL[] = {
    { "whoami.exe",     "C:\\Windows\\System32\\whoami.exe" },
    { "whoami.exe.mui", "C:\\Windows\\System32\\es-ES\\whoami.exe.mui" },
};
static uint8_t g_wt_real_buf[256u * 1024u];
static void fs_seed_real(void)
{
    uint32_t used = 0; int n = 0;
    for (size_t k = 0; k < sizeof(WT_REAL) / sizeof(WT_REAL[0]); ++k) {
        uint64_t off; long sz = binstore_lookup(WT_REAL[k].bin, &off);
        if (sz <= 0 || used + (uint64_t)sz > sizeof(g_wt_real_buf)) continue;
        if (binstore_read(WT_REAL[k].bin, g_wt_real_buf + used, (size_t)sz) != sz) continue;
        int i = dave_wt_resolve(WT_REAL[k].path);
        if (i >= 0 && dave_wt_set_real(i, g_wt_real_buf + used, (uint64_t)sz)) { used += ((uint32_t)sz + 15u) & ~15u; n++; }
        else printf("[dave] arbol · %s no coincide con %s (otro tamaño o no esta) · queda el generado\n", WT_REAL[k].bin, WT_REAL[k].path);
    }
    if (n) printf("[dave] arbol · %d archivos con contenido REAL (escenificados localmente, no estan en el repo)\n", n);
}

static void fs_seed_system(void)
{
    /* LOS DIRECTORIOS DE WINDOWS YA NO SE SIEMBRAN AQUI · `C:\Windows`, `C:\Windows\System32` y el resto vienen del ARBOL (fs/wintree.h),
     * que es lo que una instalacion de Windows trae.  Lo que se siembra en el almacen es lo que NO es de Windows y el arnes necesita: el
     * directorio actual de la caja (`C:\sotOs`, que PEB informa como DAVE_NT_WIN32_PREFIX y file.c:172 abre con `FILE_DIRECTORY_FILE` sin mirar
     * si fallo) y el temporal de la suite de Wine (`C:\temp`).  Una sola funcion, que llaman tambien las pruebas: sembrarlos en dos sitios ya
     * fallo una vez — el otro llegaba primero, marcaba `g_fs_inited` y el directorio no se sembraba nunca. */
    dave_fs_seed_harness(&g_fs);
    fs_seed_real();
}

/* El registro tambien es de la MAQUINA · que una segunda caja vea la
 * persistencia que dejo la primera es justo lo que hay que poder observar. */
static dave_reg_t g_reg;
static int        g_reg_inited;

/* Siembra el REGISTRO · el mismo razonamiento que los documentos, y con mas
 * filo: una muestra que busca `…\CurrentVersion\Run` y no lo encuentra no se
 * instala, y el analisis reporta «no intento persistir» cuando lo que pasa es
 * que no habia donde.  Y las de HARDWARE son las que lee para saber si esta en
 * una VM — sin ellas la evasion no tiene de que agarrarse y no se puede medir.
 *
 * Los valores son LA VERDAD de esta caja.  Que digan «QEMU» no es un descuido:
 * es lo que la politica de deception esta para transformar, igual que el
 * numero de nucleos. */
/* Un valor REG_SZ en UTF-16 con relleno de ceros hasta `cap` · UTF-16 a mano, porque el almacen guarda bytes y el cliente los lee
 * tal cual.  El relleno no es decoracion: la politica «sandbox limpio» reescribe estos valores EN SITIO y sin cambiar
 * `DataLength` (dave/deception/policy.c, scrub_vm_value), asi que `cap` tiene que dar para la cadena mas larga de las dos.
 * Para quien lee la verdad es la misma cadena seguida de ceros. */
static void dave_seed_sz16(dave_reg_key_t *k, const char *name, const char *s, unsigned cap)
{
    uint8_t buf[128];
    if (!k || cap < 2 || cap > sizeof(buf)) return;
    for (unsigned i = 0; i < cap; ++i) buf[i] = 0;
    for (unsigned i = 0; s[i] && i * 2 + 2 < cap; ++i) buf[i * 2] = (uint8_t)s[i];
    dave_reg_value_set(&g_reg, k, name, DAVE_REG_SZ, buf, cap);
}

/* Una cadena REG_SZ desde UTF-8 (los nombres de zona llevan acentos), del largo exacto: (caracteres + 1) * 2 */
static void dave_seed_utf16(dave_reg_key_t *k, const char *name, const char *s)
{
    uint16_t w[160]; unsigned n = 0;
    if (!k) return;
    for (const unsigned char *p = (const unsigned char *)s; *p && n + 1 < 160; ) {
        uint32_t c = *p++;
        if (c >= 0xC0 && c < 0xE0 && (*p & 0xC0) == 0x80) c = ((c & 0x1F) << 6) | (*p++ & 0x3F);
        else if (c >= 0xE0 && c < 0xF0 && (p[0] & 0xC0) == 0x80 && (p[1] & 0xC0) == 0x80) { c = ((c & 0x0F) << 12) | ((p[0] & 0x3F) << 6) | (p[1] & 0x3F); p += 2; }
        w[n++] = (uint16_t)c;
    }
    w[n++] = 0;
    dave_reg_value_set(&g_reg, k, name, DAVE_REG_SZ, w, n * 2);
}

static void dave_reg_seed(void)
{
    if (g_reg_inited) return;
    dave_reg_init(&g_reg);
    g_reg_inited = 1;

    static const char *const KEYS[] = {
        "\\registry",
        "\\registry\\machine",
        "\\registry\\machine\\software",
        /* ── LA VISTA DE 32 BITS · `Wow6432Node` ─────────────────────────
         *
         * En WoW64 un proceso de 32 bits que escribe en
         * `\Software\Microsoft\Windows\CurrentVersion\Run` NO escribe ahi:
         * el sistema lo redirige a `\Software\Wow6432Node\Microsoft\...`.
         *
         * Eso importa para la deteccion de persistencia, que es lo que daVE
         * cuenta: una muestra de 32 bits que se instala deja su rastro en OTRA
         * clave, y un sistema que solo mira la de 64 no lo ve.  El arbol se
         * siembra entero para que la redireccion tenga donde caer — sin el,
         * `NtCreateKey` falla porque NT no crea rutas intermedias. */
        "\\registry\\machine\\software\\wow6432node",
        "\\registry\\machine\\software\\wow6432node\\microsoft",
        "\\registry\\machine\\software\\wow6432node\\microsoft\\windows",
        "\\registry\\machine\\software\\wow6432node\\microsoft\\windows"
            "\\currentversion",
        "\\registry\\machine\\software\\wow6432node\\microsoft\\windows"
            "\\currentversion\\run",
        /* ── `Classes` · HKEY_CLASSES_ROOT ───────────────────────────────
         *
         * Existe en toda maquina Windows y es donde viven las asociaciones de
         * extension y los CLSID — o sea, donde una muestra registra un
         * manejador de protocolo o un objeto COM para persistir.  Sin la
         * clave, `NtCreateKey` sobre cualquier hijo falla con
         * OBJECT_NAME_NOT_FOUND porque NT no crea rutas intermedias, y el
         * analisis informa «no intento registrarse» cuando lo que pasa es que
         * no habia donde.
         *
         * Lo encontro el oraculo: reg.c:1677 crea
         * `…\Classes\Wow6432Node\Wine` y a partir de ahi arrastra un handle
         * invalido por medio archivo — cincuenta y cuatro aserciones que
         * decian «handle invalido» cuando el hallazgo era una clave que
         * faltaba tres llamadas antes. */
        "\\registry\\machine\\software\\classes",
        /* La vista de 32 bits de `Classes` cuelga de `Classes`, no de
         * `Software` · ver `dave_reg_wow64`.  `Software\Wow6432Node\Classes`
         * existe en Windows como ENLACE a esta; daVE la tiene como clave
         * propia y esa divergencia queda anotada — un programa que las
         * compare por identidad vera dos donde Windows tiene una. */
        "\\registry\\machine\\software\\classes\\wow6432node",
        "\\registry\\machine\\software\\wow6432node\\classes",
        /* `Interface` y `CLSID` existen en toda maquina · son donde se
         * registra un objeto COM, que es una de las formas de persistir que
         * daVE tiene que poder ver.  Y el oraculo las abre directamente
         * (reg.c:1798). */
        "\\registry\\machine\\software\\classes\\interface",
        "\\registry\\machine\\software\\classes\\clsid",
        "\\registry\\machine\\software\\classes\\wow6432node\\interface",
        "\\registry\\machine\\software\\classes\\wow6432node\\clsid",
        "\\registry\\machine\\software\\microsoft",
        "\\registry\\machine\\software\\microsoft\\windows",
        "\\registry\\machine\\software\\microsoft\\windows\\currentversion",
        "\\registry\\machine\\software\\microsoft\\windows\\currentversion\\run",
        /* La PLACA DE RED · `NetworkCards` es el inventario de adaptadores que lee `GetAdaptersInfo` y, antes que eso, cualquier
         * muestra que quiera saber en que maquina esta: la descripcion dice el fabricante en una linea.  La rama `Windows NT`
         * no estaba sembrada — es OTRA que la de `Windows`, y sin ella `NtCreateKey` sobre la hija falla. */
        "\\registry\\machine\\software\\microsoft\\windows nt",
        "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion",
        "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\networkcards",
        "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\networkcards\\1",
        "\\registry\\machine\\hardware",
        "\\registry\\machine\\hardware\\description",
        "\\registry\\machine\\hardware\\description\\system",
        /* El DISCO · `HARDWARE\DEVICEMAP\Scsi\…\Identifier` es de los primeros valores que lee una muestra evasiva, y en una VM
         * dice el modelo del disco virtual.  Se siembra la VERDAD de esta caja; la politica limpia la transforma (policy.c). */
        "\\registry\\machine\\hardware\\devicemap",
        "\\registry\\machine\\hardware\\devicemap\\scsi",
        "\\registry\\machine\\hardware\\devicemap\\scsi\\scsi port 0",
        "\\registry\\machine\\hardware\\devicemap\\scsi\\scsi port 0\\scsi bus 0",
        "\\registry\\machine\\hardware\\devicemap\\scsi\\scsi port 0\\scsi bus 0\\target id 0",
        "\\registry\\machine\\hardware\\devicemap\\scsi\\scsi port 0\\scsi bus 0\\target id 0\\logical unit id 0",
        "\\registry\\machine\\system",
        "\\registry\\machine\\system\\currentcontrolset",
        "\\registry\\machine\\system\\currentcontrolset\\services",
        "\\registry\\machine\\system\\currentcontrolset\\control",
        /* La otra mitad del adaptador · `Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}` es la clase «Net», la misma GUID
         * en toda instalacion de Windows, y `\0000` es el primer adaptador.  Ahi viven `DriverDesc` y `ComponentId`. */
        "\\registry\\machine\\system\\currentcontrolset\\control\\class",
        "\\registry\\machine\\system\\currentcontrolset\\control\\class"
            "\\{4d36e972-e325-11ce-bfc1-08002be10318}",
        "\\registry\\machine\\system\\currentcontrolset\\control\\class"
            "\\{4d36e972-e325-11ce-bfc1-08002be10318}\\0000",
        /* Donde daVE guarda los valores de LICENCIA · ver `nt_query_license`
         * en dave/nt/reg.c.  En Windows moderno salen de decodificar el blob
         * `ProductPolicy`; aqui son valores normales, y esta dicho. */
        "\\registry\\machine\\system\\currentcontrolset\\control"
            "\\productoptions",
        /* El nombre de la maquina · GetComputerNameW (kernelbase, la de Windows y
         * la de Wine) lo lee de aca, no de la variable de entorno; sin la clave
         * contestaba ERROR_FILE_NOT_FOUND (medido con k1hello.exe). */
        "\\registry\\machine\\system\\currentcontrolset\\control\\computername",
        "\\registry\\machine\\system\\currentcontrolset\\control\\computername\\activecomputername",
        "\\registry\\machine\\system\\currentcontrolset\\control\\computername\\computername",
        /* El idioma de la persona (es-MX), con los valores MEDIDOS de la instalacion (tools/dave-read-hive.py sobre su SYSTEM). */
        "\\registry\\machine\\system\\currentcontrolset\\control\\nls",
        "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\language",
        "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\codepage",
        "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\locale",
        /* LA ZONA HORARIA · `Time Zones` tiene una clave por zona (las de tz.h) y `Control\TimeZoneInformation` dice cual esta puesta.
         * GetTimeZoneInformation de kernelbase abre `Time Zones\<clave>` para los nombres: sin la clave contesta TIME_ZONE_ID_INVALID
         * (medido con evadeprobe.exe) — una maquina sin zona, que no existe. */
        "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\time zones",
        "\\registry\\machine\\system\\currentcontrolset\\control\\timezoneinformation",
        "\\registry\\user",
        /* HKCU es `\Registry\User` (ntdll_native.c, RtlOpenCurrentUser) y `Software` existe en todo perfil: sin ella RegOpenKeyEx(HKCU,
         * "Software") fallaba y RegSaveKey de rtlprobe no tenia que guardar (medido) */
        "\\registry\\user\\software",
        "\\registry\\user\\software\\microsoft",
        "\\registry\\user\\software\\microsoft\\windows",
        "\\registry\\user\\software\\microsoft\\windows\\currentversion",
        "\\registry\\user\\software\\microsoft\\windows\\currentversion\\run",
        "\\registry\\user\\control panel",
        "\\registry\\user\\control panel\\international",
    };
    for (unsigned i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); ++i)
        (void)dave_reg_create(&g_reg, KEYS[i], NULL);

    dave_reg_key_t *sys = dave_reg_open(&g_reg,
        "\\registry\\machine\\hardware\\description\\system");
    if (sys) {
        /* UTF-16 a mano · el almacen guarda bytes y el cliente los lee tal
         * cual, asi que aqui van como los veria un programa de verdad. */
        /* Con relleno de ceros hasta 40 bytes: la politica «sandbox limpio» reescribe este valor EN SITIO (dave/deception/policy.c,
         * scrub_vm_value) y no puede cambiar su largo sin romper el protocolo de dos llamadas.  Para quien lee la VERDAD es la misma
         * cadena: «QEMU 0.0» seguida de cadenas vacias. */
        static const uint8_t BIOS[40] = {
            'Q',0,'E',0,'M',0,'U',0,' ',0,'0',0,'.',0,'0',0,0,0 };
        dave_reg_value_set(&g_reg, sys, "SystemBiosVersion",
                           DAVE_REG_MULTI_SZ, BIOS, sizeof(BIOS));
        static const uint8_t IDENT[36] = {
            'Q',0,'E',0,'M',0,'U',0,0,0 };
        dave_reg_value_set(&g_reg, sys, "Identifier",
                           DAVE_REG_SZ, IDENT, sizeof(IDENT));
    }
    /* El identificador del disco · UTF-16 con relleno, por el mismo motivo que los de arriba: la politica lo reescribe EN SITIO. */
    {
        dave_reg_key_t *dsk = dave_reg_open(&g_reg,
            "\\registry\\machine\\hardware\\devicemap\\scsi\\scsi port 0\\scsi bus 0\\target id 0\\logical unit id 0");
        if (dsk) {
            static const char TRUTH[] = DHW_DISK_TRUTH;
            static uint8_t DISK[80];
            for (unsigned i = 0; i + 1 < sizeof(TRUTH); ++i) DISK[i * 2] = (uint8_t)TRUTH[i];
            dave_reg_value_set(&g_reg, dsk, "Identifier", DAVE_REG_SZ, DISK, sizeof(DISK));
        }
    }
    /* El ADAPTADOR DE RED · la verdad de esta caja, en los dos sitios donde Windows la guarda.  `cap` es el largo del valor CON
     * relleno, y tiene que dar para la cadena de la PERSONA, que es mas larga que la verdad: la politica reescribe en sitio y si no
     * cabe no toca nada — un relleno corto no da un error, da un adaptador que sigue diciendo «Red Hat». */
    {
        dave_reg_key_t *nic = dave_reg_open(&g_reg,
            "\\registry\\machine\\system\\currentcontrolset\\control\\class"
            "\\{4d36e972-e325-11ce-bfc1-08002be10318}\\0000");
        dave_seed_sz16(nic, "DriverDesc",       DHW_NIC_TRUTH,           96);
        dave_seed_sz16(nic, "ProviderName",     DHW_NIC_PROVIDER_TRUTH,  32);
        dave_seed_sz16(nic, "ComponentId",      DHW_NIC_COMPONENT_TRUTH, 48);
        /* La MAC · Windows la guarda aqui como 12 digitos hex sin separadores.  Es la de la caja: la misma que lleva el
         * `-netdev ...,mac=52:54:00:...` del lanzador, para que el registro no contradiga a la placa. */
        dave_seed_sz16(nic, "NetworkAddress",   DHW_NIC_MAC_TRUTH,       32);
        /* El `NetCfgInstanceId` NO se transforma: es un GUID, no nombra fabricante y es el que ata las dos claves entre si. */
        dave_seed_sz16(nic, "NetCfgInstanceId", DHW_NIC_GUID,            80);
        dave_reg_key_t *card = dave_reg_open(&g_reg,
            "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\networkcards\\1");
        dave_seed_sz16(card, "Description", DHW_NIC_TRUTH, 96);
        dave_seed_sz16(card, "ServiceName", DHW_NIC_GUID,  80);
    }

    /* Los valores de LICENCIA · `Kernel-MUI-Language-Allowed` es el que el
     * oraculo pide por nombre, y su valor en una maquina real es la cadena
     * "EMPTY" (reg.c:865).  Sembrarlo con OTRO valor haria que la unica
     * asercion que compara contenido mida una cadena inventada. */
    {   /* ComputerName = el hostname de la persona, en mayusculas (lo mismo que COMPUTERNAME en el entorno · peb.c) */
        const Persona *pa = dave_persona();
        char up[64]; unsigned k = 0;
        const char *h = (pa && pa->hostname[0]) ? pa->hostname : "DESKTOP";
        /* El nombre NetBIOS tiene a lo sumo 15 caracteres (MAX_COMPUTERNAME_LENGTH), y el dato mide EXACTO (largo+1)*2: con relleno a 64
         * bytes GetComputerNameW (que pide 16 WCHAR) recibia BUFFER_OVERFLOW y whoami.exe imprimia el usuario sin maquina (medido). */
        for (; h[k] && k < 15; ++k) up[k] = (h[k] >= 'a' && h[k] <= 'z') ? (char)(h[k] - 32) : h[k];
        up[k] = 0;
        dave_seed_sz16(dave_reg_open(&g_reg, "\\registry\\machine\\system\\currentcontrolset\\control\\computername\\activecomputername"),
                       "ComputerName", up, 2 * (k + 1));
        dave_seed_sz16(dave_reg_open(&g_reg, "\\registry\\machine\\system\\currentcontrolset\\control\\computername\\computername"),
                       "ComputerName", up, 2 * (k + 1));
    }

    {   /* Control\Nls · MEDIDO: InstallLanguage 080A, Default 080a, fallback es-ES/en-US, ACP 1252, OEMCP 850, MACCP 10000,
         * Locale (predeterminado) 0000080a */
        const char *L = "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\language";
        dave_seed_sz16(dave_reg_open(&g_reg, L), "InstallLanguage", "080A", 16);
        dave_seed_sz16(dave_reg_open(&g_reg, L), "Default", "080a", 16);
        static const uint8_t FB[] = { 'e',0,'s',0,'-',0,'E',0,'S',0,0,0, 'e',0,'n',0,'-',0,'U',0,'S',0,0,0, 0,0 };
        dave_reg_key_t *lk = dave_reg_open(&g_reg, L);
        if (lk) dave_reg_value_set(&g_reg, lk, "InstallLanguageFallback", DAVE_REG_MULTI_SZ, FB, sizeof(FB));
        const char *C = "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\codepage";
        dave_seed_sz16(dave_reg_open(&g_reg, C), "ACP", "1252", 16);
        dave_seed_sz16(dave_reg_open(&g_reg, C), "OEMCP", "850", 16);
        dave_seed_sz16(dave_reg_open(&g_reg, C), "MACCP", "10000", 16);
        dave_seed_sz16(dave_reg_open(&g_reg, "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\locale"),
                       "", "0000080a", 24);
    }

    {   /* LA VERSION · `Windows NT\CurrentVersion` es lo segundo que lee una muestra despues del nombre de la maquina, y la cruza con
         * RtlGetVersion/KUSER (26100): una caja cuyo registro no dice el build, o dice otro, se delata.  Windows 11 sigue diciendo
         * «Windows 10 Pro» en ProductName y 6.3 en CurrentVersion (compatibilidad), y eso es lo que se siembra. */
        dave_reg_key_t *cv = dave_reg_open(&g_reg, "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion");
        const Persona *pa = dave_persona();
        static const struct { const char *n, *v; } SZ[] = {
            { "CurrentBuildNumber", "26100" }, { "CurrentBuild", "26100" }, { "DisplayVersion", "24H2" }, { "ReleaseId", "2009" },
            { "ProductName", "Windows 10 Pro" }, { "EditionID", "Professional" }, { "CompositionEditionID", "Enterprise" },
            { "InstallationType", "Client" }, { "CurrentVersion", "6.3" }, { "CurrentType", "Multiprocessor Free" },
            { "BuildLab", "26100.ge_release.240331-1435" }, { "BuildLabEx", "26100.1.amd64fre.ge_release.240331-1435" },
            { "BuildBranch", "ge_release" }, { "SystemRoot", "C:\\WINDOWS" }, { "PathName", "C:\\WINDOWS" },
            { "SoftwareType", "System" }, { "RegisteredOrganization", "" },
        };
        for (unsigned i = 0; cv && i < sizeof(SZ) / sizeof(SZ[0]); ++i)
            dave_seed_sz16(cv, SZ[i].n, SZ[i].v, 2u * ((unsigned)strlen(SZ[i].v) + 1u));
        if (cv) {
            const char *own = (pa && pa->user[0]) ? pa->user : "user";
            dave_seed_sz16(cv, "RegisteredOwner", own, 2u * ((unsigned)strlen(own) + 1u));
            uint32_t d;
            d = 10;   dave_reg_value_set(&g_reg, cv, "CurrentMajorVersionNumber", DAVE_REG_DWORD, &d, 4);
            d = 0;    dave_reg_value_set(&g_reg, cv, "CurrentMinorVersionNumber", DAVE_REG_DWORD, &d, 4);
            d = 6584; dave_reg_value_set(&g_reg, cv, "UBR", DAVE_REG_DWORD, &d, 4);
            /* la fecha del perfil en el arbol medido (wintree.tsv) es la del arranque de la persona: la instalacion no puede ser
             * POSTERIOR a su propio perfil ni muy anterior a el sin que lo cruce quien compare las dos */
            d = (uint32_t)((pa && pa->boot_time > 0) ? pa->boot_time : 1789387786);
            dave_reg_value_set(&g_reg, cv, "InstallDate", DAVE_REG_DWORD, &d, 4);
        }
    }

    {   /* LAS ZONAS · una clave por zona de tz.h, con los nombres en claro (RegLoadMUIStringW los copia tal cual si no empiezan con
         * '@'; las cadenas indirectas pedirian los recursos de tzres.dll, que la caja no tiene) y TZI, el REG_TZI_FORMAT de 44 bytes */
        const char *TZ = "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\time zones";
        for (unsigned i = 0; i < DAVE_TZ_N; ++i) {
            const dave_tz_t *z = &DAVE_TZ[i];
            char path[224]; snprintf(path, sizeof path, "%s\\%s", TZ, z->key);
            dave_reg_key_t *k = dave_reg_create(&g_reg, path, NULL);
            if (!k) continue;
            dave_seed_utf16(k, "Display", z->display);
            dave_seed_utf16(k, "Std", z->std_name);
            dave_seed_utf16(k, "Dlt", z->dlt_name);
            dave_seed_utf16(k, "MUI_Display", z->display);
            dave_seed_utf16(k, "MUI_Std", z->std_name);
            dave_seed_utf16(k, "MUI_Dlt", z->dlt_name);
            uint8_t tzi[44]; uint8_t rtl[432]; dave_tz_rtl(z, rtl);
            int32_t zero = 0;
            memcpy(tzi + 0, &z->bias, 4); memcpy(tzi + 4, &zero, 4); memcpy(tzi + 8, &z->dlt_bias, 4);
            memcpy(tzi + 12, rtl + 68, 16); memcpy(tzi + 28, rtl + 152, 16);
            dave_reg_value_set(&g_reg, k, "TZI", DAVE_REG_BINARY, tzi, sizeof tzi);
        }
        /* la PUESTA · la de la persona Windows (la misma que KUSER y NtQuerySystemInformation cuando la caja la proyecta) */
        const Persona *pw = persona_windows();
        const dave_tz_t *z = dave_tz_find(pw ? pw->timezone : NULL);
        dave_reg_key_t *ti = dave_reg_open(&g_reg, "\\registry\\machine\\system\\currentcontrolset\\control\\timezoneinformation");
        if (ti) {
            uint8_t rtl[432]; dave_tz_rtl(z, rtl);
            uint32_t d = (uint32_t)z->bias; dave_reg_value_set(&g_reg, ti, "Bias", DAVE_REG_DWORD, &d, 4);
            d = 0;                            dave_reg_value_set(&g_reg, ti, "StandardBias", DAVE_REG_DWORD, &d, 4);
            d = (uint32_t)z->dlt_bias;        dave_reg_value_set(&g_reg, ti, "DaylightBias", DAVE_REG_DWORD, &d, 4);
            d = 0;                            dave_reg_value_set(&g_reg, ti, "DynamicDaylightTimeDisabled", DAVE_REG_DWORD, &d, 4);
            d = 1;                            dave_reg_value_set(&g_reg, ti, "RealTimeIsUniversal", DAVE_REG_DWORD, &d, 4);
            dave_reg_value_set(&g_reg, ti, "StandardStart", DAVE_REG_BINARY, rtl + 68, 16);
            dave_reg_value_set(&g_reg, ti, "DaylightStart", DAVE_REG_BINARY, rtl + 152, 16);
            dave_reg_value_set(&g_reg, ti, "StandardName", DAVE_REG_SZ, rtl + 4, 64);
            dave_reg_value_set(&g_reg, ti, "DaylightName", DAVE_REG_SZ, rtl + 88, 64);
            dave_seed_utf16(ti, "TimeZoneKeyName", z->key);
        }
    }

    {   /* HKCU\Control Panel\International · el idioma del USUARIO (el de la maquina esta en Control\Nls) */
        dave_reg_key_t *in = dave_reg_open(&g_reg, "\\registry\\user\\control panel\\international");
        dave_seed_utf16(in, "LocaleName", "es-MX");
        dave_seed_utf16(in, "Locale", "0000080A");
        dave_seed_utf16(in, "sCountry", "Mexico");
        dave_seed_utf16(in, "sShortDate", "dd/MM/yyyy");
    }

    dave_reg_key_t *lic = dave_reg_open(&g_reg,
        "\\registry\\machine\\system\\currentcontrolset\\control\\productoptions");
    if (lic) {
        static const uint8_t EMPTY[] = { 'E',0,'M',0,'P',0,'T',0,'Y',0,0,0 };
        dave_reg_value_set(&g_reg, lic, "Kernel-MUI-Language-Allowed",
                           DAVE_REG_SZ, EMPTY, sizeof(EMPTY));
        /* Y el de tipo DWORD · el oraculo comprueba que NO sea 0xdeadbeef,
         * o sea que lo que importa es que se escriba de verdad.  Un 1 es lo
         * que contesta una maquina con un solo idioma instalado. */
        static const uint8_t ONE[] = { 1, 0, 0, 0 };
        dave_reg_value_set(&g_reg, lic, "Kernel-MUI-Number-Allowed",
                           DAVE_REG_DWORD, ONE, sizeof(ONE));
    }

    /* La siembra NO cuenta como persistencia · es el entorno, no la muestra. */
    g_reg.n_persistence = 0;
    printf("[dave] entorno · registro sembrado · %u claves\n", g_reg.n_live);
}

void dave_box_dump_reg(void)
{
    if (!g_reg_inited) return;
    printf("[dave] registro · %u claves · %u escrituras de PERSISTENCIA\n",
           g_reg.n_live, g_reg.n_persistence);
}

/* Siembra documentos · es el ENTORNO que el sandbox provee, no algo que la
 * muestra traiga.  Una caja sin archivos que cifrar no mide nada: el binario
 * correria, no encontraria nada, y el grafo diria «no hizo nada» cuando lo que
 * pasa es que no habia que hacer. */
int dave_box_seed_docs(int n)
{
    if (!g_fs_inited) { dave_fs_init(&g_fs); g_fs_inited = 1; fs_seed_system(); }
    dave_fs_set_clock(DAVE_BOOT_FILETIME);       /* los documentos sembrados llevan la hora de la maquina, no un cero */
    int made = 0;
    for (int i = 0; i < n; ++i) {
        char nm[DAVE_FS_NAME_MAX];                   /* un usuario de 95 bytes cabe entero: en 96 el camino se cortaba y el documento nacia con otro nombre */
        {   const Persona *pa = dave_persona();      /* el perfil de la persona, el mismo que USERPROFILE */
            snprintf(nm, sizeof(nm), "C:\\Users\\%s\\Documents\\doc%d.txt", (pa && pa->user[0]) ? pa->user : "user", i); }
        dave_fs_file_t *f = dave_fs_create(&g_fs, nm, NULL);
        if (!f) break;
        char body[96];
        int bl = snprintf(body, sizeof(body),
                          "documento %d · contenido original del usuario\n", i);
        if (bl > 0) dave_fs_write(f, 0, body, (uint32_t)bl);
        made++;
    }
    printf("[dave] entorno · %d documentos sembrados en el almacen\n", made);
    return made;
}

/* Lo que quedo de los documentos · se imprime DESPUES de la corrida para que
 * el operador vea el efecto, no solo el veredicto. */
void dave_box_dump_docs(void)
{
    if (!g_fs_inited) return;
    printf("[dave] almacen · %u vivos · %u borrados\n", g_fs.n_live, g_fs.n_deleted);
    for (int i = dave_fs_next(&g_fs, 0); i >= 0; i = dave_fs_next(&g_fs, i + 1)) {
        const dave_fs_file_t *f = &g_fs.f[i];
        /* Los primeros bytes, y sin %s: el contenido lo escribio la muestra y
         * no tiene por que terminar en NUL. */
        int show = (int)(f->size < 28 ? f->size : 28);
        printf("[dave]   %-18s %4u B · lee=%u escribe=%u renombra=%u · \"%.*s\"\n",
               f->name, f->size, f->n_reads, f->n_writes, f->n_renames,
               show, (const char *)f->data);
    }
}

/* La politica de deception con la que arranca la PROXIMA caja.
 *
 * Global y de un solo uso, como sotbox_spawn_set_envp_next en lucAs: el
 * llamador la fija justo antes de lanzar.  La politica en si NO es global —
 * vive en la caja— porque dos cajas tienen que poder mentir distinto. */
static int g_next_policy;    /* 0 = ninguna · 1 = limpia · 2 = honey */
static int g_next_policy_set; /* alguien PIDIO una (aunque sea la verdad) · si no, va la de la sesion */
void dave_box_set_policy_next(int which) { g_next_policy = which; g_next_policy_set = 1; }

/* El NOMBRE del binario, por el mismo camino y por el mismo motivo: lo sabe el
 * que lanza, no el cargador.  Lo pide ProcessImageFileName, que es donde la
 * corrida del oraculo se moria — el test hace memcmp sobre el buffer sin mirar
 * si la llamada fallo. */
static const char *g_next_image = "sotos.exe";
void dave_box_set_image_next(const char *n) { g_next_image = (n && *n) ? n : "sotos.exe"; }
/* El directorio Win32 de la imagen para la PROXIMA caja (con barra final) · NULL = C:\sotOs\.  Se consume en el spawn. */
static const char *g_next_image_dir;
void dave_box_set_image_dir_next(const char *d) { g_next_image_dir = d; }
const char *dave_box_policy_name(int which)
{ return which == 1 ? "sandbox-limpio" : which == 2 ? "honey-environment" : which == 3 ? "sesion-operador" : "(sin politica · la verdad)"; }

/* LA POLITICA DE LA SESION (Hito 5) · la mascara de features que el operador armo en la consola `deception` (dave/deception/console.c)
 * llega por `sotctl policy dave <mascara>` (SOTABI_OP_POLICY_DAVE) y la toma TODA caja Windows que se lance sin politica explicita —
 * el .exe que corre el atacante.  Las corridas que la fijan a mano (dave_run: el demo y el gate) no la ven: `g_next_policy_set`
 * distingue «pidio la verdad» de «no pidio nada».  Antes la mascara se registraba en el shell y no llegaba a ninguna caja. */
static uint32_t g_session_mask;
void dave_box_session_mask_set(uint32_t m) { g_session_mask = m; }
uint32_t dave_box_session_mask_get(void) { return g_session_mask; }

/* ── donde vive cada cosa en el espacio de la caja ────────────────────────
 *
 * Direcciones ALTAS, como en Windows.  No son las de Windows —ntdll real cae
 * en 0x7FF8xxxxxxxx y varia por ASLR— y eso es una diferencia observable que
 * queda anotada: el dia que importe, sale de aqui y de ningun otro sitio. */
#define DAVE_NTDLL_BASE   0x00007FFE00000000ull
#define DAVE_TEB_BASE     0x00007FFE10000000ull
/* HITO 7 · el TEB y el PEB de 32 bits · POR DEBAJO DE 4 GiB, que es todo lo
 * que un puntero de 32 bits alcanza.  Lejos de la imagen (0x400000) y de la
 * pila para que un desbordamiento de cualquiera de las dos no los pise. */
/* El ntdll de 32 bits · la base clasica de ntdll en Windows de 32 bits.  Va
 * por debajo de 4 GiB por la misma razon que todo lo demas de una caja PE32:
 * en modo compatibilidad los punteros no llegan mas arriba. */
#define DAVE_NTDLL32_BASE 0x000000007C900000ull
#define DAVE_TEB32_BASE   0x0000000000020000ull
#define DAVE_PEB32_BASE   0x0000000000021000ull
#define DAVE_PEB_BASE     0x00007FFE10002000ull
#define DAVE_LDR_BASE     0x00007FFE10003000ull
/* `RTL_USER_PROCESS_PARAMETERS` · DOS paginas.  La estructura son 0x410 bytes
 * y detras van las cadenas y el bloque de entorno, que es lo que ocupa.  Va
 * aqui y no dentro del VAD por la misma razon que el TEB: es memoria que el
 * sistema le pone al proceso, no memoria del proceso. */
#define DAVE_PARAMS_BASE  0x00007FFE10004000ull
#define DAVE_PARAMS_PAGES 2u
/* Un TEB POR HILO · el principal usa DAVE_TEB_BASE (DAVE_TEB_SIZE) y los demas
 * salen de aqui, uno por pagina.  Van en direcciones fijas y no en el VAD
 * porque el TEB no es memoria del programa: es memoria que el sistema le
 * pone, y un programa que la libere por accidente se lleva su propio gs. */
#define DAVE_TEB_POOL     0x00007FFE10010000ull
#define DAVE_TEB_POOL_N   8
/* Cuantas syscalls de OTROS hilos aguanta una espera infinita antes de que
 * daVE la declare imposible.  Es grande a proposito: una espera legitima se
 * satisface en unas pocas, y el numero solo existe para que un cuelgue llegue
 * como un mensaje y no como un timeout de QEMU. */
#define DAVE_PARK_WALL    2000u
/* Cuantos interbloqueos se desbloquean antes de dar el programa por perdido. */
#define DAVE_DEADLOCK_MAX 64u
/* El bitmap de la ventana · direccion fija, fuera del rango que administra el
 * VAD para asignaciones normales.  Dos paginas alcanzan para 128x64 en 32
 * bits (32 KiB) con sitio de sobra. */
#define DAVE_WND_BITMAP_BASE 0x00007FFE10020000ull

/* El pool · una caja daVE ocupa ~110 KiB de estado (tabla de handles, anillo
 * de procedencia, modelo de VADs, plan de mapeo).  Hoy corre una por vez; el
 * pool deja margen sin que el tamaño dependa de cuantas se hayan lanzado. */
#define DAVE_BOX_POOL 2

/* El respaldo del vspace del HIJO.  El hijo nunca corre —solo se mapea y se
 * lee— asi que su memoria no va al vspace de sotKernel: va a este buffer.  16 MiB
 * cubren de sobra las vistas de seccion que el oraculo mapea en el hijo (el
 * bump del hijo arranca en 0x10000, igual que el del padre). */
#define DAVE_CHILD_MEM_SIZE (16u * 1024u * 1024u)
static uint8_t g_child_mem[DAVE_CHILD_MEM_SIZE];

typedef struct dave_box {
    dave_handle_table_t ht;
    dave_vm_t           vm;
    dave_vm_t           child_vm;      /* vspace del HIJO · separado del padre */
    dave_policy_t       policy;
    int                 policy_kind;
    dave_console_t      con;
    dave_prov_t         prov;
    uint64_t            prov_exported;   /* proximo `seq` del anillo de procedencia que falta exportar al pipe (sottrace) */
    uint64_t            prov_lost;       /* eventos que el anillo sobreescribio ANTES de exportarse · acumulado */
    dave_io_ctx_t       ctx;
    dave_sot_map_t     map;
    dave_map_backend_t  be;
    dave_map_plan_t     plan;
    lucas_state_t      *st;
    uint64_t            image_base;
    uint64_t            ntdll_base;
    uint32_t            n_syscalls;
    /* HITO 7 · POR DONDE ENTRARON las de 32 bits · ver el gate.  Separados
     * porque son dos hechos distintos: llamar por el trampolin de WoW64 es lo
     * que hace un binario compilado normal, y un `int 0x2E` a mano en medio
     * del `.text` es codigo escrito para saltear los hooks de userland. */
    uint32_t            n_wow64_gate;
    uint32_t            n_raw_gate32;
    /* La direccion del trampolin · la sabe el constructor del ntdll32 y la
     * necesita el gate, que es otra funcion.  Va en la CAJA y no en un static
     * de `dave_box_load` porque describe a ESTA caja: dos cajas de 32 bits en
     * la misma corrida comparten el ntdll32, pero si algun dia no lo
     * compartieran, un static las mezclaria en silencio. */
    uint64_t            wow64_transition;
    /* PRESUPUESTO DE PAGINAS · ver dave_vm_commit. */
    dave_peb_t          peb_desc;   /* lo que se le PRESENTA · ver mas abajo */
    uint64_t            pages_committed;
    uint32_t            n_over_budget;
    uint32_t            n_thr_stop_pending;
    uint32_t            main_tid;
    dave_exc_t          exc;
    dave_exc_regs_t     cont_regs;
    dave_win_t          win;
    /* tid de daVE → el TCB de verdad.  Hace falta para poder PARARLO: sin
     * esto `NtTerminateThread` solo anotaba, y un hilo que daVE cree muerto y
     * sigue girando se lleva por delante lo que venga despues — se llevo la
     * corrida entera del oraculo. */
    /* `teb_mapped` recuerda que ESTE slot ya tiene su pagina de TEB puesta ·
     * el slot se REUSA cuando su hilo muere, y volver a mapear la misma
     * direccion falla con «range not available» — un error que suena a falta
     * de memoria y en realidad es «ya estaba». */
    struct { uint64_t tid; sot_cap_t tcb; int teb_mapped;
             /* La pila de ESTE hilo, tal como la ve el TEB: `stack_top` es el
              * tope (StackBase), `stack_limit` el fondo COMPROMETIDO (StackLimit,
              * que BAJA cuando la pila crece) y `dealloc` el fondo de la RESERVA.
              * Los guarda el respaldo para poder hacer crecer la pila en un fault
              * de guardia sin volver a preguntarle al objeto del hilo. */
             uint64_t stack_top, stack_limit, dealloc; } thr[DAVE_TEB_POOL_N];

    /* ── HILOS PARKEADOS · los que estan esperando de verdad ─────────────
     *
     * Un park es no contestarle la syscall al hilo.  Para poder contestarla
     * DESPUES hay que guardarse su reply cap con `SaveCaller`, porque la
     * implicita solo vale hasta el proximo `Recv`.
     *
     * La descripcion de QUE espera se copia del modelo (`ctx.park_req`) en
     * vez de quedarse apuntando a el: el ctx es uno solo y la siguiente
     * syscall lo pisa.  Guardar el puntero seria el defecto de siempre — dos
     * registros del mismo hecho que se van separando. */
    struct {
        int       in_use;
        uint64_t  tid;
        sot_cap_t tcb, reply_cap;
        int       n, wait_all, has_deadline;
        uint64_t  deadline;
        uint64_t  at_syscalls;  /* cuantas llevaba la caja al parkear */
        uint64_t  obj_ids[64];
        uint16_t  nt_id;
    } park[DAVE_TEB_POOL_N + 1];
    uint32_t n_parks, n_park_wakes, n_park_walls, n_clock_jumps, n_deadlocks;
    uint64_t clock_jumped_100ns;
    int      deadlocked;
    /* ── ESCRITURA VIGILADA · las paginas que se escribieron y todavia no se
     * leyeron con NtGetWriteWatch.  Las anota el fault de escritura: la pagina
     * vigilada se mapea SOLO-LECTURA, el primer fault la marca sucia y la
     * vuelve escribible.  Se limpia con el RESET de NtGetWriteWatch. */
    #define DAVE_WW_MAX 256
    uint64_t  ww_dirty[DAVE_WW_MAX];
    uint32_t  ww_n;
    /* HITO 7 · la sonda de 32 bits · ver dave_compat32_probe. */
    int       is_pe32;      /* la imagen de ESTA caja es de 32 bits */
    sot_cap_t c32_tcb;
    uint64_t  c32_int3;
    uint64_t  c32_gate;     /* donde el hilo de 32 bits entra a la tabla Nt* */
    uint32_t  c32_con;      /* el handle de consola que le presta el cargador */
    int       c32_armed;
    int       c32_called;   /* ¿la llamada de 32 bits llego a la tabla? */
    int       c32_reported; /* el aviso del PE32 se da UNA vez, no por syscall */
    int                 pila_dicha;   /* el volcado de pila sin manejador va UNA vez por caja */
    int                 vm_ready;     /* el modelo de VADs ya se armo · lo que se mapee despues se registra solo */
} dave_box_t;

static dave_box_t g_box_pool[DAVE_BOX_POOL];
static int        g_box_used[DAVE_BOX_POOL];

static dave_box_t *dave_box_acquire(void)
{
    for (int i = 0; i < DAVE_BOX_POOL; ++i)
        if (!g_box_used[i]) {
            g_box_used[i] = 1;
            memset(&g_box_pool[i], 0, sizeof(g_box_pool[i]));
            return &g_box_pool[i];
        }
    return NULL;
}

_Static_assert(DAVE_HOOK_MAX == RO_DAVE_CATS, "ro_wire.h: RO_DAVE_CATS tiene que ser DAVE_HOOK_MAX");

/* Lo que mintieron las cajas que YA terminaron.  Una caja vive segundos y su politica se va con ella: sin este acumulado, el plano de gestion
 * solo veria la cadena de las cajas vivas (casi siempre ninguna) y no podria decir cuanto engaño sirvio daVE desde que arranco la maquina. */
static uint64_t g_dave_cum_applied[DAVE_HOOK_MAX], g_dave_cum_mutated[DAVE_HOOK_MAX], g_dave_cum_overflow, g_dave_cum_boxes;

/* EL RUNDOWN DEL PROCESO · lo que NT hace cuando un proceso termina: cierra CADA handle que tenia (un objeto con nombre muere con el
 * ultimo, como en NtClose) y los mutex que tenian sus hilos quedan ABANDONADOS, no tomados.  No se hacia: el almacen de objetos es
 * global entre cajas (como \BaseNamedObjects), asi que un mutex con nombre sobrevivia a su proceso CON DUEÑO MUERTO.  El siguiente
 * proceso que lo abria esperaba para siempre: los tests de Wine se quedaban 30 s en su «print lock» (winetest_print_mutex) y
 * seguian sin poder imprimir (medido en rtl.c).  Y los objetos se acumulaban caja tras caja. */
extern int dave_atom_register(void);
extern int dave_job_register(void);
extern int dave_misc_nt_register(void);
/* EL EJECUTABLE EN SU RUTA · ver dave_fs_put_image.  Uno por vez (una caja daVE por vez); se retira en el rundown, y por si una carga
 * fallo a mitad de camino, tambien antes de publicar el siguiente: el puntero es a los bytes del PE, que viven lo que dura dave_run. */
static dave_fs_file_t *g_img_file;
static void box_image_unpublish(void) { if (g_img_file) { dave_fs_drop_image(&g_fs, g_img_file); g_img_file = 0; } }

static void dave_box_rundown(dave_box_t *b)
{
    box_image_unpublish();
    if (!b || !b->ctx.objs) return;
    int closed = 0, abandoned = 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i) {
        const dave_handle_entry_t *e = &b->ht.e[i];
        if (!e->in_use) continue;
        if (e->type == DAVE_OBJ_THREAD) {
            dave_nt_obj_t *t = dave_objs_by_id(b->ctx.objs, e->obj_id);
            if (t) abandoned += dave_objs_abandon_by_tid(b->ctx.objs, t->thr_tid);
        }
        uint64_t oid = e->obj_id; dave_obj_type_t ot = e->type;
        if (dave_ht_close(&b->ht, dave_ht_index_to_handle(i)) == DAVE_STATUS_SUCCESS) {
            closed++;
            /* la misma regla que NtClose (io.c): los archivos y el proceso no viven en el almacen de objetos */
            if (oid && ot != DAVE_OBJ_FILE && ot != DAVE_OBJ_PROCESS) dave_objs_release(b->ctx.objs, oid);
        }
    }
    abandoned += dave_objs_abandon_by_tid(b->ctx.objs, b->main_tid);
    if (abandoned) printf("[dave] rundown · %d handle(s) cerrados · %d mutex abandonado(s)\n", closed, abandoned);
}

static void dave_box_release(dave_box_t *b)
{
    for (int i = 0; i < DAVE_BOX_POOL; ++i)
        if (&g_box_pool[i] == b) {
            if (b->policy_kind) {                 /* el unico embudo por el que sale una caja: aca se suma, una vez */
                for (int c = 0; c < DAVE_HOOK_MAX; ++c) {
                    g_dave_cum_applied[c] += b->policy.applied[c];
                    g_dave_cum_mutated[c] += b->policy.mutated[c];
                }
                g_dave_cum_overflow += b->policy.overflow;
            }
            g_dave_cum_boxes++;
            g_box_used[i] = 0;
            return;
        }
}

/* mgmtd · SOLO LECTURA · la cadena de engaño de daVE.  Escribe filas de RO_DAVE_ROW_WORDS palabras en `w`: una por cada caja en uso y, al final,
 * la fila acumulada (RO_DAVE_BOX = RO_DAVE_BOX_TOTAL).  Devuelve cuantas filas escribio (<= max_rows).  No modifica nada. */
int dave_chain_snapshot(uint64_t *w, int max_rows)
{
    int n = 0;
    for (int i = 0; i < DAVE_BOX_POOL && n < max_rows; ++i) {
        if (!g_box_used[i]) continue;
        const dave_box_t *b = &g_box_pool[i];
        uint64_t *r = w + (size_t)n * RO_DAVE_ROW_WORDS;
        unsigned f = 0;
        for (int c = 0; c < DAVE_HOOK_MAX; ++c) f += b->policy.n[c];
        r[RO_DAVE_BOX] = (uint64_t)i;
        r[RO_DAVE_POLICY] = (uint64_t)b->policy_kind;
        r[RO_DAVE_FUNCTORS] = b->policy_kind ? f : 0;
        r[RO_DAVE_OVERFLOW] = b->policy_kind ? b->policy.overflow : 0;
        for (int c = 0; c < DAVE_HOOK_MAX; ++c) {
            r[RO_DAVE_APPLIED + c] = b->policy_kind ? b->policy.applied[c] : 0;
            r[RO_DAVE_MUTATED + c] = b->policy_kind ? b->policy.mutated[c] : 0;
        }
        n++;
    }
    if (n < max_rows) {
        uint64_t *r = w + (size_t)n * RO_DAVE_ROW_WORDS;
        r[RO_DAVE_BOX] = RO_DAVE_BOX_TOTAL;
        r[RO_DAVE_POLICY] = g_dave_cum_boxes;
        r[RO_DAVE_FUNCTORS] = 0;
        r[RO_DAVE_OVERFLOW] = g_dave_cum_overflow;
        for (int c = 0; c < DAVE_HOOK_MAX; ++c) {
            r[RO_DAVE_APPLIED + c] = g_dave_cum_applied[c];
            r[RO_DAVE_MUTATED + c] = g_dave_cum_mutated[c];
        }
        n++;
    }
    return n;
}

/* LA PROCEDENCIA DE daVE, HACIA EL PIPE.  Pasa a sottrace (y de ahi al NDJSON de COM2, con la personalidad Windows) las ACCIONES de la caja sobre
 * objetos -- abrir, leer, escribir, borrar, crear, mapear, duplicar y «una politica transformo el resultado» --; NO cada CALL/RETURN de una Nt*,
 * que son el volumen y no la historia.  Va de a `max` por llamada para no alargar una falta, con un cursor por caja.  Y no se pierde en silencio: si el
 * anillo de 512 sobreescribio eventos antes de que salieran, el acumulado viaja en cada evento (`plost`); un hueco en `dseq` no avisaria, porque lo que
 * se filtra tambien deja huecos. */
void dave_box_prov_export(lucas_state_t *st, unsigned max)
{
    if (!st || !LUCAS_ABI_IS_NT(st->abi) || !st->dave) return;
    dave_box_t *b = (dave_box_t *)st->dave;
    dave_prov_t *p = &b->prov;
    if (b->prov_exported == 0) b->prov_exported = 1;                   /* dave_prov_init arranca la numeracion en 1 (el 0 es «sin evento») */
    if (p->next_seq <= b->prov_exported) return;                       /* nada nuevo: el caso comun, una comparacion */
    const uint64_t oldest = p->next_seq - p->count;                    /* el seq mas viejo que todavia esta en el anillo */
    if (b->prov_exported < oldest) {
        b->prov_lost += oldest - b->prov_exported;
        b->prov_exported = oldest;
    }
    unsigned sent = 0;
    while (b->prov_exported < p->next_seq && sent < max) {
        const uint64_t s = b->prov_exported++;
        const dave_prov_event_t *e = &p->ring[(p->head + DAVE_PROV_RING - (uint32_t)(p->next_seq - s)) % DAVE_PROV_RING];
        if (e->seq != s) { b->prov_lost++; continue; }                 /* la ranura no es la que se esperaba: se cuenta, no se inventa */
        if (e->pred == DAVE_PRED_NONE || e->pred == DAVE_PRED_CALL || e->pred == DAVE_PRED_RETURN) continue;
        trace_emit_dave_prov(st->slot_index, (uint32_t)st->synthetic_pid, e->seq, e->nt_id, e->pred, e->objkind, e->status,
                             e->object, e->capset, e->extra, e->subj_pid, e->subj_tid, b->prov_lost);
        ++sent;
    }
}

/* La llama el bucle de faults al reapear · sin esto la ranura no vuelve y la
 * tercera caja se queda sin pool. */
void dave_box_reap(lucas_state_t *st)
{
    if (!st || !LUCAS_ABI_IS_NT(st->abi) || !st->dave) return;
    dave_box_t *b = (dave_box_t *)st->dave;
    dave_box_prov_export(st, DAVE_PROV_RING);        /* lo que quedo sin salir: la caja se va y su anillo con ella */

    /* SE DICE CUANTO LLEGO A CORRER, TAMBIEN CUANDO MURIO.
     *
     * El resumen solo salia por el camino de NtTerminateProcess.  Una caja que
     * muere por un fault no lo imprimia — y ese es el final NORMAL de un
     * binario del oraculo, que corre hasta que encuentra un defecto que lo
     * mata.  O sea que justo las corridas que mas interesa medir eran las
     * unicas sin numero.
     *
     * Y hace falta un numero asi: «cuantas aserciones fallaron» no dice si la
     * corrida mejoro, porque bajar puede ser «hay menos defectos» o «se murio
     * antes».  Las syscalls despachadas suben con lo que se ejecuto y no con
     * lo que fallo, asi que las dos juntas si dicen algo. */
    /* Los hilos de ESTA caja mueren con ella · el almacen de objetos es de la
     * maquina para los objetos CON NOMBRE, no para los hilos.  Sin esto
     * sobrevivian al binario que los creo y hacian pasar aserciones del
     * siguiente — un falso verde. */
    { int nt_ = dave_threads_reap_process(&b->ctx);
      if (nt_) printf("[dave] %d hilo(s) murieron con la caja\n", nt_); }

    /* LAS SEÑALES SE IMPRIMEN MUERA COMO MUERA LA CAJA.
     *
     * Estas dos lineas estuvieron un rato pegadas a un `if` de una sola
     * linea SIN LLAVES: la insercion quedo entre la condicion y su cuerpo, y
     * el resultado fue que el aviso de muerte salia SIEMPRE y la señal de
     * inyeccion NUNCA — justo al reves.  Compila, no avisa, y el sintoma
     * («la señal no se disparo») no apunta a un `if`.
     *
     * Ahora llevan llaves las dos.  No es estilo: es que un `if` de una
     * linea es una trampa puesta para el que venga a agregar algo. */
    if (b->ctx.n_thread_outside_module) {
        printf("[dave] INYECCION · %u hilo(s) arrancaron FUERA de todo modulo mapeado\n",
               b->ctx.n_thread_outside_module);
    }
    if (b->exc.n_apc_outside_module) {
        printf("[dave] INYECCION · %u APC(s) con la rutina FUERA de todo modulo\n",
               b->exc.n_apc_outside_module);
    }
    if (!b->ctx.exit_requested) {
        printf("[dave] la caja MURIO sin terminar · %u syscalls · "
               "%u eventos de procedencia (%llu descartados)\n",
               b->n_syscalls, b->prov.count,
               (unsigned long long)b->prov.dropped_events);
    }
    /* La marca que lee tools/dave-gate.sh · sale SIEMPRE, muera como muera la
     * caja, porque el gate necesita comparar corridas y no le sirve un numero
     * que a veces esta. */
    printf("[dave] %s-syscalls=%u\n",
           b->ctx.image_name ? b->ctx.image_name : "?", b->n_syscalls);

    dave_box_rundown(b);
    dave_box_release(b);
    st->dave = NULL;
}

/* ── la consola ───────────────────────────────────────────────────────────*/
/* `dave demo` (orch_handle_dave_demo) muestra en pantalla lo que la caja
 * escribio y saca su veredicto de ahi: se guarda una copia acotada de la
 * consola de la corrida, siempre terminada en NUL.  La reinicia quien la lee. */
static char     s_con_cap[4096];
static uint32_t s_con_cap_len;
void dave_console_capture_reset(void) { s_con_cap_len = 0; s_con_cap[0] = '\0'; }
const char *dave_console_capture(void) { return s_con_cap; }

static void dave_console_out(void *user, const uint8_t *buf, size_t n)
{
    (void)user;
    /* Sin %s: el buffer viene del cliente y no tiene por que estar terminado
     * en NUL.  Un printf("%s") sobre memoria de una muestra lee hasta el
     * primer cero que encuentre, que puede estar muy lejos. */
    printf("%.*s", (int)n, (const char *)buf);
    for (size_t i = 0; i < n && s_con_cap_len + 1 < sizeof(s_con_cap); ++i)
        s_con_cap[s_con_cap_len++] = (char)buf[i];
    s_con_cap[s_con_cap_len] = '\0';
}

/* ── acceso a la memoria de la caja ───────────────────────────────────────
 * UN SOLO CAMINO · los de lucAs, que ya honran client_page_denied.  En lucAs
 * llegaron a existir DOS implementaciones de copy_from_client y la segunda
 * dejaba que el kernel leyera paginas PROT_NONE; daVE no agrega una tercera. */
extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t uaddr,
                                  void *dst, size_t n);
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t uaddr,
                                const void *src, size_t n);

/* Las dos devuelven 0 si copiaron TODO y negativo si no · -2 significa
 * "copie algo y despues no pude", que para daVE es lo mismo que fallar: el
 * sondeo de NtWriteFile existe justo para que una copia parcial no llegue a
 * convertirse en media escritura. */
static int dave_mem_read(void *user, uint64_t addr, void *dst, size_t n)
{
    return lucas_copy_from_client((lucas_state_t *)user, (uintptr_t)addr, dst, n)
           == 0 ? 0 : -1;
}
static int dave_mem_write(void *user, uint64_t addr, const void *src, size_t n)
{
    return lucas_copy_to_client((lucas_state_t *)user, (uintptr_t)addr, src, n)
           == 0 ? 0 : -1;
}

/* ── ENLACE DINAMICO · resolver la IAT contra el ntdll sintetizado ────────
 *
 * Esta es la mitad que hace que un PE NORMAL corra.  Un binario de mingw
 * importa `NtWriteFile` de `ntdll.dll` y espera que el cargador le deje la
 * direccion en su IAT; sin esto solo corren binarios que hacen `syscall` a
 * mano, que es la excepcion y no la regla.
 *
 * La direccion sale de caminar la tabla de exportaciones del modulo
 * sintetizado — el MISMO camino que recorre GetProcAddress — asi que si el
 * modulo esta mal, las dos cosas fallan juntas en vez de discrepar. */
struct resolve_ctx {
    const uint8_t       *mod;
    size_t               mod_len;
    dave_pe_image_t      modimg;
    uint64_t             base;
    uint32_t             bound, missing;
    const char          *last_missing;
    /* Los nombres que NO se resolvieron · se guardan TODOS los que quepan,
     * no solo el ultimo.  «La ultima que falto» no sirve para nada cuando
     * faltan tres: la que mata la corrida puede ser cualquiera de ellas, y
     * hasta que no se nombran hay que adivinar.
     *
     * SE COPIAN, no se apunta.  `dave_pe_imports_foreach` lee cada nombre a
     * un buffer LOCAL suyo y se lo pasa al callback; guardarse el puntero deja
     * una referencia a una pila que ya volvio.  El sintoma fue perfecto en su
     * inutilidad: `faltan: , , , ,` — ocho nombres vacios donde tenia que
     * haber ocho funciones, justo en la corrida del primer .exe real, que es
     * cuando mas falta hacian. */
    char                 miss_names[8][48];
    unsigned             n_miss_names;
};

struct find_ctx { const char *want; uint32_t rva; };

static int find_export_cb(void *u, const char *name, uint16_t ord, uint32_t rva)
{
    struct find_ctx *f = u;
    (void)ord;
    if (strcmp(name, f->want) == 0) { f->rva = rva; return 1; }   /* corta */
    return 0;
}

static void note_missing(struct resolve_ctx *c, const char *name)
{
    c->last_missing = name;
    if (c->n_miss_names >= sizeof(c->miss_names)/sizeof(c->miss_names[0])) return;
    char *d = c->miss_names[c->n_miss_names++];
    size_t k = 0, cap = sizeof(c->miss_names[0]) - 1;
    while (name && name[k] && k < cap) { d[k] = name[k]; k++; }
    d[k] = 0;
}

/* K1 · el cargador de DLL de la caja (ver dave_dll.h).  Estatico porque pesa
 * (el arena de directorios de exportaciones) y una caja se carga a la vez. */
static dave_dll_loader_t g_dll;
static uint8_t g_ntdll[DAVE_MODULE_MIN_SIZE];
static dave_pe_image_t g_ntimg;
static uint64_t ntdll_lookup_cb(void *user, const char *name)
{
    (void)user;
    struct find_ctx f = { name, 0 };
    dave_pe_exports_foreach(g_ntdll, sizeof(g_ntdll), &g_ntimg, find_export_cb, &f);
    return f.rva ? DAVE_NTDLL_BASE + f.rva : 0;
}

/* K1 · los NLS, mapeados desde el binstore por debajo de las DLL.  Los pide
 * kernelbase al arrancar (ver dave/nt/nls.c) con los tipos e ids de Windows:
 * 9 ordenacion, 10 mayusculas, 11 pagina de codigos (id = su numero), 12
 * normalizacion (id = la forma: 1 NFC, 2 NFD, 5 NFKC, 6 NFKD, 13 IDNA).
 * locale.nls va aparte (tipo 0 aqui): es lo que entrega NtInitializeNlsFiles.
 *
 * UNA sola funcion mapea: la usa el arranque para las que se piden siempre y
 * la syscall, a demanda, para las demas (c_20127.nls la pidio msvcrt). */
static int dave_nls_file(uint32_t type, uint32_t id, char *out, size_t cap)
{
    switch (type) {
    case 0:  snprintf(out, cap, "locale.nls"); return 0;
    case 9:  snprintf(out, cap, "sortdefault.nls"); return 0;
    case 10: snprintf(out, cap, "l_intl.nls"); return 0;
    case 11: snprintf(out, cap, "c_%03u.nls", id); return 0;
    case 12: {
        const char *f = id == 1 ? "nfc" : id == 2 ? "nfd" : id == 5 ? "nfkc" : id == 6 ? "nfkd" : id == 13 ? "idna" : 0;
        if (!f) return -1;
        snprintf(out, cap, "norm%s.nls", f); return 0; }
    default: return -1;
    }
}

static int dave_box_nls_load(void *user, uint32_t type, uint32_t id, uint64_t *base, uint64_t *size)
{
    dave_box_t *b = (dave_box_t *)user;
    char name[32];
    if (!b || !g_dll.stage || dave_nls_file(type, id, name, sizeof(name)) != 0) return -1;
    uint64_t off;
    long sz = binstore_lookup(name, &off);
    if (sz <= 0 || (size_t)sz > 8u * 1024u * 1024u) return -1;
    uint8_t *buf = g_dll.stage + 20u * 1024u * 1024u;
    if (binstore_read(name, buf, (size_t)sz) != sz) return -1;
    uint64_t pages = ((uint64_t)sz + 0xFFFu) >> 12;
    g_dll.next_base -= (pages << 12) + 0x10000ull;
    uint64_t at = g_dll.next_base;
    if (b->be.map_run(b->be.user, at, pages, DAVE_PROT_READ | DAVE_PROT_WRITE) != 0 ||
        b->be.copy_in(b->be.user, at, buf, (uint64_t)sz) != 0) {
        printf("[dave] nls · %s no se pudo mapear\n", name); return -1; }
    /* Si la caja ya corre, el modelo de VADs tiene que saberlo · si no, el
     * registro inicial lo hace junto con el resto. */
    if (b->vm_ready)
        (void)dave_vm_register(&b->vm, at, pages << 12, DAVE_PAGE_READONLY, DAVE_MEM_MAPPED);
    *base = at; *size = (uint64_t)sz;
    if (b->vm_ready) printf("[dave] nls · %s a demanda en 0x%llx\n", name, (unsigned long long)at);
    return 0;
}

static void dave_box_map_nls(dave_box_t *b)
{
    static const struct { uint32_t type, id; } T[] = {
        { 0, 0 }, { 9, 0 }, { 10, 0 }, { 11, 1252 }, { 11, 850 }, { 12, 1 },   /* ANSI 1252 y OEM 850: es-MX, medido */
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); ++i) {
        uint64_t at = 0, sz = 0;
        if (dave_box_nls_load(b, T[i].type, T[i].id, &at, &sz) != 0) continue;
        if (T[i].type == 0) { b->ctx.locale_nls_base = at; b->ctx.locale_nls_size = sz; }
        else if (b->ctx.n_nls < 16) {
            b->ctx.nls[b->ctx.n_nls].type = T[i].type; b->ctx.nls[b->ctx.n_nls].id = T[i].id;
            b->ctx.nls[b->ctx.n_nls].base = at; b->ctx.nls[b->ctx.n_nls].size = sz;
            b->ctx.n_nls++; }
    }
    b->ctx.nls_load = dave_box_nls_load;
    b->ctx.nls_user = b;
    if (b->ctx.locale_nls_base)
        printf("[dave] nls · locale.nls en 0x%llx y %u tablas mas\n",
               (unsigned long long)b->ctx.locale_nls_base, b->ctx.n_nls);
}

static uint64_t dave_resolve_import(void *user, const char *dll,
                                    const char *name, uint16_t ordinal)
{
    struct resolve_ctx *c = user;
    (void)ordinal;
    if (!name && dll) { uint64_t a = dave_dll_resolve(&g_dll, dll, 0, ordinal);
                        if (a) { c->bound++; return a; } }
    if (!name) { c->missing++; note_missing(c, "(por ordinal)");
                 uint32_t nr = dave_module_notimpl_rva();
                 return nr ? c->base + nr : 0; }
    /* Solo ntdll por ahora · un import de otra DLL NO se resuelve a algo
     * parecido: devolver la direccion de una funcion que no es la pedida
     * ejecuta otra cosa, y eso no falla — da un resultado equivocado. */
    if (dll) {
        const char *p = dll;
        int is_ntdll = 1;
        static const char want[] = "ntdll.dll";
        for (int i = 0; want[i] || p[i]; ++i) {
            char a = p[i], bch = want[i];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (a != bch) { is_ntdll = 0; break; }
        }
        /* UNA IMPORTACION NO SE DEJA NUNCA EN CERO · ni siquiera la de otra
         * DLL.  Esta rama devolvia 0 mientras la de abajo —el mismo caso,
         * «no se pudo resolver»— ataba al stub de NOT_IMPLEMENTED.  La misma
         * decision escrita dos veces, y una de las dos al reves.
         *
         * Costaba la corrida entera: om.c importa de kernel32, saltaba a la
         * direccion 0 y el fault decia `faultIP=0x0` sin nombrar a nadie.
         * Atado al stub, la llamada devuelve STATUS_NOT_IMPLEMENTED y el
         * programa sigue — que es justo la divergencia anotada de abajo. */
        if (!is_ntdll) {
            /* K1 · las DLL cargadas (kernel32, msvcrt…) resuelven aqui, con
             * reenvios y por ordinal; lo que ninguna tiene va al stub, nombrado. */
            uint64_t a = dave_dll_resolve(&g_dll, dll, name, ordinal);
            if (a) { c->bound++; return a; }
            c->missing++; note_missing(c, name);
            uint32_t nr = dave_module_notimpl_rva();
            return nr ? c->base + nr : 0;
        }
    }
    struct find_ctx f = { name, 0 };
    dave_pe_exports_foreach(c->mod, c->mod_len, &c->modimg, find_export_cb, &f);
    if (!f.rva) {
        /* No se deja en CERO · el binario saltaria a la direccion 0 y el fallo
         * aparece como un NULL-call que no dice nada.  Se ata al stub de «no
         * implementada», que devuelve STATUS_NOT_IMPLEMENTED y deja al
         * programa decidir.
         *
         * Windows se negaria a arrancar el proceso.  daVE diverge a proposito:
         * un proceso que no arranca no dice NADA sobre la muestra. */
        c->missing++;
        note_missing(c, name);
        uint32_t nrva = dave_module_notimpl_rva();
        return nrva ? c->base + nrva : 0;
    }
    c->bound++;
    return c->base + f.rva;
}

/* ── EL RESPALDO DE LOS HILOS ─────────────────────────────────────────────
 *
 * La semantica —el objeto, la suspension, la muerte y lo que arrastra— vive
 * en dave/nt/thread.c y esta probada en el host.  Esto es la traduccion: un
 * TCB de verdad, con su TEB y su pila.
 *
 * El TCB sale de `lucas_thread_clone`, que ya tiene toda la maquinaria (TCB,
 * buffer de IPC PRIVADO —compartirlo se rompe en cuanto los dos hilos hagan
 * IPC—, Configure con el mismo cspace y vspace, prioridad).  Se le pasa un
 * arranque explicito en vez de escribir una segunda copia: la que se separe
 * es la que nadie ejercita. */
static void dave_compat32_probe(dave_box_t *b);

static int dave_thr_start(void *user, uint64_t tid, uint64_t entry,
                          uint64_t param, uint64_t stack_top)
{
    dave_box_t *b = user;
    if (tid == 0) return -1;
    /* EL SLOT DE TEB NO ES EL TID.
     *
     * La primera version indexaba el pool con el tid (`POOL + (tid-1)*SIZE`)
     * y rechazaba todo tid mayor que el tamaño del pool.  Pero los tids de NT
     * van DE CUATRO EN CUATRO —`NtOpenThread` redondea hacia abajo—, asi que
     * con ocho slots solo entraban dos hilos y el tercero moria con «sin TEB
     * libre (tope 8)», un mensaje que culpa al tamaño del pool cuando el
     * problema era la cuenta.  Es el defecto de siempre: un dato guardado
     * donde no vive.
     *
     * El slot se BUSCA, que ademas es lo que permite reusarlo cuando un hilo
     * muere. */
    int slot = -1;
    for (int i = 0; i < DAVE_TEB_POOL_N; ++i)
        if (!b->thr[i].tid) { slot = i; break; }
    if (slot < 0) {
        printf("[dave] hilo %llu · sin TEB libre (%d en uso)\n",
               (unsigned long long)tid, DAVE_TEB_POOL_N);
        return -1;
    }
    /* El PASO es DAVE_TEB_SIZE, no 0x1000 · el TEB de x64 mide 0x1818 y con
     * paso de pagina el `LastStatusValue` de un hilo (+0x1250) caia dentro
     * del TEB del hilo siguiente. */
    uint64_t teb = DAVE_TEB_POOL + (uint64_t)slot * DAVE_TEB_SIZE;

    /* El TEB del hilo · SU pila, SU tid, el MISMO PEB.  Se escribe con el
     * mismo escritor que el del hilo principal — dos escritores se separan, y
     * separarse aqui significa que un hilo nuevo tenga un TEB con campos que
     * el principal no tiene. */
    if (!b->thr[slot].teb_mapped) {
        if (b->be.map_run(b->be.user, teb, DAVE_TEB_SIZE / 0x1000,
                          DAVE_PROT_READ | DAVE_PROT_WRITE) != 0) {
            printf("[dave] hilo %llu · no se pudo mapear su TEB\n",
                   (unsigned long long)tid);
            return -1;
        }
        b->thr[slot].teb_mapped = 1;
    }
    /* stack_top es el TOPE; el FONDO COMPROMETIDO y la RESERVA los dice el
     * modelo.  Son TRES numeros —StackBase (el tope), StackLimit (el fondo de
     * lo COMPROMETIDO) y DeallocationStack (el fondo de la RESERVA)— y en una
     * pila que crece hacia abajo los tres son distintos: confundir los dos de
     * abajo hace que un hilo mida su compromiso como si fuera su reserva. */
    dave_vm_query_t q;
    uint64_t limit = stack_top;   /* por si el modelo no sabe · todo comprometido */
    uint64_t dealloc = 0;
    if (dave_vm_query(&b->vm, stack_top - 8, &q) == DAVE_STATUS_SUCCESS) {
        limit  = q.base;          /* el fondo de la region COMPROMETIDA */
        dealloc = q.alloc_base;   /* el fondo de la RESERVA */
    }
    if (dave_teb_write(&b->ctx, teb, b->ctx.peb_base, b->ctx.pid,
                       (uint32_t)tid, stack_top, limit, dealloc) != DAVE_STATUS_SUCCESS) {
        printf("[dave] hilo %llu · no se pudo escribir su TEB\n",
               (unsigned long long)tid);
        return -1;
    }

    /* EL HILO NO ENTRA EN SU RUTINA · entra en `RtlUserThreadStart`, que la
     * llama y DESPUES la termina.  Es lo que hace NT, y la razon es que el
     * punto de entrada de un hilo no tiene a donde retornar: quien lo arranca
     * pone rsp en el tope de la pila y debajo hay ceros.  Sin el intermedio,
     * un `return` de la rutina salta a la direccion 0 — y eso pasa cuando el
     * hilo YA hizo su trabajo, o sea lejisimos de la causa.
     *
     * Si no se resolvio el simbolo se entra directo y se DICE: es peor, pero
     * callarlo seria peor todavia. */
    uint64_t thunk = b->ctx.thread_start_rva
                     ? b->ntdll_base + b->ctx.thread_start_rva : 0;
    lucas_thread_start_t ts;
    memset(&ts, 0, sizeof(ts));
    if (thunk) { ts.entry = thunk; ts.arg = entry; ts.arg2 = param; }
    else {
        ts.entry = entry; ts.arg = param;
        printf("[dave] hilo %llu · sin RtlUserThreadStart · si su rutina "
               "retorna, salta a cero\n", (unsigned long long)tid);
    }
    ts.stack_top = stack_top; ts.gs_base = teb;
    extern int64_t lucas_thread_clone(lucas_state_t *, uint64_t, uint64_t,
                                      uint64_t, uint64_t, uint64_t,
                                      const lucas_thread_start_t *);
    int n0 = b->st->n_threads;
    /* El comentario de abajo decia «se toma del slot que el clone AGREGO,
     * no el ultimo indice a secas» -- pero el codigo hacia justo eso:
     * thread_list[n0] asume que el nuevo hilo cae en el indice IGUAL a la
     * cuenta vieja, cuando lucas_thread_clone (threading.c) elige el
     * PRIMER SLOT LIBRE, que puede ser uno mas chico si un hilo anterior ya
     * murio y libero su lugar.  Con eso, thread_list[n0] podia ser OTRO
     * hilo vivo -- no el que se acaba de crear -- y b->thr[slot].tcb
     * terminaba apuntando al TCB de un hilo ajeno.  Todo lo que despues
     * tratara a ese slot como «el hilo nuevo» (pararlo, escribirle
     * registros) en realidad tocaba al hilo viejo: el sintoma es exactamente
     * el que ya se habia visto antes con otro nombre, un hilo girando con
     * rsp en cero.  El fix real: comparar quien estaba OCUPADO antes y
     * despues, no un indice. */
    uint8_t occ_before[LUCAS_MAX_THREADS];
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i)
        occ_before[i] = (b->st->thread_list[i].tcb != 0);
    int64_t rc = lucas_thread_clone(b->st, 0, 0, 0, 0, 0, &ts);
    if (rc < 0) {
        printf("[dave] hilo %llu · lucas_thread_clone fallo (%lld)\n",
               (unsigned long long)tid, (long long)rc);
        return -1;
    }
    int new_idx = -1;
    if (b->st->n_threads > n0) {
        for (int i = 0; i < LUCAS_MAX_THREADS; ++i)
            if (!occ_before[i] && b->st->thread_list[i].tcb != 0) { new_idx = i; break; }
    }
    if (new_idx >= 0) {
        b->thr[slot].tid = tid;
        b->thr[slot].tcb = b->st->thread_list[new_idx].tcb;
        b->thr[slot].stack_top   = stack_top;
        b->thr[slot].stack_limit = limit;
        b->thr[slot].dealloc     = dealloc;
    }
    printf("[dave] hilo %llu CORRIENDO · entry=0x%llx teb=0x%llx rsp=0x%llx\n",
           (unsigned long long)tid, (unsigned long long)entry,
           (unsigned long long)teb, (unsigned long long)stack_top);
    return 0;
}

static void dave_thr_stop(void *user, uint64_t tid)
{
    dave_box_t *b = user;
    for (int i = 0; i < DAVE_TEB_POOL_N; ++i) {
        if (b->thr[i].tid != tid) continue;
        /* SE PARA DE VERDAD.
         *
         * La primera version solo lo ANOTABA, y el comentario decia que un
         * hilo que daVE cree parado y sigue corriendo es peor que uno que
         * nunca arranco.  Lo fue: el hilo de inject.exe termino su
         * NtTerminateThread, volvio al `jmp $` que tenia detras, y siguio
         * girando — la caja no se murio nunca y la corrida del oraculo que
         * venia despues no llego a empezar.  El sintoma («info.c: 0
         * syscalls») no menciona hilos por ningun lado.
         *
         * Suspend y no Delete: el TCB se devuelve en el teardown de la caja,
         * que es el unico sitio por donde pasa toda la destruccion.  Borrarlo
         * aqui dejaria a lucas_state con un thread_list apuntando a un cap
         * que ya no existe. */
        int err = gt_suspend(b->thr[i].tcb);
        if (err)
            printf("[dave] hilo %llu · TCB_Suspend fallo (%d)\n",
                   (unsigned long long)tid, err);
        b->thr[i].tid = 0;
        b->n_thr_stop_pending++;
        printf("[dave] hilo %llu · PARADO\n", (unsigned long long)tid);
        return;
    }
    printf("[dave] hilo %llu · parada sobre un hilo que no esta\n",
           (unsigned long long)tid);
}

/* ── el respaldo de la memoria virtual ────────────────────────────────────
 * Lo que pone frames detras de un MEM_COMMIT.  Va por el MISMO backend que el
 * cargador, asi que los derechos y la secuencia son los ya probados. */
/* EL PRESUPUESTO · cuantas paginas puede tener puestas una caja a la vez.
 *
 * El arena del cliente tiene 8192 cslots y cada frame de 4 KiB se lleva uno,
 * asi que el techo duro esta ahi.  4096 paginas son 16 MiB para la caja y
 * dejan la otra mitad para lo que orch necesita mientras la caja vive — que
 * es justo lo que hace que agotar el presupuesto sea un NO y no una caida.
 *
 * Que esto haga falta lo enseño una muestra que no era maliciosa: la suite de
 * conformidad pidio 0xDEADBEEF bytes de golpe (~3,7 GiB) porque daVE le habia
 * contestado mal a una consulta.  Sin presupuesto, la peticion se atiende
 * pagina a pagina hasta vaciar el arena, y el que muere no es quien pidio de
 * mas sino el servidor raiz.  Una caja de analisis que una muestra puede
 * tumbar a proposito no es una caja de analisis. */
#define DAVE_BOX_MAX_PAGES 4096u

static int dave_vm_commit(void *user, uint64_t base, uint64_t n_pages, int prot)
{
    dave_box_t *b = user;
    if (!n_pages) return 0;
    if (n_pages > DAVE_BOX_MAX_PAGES ||
        b->pages_committed + n_pages > DAVE_BOX_MAX_PAGES) {
        /* Se dice UNA vez y se cuenta · un programa que insiste llenaria la
         * consola con el mismo renglon y taparia lo que viene detras. */
        if (!b->n_over_budget)
            printf("[dave] commit RECHAZADO · %llu paginas sobre un "
                   "presupuesto de %u (puestas: %llu)\n",
                   (unsigned long long)n_pages, DAVE_BOX_MAX_PAGES,
                   (unsigned long long)b->pages_committed);
        /* Un pedido ABSURDO (mas de 256 MiB de una vez) casi siempre es un tamaño que salio de otro lado —un NTSTATUS tomado por
         * largo, una variable sin iniciar— y lo que importa es QUIEN lo pidio: la pila nombrada, una vez. */
        if (!b->n_over_budget && n_pages > 65536u && b->st) {
            extern void dave_box_stack_dump_now(void *box, void *st);
            dave_box_stack_dump_now(b, b->st);
        }
        b->n_over_budget++;
        return -1;
    }
    /* prot 0 (PAGE_NOACCESS) no se puede mapear como "nada" · se mapea legible
     * y el modelo sigue diciendo NOACCESS.  Es una divergencia ANOTADA: un
     * acceso a una pagina NOACCESS no fallara hasta que el mapeador sepa
     * pedirle a sotKernel una pagina sin derechos.
     *
     * LA ESCRITURA VIGILADA se emula con una pagina SOLO-LECTURA: el primer
     * fault de escritura la marca sucia y la vuelve escribible.  El modelo
     * sigue diciendo la proteccion pedida — es estado del modelo, no del
     * respaldo. */
    dave_vm_query_t q;
    int map_prot = prot ? prot : DAVE_PROT_READ;
    if (dave_vm_query(&b->vm, base, &q) == DAVE_STATUS_SUCCESS &&
        q.write_watch)
        map_prot &= ~DAVE_PROT_WRITE;
    int rc = b->be.map_run(b->be.user, base, n_pages, map_prot);
    /* La cuenta sube SOLO si el mapeo salio · sumar antes y restar en el
     * error es la forma de que un fallo a medias deje el presupuesto
     * mintiendo, y un presupuesto que miente termina rechazando peticiones
     * legitimas sin que nadie sepa por que. */
    if (rc == 0) b->pages_committed += n_pages;
    return rc;
}
/* Las tres de SECCIONES van directas al backend · lo unico que agrega esta
 * capa es el PRESUPUESTO, por el mismo motivo que en dave_vm_commit: una
 * seccion enorme no puede vaciar el arena del cliente. */
static int dave_sec_map(void *user, uint64_t id, uint64_t off, uint64_t base,
                        uint64_t n_pages, int prot)
{
    dave_box_t *b = user;
    if (!b->be.sec_map) return -1;
    if (n_pages > DAVE_BOX_MAX_PAGES ||
        b->pages_committed + n_pages > DAVE_BOX_MAX_PAGES) {
        b->n_over_budget++;
        return -1;
    }
    int rc = b->be.sec_map(b->be.user, id, off, base, n_pages,
                           prot ? prot : DAVE_PROT_READ);
    if (rc == 0) b->pages_committed += n_pages;
    return rc;
}
static int dave_sec_unmap(void *user, uint64_t id, uint64_t base, uint64_t n_pages)
{
    dave_box_t *b = user;
    if (!b->be.sec_unmap) return -1;
    int rc = b->be.sec_unmap(b->be.user, id, base, n_pages);
    if (rc == 0)
        b->pages_committed = (b->pages_committed > n_pages)
                           ? b->pages_committed - n_pages : 0;
    return rc;
}
static int dave_sec_free(void *user, uint64_t id)
{
    dave_box_t *b = user;
    return b->be.sec_free ? b->be.sec_free(b->be.user, id) : 0;
}

static int dave_vm_decommit(void *user, uint64_t base, uint64_t n_pages)
{
    dave_box_t *b = user;
    if (b->be.unmap_run) b->be.unmap_run(b->be.user, base, n_pages);
    /* Se descuenta con tope inferior: a esta funcion se le pide de mas a
     * proposito (rangos que nunca se comprometieron), y un contador sin
     * signo que da la vuelta convertiria el presupuesto en infinito. */
    b->pages_committed = (b->pages_committed > n_pages)
                       ? b->pages_committed - n_pages : 0;
    return 0;
}

/* La lectura de NtGetWriteWatch · devuelve las paginas sucias y, si `reset`,
 * las vuelve a vigilar (solo-lectura) y borra la cuenta. */
static uint32_t dave_ww_get(void *user, uint64_t *pages, uint32_t max, int reset)
{
    dave_box_t *b = user;
    if (!b) return 0;
    uint32_t n = b->ww_n < max ? b->ww_n : max;
    if (pages) for (uint32_t i = 0; i < n; ++i) pages[i] = b->ww_dirty[i];
    if (reset) {
        for (uint32_t i = 0; i < b->ww_n; ++i) {
            uint64_t page = b->ww_dirty[i];
            sot_cap_t fr = gm_frame(b->map.st, (uintptr_t)page);
            if (fr != sot_CapNull) {
                sot_CapRights_t r = sot_CapRights_new(0, 0, 1, 0); /* solo R */
                (void)gm_map_frame(b->map.st, fr, (uintptr_t)page, r,
                                   sot_X86_Default_VMAttributes | sot_X86_ExecuteNever);
            }
        }
        b->ww_n = 0;
    }
    return n;
}

/* El lector de CLR no sabe de PE: pide un traductor de RVA a desplazamiento y
 * un `user` opaco.  Esa indireccion es lo que deja probarlo en el host contra
 * un artefacto real sin arrastrar media caja. */
static size_t box_clr_rva_to_off(void *user, uint32_t rva, uint32_t need)
{ return dave_pe_rva_to_off((const dave_pe_image_t *)user, rva, need); }

/* ── carga ────────────────────────────────────────────────────────────────*/
/* LA MEMORIA QUE LA CAJA PRESENTA · la misma regla que /proc/meminfo en lucAs (truth_get_machine): la verdad es lo que mide orch —el
 * total de la maquina y lo que queda libre despues de lo comprometido—, y una politica que declara otra cantidad ESCALA la libre en
 * vez de copiarla (16 GiB totales con los 3 libres reales serian una maquina llena de nada). */
extern unsigned long long orch_ram_total_bytes(void);
extern unsigned long long orch_ram_committed_bytes(void);
static void dave_box_set_ram(dave_box_t *b)
{
    uint64_t tot = orch_ram_total_bytes(), com = orch_ram_committed_bytes();
    if (com > tot) com = tot;
    uint64_t fre = tot - com;
    uint64_t want = dave_policy_ram_bytes(&b->policy);
    if (want && tot) { fre = (uint64_t)((unsigned __int128)want * fre / tot); tot = want; }
    b->ctx.ram_total = tot;
    b->ctx.ram_avail = fre;
}

/* LOS RELOJES DE LA CAJA · uptime, QPC, zona y escritorio, de la politica y la persona.  Se fijan ANTES de escribir KUSER_SHARED_DATA:
 * la pagina se lee sin syscall, y escrita con el contexto en cero la primera lectura de GetTickCount64 daba 0 minutos y la de
 * GetSystemTimeAsFileTime el año 1601 (medido con evadeprobe.exe) — hasta la primera espera, que la reescribia con los de verdad. */
static void box_clocks_init(dave_box_t *b)
{
    b->ctx.qpc_step     = 10000;
    b->ctx.qpc_freq     = 10000000ull;
    b->ctx.boot_time_100ns = DAVE_BOOT_FILETIME;
    b->ctx.uptime_100ns    = 36000000000ull;          /* una hora */
    /* CUANTO HACE QUE LA MAQUINA ESTA ENCENDIDA · con la maquina de la persona (la MISMA condicion que pone sus procesadores y su RAM)
     * es la de la persona: wall_clock - boot_time de su TOML.  Una muestra que lee GetTickCount64 de un escritorio y ve «una hora» no
     * se delata con eso, pero una persona que declara tres dias tiene que contestar tres dias. */
    if (dave_policy_n_processors(&b->policy)) {
        const Persona *pw = persona_windows();
        if (pw && pw->wall_clock > pw->boot_time) b->ctx.uptime_100ns = (uint64_t)(pw->wall_clock - pw->boot_time) * 10000000ull;
        /* y su zona horaria (tz.h): KUSER, las clases 44/102/3 y el registro la leen de la misma tabla */
        b->ctx.tz_index = dave_tz_index(pw ? pw->timezone : NULL);
    } else b->ctx.tz_index = 0;
    b->ctx.desktop_procs = (uint8_t)dave_policy_desktop(&b->policy);
    /* el QPC arranca donde esta el uptime: son la misma magnitud (policy.c, clocks_sync) */
    b->ctx.qpc = (b->ctx.uptime_100ns / 10000000ull) * b->ctx.qpc_freq;
    b->ctx.clk_last_k = b->ctx.clk_last_q = 0;
}

/* LOS REGISTROS DE UN HILO DE LA CAJA · para NtGetContextThread/NtSetContextThread (dave/nt/misc_nt.c).
 *   · el que LLAMA: sus registros son los del momento de la syscall; NT devuelve el contexto como si ya hubiera vuelto (RIP pasado el
 *     `syscall`, RAX = el exito de la llamada).  Escribirlo no pasa por aca: es el camino de NtContinue;
 *   · OTRO hilo: los de su TCB.  Uno que espera en una syscall tambien se ve pasado el `syscall`; escribir a uno que espera no se permite
 *     (su vuelta la decide la espera).  Uno creado suspendido muestra su contexto inicial, que es lo que mira el process hollowing. */
static int box_thr_regs(void *user, uint64_t tid, int write, void *regsv)
{
    dave_box_t *b = (dave_box_t *)user;
    dave_exc_regs_t *x = (dave_exc_regs_t *)regsv;
    if (!b || !x) return -1;
    lucas_state_t *st = b->st;
    sot_cap_t tcb = 0; int self = (tid == b->ctx.tid), parked = 0;
    if (self) tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    else {
        for (int i = 0; i < DAVE_TEB_POOL_N && !tcb; ++i) if (b->thr[i].tid == tid) tcb = b->thr[i].tcb;
        if (!tcb && tid == b->main_tid) tcb = st->client_tcb;
        for (int i = 0; i < (int)(sizeof(b->park)/sizeof(b->park[0])); ++i) if (b->park[i].in_use && b->park[i].tid == tid) parked = 1;
    }
    if (!tcb) return -1;
    sot_UserContext r;
    if (gt_read_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r) != 0) return -1;
    if (!write) {
        x->rax = r.rax; x->rcx = r.rcx; x->rdx = r.rdx; x->rbx = r.rbx; x->rsp = r.rsp; x->rbp = r.rbp; x->rsi = r.rsi; x->rdi = r.rdi;
        x->r8 = r.r8; x->r9 = r.r9; x->r10 = r.r10; x->r11 = r.r11; x->r12 = r.r12; x->r13 = r.r13; x->r14 = r.r14; x->r15 = r.r15;
        x->rip = r.rip; x->eflags = (uint32_t)r.rflags;
        if (self || parked) x->rip += 2;                               /* pasado el `syscall` */
        if (self) x->rax = 0;                                          /* STATUS_SUCCESS: lo que la llamada devuelve */
        return 0;
    }
    if (self || parked) return -1;
    r.rax = x->rax; r.rcx = x->rcx; r.rdx = x->rdx; r.rbx = x->rbx; r.rsp = x->rsp; r.rbp = x->rbp; r.rsi = x->rsi; r.rdi = x->rdi;
    r.r8 = x->r8; r.r9 = x->r9; r.r10 = x->r10; r.r11 = x->r11; r.r12 = x->r12; r.r13 = x->r13; r.r14 = x->r14; r.r15 = x->r15;
    r.rip = x->rip; r.rflags = (r.rflags & ~0xCD5ull) | (x->eflags & 0xCD5u);   /* solo las banderas de usuario */
    return gt_write_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r) == 0 ? 0 : -1;
}

int dave_box_load(lucas_state_t *st, const void *pe_bytes, size_t pe_size)
{
    dave_pe_image_t img;
    int rc = dave_pe_parse((const uint8_t *)pe_bytes, pe_size, &img);
    if (rc != DAVE_PE_OK) {
        printf("[dave] PE invalido · %s\n", dave_pe_strerror(rc));
        return -1;
    }
    printf("[dave] %s · base=0x%llx entry=0x%x SizeOfImage=0x%x secciones=%d\n",
           img.is_pe32 ? "PE32 (32 bits · WoW64)" : "PE32+",
           (unsigned long long)img.image_base, img.entry_rva,
           img.size_of_image, img.n_sections);

    /* HITO 8 · SI ES .NET, DECIRLO ENTERO ANTES DE INTENTAR CORRERLO.
     *
     * `is_dotnet` solo dice que hay un directorio COM.  Lo que decide si daVE
     * puede hacer algo con el binario esta DENTRO: un ensamblado de IL puro
     * necesita un CoreCLR que no existe todavia, pero uno MIXTO tiene codigo
     * nativo que si se puede cargar, y uno con NATIVE_ENTRYPOINT arranca por
     * codigo nativo directamente.  Los tres entran por el mismo `if` y
     * terminan en tres sitios distintos: informarlos como «es .NET» a secas
     * es la mitad del dato. */
    if (img.is_dotnet) {
        dave_clr_t clr;
        if (dave_clr_parse((const uint8_t *)pe_bytes, pe_size, img.clr_rva,
                           box_clr_rva_to_off, &img, &clr) == 0) {
            printf("[dave] .NET · COR20 cb=%u formato v%u.%u · runtime %s · "
                   "flags=0x%x%s%s%s\n",
                   clr.cb, clr.runtime_major, clr.runtime_minor,
                   clr.meta_ok ? clr.version : "(metadatos ilegibles)",
                   clr.flags,
                   (clr.flags & DAVE_COMIMAGE_ILONLY) ? " ILONLY" : " MIXTO",
                   (clr.flags & DAVE_COMIMAGE_32BITREQUIRED) ? " 32BITREQUIRED" : "",
                   (clr.flags & DAVE_COMIMAGE_STRONGNAMESIGNED) ? " FIRMADO" : "");
            if (clr.flags & DAVE_COMIMAGE_NATIVE_ENTRYPOINT)
                printf("[dave] .NET · entrada NATIVA en RVA 0x%x · este arranca "
                       "sin CLR\n", clr.entry_token);
            else
                printf("[dave] .NET · entrada por token 0x%08x (%s)\n",
                       clr.entry_token, dave_clr_token_table(clr.entry_token));
            if (clr.meta_ok) {
                printf("[dave] .NET · %u flujos:", clr.n_streams);
                for (uint32_t i = 0; i < clr.n_streams; ++i)
                    printf(" %s(%u)", clr.stream[i].name, clr.stream[i].size);
                printf("\n");
            }
            /* EL TRAMPOLIN NATIVO SOLO EXISTE EN 32 BITS · lo encontro un
             * artefacto de verdad, no una lectura de la especificacion.
             *
             * Las DOS copias de `InstallUtil.exe` de este disco son el mismo
             * programa compilado para los dos anchos, y NO tienen el mismo
             * punto de entrada nativo: la de 32 bits lleva el clasico
             * `jmp [mscoree!_CorExeMain]` en RVA 0x727a, y la de 64 tiene
             * `AddressOfEntryPoint` en CERO.  El cargador de Windows de x64
             * conoce el directorio COM y entrega al CLR sin pasar por codigo
             * nativo, asi que el trampolin sobra y el enlazador no lo emite.
             *
             * Decirlo importa porque RVA 0 no es «ningun punto de entrada»:
             * es la cabecera MZ.  Un cargador que no mira este campo salta
             * ahi y falla con `ifetch` sobre los bytes `4d 5a`, que es un
             * sintoma que no se parece en nada a su causa. */
            if (!(clr.flags & DAVE_COMIMAGE_NATIVE_ENTRYPOINT)) {
                if (img.entry_rva == 0)
                    printf("[dave] .NET · sin trampolin nativo · "
                           "AddressOfEntryPoint=0 · en x64 el cargador entrega "
                           "al CLR por el directorio COM y el enlazador no "
                           "emite el `jmp [mscoree!_CorExeMain]`\n");
                else
                    printf("[dave] .NET · trampolin nativo en RVA 0x%x · "
                           "un `jmp [mscoree!_CorExeMain]` · daVE lo ejecuta, "
                           "pero no es la muestra\n", img.entry_rva);
            }
            printf("[dave] .NET · %s\n", dave_clr_verdict(&clr));
        } else {
            printf("[dave] .NET · hay directorio COM en RVA 0x%x pero el "
                   "COR20 no se deja leer · se sigue como PE nativo\n",
                   img.clr_rva);
        }
    }

    /* HITO 7 · UN PE32 TIENE QUE CABER POR DEBAJO DE 4 GiB.
     *
     * En modo compatibilidad los registros son de 32 bits: una imagen mapeada
     * mas arriba seria inalcanzable para su propio codigo.  Se comprueba la
     * imagen ENTERA y no solo su base — una base valida con un SizeOfImage
     * que se pasa del tope deja la ultima seccion fuera del alcance, y el
     * sintoma seria un fault en la ultima funcion del binario. */
    /* RVA 0 NO ES «NINGUN PUNTO DE ENTRADA» · ES LA CABECERA MZ.
     *
     * Un .exe con `AddressOfEntryPoint` en cero no se puede arrancar, y el
     * modo de fallar sin esta comprobacion es de los peores que hay: la caja
     * arranca, el procesador busca instrucciones en `4d 5a 90 00` y el fault
     * llega como un `ifetch` en la base de la imagen.  El sintoma apunta al
     * mapeo, que esta perfecto; la causa esta en un campo de la cabecera que
     * nadie leyo.
     *
     * Pasa DE VERDAD y no es raro: todo ensamblado .NET de 64 bits lo tiene
     * en cero (ver el informe de arriba).  Tambien lo tienen los DLL sin
     * `DllMain`.  Se rechaza con el motivo, que es lo unico que hace falta
     * para saber que sigue. */
    if (img.entry_rva == 0) {
        printf("[dave] sin punto de entrada · AddressOfEntryPoint=0 · RVA 0 es "
               "la cabecera MZ, no codigo%s\n",
               img.is_dotnet ? " · este ensamblado se arranca por su token de "
                               "IL, que pide el CLR" : "");
        return -1;
    }

    if (img.is_pe32) {
        uint64_t top = img.image_base + (uint64_t)img.size_of_image;
        if (top > 0x100000000ull) {
            printf("[dave] PE32 · la imagen no cabe por debajo de 4 GiB "
                   "(0x%llx..0x%llx) · en modo compatibilidad seria "
                   "inalcanzable para su propio codigo\n",
                   (unsigned long long)img.image_base,
                   (unsigned long long)top);
            return -1;
        }
    }

    /* El estado de la caja sale de un POOL ESTATICO, no del heap de orch.
     *
     * Con calloc, cada corrida se quedaba con ~110 KiB (la tabla de handles
     * son 52, el anillo de procedencia 37) porque nadie lo liberaba al
     * reapear: la sexta caja se quedo sin memoria.  El sintoma fue «sin
     * memoria para el estado de la caja» en el SEXTO binario, no en el
     * primero — un agotamiento progresivo, que es la clase de fallo que se
     * diagnostica como «el ultimo cambio rompio algo».
     *
     * Un pool acotado ademas no puede filtrar: la ranura se reusa o no hay. */
    dave_box_t *b = dave_box_acquire();
    if (!b) { printf("[dave] sin ranura de caja daVE (pool de %d)\n",
                     DAVE_BOX_POOL); return -1; }
    b->st = st;
    /* LA POLITICA SE ELIGE AQUI, ANTES DE ESCRIBIR NADA · el PEB (BeingDebugged, NtGlobalFlag, NumberOfProcessors), la pagina
     * compartida y el entorno son memoria que ningun hook ve, y se escriben mas abajo.  Se elegia despues de escribirlos: la caja recien
     * salida del pool esta en cero, asi que `policy_kind` valia 0 al armar el PEB y la honey NUNCA puso BeingDebugged, y la limpia
     * decia 8 procesadores por SystemBasicInformation y 1 por todo lo demas.  Instalar los hooks sigue siendo abajo (ver alli). */
    b->policy_kind = g_next_policy;
    if (!g_next_policy_set && g_session_mask) b->policy_kind = 3;   /* la de la sesion del operador */
    g_next_policy = 0; g_next_policy_set = 0;   /* de un solo uso */
    if (b->policy_kind == 3) {
        dave_policy_from_mask(&b->policy, g_session_mask);
        const Persona *pw = dave_persona();          /* «maquina-normal» presenta la persona Windows, como la limpia */
        if (b->policy.ncpu > 1 && pw && pw->ncpu > 0) b->policy.ncpu = (uint32_t)pw->ncpu;
        if (b->policy.ram_bytes && pw && pw->ram_bytes > 0) b->policy.ram_bytes = (uint64_t)pw->ram_bytes;
    } else if (b->policy_kind == 1) {
        dave_policy_clean_sandbox(&b->policy);
        const Persona *pw = dave_persona();          /* la maquina limpia ES la persona Windows */
        if (pw && pw->ncpu > 0) b->policy.ncpu = (uint32_t)pw->ncpu;
        if (pw && pw->ram_bytes > 0) b->policy.ram_bytes = (uint64_t)pw->ram_bytes;
    } else if (b->policy_kind == 2) dave_policy_honey(&b->policy);
    b->image_base = img.image_base;
    /* EL ANCHO DE LA IMAGEN SE ANOTA AQUI, junto con su base.
     *
     * Estaba cien lineas mas abajo y el bloque que arma el TEB/PEB lo lee
     * mucho antes · el TEB de 32 bits no se escribia nunca y `fs:[0x30]`
     * leia la direccion 0x30.  Es el MISMO defecto que ya se pago con el pid
     * en esta misma funcion: un campo que se lee antes de asignarse.  Lo que
     * describe a la imagen va junto, y va temprano. */
    b->is_pe32 = img.is_pe32 ? 1 : 0;
    /* El acceso a la memoria de la caja se configura YA · el PEB y la IAT se
     * escriben antes de llegar al bloque que arma el resto del contexto, y un
     * `mem` a medio poner ahi escribe en la nada y devuelve exito. */
    b->ctx.mem.read  = dave_mem_read;
    b->ctx.mem.write = dave_mem_write;
    b->ctx.mem.user  = st;

    /* El rango de usuario de NT · 64 KiB hasta el tope canonico.  Antes
     * arrancaba alto para no chocar con la pila; ahora no hace falta, porque
     * TODO lo que el cargador mapea se REGISTRA en el modelo (ver abajo) y la
     * busqueda de huecos lo esquiva sola.
     *
     * Y hace falta que arranque bajo: una reserva con `ZeroBits` pide una
     * direccion que entre en pocos bits, y con el rango alto no habia ninguna
     * — el oraculo lo marca veinte veces seguidas (virtual.c:159). */
    dave_vm_init(&b->vm, 0x0000000000010000ull, 0x00007FFFFFFE0000ull);

    /* EL VSPACE DEL HIJO · arranca igual de BAJO que el del padre, pero es otro.
     * El respaldo es un buffer (el hijo nunca corre).  Se arma AQUI, junto al
     * del padre, para que NtCreateUserProcess no tenga que decidir la forma del
     * espacio: solo marca que hay hijo. */
    dave_vm_init(&b->child_vm, 0x0000000000010000ull, 0x00007FFFFFFE0000ull);
    b->ctx.child_vm = &b->child_vm;
    dave_io_child_mem_setup(&b->ctx, g_child_mem, DAVE_CHILD_MEM_SIZE);

    /* El modelo de VADs se inicializa AQUI y no mas abajo · todo lo que el
     * cargador mapea se registra en el, y registrar contra un modelo sin rango
     * devuelve CONFLICTING_ADDRESSES sobre direcciones perfectamente validas.
     * El aviso decia «no se registro la imagen» y la causa era el ORDEN. */

    /* La imagen se materializa en un buffer de orch y de ahi se copia al
     * vspace.  Es la misma division que hace el test de host, y es lo que
     * permite que TODO el cargador menos el mapeo final se pruebe sin
     * arrancar una maquina. */
    /* La imagen se materializa en la REGION DE STAGING de orch, no en su heap.
     *
     * calloc alcanzaba para un .exe de dos paginas y se quedo corto con el
     * primer binario de verdad (virtual.c de la suite pide 188 KiB).  El heap
     * de orch no es el sitio: la region de staging existe justo para esto y ya
     * la usa el spawn de ELFs. */
    extern void *orch_spawn_stage(size_t bytes);
    uint8_t *image = (uint8_t *)orch_spawn_stage(img.size_of_image);
    if (!image) {
        printf("[dave] sin espacio de staging para la imagen (%u bytes)\n",
               img.size_of_image);
        dave_box_release(b);
        return -1;
    }
    memset(image, 0, img.size_of_image);

    /* ── ntdll PRIMERO · la IAT del .exe se resuelve contra el ────────────*/
    static dave_module_info_t g_ntinfo;
    static int g_ntdll_built;
    if (!g_ntdll_built) {
        int mrc = dave_module_build_ntdll(g_ntdll, sizeof(g_ntdll), DAVE_NTDLL_BASE,
                                          DAVE_BUILD, &g_ntinfo);
        if (mrc != 0) {
            printf("[dave] no se pudo sintetizar ntdll (rc=%d · -9 nombre duplicado, -10 demasiadas exportaciones, -5 no entra)\n", mrc);
            dave_box_release(b); return -1;
        }
        if (dave_pe_parse(g_ntdll, sizeof(g_ntdll), &g_ntimg) != DAVE_PE_OK) {
            printf("[dave] el ntdll sintetizado no parsea · se aborta\n");
            dave_box_release(b); return -1;
        }
        g_ntdll_built = 1;

        /* ── Y EL ARCHIVO · daVE LO NOMBRA, ASI QUE TIENE QUE PODER ABRIRLO ──
         *
         * La entrada del LDR dice `C:\windows\system32\ntdll.dll`, y hasta
         * ahora ese archivo no existia: `GetModuleFileNameW` devolvia una ruta
         * que `CreateFileW` no encontraba.  Es el mismo defecto que ya se pago
         * con el directorio de sistema — un sistema que nombra algo y despues
         * no lo puede abrir tiene dos registros del mismo hecho que no
         * coinciden.
         *
         * Lo cobro virtual.c:2117: abre su propio ntdll para mapearlo como
         * imagen, el open falla, `MapViewOfFile` devuelve NULL, y el test
         * —escrito contra Windows, donde eso no falla— lo desreferencia.  La
         * suite entera moria ahi.
         *
         * SE COPIA LO QUE ENTRA, Y ESO ES UNA DIVERGENCIA DICHA: el almacen
         * tiene un tope por archivo, asi que el `ntdll.dll` de disco son los
         * primeros bytes del sintetizado y no la imagen entera.  Quien compare
         * el archivo con el modulo cargado vera que difieren — que es, de
         * hecho, lo que hace virtual.c antes de saltarse el resto del bloque. */
        if (!g_fs_inited) { dave_fs_init(&g_fs); g_fs_inited = 1;
                            fs_seed_system(); }
        { /* LA RUTA COMPLETA, con el caso de la fuente · el arbol de Windows YA tiene un `ntdll.dll` en System32 (el de una instalacion de
           * verdad: de dos megas, con las fechas de esa instalacion), y este lo TAPA: lo que daVE nombra y puede abrir es el sintetizado, y
           * eso queda dicho aqui y no se disimula.  Se le dejan los atributos y las fechas del que tapa, para que preguntar por el archivo no
           * delate el reemplazo. */
          static const char NTDLL_PATH[] = "C:\\Windows\\System32\\ntdll.dll";
          dave_fs_stat_t under;
          int had = dave_fs_stat(&g_fs, NTDLL_PATH, &under);
          dave_fs_file_t *nf = dave_fs_create(&g_fs, NTDLL_PATH, NULL);
          if (nf && had) {
              nf->attrs = under.attrs & ~0x10u;
              nf->t_create = under.ctime; nf->t_access = under.atime;
              nf->t_write = under.wtime; nf->t_change = under.chtime;
          }
          if (nf) {
              /* EL AREA GRANDE · un ntdll truncado pasa la comprobacion de
               * cabecera y despues no tiene el codigo, que es peor que no
               * tener el archivo.  Si no hay area, no se escribe NADA: el
               * archivo queda vacio y `NtCreateSection` lo rechaza, que es
               * una respuesta y no una trampa. */
              if (dave_fs_want_big(&g_fs, nf))
                  dave_fs_write(nf, 0, g_ntdll, (uint32_t)sizeof(g_ntdll));
          } }
        printf("[dave] ntdll sintetizado · %u exportaciones (%u stubs + %u nativas)"
               " · base=0x%llx\n", g_ntinfo.n_exported, g_ntinfo.n_stubs,
               g_ntinfo.n_native, (unsigned long long)DAVE_NTDLL_BASE);
    }

    /* ── HITO 7 · y el ntdll DE 32 BITS, para las imagenes PE32 ──────────
     *
     * Es el MISMO constructor con otro ancho (ver module.h): los mismos
     * stubs de syscall, la misma tabla de exportaciones ordenada, y otra
     * cabecera y otro stub.  Un PE32 con tabla de importaciones lo resuelve
     * contra este, igual que un PE32+ contra el otro.
     *
     * Se construye APARTE y no se reemplaza: las dos cajas pueden convivir en
     * la misma corrida, y un solo buffer haria que la segunda le pisara el
     * ntdll a la primera. */
    static uint8_t g_ntdll32[DAVE_MODULE_MIN_SIZE];
    static dave_module_info_t g_nt32info;
    static int g_ntdll32_built;
    static dave_pe_image_t g_nt32img;
    if (b->is_pe32 && !g_ntdll32_built) {
        if (dave_module_build_ntdll_ex(g_ntdll32, sizeof(g_ntdll32),
                                       DAVE_NTDLL32_BASE, DAVE_BUILD, 32,
                                       &g_nt32info) != 0) {
            printf("[dave] no se pudo sintetizar ntdll32\n");
            dave_box_release(b); return -1;
        }
        if (dave_pe_parse(g_ntdll32, sizeof(g_ntdll32), &g_nt32img) != DAVE_PE_OK) {
            printf("[dave] el ntdll32 sintetizado no parsea · se aborta\n");
            dave_box_release(b); return -1;
        }
        g_ntdll32_built = 1;
        printf("[dave] HITO 7 · ntdll32 sintetizado · %u exportaciones "
               "(%u stubs `int 0x2E`) · base=0x%llx\n",
               g_nt32info.n_exported, g_nt32info.n_stubs,
               (unsigned long long)DAVE_NTDLL32_BASE);
        printf("[dave] HITO 7 · Wow64Transition · trampolin en 0x%llx · la "
               "variable en 0x%llx · y la misma direccion en `fs:[0xC0]`\n",
               (unsigned long long)(DAVE_NTDLL32_BASE
                                    + g_nt32info.wow64_transition_rva),
               (unsigned long long)(DAVE_NTDLL32_BASE
                                    + g_nt32info.wow64_var_rva));
    }

    /* ── K1 · LAS DLL Y LOS NLS, ANTES QUE LA IMAGEN ─────────────────────
     * La IAT del .exe se resuelve contra ellas, asi que van primero: cada una
     * mapeada en su base, con su IAT resuelta contra ntdll y las anteriores.
     * El mapeador se ata aqui (y no despues del plan de la imagen) por lo
     * mismo.  Solo para PE32+: el camino de 32 bits sigue como estaba. */
    b->map.st = st;
    dave_mapper_sot_bind(&b->be, &b->map);
    memset(&g_dll, 0, sizeof(g_dll));
    b->ctx.n_nls = 0; b->ctx.locale_nls_base = 0; b->ctx.locale_nls_size = 0;
    b->ctx.nls_load = 0; b->ctx.nls_user = 0;
    if (!b->is_pe32) {
        g_dll.ctx = &b->ctx; g_dll.be = &b->be;
        g_dll.ntdll_lookup = ntdll_lookup_cb;
        g_dll.notimpl = DAVE_NTDLL_BASE + dave_module_notimpl_rva();
        g_dll.stage = (uint8_t *)orch_spawn_stage(28u * 1024u * 1024u);
        g_dll.stage_len = 28u * 1024u * 1024u;
        g_dll.next_base = DAVE_NTDLL_BASE - 0x10000ull;
        if (g_dll.stage) {
            int n = dave_dll_load_closure(&g_dll, (const uint8_t *)pe_bytes, pe_size, &img);
            if (n > 0) printf("[dave] dll · %d cargadas para %s\n", n, g_next_image ? g_next_image : "?");
            dave_box_map_nls(b);
        }
    }

    struct resolve_ctx rctx;
    memset(&rctx, 0, sizeof(rctx));
    if (b->is_pe32) {
        rctx.mod = g_ntdll32; rctx.mod_len = sizeof(g_ntdll32);
        rctx.modimg = g_nt32img; rctx.base = DAVE_NTDLL32_BASE;
    } else {
        rctx.mod = g_ntdll; rctx.mod_len = sizeof(g_ntdll);
        rctx.modimg = g_ntimg; rctx.base = DAVE_NTDLL_BASE;
    }

    rc = dave_pe_layout((const uint8_t *)pe_bytes, pe_size, &img,
                        image, img.size_of_image, img.image_base,
                        dave_resolve_import, &rctx);
    if (rc != DAVE_PE_OK) {
        printf("[dave] materializar fallo · %s\n", dave_pe_strerror(rc));
        dave_box_release(b);
        return -1;
    }

    rc = dave_map_plan(&img, img.image_base, &b->plan);
    if (rc != DAVE_MAP_OK) {
        printf("[dave] plan de mapeo fallo · %s\n", dave_map_strerror(rc));
        dave_box_release(b);
        return -1;
    }
    printf("[dave] plan · %d corridas · %llu paginas ejecutables · "
           "%u W^X · %u huecos\n",
           b->plan.n_runs, (unsigned long long)b->plan.n_exec_pages,
           b->plan.n_wx, b->plan.n_gap_runs);

    b->ntdll_base = 0;

    int unwound = 0;
    rc = dave_map_apply(&b->plan, image, img.size_of_image, &b->be, &unwound);
    if (rc != DAVE_MAPPER_OK) {
        printf("[dave] mapear fallo · %s (deshechas %d corridas)\n",
               dave_mapper_strerror(rc), unwound);
        dave_box_release(b);
        return -1;
    }

    if (img.import_rva) {
        printf("[dave] IAT · %u resueltas · %u atadas al stub NOT_IMPLEMENTED",
               rctx.bound, rctx.missing);
        for (unsigned i = 0; i < rctx.n_miss_names; ++i)
            printf("%s%s", i ? ", " : " · faltan: ", rctx.miss_names[i]);
        if (rctx.missing > rctx.n_miss_names)
            printf(", +%u mas", rctx.missing - rctx.n_miss_names);
        printf("\n");
        /* Una importacion sin resolver NO se deja en cero: el binario saltaria
         * a la direccion 0 y el fallo apareceria como un NULL-call sin relacion
         * con lo que falta.  dave_pe_layout deja un 0 y aqui se DICE; cuando
         * haya stubs de "no implementada" iran ahi. */
    }

    /* ── ntdll en el vspace de la caja · el del ANCHO de la imagen ───────*/
    {
        dave_map_plan_t np;
        const uint8_t *nt = b->is_pe32 ? g_ntdll32 : g_ntdll;
        size_t ntlen = b->is_pe32 ? sizeof(g_ntdll32) : sizeof(g_ntdll);
        const dave_pe_image_t *ntimg = b->is_pe32 ? &g_nt32img : &g_ntimg;
        uint64_t ntbase = b->is_pe32 ? DAVE_NTDLL32_BASE : DAVE_NTDLL_BASE;
        if (dave_map_plan(ntimg, ntbase, &np) != DAVE_MAP_OK ||
            dave_map_apply(&np, nt, ntlen, &b->be, NULL) != DAVE_MAPPER_OK) {
            printf("[dave] no se pudo mapear ntdll%s en la caja\n",
                   b->is_pe32 ? "32" : "");
            dave_box_release(b); return -1;
        }
        b->ntdll_base = ntbase;
    }

    /* ── TEB, PEB y la lista de modulos ───────────────────────────────────
     * Sin esto, `GetModuleHandleA` no tiene donde mirar · y ese recorrido
     * (gs:0x60 → PEB → Ldr → lista) es EXACTAMENTE como una muestra encuentra
     * ntdll sin importar nada. */
    {
        /* EL PID VA ANTES QUE EL TEB, y el orden importa de verdad.
         *
         * `GetCurrentProcessId()` NO es una llamada: winbase.h la define como
         * `NtCurrentTeb()->ClientId.UniqueProcess`.  O sea que el numero que
         * el programa cree que es su pid sale del TEB y de ningun otro lado.
         *
         * Yo puse `P.pid = b->ctx.pid` cuando `b->ctx.pid` todavia valia
         * CERO —se asignaba cien lineas mas abajo— y el sintoma fue perfecto
         * en su inutilidad: el oraculo enumeraba la lista de procesos, veia
         * su propio nombre, y decia «Test process not found», porque el pid
         * de la lista era 4 y el del TEB era 0.  Dos registros del mismo
         * hecho separados por el ORDEN de dos lineas.
         *
         * El id de lucAs es consecutivo; el de NT va de cuatro en cuatro (ver
         * el comentario de `pid` en dave/nt/io.h). */
        /* EL NOMBRE, ANTES DE ESCRIBIR EL PEB · el bloque de parametros lo
         * lee de aqui, y ponerlo despues dejaba el `ImagePathName` diciendo
         * "sotos.exe" mientras las Nt* decian el de verdad. */
        b->ctx.image_name = g_next_image;
        b->ctx.image_dir = g_next_image_dir; g_next_image_dir = 0;
        {   /* GetModuleFileName dice C:\sotOs\<exe>: que ese archivo EXISTA y tenga los bytes que corren */
            char w[260]; size_t k = 0;
            const char *d = b->ctx.image_dir ? b->ctx.image_dir : DAVE_NT_WIN32_PREFIX, *nm = b->ctx.image_name ? b->ctx.image_name : "sotos.exe";
            while (*d && k < sizeof(w) - 1) w[k++] = *d++;
            if (k && w[k - 1] != '\\' && k < sizeof(w) - 1) w[k++] = '\\';
            while (*nm && k < sizeof(w) - 1) w[k++] = *nm++;
            w[k] = 0;
            box_image_unpublish();
            if (!g_fs_inited) { dave_fs_init(&g_fs); g_fs_inited = 1; fs_seed_system(); }
            g_img_file = dave_fs_put_image(&g_fs, w, pe_bytes, (uint32_t)pe_size);
        }
        b->ctx.pid = (uint32_t)st->synthetic_pid * DAVE_NT_ID_STRIDE;
        b->ctx.tid = DAVE_NT_TID_BASE + (uint32_t)st->synthetic_pid * DAVE_NT_TID_SPAN + DAVE_NT_ID_STRIDE;   /* nunca un pid (io.h) */
        /* Los default de la pila salen del OptionalHeader · es lo que el
         * enlazador pidio, y NtCreateThreadEx los usa cuando el hilo no dice
         * su propio tamaño. */
        b->ctx.image_stack_reserve = img.size_of_stack_reserve;
        b->ctx.image_stack_commit  = img.size_of_stack_commit;

        dave_peb_t P;
        memset(&P, 0, sizeof(P));
        P.peb_base = DAVE_PEB_BASE;
        P.teb_base = DAVE_TEB_BASE;
        P.ldr_base = DAVE_LDR_BASE;
        P.params_base = DAVE_PARAMS_BASE;
        P.image_base = img.image_base;
        P.ntdll_base = DAVE_NTDLL_BASE;
        P.ansi_cp_data = P.oem_cp_data = P.case_table_data = 0;
        for (uint32_t i = 0; i < b->ctx.n_nls; ++i) {
            if (b->ctx.nls[i].type == 11 && b->ctx.nls[i].id == 1252) P.ansi_cp_data = b->ctx.nls[i].base;
            if (b->ctx.nls[i].type == 11 && b->ctx.nls[i].id == 850)  P.oem_cp_data  = b->ctx.nls[i].base;
            if (b->ctx.nls[i].type == 10) P.case_table_data = b->ctx.nls[i].base;
        }
        P.n_dll = 0;
        for (uint32_t i = 0; i < g_dll.n_mod && P.n_dll < DAVE_PEB_MAX_DLL; ++i) {
            P.dll[P.n_dll].base  = g_dll.mod[i].base;
            P.dll[P.n_dll].entry = g_dll.mod[i].entry;
            P.dll[P.n_dll].size  = (uint32_t)g_dll.mod[i].size;
            P.dll[P.n_dll].name  = g_dll.mod[i].name;
            P.n_dll++;
        }
        /* `SizeOfImage` de cada entrada del LDR · dos datos que daVE ya tiene
         * y que quedaban en CERO porque el largo del nombre los pisaba. */
        P.image_size = img.size_of_image;
        P.ntdll_size = g_ntinfo.size;
        /*  de cada entrada del LDR · dos datos que daVE ya tiene
         * y que estaban en cero porque el nombre los pisaba. */
        P.image_size = img.size_of_image;
        P.ntdll_size = g_ntinfo.size;
        P.pid = b->ctx.pid;
        P.tid = b->ctx.tid;        /* being_debugged queda en 0 · es la VERDAD (daVE no es un depurador de
         * NT) y la politica de deception es la que decide si mentir.  La
         * politica se consulta AQUI, justo antes de escribir el PEB, porque
         * BeingDebugged y NtGlobalFlag se leen directamente de la memoria
         * (`gs:[0x60]` → offset 2 y 0xBC) y ningun hook de syscall los ve. */
        if (b->policy_kind)
            dave_policy_peb_values(&b->policy, &P.being_debugged,
                                   &P.nt_global_flag);
        /* KUSER_SHARED_DATA entra en la MISMA lista · su direccion es fija
         * en el ABI de NT (0x7FFE0000) y todo proceso la tiene.  Mapearla
         * aparte seria tener dos sitios que deciden que paginas de sistema
         * lleva una caja, y el dia que se agregue la tercera una de las dos
         * se olvidaria.  Ver dave/nt/kuser.h: es el hallazgo F1. */
        uint64_t pages[5] = { DAVE_TEB_BASE, DAVE_PEB_BASE, DAVE_LDR_BASE,
                              DAVE_KUSER_BASE, DAVE_PARAMS_BASE };
        static const uint32_t npg[5] = { DAVE_TEB_SIZE / 0x1000, 1, 1, 1,
                                         DAVE_PARAMS_PAGES };
        for (int i = 0; i < 5; ++i)
            /* El TEB principal se mapea DAVE_TEB_SIZE · el numero venia
             * escrito a mano («2») al lado de una constante que dice lo
             * mismo, y ese es el defecto de siempre en miniatura: al crecer
             * el TEB, una de las dos se movio y la otra no. */
            if (b->be.map_run(b->be.user, pages[i], npg[i],
                              DAVE_PROT_READ | DAVE_PROT_WRITE) != 0) {
                printf("[dave] no se pudo mapear el bloque TEB/PEB\n");
                dave_box_release(b); return -1;
            }
        /* LA ESCRITURA VA DESPUES, cuando exista la pila.
         *
         * El TEB lleva StackBase y StackLimit, y aqui todavia no hay pila:
         * escribirlo ahora los dejaria en cero, y en cero el codigo que
         * consulta su propia pila —un sondeo de desbordamiento, un recorrido
         * de marcos— concluye que mide cero bytes.  Asi que aqui se MAPEA y
         * se describe; se escribe abajo, con los limites de verdad. */
        b->peb_desc = P;
        b->ctx.peb_base = DAVE_PEB_BASE;
        b->ctx.teb_base = DAVE_TEB_BASE;
        st->dave_gs_base = DAVE_TEB_BASE;

        /* HITO 7 · y el TEB/PEB DE 32 BITS, que son otra estructura y otro
         * camino: `fs:[0x30]` en vez de `gs:[0x60]`.
         *
         * `mov eax, fs:[0x30]` + `movzx eax, byte [eax+2]` ES la
         * comprobacion anti-depurador mas comun que existe en codigo de 32
         * bits.  Sin PEB32 una muestra que la haga lee la direccion cero y se
         * muere — y el analisis registra «se rompio» en vez de «pregunto si
         * la estaban mirando», que son dos hechos distintos. */
        if (b->is_pe32) {
            uint64_t pg[2] = { DAVE_TEB32_BASE, DAVE_PEB32_BASE };
            int okmap = 1;
            for (int i = 0; i < 2; ++i)
                if (b->be.map_run(b->be.user, pg[i], 1,
                                  DAVE_PROT_READ | DAVE_PROT_WRITE) != 0) okmap = 0;
            if (!okmap) {
                printf("[dave] PE32 · no se pudo mapear el TEB32/PEB32\n");
            } else if (dave_peb32_write(&b->ctx, DAVE_TEB32_BASE, DAVE_PEB32_BASE,
                                        b->ctx.pid, b->ctx.tid, img.image_base,
                                        b->peb_desc.stack_base,
                                        b->peb_desc.stack_limit,
                                        b->peb_desc.being_debugged,
                                        (uint32_t)(DAVE_NTDLL32_BASE
                                            + g_nt32info.wow64_transition_rva))
                       != DAVE_STATUS_SUCCESS) {
                printf("[dave] PE32 · no se pudo escribir el TEB32/PEB32\n");
            } else {
                /* La base de FS · en modo compatibilidad `fs:` sigue saliendo
                 * del MSR FSBASE, asi que la misma llamada sirve para los dos
                 * anchos.  Va aqui y no en client_setup porque quien sabe que
                 * la imagen es de 32 bits es la caja. */
                st->dave_fs_base = DAVE_TEB32_BASE;
                /* Y EL CONTEXTO SE ENTERA · en el MISMO bloque que las
                 * escribe.  Las direcciones del TEB32/PEB32 son lo que
                 * `NtQueryInformationProcess` tiene que contestarle a un hilo
                 * de 32 bits, y guardarlas mas tarde seria repetir por
                 * septima vez el defecto de orden que ya costo el pid, el
                 * numero de sesion y `is_pe32`. */
                b->ctx.teb32_base = DAVE_TEB32_BASE;
                b->ctx.peb32_base = DAVE_PEB32_BASE;
                b->wow64_transition = DAVE_NTDLL32_BASE
                                    + g_nt32info.wow64_transition_rva;
                printf("[dave] HITO 7 · TEB32 en 0x%llx · PEB32 en 0x%llx · "
                       "`fs:[0x30]` lleva al PEB, que es como lo busca todo "
                       "el codigo de 32 bits\n",
                       (unsigned long long)DAVE_TEB32_BASE,
                       (unsigned long long)DAVE_PEB32_BASE);
            }
        }
    }

    /* ── lo que el cargador mapeo, EN EL MODELO ───────────────────────────
     *
     * `VirtualQuery` sobre la propia imagen de un proceso devuelve
     * MEM_IMAGE/MEM_COMMIT en cualquier Windows.  Si daVE dijera MEM_FREE
     * seria una huella enorme — no hay proceso real donde eso pase — y ademas
     * una reserva automatica podria elegir una direccion ya ocupada. */
    {
        /* ── UNA IMAGEN SON MUCHAS REGIONES, NO UNA ──────────────────────
         *
         * Registrarla entera con EXECUTE_READ decia dos mentiras a la vez:
         * que los datos de solo lectura son ejecutables, y que el modulo se
         * mapeo con una proteccion que ningun cargador usa.
         *
         * La primera es la cara: un analisis que busque paginas ejecutables
         * inesperadas —la señal de un desempacado— las encuentra TODAS, o sea
         * ninguna.  Ahora cada corrida del plan lleva SU proteccion, y todas
         * comparten `alloc_base` (la base del modulo) y `alloc_protect`
         * (`PAGE_EXECUTE_WRITECOPY`, que es como el cargador mapea una
         * seccion de imagen).  Las dos cosas se informan por separado y el
         * oraculo las compara por separado (info.c:2962 y :2964). */
        uint32_t (*run_prot)(int) = 0; (void)run_prot;
        int malas = 0;
        for (int i = 0; i < b->plan.n_runs; ++i) {
            const dave_map_run_t *r = &b->plan.runs[i];
            uint32_t pg = (r->prot & DAVE_PROT_EXEC)
                        ? ((r->prot & DAVE_PROT_WRITE) ? DAVE_PAGE_EXECUTE_READWRITE
                                                       : DAVE_PAGE_EXECUTE_READ)
                        : ((r->prot & DAVE_PROT_WRITE) ? DAVE_PAGE_READWRITE
                                                       : DAVE_PAGE_READONLY);
            if (dave_vm_register_run(&b->vm, img.image_base,
                                     DAVE_PAGE_EXECUTE_WRITECOPY,
                                     r->vaddr, r->n_pages * 0x1000, pg,
                                     DAVE_MEM_IMAGE) != DAVE_STATUS_SUCCESS)
                malas++;
        }
        if (malas)
            printf("[dave] aviso · %d corrida(s) de la imagen no entraron en "
                   "el modelo\n", malas);

        /* ntdll · el mismo reparto, sacado de SU tabla de secciones.  Sin
         * esto, preguntar por la direccion de una funcion de ntdll y por sus
         * cabeceras daba la misma respuesta, y en Windows no: las cabeceras
         * son de solo lectura y el codigo es ejecutable (info.c:2964 contra
         * :2974). */
        {
            const dave_pe_image_t *nti = b->is_pe32 ? &g_nt32img : &g_ntimg;
            uint64_t ntbase = b->is_pe32 ? DAVE_NTDLL32_BASE : DAVE_NTDLL_BASE;
            dave_map_plan_t ntplan;
            if (dave_map_plan(nti, ntbase, &ntplan) == DAVE_MAP_OK) {
                for (int i = 0; i < ntplan.n_runs; ++i) {
                    const dave_map_run_t *r = &ntplan.runs[i];
                    uint32_t pg = (r->prot & DAVE_PROT_EXEC)
                                ? ((r->prot & DAVE_PROT_WRITE) ? DAVE_PAGE_EXECUTE_READWRITE
                                                               : DAVE_PAGE_EXECUTE_READ)
                                : ((r->prot & DAVE_PROT_WRITE) ? DAVE_PAGE_READWRITE
                                                               : DAVE_PAGE_READONLY);
                    (void)dave_vm_register_run(&b->vm, ntbase,
                                               DAVE_PAGE_EXECUTE_WRITECOPY,
                                               r->vaddr, r->n_pages * 0x1000,
                                               pg, DAVE_MEM_IMAGE);
                }
            } else {
                /* Si no hay plan se registra ENTERO y se dice · una region
                 * con la proteccion de otra es peor que una sin detalle. */
                printf("[dave] aviso · ntdll sin plan de secciones · se "
                       "registra entero\n");
                (void)dave_vm_register(&b->vm, ntbase, g_ntinfo.size,
                                       DAVE_PAGE_EXECUTE_READ, DAVE_MEM_IMAGE);
            }
        }

        if (dave_vm_register(&b->vm, DAVE_TEB_BASE, 0x4000,
                             DAVE_PAGE_READWRITE, DAVE_MEM_PRIVATE)
            != DAVE_STATUS_SUCCESS)
            printf("[dave] aviso · no se registro TEB/PEB/Ldr en el modelo\n");

        /* ── `KUSER_SHARED_DATA` TAMBIEN SE PUEDE PREGUNTAR ──────────────
         *
         * Es la pagina que se lee SIN syscall, y justamente por eso es la
         * primera que mira quien quiere saber si esta en una maquina de
         * verdad.  `VirtualQuery` sobre ella devuelve una region COMPROMETIDA
         * de solo lectura, privada y de exactamente una pagina
         * (info.c:3022-3030).  daVE la tenia mapeada pero NO registrada, asi
         * que la pregunta contestaba MEM_FREE — que sobre 0x7FFE0000 no pasa
         * en ningun Windows, y es una huella mas grande que cualquier
         * respuesta equivocada. */
        for (uint32_t i = 0; i < g_dll.n_mod; ++i)
            (void)dave_vm_register(&b->vm, g_dll.mod[i].base,
                                   (g_dll.mod[i].size + 0xFFFu) & ~0xFFFull,
                                   DAVE_PAGE_EXECUTE_WRITECOPY, DAVE_MEM_IMAGE);
        for (uint32_t i = 0; i < b->ctx.n_nls; ++i)
            (void)dave_vm_register(&b->vm, b->ctx.nls[i].base,
                                   (b->ctx.nls[i].size + 0xFFFu) & ~0xFFFull,
                                   DAVE_PAGE_READONLY, DAVE_MEM_MAPPED);
        if (b->ctx.locale_nls_base)
            (void)dave_vm_register(&b->vm, b->ctx.locale_nls_base,
                                   (b->ctx.locale_nls_size + 0xFFFu) & ~0xFFFull,
                                   DAVE_PAGE_READONLY, DAVE_MEM_MAPPED);
        b->vm_ready = 1;
        if (dave_vm_register(&b->vm, DAVE_KUSER_BASE, 0x1000,
                             DAVE_PAGE_READONLY, DAVE_MEM_PRIVATE)
            != DAVE_STATUS_SUCCESS)
            printf("[dave] aviso · no se registro KUSER_SHARED_DATA en el "
                   "modelo\n");
    }

    /* La pila · ms_abi.  Sin argv, sin envp, sin auxv: un PE no los lleva en
     * la pila.  Lo que SI hace falta es la alineacion, y no es cosmetica —
     * el ABI de Microsoft garantiza rsp+8 multiplo de 16 a la entrada de una
     * funcion, y el codigo generado usa `movaps` sobre locales confiando en
     * eso.  Una pila desalineada no falla en el prologo: falla en la primera
     * instruccion SSE, lejos. */
    void *stack_top = gm_new_stack(st, DAVE_STACK_PAGES);
    if (!stack_top) {
        printf("[dave] no se pudo reservar la pila\n");
        dave_box_release(b);
        return -1;
    }
    uintptr_t sp = (uintptr_t)stack_top;
    /* EL ESPACIO DE SOMBRA VA ARRIBA DE rsp, Y TIENE QUE EXISTIR.
     *
     * El ABI de x64 de Windows dice que el LLAMANTE reserva 32 bytes encima
     * del retorno para que el llamado guarde ahi sus cuatro primeros
     * argumentos.  El prologo que emite MSVC lo usa SIEMPRE, aun sin
     * argumentos: `mov [rsp+8], rbx` es literalmente la primera instruccion
     * de medio Windows.
     *
     * daVE ponia rsp en el tope EXACTO de la pila mapeada, asi que `rsp+8`
     * caia una pagina afuera.  Con los binarios de esta casa no se vio nunca
     * —los escribi yo y empiezan con `sub rsp`— y lo encontro el primer .exe
     * REAL que se cargo: whoami.exe de Windows 11 murio en su instruccion
     * numero uno, con un VMFault en 0x10041000 que no menciona la palabra
     * «sombra» por ningun lado.
     *
     * 256 bytes: los 32 del contrato y holgura para el marco del arranque. */
    sp -= 0x100;
    sp &= ~(uintptr_t)0xF;          /* 16 */
    sp -= 8;                        /* como si un `call` hubiera empujado el
                                     * retorno · deja rsp+8 multiplo de 16 */
    st->stack_top   = sp;
    /* Y la pila tambien · un programa que consulta su propia pila con
     * VirtualQuery tiene que verla comprometida, no libre. */
    {
        uint64_t sbase = ((uintptr_t)stack_top - DAVE_STACK_PAGES * 0x1000) & ~0xFFFull;
        uint32_t rs = dave_vm_register(&b->vm, sbase, DAVE_STACK_PAGES * 0x1000,
                                       DAVE_PAGE_READWRITE, DAVE_MEM_PRIVATE);
        if (rs != DAVE_STATUS_SUCCESS)
            printf("[dave] aviso · no se registro la pila en el modelo (0x%x)\n", rs);

        /* Y AHORA SI el TEB/PEB, con los limites de la pila puestos.  En NT
         * `StackBase` es el TOPE y `StackLimit` el fondo — al reves de lo que
         * los nombres sugieren, y cambiarlo «porque suena mejor» manda a
         * mirar al lado equivocado a todo el que sondee su pila. */
        b->peb_desc.stack_base  = (uint64_t)(uintptr_t)stack_top;
        b->peb_desc.stack_limit = sbase;
        /* Y en el contexto, que es de donde los lee la lista de procesos · el
         * TEB y esa lista tienen que decir lo MISMO sobre la misma pila. */
        b->ctx.stack_base  = b->peb_desc.stack_base;
        b->ctx.stack_limit = b->peb_desc.stack_limit;
        /* EL NUMERO DE PROCESADORES se fija ANTES de escribir la pagina
         * compartida y el PEB: los DOS tienen que decir lo mismo (la pagina
         * en ActiveProcessorCount y el PEB en NumberOfProcessors), y el
         * oraculo los compara (virtual.c:1979).  Sin politica es 1, la VERDAD; con politica, el que ELLA presenta. */
        b->ctx.n_processors = dave_policy_n_processors(&b->policy) ? dave_policy_n_processors(&b->policy) : 1;
        dave_box_set_ram(b);
        /* Y LA PAGINA COMPARTIDA · se escribe en el mismo sitio que el PEB
         * porque es el mismo hecho: lo que la caja PRESENTA como sistema.
         * Su contenido sale del contexto —el mismo que contestan las `Nt*` de
         * tiempo— para que el reloj de la pagina y el de las syscalls no se
         * puedan separar. */
        box_clocks_init(b);
        if (dave_kuser_write(&b->ctx, DAVE_KUSER_BASE) != DAVE_STATUS_SUCCESS)
            printf("[dave] aviso · no se pudo escribir KUSER_SHARED_DATA\n");
        else
            printf("[dave] KUSER_SHARED_DATA en 0x%llx · la pagina que se lee "
                   "SIN syscall (hallazgo F1)\n",
                   (unsigned long long)DAVE_KUSER_BASE);

        if (dave_peb_write(&b->ctx, &b->peb_desc) != DAVE_STATUS_SUCCESS) {
            printf("[dave] no se pudo escribir el PEB/TEB\n");
            dave_box_release(b); return -1;
        }
    }
    st->entry_point = (uintptr_t)(img.image_base + img.entry_rva);
    /* HITO 7 · el hilo PRINCIPAL de un PE32 corre en modo compatibilidad.
     *
     * La bandera se pone sobre el TCB del cliente, que es el que
     * `client_setup` ya configuro; no hace falta un hilo aparte porque el
     * programa ENTERO es de 32 bits.  El kernel la lee en cada vuelta a
     * usuario (ver c_traps.c) y con ella elige el CS, el DS y el SS de 32
     * bits — los tres, que es lo que costo averiguar.
     *
     * `b->is_pe32` ya se anoto ARRIBA, junto con la base de la imagen: el
     * bloque que escribe el TEB32 lo lee cien lineas antes que esto. */

    /* El estado NT de la caja.  Nada de esto es global: dos cajas daVE en el
     * mismo orch no comparten consola ni tabla de handles. */
    dave_ht_init(&b->ht);
    dave_prov_init(&b->prov);
    b->con.out    = dave_console_out;
    b->con.user   = b;
    b->con.obj_id = 0x1000 + (uint64_t)st->slot_index;
    b->con.cap    = (uint64_t)st->client_vspace;   /* respaldo real por ahora */
    b->ctx.ht     = &b->ht;
    b->ctx.con    = &b->con;
    b->ctx.prov   = &b->prov;
    b->ctx.mem.read  = dave_mem_read;
    b->ctx.mem.write = dave_mem_write;
    b->ctx.mem.user  = st;
    if (!g_objs_inited) { dave_objs_init(&g_objs); g_objs_inited = 1; }
    if (!g_fs_inited)   { dave_fs_init(&g_fs); g_fs_inited = 1; fs_seed_system(); }
    b->ctx.objs   = &g_objs;
    b->ctx.fs     = &g_fs;
    /* El espacio de direcciones SI es por caja · es lo mas privado que tiene
     * un proceso.  El rango y el registro de lo ya mapeado se hicieron arriba,
     * antes de cargar nada, porque el cargador registra en el a medida que
     * mapea. */
    b->ctx.vm     = &b->vm;
    b->ctx.vmback.commit   = dave_vm_commit;
    b->ctx.vmback.decommit = dave_vm_decommit;
    b->ctx.vmback.sec_map   = dave_sec_map;
    b->ctx.vmback.sec_unmap = dave_sec_unmap;
    b->ctx.vmback.sec_free  = dave_sec_free;
    b->ctx.vmback.ww_get    = dave_ww_get;
    b->ctx.vmback.user     = b;
    b->ctx.thrback.start   = dave_thr_start;
    b->ctx.thrback.stop    = dave_thr_stop;
    b->ctx.thrback.user    = b;
    b->ctx.win       = &b->win;
    dave_win_init(&b->win);
    b->ctx.exc       = &b->exc;
    /* Donde quedo el despachador · se busca en la tabla de exportaciones del
     * ntdll que se acaba de sintetizar, no se cablea: su RVA depende de como
     * el compilador ordeno el blob. */
    { struct find_ctx fx2 = { "RtlUserThreadStart", 0 };
      dave_pe_exports_foreach(g_ntdll, sizeof(g_ntdll), &g_ntimg,
                              find_export_cb, &fx2);
      b->ctx.thread_start_rva = fx2.rva; }
    { struct find_ctx fx = { "KiUserExceptionDispatcher", 0 };
      dave_pe_exports_foreach(g_ntdll, sizeof(g_ntdll), &g_ntimg,
                              find_export_cb, &fx);
      b->ctx.exc_dispatcher_rva = fx.rva;
      struct find_ctx fa = { "KiUserApcDispatcher", 0 };
      dave_pe_exports_foreach(g_ntdll, sizeof(g_ntdll), &g_ntimg,
                              find_export_cb, &fa);
      b->ctx.apc_dispatcher_rva = fa.rva;
      if (!fx.rva)
          printf("[dave] aviso · sin KiUserExceptionDispatcher · los faults matan la caja\n"); }
    b->ctx.cont_regs = &b->cont_regs;
    b->ctx.thr_regs = box_thr_regs;
    b->ctx.thr_regs_user = b;
    b->ctx.self_process_id = 0x9000 + (uint64_t)st->slot_index;
    /* (ya puesto antes de escribir el PEB · ver mas arriba) */
    /* LA VERDAD · NX se aplica en esta caja.  Un binario puede pedir
     * apagarlo y daVE se lo da —para poder ver que hace despues— pero el
     * estado de partida no se regala. */
    b->ctx.execute_flags = DAVE_MEM_EXECUTE_OPTION_DISABLE;
    dave_exc_init(&b->exc);
    dave_reg_seed();
    b->ctx.reg = &g_reg;
    b->ctx.image_base  = img.image_base;
    /* EL OBJETO DEL HILO PRINCIPAL · va DESPUES de que el ctx tenga tid y
     * almacen de objetos.  La primera version lo puso junto a la pila, que se
     * crea ANTES de que el ctx se inicialice: corria con tid 0, el hilo
     * siguiente reusaba ese numero, y los dos objetos quedaban con el mismo
     * tid.  No fallaba nada: la señal de inyeccion dejaba de dispararse. */
    b->ctx.image_entry = img.image_base + img.entry_rva;
    /* Los modulos mapeados, por direccion · con esto una direccion cualquiera
     * se puede ATRIBUIR a su modulo, que es lo que hace falta para decir que
     * un hilo arranco fuera de todos ellos. */
    b->ctx.n_mod = 0;
    b->ctx.mod[b->ctx.n_mod].base = img.image_base;
    b->ctx.mod[b->ctx.n_mod].size = img.size_of_image;
    b->ctx.mod[b->ctx.n_mod].name = g_next_image;
    b->ctx.n_mod++;
    b->ctx.mod[b->ctx.n_mod].base = DAVE_NTDLL_BASE;
    b->ctx.mod[b->ctx.n_mod].size = g_ntinfo.size;
    b->ctx.mod[b->ctx.n_mod].name = "ntdll.dll";
    b->ctx.n_mod++;
    for (uint32_t i = 0; i < g_dll.n_mod && b->ctx.n_mod < 24; ++i) {
        b->ctx.mod[b->ctx.n_mod].base = g_dll.mod[i].base;
        b->ctx.mod[b->ctx.n_mod].size = g_dll.mod[i].size;
        b->ctx.mod[b->ctx.n_mod].name = g_dll.mod[i].name;
        b->ctx.n_mod++;
    }
    b->ctx.n_mod--;   /* el ++ de ntdll que sigue abajo */
    b->ctx.n_mod++;
    /* EL BITMAP DE LA VENTANA · una pagina, mapeada y REGISTRADA en el modelo.
     * Registrarla importa: un programa que consulta con VirtualQuery el "HDC"
     * que BeginPaint le dio tiene que ver memoria suya, no un hueco. */
    if (b->be.map_run(b->be.user, DAVE_WND_BITMAP_BASE, 2,
                      DAVE_PROT_READ | DAVE_PROT_WRITE) == 0) {
        dave_vm_register(&b->vm, DAVE_WND_BITMAP_BASE, 2 * 0x1000,
                         DAVE_PAGE_READWRITE, DAVE_MEM_PRIVATE);
        b->ctx.wnd_bitmap = DAVE_WND_BITMAP_BASE;
    } else {
        printf("[dave] aviso · sin bitmap de ventana · BeginPaint dara 0\n");
    }

    b->main_tid = b->ctx.tid;
    dave_thread_register_main(&b->ctx, img.image_base + img.entry_rva, 0);

    /* LA VERDAD DE ESTA CAJA · lo que daVE ES, antes de que ninguna politica
     * lo transforme.  Un procesador (el despacho es de un solo hilo), sin
     * puerto de depuracion, y el bit 0 de DebugFlags puesto — que es lo que
     * tiene un proceso al que nadie depura.
     *
     * Que la verdad sea "un nucleo" no es un descuido: es justo el valor que
     * una muestra evasiva lee como «esto es un sandbox».  Sin politica, el
     * binario ACIERTA, y eso es lo que hace que la politica limpia signifique
     * algo. */
    b->ctx.n_processors = dave_policy_n_processors(&b->policy) ? dave_policy_n_processors(&b->policy) : 1;   /* el mismo de arriba */
    dave_box_set_ram(b);
    b->ctx.debug_port   = 0;
    b->ctx.debug_object = 0;
    b->ctx.debug_flags  = 1;
    /* los relojes, la zona y la lista de procesos ya se fijaron antes de escribir KUSER_SHARED_DATA (box_clocks_init) */

    /* Las implementaciones se registran una vez · la tabla es global y los
     * handlers no llevan estado: el estado viaja en el ctx. */
    static int registered;
    if (!registered) {
        int n = dave_io_register() + dave_proc_register() +
                dave_sync_register() + dave_vmem_register() +
                dave_info_register() + dave_file_register() +
                dave_section_register() + dave_reg_register() +
                dave_thread_register() + dave_except_register() +
                dave_win_register() + dave_object_register() +
                dave_om_register() + dave_token_register() + dave_atom_register() +
                dave_job_register() + dave_misc_nt_register() +
                dave_nls_register();
        size_t cov[4];
        dave_nt_coverage(cov);
        printf("[dave] Nt* registradas=%d · cobertura impl=%zu stub=%zu de %zu\n",
               n, cov[DAVE_NT_IMPL], cov[DAVE_NT_STUB],
               cov[0] + cov[1] + cov[2] + cov[3]);
        registered = 1;
    }

    dave_handle_t h = 0;
    uint32_t hs = dave_io_console_open(&b->ctx, DAVE_GENERIC_WRITE, &h);
    if (hs != DAVE_STATUS_SUCCESS) {
        printf("[dave] no se pudo abrir la consola (0x%x)\n", hs);
        dave_box_release(b);
        return -1;
    }
    st->dave_entry_rcx = (uintptr_t)h;
    /* EL MISMO HANDLE, TAMBIEN donde Windows de verdad lo espera:
     * PEB->ProcessParameters->Standard{In,Out,Error}.  RCX-al-entrar es un
     * andamio de daVE (el Hito 1a lo dejo ahi antes de que hubiera ntdll que
     * probar); un .exe que resuelva su consola por la via REAL —la que usa
     * cualquier binario compilado normal contra ntdll, sin CRT ni kernel32—
     * antes de este fix leia un puntero en CERO ahi y se moria en silencio.
     * Se vio de verdad: banner.exe corriendo bajo Wine traia en RCX lo que el
     * loader real dejara (nada util), NtWriteFile fallaba con
     * STATUS_INVALID_HANDLE en las nueve llamadas, y el proceso terminaba
     * limpio (exit 0) sin imprimir una letra. */
    { uint64_t stdh = (uint64_t)h;
      b->ctx.mem.write(b->ctx.mem.user, DAVE_PARAMS_BASE + DAVE_RUPP_STDIN_OFF,  &stdh, 8);
      b->ctx.mem.write(b->ctx.mem.user, DAVE_PARAMS_BASE + DAVE_RUPP_STDOUT_OFF, &stdh, 8);
      b->ctx.mem.write(b->ctx.mem.user, DAVE_PARAMS_BASE + DAVE_RUPP_STDERR_OFF, &stdh, 8);
    }
    /* Y LA CONEXION · ProcessParameters->ConsoleHandle.  kernelbase hace las consultas de la consola ENTERA (GetConsoleOutputCP,
     * GetConsoleCP, el modo de la conexion) contra ESE handle, no contra los estandar: estaba en 0 y whoami.exe hacia
     * NtDeviceIoControlFile(0x0, …) = INVALID_HANDLE dos veces por linea, caia a WriteFile y GetConsoleOutputCP devolvia 0 (medido).
     * En Windows es un handle DISTINTO de los estandar (la conexion con \Device\ConDrv): se abre otro sobre la misma consola. */
    { dave_handle_t ch = 0;
      if (dave_io_console_open(&b->ctx, DAVE_GENERIC_WRITE, &ch) == DAVE_STATUS_SUCCESS) {
          uint64_t v = (uint64_t)ch;
          b->ctx.mem.write(b->ctx.mem.user, DAVE_PARAMS_BASE + DAVE_RUPP_CONSOLE_OFF, &v, 8);
      } }
    /* EL HILO INICIAL ENTRA POR ntdll · como en NT: arranca en
     * `LdrInitializeThunk(CONTEXT)`, ntdll inicializa el proceso (adopta
     * los parametros y el entorno en su monton · env.c:515-544 los mide
     * antes de que el programa pida nada) y `NtContinue` lo lleva al
     * contexto del entry.  El CONTEXT va en la pila, debajo del tope, y
     * lleva el rcx de andamio: los .exe generados no se enteran.  Solo para
     * PE32+: el hilo principal de un PE32 tiene su propio arranque (Hito 7).
     * Si no se resolvio el simbolo se entra directo y se DICE. */
    if (!b->is_pe32) {
        struct find_ctx fl = { "LdrInitializeThunk", 0 };
        dave_pe_exports_foreach(g_ntdll, sizeof(g_ntdll), &g_ntimg,
                                find_export_cb, &fl);
        dave_exc_regs_t r;
        memset(&r, 0, sizeof(r));
        r.rip = st->entry_point; r.rsp = st->stack_top;
        r.rcx = (uint64_t)h; r.eflags = 0x202;
        uint64_t at = ((uint64_t)st->stack_top - DAVE_CONTEXT_SIZE) & ~(uint64_t)0xF;
        if (fl.rva && dave_exc_put_context(&b->ctx, at, &r) == 0) {
            st->entry_point    = (uintptr_t)(b->ntdll_base + fl.rva);
            st->dave_entry_rcx = (uintptr_t)at;
            st->stack_top      = (uintptr_t)(at - 0x28);   /* rsp+8 multiplo de 16 */
        } else
            printf("[dave] aviso · sin LdrInitializeThunk (rva=0x%x) · el hilo "
                   "principal entra directo en el entry\n", fl.rva);
    }
    /* El mismo handle se lo presta la sonda de 32 bits · que el codigo de 32
     * escriba por el MISMO objeto que el de 64 es la mitad del punto: una
     * sola tabla, un solo espacio de handles. */
    b->c32_con = (uint32_t)h;

    /* La politica se instala DESPUES de registrar las implementaciones y antes
     * de arrancar la caja · instalarla antes no tendria a quien transformar, y
     * despues de arrancar dejaria pasar las primeras llamadas sin ella. */
    if (b->policy_kind) {
        dave_policy_install(&b->policy);
        printf("[dave] politica · %s\n", b->policy.name);
    } else {
        dave_policy_install(NULL);
        printf("[dave] politica · ninguna · la caja contesta la VERDAD\n");
    }

    st->dave = b;
    /* El ABI de la caja lo decide LA IMAGEN · una de 32 bits corre en modo
     * compatibilidad de punta a punta, y eso lo tiene que saber el bucle de
     * faults (la puerta es `int 0x2E`, no `syscall`) tanto como
     * `lucas_client_resume` (que pone la bandera antes del Resume). */
    st->abi  = b->is_pe32 ? LUCAS_ABI_NT32 : LUCAS_ABI_NT;
    sottrace_set_slot_os(st->slot_index, SOTGUARD_OS_WINDOWS);   /* desde ya: los eventos de arranque de la caja tampoco son Linux */
    printf("[dave] caja lista · entry=0x%lx rsp=0x%lx consola=handle %u\n",
           (unsigned long)st->entry_point, (unsigned long)st->stack_top,
           (unsigned)h);
    return 0;
}

/* ── HITO 7 · EL SUSTRATO · ¿corre codigo de 32 bits esta maquina? ────────
 *
 * El Hito 7 (WoW64) estaba bloqueado, y no en daVE: este sotKernel tenia UN solo
 * segmento de codigo de usuario, el de 64 bits.  Sin un CS de compatibilidad
 * no hay donde ejecutar un PE32 — no es que faltara la capa de thunks, es que
 * faltaba el modo.
 *
 * El parche al kernel agrega `GDT_CS_3_32` y la bandera
 * `sot_TCBFlag_compat32`.  Esta sonda comprueba que funciona, y la
 * comprobacion tiene que ser de las que NO pueden pasar por casualidad.
 *
 * COMO SE DEMUESTRA QUE CORRIO EN 32 BITS Y NO EN 64
 *
 * Con una secuencia que las dos formas del procesador DECODIFICAN DISTINTO:
 *
 *      b8 78 56 34 12     mov eax, 0x12345678
 *      a3 00 20 00 30     mov [0x30002000], eax
 *      cc                 int3
 *
 * `a3` es «mover eax a una direccion absoluta».  En 32 bits la direccion
 * ocupa CUATRO bytes; en 64 ocupa OCHO.  O sea que leido como codigo de 64
 * bits, ese `a3` se come el `cc` y los dos bytes que siguen, y la ejecucion
 * sigue en otro sitio: el int3 NO ocurre donde deberia y el valor no aparece.
 *
 * Asi que hay DOS testigos y se exigen los dos: el valor en su direccion y el
 * fault en la del `int3`.  Uno solo se podria explicar de otra forma; los dos
 * juntos, no.
 *
 * Lo que esto NO es: WoW64.  Falta el ntdll de 32 bits, los thunks de
 * parametros, el mapeo por debajo de 4 GiB de la imagen y el `Wow64Transition`
 * que cambia de modo en mitad de una llamada.  Lo que esto ES: la prueba de
 * que el sustrato ya no es el bloqueo — que era lo unico que daVE no podia
 * arreglar desde su lado. */
#define DAVE_C32_CODE  0x0000000030001000ull
#define DAVE_C32_DATA  0x0000000030002000ull
#define DAVE_C32_STACK 0x0000000030003000ull
/* Donde aterriza el salto · SIN MAPEAR a proposito, y elegida para que se
 * reconozca de un vistazo en el log. */
#define DAVE_C32_LAND  0x000000000BAD0000ull
#define DAVE_C32_TEXT  0x0000000030002100ull   /* el texto que imprime */
#define DAVE_C32_IOSB  0x0000000030002200ull   /* su IO_STATUS_BLOCK   */
/* El numero de NtWriteFile en el build 26100 · el MISMO que usa el camino de
 * 64 bits.  Dos tablas de numeros se separan, y separarse aqui significa que
 * una muestra de 32 bits vea un sistema distinto. */
#define DAVE_C32_SYSNO_WRITE 8u
#define DAVE_C32_MAGIC 0x12345678u

static void dave_compat32_probe(dave_box_t *b)
{
    static int done;
    if (done) return;
    done = 1;

    /* Las tres paginas van por DEBAJO de 4 GiB · en modo compatibilidad los
     * registros son de 32 bits, asi que una pila mas arriba seria inalcanzable
     * para el propio codigo que la usa. */
    const uint64_t pg[3] = { DAVE_C32_CODE, DAVE_C32_DATA, DAVE_C32_STACK };
    for (int i = 0; i < 3; ++i) {
        uint32_t prot = DAVE_PROT_READ | DAVE_PROT_WRITE;
        if (i == 0) prot |= DAVE_PROT_EXEC;
        if (b->be.map_run(b->be.user, pg[i], 1, prot) != 0) {
            printf("[dave] HITO 7 · sonda · no se pudo mapear 0x%llx\n",
                   (unsigned long long)pg[i]);
            return;
        }
    }

    /* NI PILA NI SEGMENTO DE DATOS · solo registros y un salto.
     *
     * Los dos intentos anteriores fueron utiles y los dos murieron por lo
     * mismo:
     *
     *   · `pusha` primero · fallo con #SS (vector 12).  Que NO fuera #UD
     *     (vector 6, que es lo que `pusha` produce en 64 bits) ya demostro
     *     que el hilo habia entrado en modo compatibilidad;
     *   · `mov [abs32], eax` · fallo con #GP (vector 13) DESPUES de que
     *     `mov eax, imm32` dejara la magia en rax.  O sea: el modo y el ancho
     *     de decodificacion eran correctos y lo que fallaba era el acceso a
     *     memoria.
     *
     * En modo largo el procesador IGNORA DS, ES y SS; este kernel nunca los
     * carga con nada util y en modo compatibilidad vuelven a hacer falta.
     * Cargarlos ANTES del `iretq` no alcanzo, y averiguar por que es trabajo
     * aparte — pero no es lo que el Hito 7 necesitaba demostrar.
     *
     * Asi que la sonda mide EXACTAMENTE una cosa: ¿ejecuta esta maquina
     * instrucciones decodificadas como de 32 bits?  Un `mov` a un registro y
     * un salto relativo, sin tocar memoria:
     *
     *      b8 78 56 34 12    mov eax, 0x12345678
     *      e9 <rel32>        jmp 0x0BAD0000
     *
     * `e9` es un salto RELATIVO de 32 bits en los dos modos, pero el destino
     * se calcula distinto: en compatibilidad EIP se trunca a 32 bits, asi que
     * el salto aterriza en 0x0BAD0000 y produce un fault de INSTRUCCION en
     * esa direccion.  En 64 bits RIP no se trunca y el mismo desplazamiento
     * cae en 0x1_0BAD_0000 — otra direccion, y por eso el SITIO del fault
     * distingue los dos modos por si solo.
     *
     * Dos testigos: la direccion del fault y `rax`.  Ninguno de los dos se
     * explica sin el otro. */
    /* El mensaje que el codigo de 32 bits va a IMPRIMIR · lo escribe el
     * cargador porque el stub no tiene de donde sacarlo, pero quien lo manda
     * por la consola es el hilo de 32 bits, con SU syscall. */
    static const char msg32[] = "daVE/32: hola desde codigo de 32 bits\n";
    b->ctx.mem.write(b->ctx.mem.user, DAVE_C32_TEXT, msg32, sizeof(msg32) - 1);

    uint8_t stub[96];
    int n = 0;
    stub[n++] = 0xB8;                        /* mov eax, 0x12345678 */
    stub[n++] = 0x78; stub[n++] = 0x56; stub[n++] = 0x34; stub[n++] = 0x12;
    /* `89 05 disp32` y no `A3 moffs32` · en 32 bits mod=00/rm=101 es una
     * direccion ABSOLUTA; en 64 bits el mismo byte significa «relativo a
     * RIP», asi que la forma tambien distingue los modos. */
    stub[n++] = 0x89; stub[n++] = 0x05;      /* mov [0x30002000], eax */
    stub[n++] = 0x00; stub[n++] = 0x20; stub[n++] = 0x00; stub[n++] = 0x30;
    stub[n++] = 0x60;                        /* pusha · SOLO 32 bits */
    stub[n++] = 0x61;                        /* popa                 */

    /* ── LA LLAMADA · stdcall, TODO en la pila y de cuatro en cuatro ──────
     *
     * NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
     *             Buffer, Length, ByteOffset, Key) · nueve argumentos.
     *
     * Se empujan al REVES para que `[esp+0]` sea el primero.  No hay
     * direccion de retorno porque la puerta no es un `call`: es una
     * instruccion que falla a proposito, y daVE la reconoce POR SU DIRECCION
     * —no por el opcode— que es como funciona `Wow64Transition` de verdad. */
#define P32(v) do { stub[n++] = 0x68; uint32_t _v = (uint32_t)(v);            \
                    stub[n++] = (uint8_t)_v;         stub[n++] = (uint8_t)(_v >> 8); \
                    stub[n++] = (uint8_t)(_v >> 16); stub[n++] = (uint8_t)(_v >> 24); \
                  } while (0)
    P32(0);                                   /* Key           */
    P32(0);                                   /* ByteOffset    */
    P32(sizeof(msg32) - 1);                   /* Length        */
    P32(DAVE_C32_TEXT);                       /* Buffer        */
    P32(DAVE_C32_IOSB);                       /* IoStatusBlock */
    P32(0);                                   /* ApcContext    */
    P32(0);                                   /* ApcRoutine    */
    P32(0);                                   /* Event         */
    P32(b->c32_con);                          /* FileHandle    */
#undef P32
    stub[n++] = 0xB8;                        /* mov eax, <sysno NtWriteFile> */
    stub[n++] = (uint8_t)DAVE_C32_SYSNO_WRITE;
    stub[n++] = 0x00; stub[n++] = 0x00; stub[n++] = 0x00;
    /* EDX apunta a los argumentos · la convencion de NT.  La sonda no usa
     * `call`, asi que ESP ya esta en el primero y `mov edx, esp` alcanza —
     * pero el puntero va en EDX igual, porque es donde el kernel lo busca. */
    stub[n++] = 0x89; stub[n++] = 0xE2;      /* mov edx, esp */
    b->c32_gate = DAVE_C32_CODE + n;
    stub[n++] = 0xCD; stub[n++] = 0x2E;      /* int 0x2E · LA PUERTA de NT32 */

    stub[n++] = 0xE9;                        /* jmp rel32 */
    const uint64_t land = DAVE_C32_LAND;
    const uint64_t next = DAVE_C32_CODE + n + 4;
    uint32_t rel = (uint32_t)(land - next);  /* trunca a 32 bits · es el punto */
    stub[n++] = (uint8_t)(rel);       stub[n++] = (uint8_t)(rel >> 8);
    stub[n++] = (uint8_t)(rel >> 16); stub[n++] = (uint8_t)(rel >> 24);
    stub[n++] = 0xEB; stub[n++] = 0xFE;      /* jmp $ · por si acaso */
    const uint64_t int3_at = land;

    if (b->ctx.mem.write(b->ctx.mem.user, DAVE_C32_CODE, stub, (size_t)n) != 0) {
        printf("[dave] HITO 7 · sonda · no se pudo escribir el codigo\n");
        return;
    }
    { uint32_t z = 0;
      b->ctx.mem.write(b->ctx.mem.user, DAVE_C32_DATA, &z, 4); }

    lucas_thread_start_t ts;
    memset(&ts, 0, sizeof(ts));
    ts.entry     = DAVE_C32_CODE;
    ts.stack_top = DAVE_C32_STACK + 0x800;
    ts.tcb_flags = sot_TCBFlag_compat32;
    extern int64_t lucas_thread_clone(lucas_state_t *, uint64_t, uint64_t,
                                      uint64_t, uint64_t, uint64_t,
                                      const lucas_thread_start_t *);
    int n0 = b->st->n_threads;
    if (lucas_thread_clone(b->st, 0, 0, 0, 0, 0, &ts) < 0) {
        printf("[dave] HITO 7 · sonda · no se pudo crear el hilo de 32 bits\n");
        return;
    }
    b->c32_tcb = (b->st->n_threads > n0) ? b->st->thread_list[n0].tcb : 0;
    b->c32_int3 = int3_at;
    b->c32_armed = 1;
    printf("[dave] HITO 7 · sonda de 32 bits armada · codigo en 0x%llx · "
           "fault esperado en 0x%llx\n",
           (unsigned long long)DAVE_C32_CODE, (unsigned long long)int3_at);
}

/* LA PUERTA · un hilo de 32 bits entra a la MISMA tabla Nt*.
 *
 * Es `Wow64Transition` en miniatura: el codigo de 32 bits deja el numero en
 * eax, los argumentos en su pila de cuatro en cuatro, y ejecuta una
 * instruccion que falla en una DIRECCION CONOCIDA.  daVE la reconoce por la
 * direccion —no por el opcode— que es como funciona de verdad: la puerta vive
 * dentro de ntdll32 y el programa la llama, no la adivina.
 *
 * Lo que este manejador hace y el de 64 bits no tiene que hacer es ENSANCHAR:
 * nueve dwords de la pila se convierten en nueve qwords para la misma `Nt*`.
 * La regla —y su parte incomoda, los pseudo-handles— esta en frame.h.
 *
 * Devuelve 1 si la atendio. */
static int dave_compat32_gate(dave_box_t *b, sot_cap_t tcb)
{
    /* LA DIRECCION SALE DEL TCB, no del mensaje de fault.
     *
     * Para un `UserException` el MR1 que el bucle pasa como «addr» es el
     * STACK POINTER, no el IP — para un `VMFault` si es la direccion.  El
     * mismo parametro con dos significados segun el label, que es el defecto
     * de siempre disfrazado de protocolo de sotKernel.
     *
     * Costó una vuelta: la puerta se disparo (rax=8, la pila con sus nueve
     * dwords) y la comparacion fallo porque comparaba contra un RSP. */
    sot_UserContext r;
    if (!tcb ||
        gt_read_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r) != 0)
        return 0;
    /* LA PUERTA ES `int 0x2E`, Y SE RECONOCE LEYENDO LOS DOS BYTES.
     *
     * `int 0x2E` es LA puerta de syscall de la NT de 32 bits — la que usaron
     * todas las versiones hasta XP y la que todavia reconoce cualquier
     * analista que mire codigo de 32 bits.  Elegirla en vez de inventar una
     * instruccion propia tiene una consecuencia concreta: un binario PE32 de
     * VERDAD, compilado por cualquiera, entra por aqui sin que daVE tenga que
     * prepararle nada.
     *
     * La IDT de sotKernel no tiene una puerta con DPL 3 en el vector 0x2E, asi que
     * el procesador contesta #GP en vez de entrar — y el EIP guardado apunta
     * a la INSTRUCCION, no a la siguiente, porque un #GP es un fault y no un
     * trap (el hallazgo O26, ahora por el otro lado).  Por eso hay que
     * avanzar los dos bytes al volver.
     *
     * Se decodifica en vez de compararse con una direccion fija: una
     * direccion fija solo sirve para la sonda, y lo que hace falta es que
     * sirva para cualquier imagen. */
    uint8_t op[2] = { 0, 0 };
    if (b->ctx.mem.read(b->ctx.mem.user, r.rip, op, 2) != 0) return 0;
    if (op[0] != 0xCD || op[1] != 0x2E) return 0;

    uint64_t out = 0;
    const uint32_t sysno = (uint32_t)r.rax;
    b->n_syscalls++;

    /* POR DONDE ENTRO · Y ESTE DATO SALE GRATIS.
     *
     * Hay dos caminos de 32 bits al kernel y daVE los distingue sin hacer
     * nada extra: el `int 0x2E` del TRAMPOLIN de WoW64 esta en una direccion
     * que daVE eligio, asi que un fault con ese RIP vino por ahi, y cualquier
     * otro RIP es la puerta cruda.
     *
     * La diferencia importa para analizar.  Un binario compilado normal llama
     * por el trampolin porque es lo que hace el ntdll32 de Windows; un `int
     * 0x2E` a mano en medio del `.text` de una muestra es codigo que alguien
     * escribio para saltear los hooks de userland, que es justo lo que daVE
     * existe para ver.  Contarlos juntos daria un numero con dos
     * significados. */
    if (b->wow64_transition && r.rip == b->wow64_transition)
        b->n_wow64_gate++;
    else
        b->n_raw_gate32++;
    /* EL PUNTERO A LOS ARGUMENTOS SALE DE EDX · es la convencion de NT y no
     * una eleccion.  Ver la cabecera de `dave_nt_args_from_stack32`: leerlos
     * de ESP funcionaria solo para un binario escrito a mano que no usa
     * `call`; para cualquier PE32 de verdad el primer argumento seria la
     * direccion de retorno. */
    uint32_t st = dave_nt_dispatch_frame32(&b->ctx, DAVE_BUILD,
                                           sysno, (uint32_t)r.rdx,
                                           &b->ctx.mem, &out);
    /* El resultado va a EAX · en 32 bits el NTSTATUS vuelve ahi, y el hilo
     * sigue en la instruccion de DESPUES de la puerta.  Dejarlo en la puerta
     * lo haria fallar otra vez, para siempre. */
    r.rax = st;
    r.rip += 2;                 /* pasa el `CD 2E` · es un fault, no un trap */
    gt_write_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r);
    b->c32_called = 1;

    /* EL VEREDICTO COMPLETO SE DA AQUI, y no en el aterrizaje del salto.
     *
     * El salto a la direccion truncada llega DESPUES, y para entonces la caja
     * del programa de 64 bits ya termino — el veredicto se perdia.  La puerta
     * ocurre mientras todo esta vivo, y ademas es el momento en que hay MAS
     * que decir: a esta altura ya se sabe que el codigo corrio, que el
     * segmento de datos sirve, que la pila sirve y que la llamada entro a la
     * tabla.
     *
     * Los cuatro testigos van en UNA linea a proposito.  Cada uno por
     * separado se podria explicar de otra forma; juntos, no. */
    /* En una caja PE32 el que llama es el PROGRAMA, no la sonda · ahi no hay
     * magia que comprobar y lo que importa es que la llamada haya entrado. */
    if (b->is_pe32) {
        if (!b->c32_reported) {
            b->c32_reported = 1;
            /* `sysno` se guardo ANTES de escribir el status en rax · leerlo
             * despues daba siempre 0, que es el status y no el numero.  El
             * mismo registro con dos significados, separados por dos lineas. */
            printf("[dave] HITO 7 · el PE32 entro al NT Executive por "
                   "`int 0x2E` · sysno=%u → status=0x%x · argumentos de la "
                   "pila de 32 bits ensanchados a la MISMA tabla Nt*\n",
                   sysno, st);
        }
        return 1;
    }
    uint32_t magic = 0;
    b->ctx.mem.read(b->ctx.mem.user, DAVE_C32_DATA, &magic, 4);
    if (magic == DAVE_C32_MAGIC && st == 0)
        printf("[dave] HITO 7 · WoW64 EN MINIATURA · el hilo de 32 bits "
               "escribio 0x%x por DS, uso la pila (pusha/popa) y LLAMO A LA "
               "MISMA TABLA Nt* (sysno %u → status 0x%x) con sus nueve "
               "argumentos ensanchados de dword a qword\n",
               magic, (unsigned)DAVE_C32_SYSNO_WRITE, st);
    else
        printf("[dave] HITO 7 · INCOMPLETO · magia=0x%x status=0x%x\n",
               magic, st);
    return 1;
}

/* La contesta el bucle de faults cuando llega el int3 · ver dave_box_exception. */
int dave_compat32_verdict(dave_box_t *b, uint64_t fault_ip, uint64_t rax)
{
    if (!b || !b->c32_armed || fault_ip != b->c32_int3) return 0;
    b->c32_armed = 0;
    if (b->c32_tcb) gt_suspend(b->c32_tcb);
    /* LOS DOS TESTIGOS · la direccion del fault (ya comprobada arriba) y el
     * registro.  Uno solo se podria explicar de otra forma. */
    /* LOS TRES TESTIGOS, y se exigen los tres · cada uno prueba una pieza
     * distinta y ninguno solo alcanza.
     *
     *   rax   · la instruccion se decodifico con el ancho de 32 bits;
     *   magia · el SEGMENTO DE DATOS sirve (el de 64 bits es expand-down y no
     *           deja un solo offset valido en modo compatibilidad);
     *   fault · el salto aterrizo en la direccion TRUNCADA a 32 bits, que es
     *           lo que no pasa en modo largo.
     *
     * Y el `pusha`/`popa` que va entre la escritura y el salto prueba la
     * PILA: si SS no sirviera, la sonda moriria ahi con #SS. */
    uint32_t v = 0;
    b->ctx.mem.read(b->ctx.mem.user, DAVE_C32_DATA, &v, 4);
    if (v == DAVE_C32_MAGIC && (uint32_t)rax == DAVE_C32_MAGIC)
        printf("[dave] HITO 7 · CODIGO DE 32 BITS EJECUTADO SOBRE EL MICROKERNEL · "
               "eax=0x%x · escribio 0x%x por DS · pusha/popa sobre SS · "
               "y el salto aterrizo en 0x%llx (EIP truncado) · el sustrato ya "
               "NO bloquea el Hito 7\n",
               (unsigned)rax, v, (unsigned long long)fault_ip);
    else
        printf("[dave] HITO 7 · INCOMPLETO · eax=0x%llx magia=0x%x fault=0x%llx\n",
               (unsigned long long)rax, v, (unsigned long long)fault_ip);
    return 1;
}

/* ── el despacho ──────────────────────────────────────────────────────────
 * Lo llama el bucle de faults cuando la caja es de ABI NT.  Devuelve 1 si la
 * caja pidio terminar. */
static int dave_box_check_exit(dave_box_t *b);

/* LO QUE PASA CUANDO LA CAJA PIDE TERMINAR · en UN solo sitio.
 *
 * Se llega por DOS caminos: una `syscall` de 64 bits y la puerta `int 0x2E`
 * de 32.  Con el resumen escrito solo en el primero, un PE32 que llamaba a
 * NtTerminateProcess no terminaba nunca: la caja se quedaba girando y el
 * sintoma era el timeout de QEMU, que no menciona a NtTerminateProcess por
 * ningun lado.
 *
 * Devuelve 1 si la caja pidio terminar. */
/* ¿La caja pidio terminar? · la pregunta desde el bucle de faults, que no ve
 * el `dave_box_t`. */
int dave_box_exit_requested(lucas_state_t *st)
{
    if (!st || !LUCAS_ABI_IS_NT(st->abi) || !st->dave) return 0;
    return dave_box_check_exit((dave_box_t *)st->dave);
}

static dave_detect_t s_last_detect;   /* ver dave_box_last_detect */

static int dave_box_check_exit(dave_box_t *b)
{
    if (!b->ctx.exit_requested) return 0;

        printf("[dave] la caja termino · status=0x%x · %u syscalls · "
               "%u eventos de procedencia (%llu descartados)\n",
               b->ctx.exit_status, b->n_syscalls, b->prov.count,
               (unsigned long long)b->prov.dropped_events);
        /* STATUS_DLL_INIT_FAILED · el blob marco la entrada del LDR cuyo DllMain
         * devolvio FALSE (ProcessAttachFailed, 0x100000) · aqui se nombra. */
        if (b->ctx.exit_status == 0xC0000142u) {
            uint32_t n = 2 + b->peb_desc.n_dll;
            for (uint32_t i = 2; i < n && i < 2 + DAVE_PEB_MAX_DLL; ++i) {
                uint32_t fl = 0;
                uint64_t at = b->peb_desc.ldr_base + 0x100 + (uint64_t)i * DAVE_LDRE_SIZE + DAVE_LDRE_FLAGS_OFF;
                if (b->ctx.mem.read(b->ctx.mem.user, at, &fl, 4) == 0 && (fl & 0x100000u))
                    printf("[dave] STATUS_DLL_INIT_FAILED · el DllMain de %s devolvio FALSE\n",
                           b->peb_desc.dll[i - 2].name ? b->peb_desc.dll[i - 2].name : "?");
            }
        }
        /* La auditoria de la mentira · «lo que una politica miente, queda
         * registrado».  Sin esto, cuando el grafo muestre que la muestra tomo
         * la rama de evasion no se podria decir QUE se le mostro. */
        if (b->policy_kind) {
            unsigned ap = 0, mu = 0;
            for (int i = 0; i < DAVE_HOOK_MAX; ++i) {
                ap += b->policy.applied[i];
                mu += b->policy.mutated[i];
            }
            printf("[dave] deception · %s · aplicada %u veces · mintio %u\n",
                   b->policy.name, ap, mu);
        }
        if (b->n_wow64_gate || b->n_raw_gate32)
            /* La sonda de 32 bits de daVE tambien entra por la puerta
             * cruda, asi que el numero no significa «malware» por si solo ·
             * significa «no paso por el ntdll32».  Para una muestra ajena eso
             * SI es la senial: un `int 0x2E` en medio de su `.text` es codigo
             * escrito para saltear los hooks de userland.  Decirlo de mas
             * seria afirmar sobre la sonda propia algo que no es cierto. */
            printf("[dave] HITO 7 · puertas de 32 bits · %u por el trampolin "
                   "de WoW64 (`fs:[0xC0]`) · %u por `int 0x2E` directo, sin "
                   "pasar por el ntdll32\n",
                   b->n_wow64_gate, b->n_raw_gate32);
        /* ── EL SUEÑO ES UNA SEÑAL ───────────────────────────────────────
         *
         * Una muestra que pide diez minutos antes de hacer nada esta
         * intentando sobrevivir al analisis.  Se informan las DOS cifras
         * porque son dos hechos: mil sueños de un milisegundo y uno de diez
         * minutos dan el mismo numero de llamadas y son comportamientos
         * distintos. */
        if (b->ctx.n_sleeps)
            printf("[dave] tiempo · %u sueños · %llu ms pedidos en total · "
                   "el reloj de la caja se adelanto lo mismo\n",
                   b->ctx.n_sleeps,
                   (unsigned long long)(b->ctx.slept_100ns / 10000ull));
        /* LAS ESPERAS · cuantas se parkearon, cuantas se satisficieron, y
         * cuantas NO.  Las dos ultimas cifras son desviaciones declaradas:
         * un muro es «nadie iba a soltar ese objeto» y un interbloqueo es
         * «nadie podia correr».  Las dos se despiertan con TIMEOUT para que
         * el programa siga y se pueda seguir mirando, asi que tienen que
         * quedar CONTADAS o serian un silencio. */
        if (b->n_parks)
            printf("[dave] esperas · %u parkeadas · %u despertadas · "
                   "%u muros · %u interbloqueos · %u saltos de reloj (%llu ms)\n",
                   b->n_parks, b->n_park_wakes, b->n_park_walls,
                   b->n_deadlocks, b->n_clock_jumps,
                   (unsigned long long)(b->clock_jumped_100ns / 10000ull));
        printf("[dave] señales · W^X=%u RWX=%u cross-proc=%u hide-dbg=%u "
               "info-sin-modelar=%u\n",
               b->vm.n_wx_transition, b->vm.n_rwx_alloc, b->ctx.n_cross_process,
               b->ctx.n_hide_from_debugger, b->ctx.n_info_unmodeled);
        if (b->ctx.n_open_failed)
            printf("[dave] aperturas de archivo que fallaron · %u · la ultima 0x%08x sobre `%s`\n",
                   b->ctx.n_open_failed, b->ctx.last_open_status, b->ctx.last_open_path);

        /* ── Y CUALES · el total solo no sirve para trabajar ───────────────
         *
         * Una corrida del oraculo daba 562 clases no modeladas, y averiguar
         * QUE clases eran obligaba a deducirlo desde las aserciones rojas —
         * o sea, desde el efecto y no desde la causa.  Esta lista es la hoja
         * de ruta que daVE se da a si mismo: quien pregunto, por que clase, y
         * cuantas veces.
         *
         * `n_unmodeled_over` NO se calla: un histograma que se llena en
         * silencio es otro stub silencioso con mas pasos. */
        if (b->ctx.n_unmodeled_kinds) {
            printf("[dave] sin modelar · %u clases distintas",
                   b->ctx.n_unmodeled_kinds + b->ctx.n_unmodeled_over);
            if (b->ctx.n_unmodeled_over)
                printf(" (%u no entraron en la tabla)", b->ctx.n_unmodeled_over);
            printf(":\n");
            for (uint32_t i = 0; i < b->ctx.n_unmodeled_kinds; ++i)
                printf("[dave]   %s clase %u · %u veces\n",
                       b->ctx.unmodeled[i].who, b->ctx.unmodeled[i].cls,
                       b->ctx.unmodeled[i].n);
        }

        /* EL VEREDICTO · el grafo se examina a si mismo, sin que nadie le diga
         * que buscar y sin saber que binario corrio.  Es la otra mitad del
         * criterio global: no alcanza con que la muestra cifre, el grafo tiene
         * que DARSE CUENTA. */
        {
            dave_detect_t d;
            (void)dave_detect_mass_encrypt(&b->prov, 0, 3, &d);
            char line[240];
            dave_detect_render(&d, line, sizeof(line));
            printf("[dave] grafo · %s\n", line);
            s_last_detect = d;
        }
    return 1;
}

/* El veredicto del grafo de la ultima caja que termino · `dave demo` lo
 * muestra en pantalla despues de cada corrida de ransom.exe. */
void dave_box_last_detect(int *detected, uint32_t *n_read_then_written,
                          uint32_t *n_renamed)
{
    *detected = s_last_detect.detected;
    *n_read_then_written = s_last_detect.n_read_then_written;
    *n_renamed = s_last_detect.n_renamed;
}
void dave_box_last_detect_reset(void) { memset(&s_last_detect, 0, sizeof(s_last_detect)); }

/* ── DESPERTAR A UN HILO PARKEADO ────────────────────────────────────────
 *
 * Es la contracara exacta del park: se le escriben los registros como si la
 * syscall acabara de volver (rax = el estado, rip += 2 porque `syscall` son
 * dos bytes) y se le contesta por la reply cap que se guardo.
 *
 * Los registros se LEEN del TCB parkeado y no se reconstruyen: el hilo quedo
 * bloqueado con los suyos, y armar un juego nuevo perderia rsp — que es como
 * se consigue un hilo girando con la pila en cero. */
static void dave_park_wake(dave_box_t *b, int i, uint32_t status)
{
    sot_msg_t _m = {0};
    lucas_state_t *st = b->st;
    sot_UserContext r;
    if (gt_read_regs(b->park[i].tcb, 18, &r) == 0) {
        r.rax = (sot_word_t)status;
        r.rip += 2;
        r.rcx = r.rip;
        r.r11 = r.rflags;
        gt_write_regs(b->park[i].tcb, 18, &r);
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_send(b->park[i].reply_cap, &_m);
    gm_slot_free(st, b->park[i].reply_cap);
    b->park[i].in_use = 0;
    b->park[i].reply_cap = 0;
    b->n_park_wakes++;
}

/* SIGSTOP sobre la caja (jobctl.c): sus hilos ya estan suspendidos en el kernel, y la
 * suspension CANCELO las esperas que estos parks guardaban -- las reply caps ya no
 * contestan a nadie.  Se tiran.  Al continuar, cada hilo reejecuta su NtDelayExecution /
 * NtWaitFor* con su plazo RELATIVO entero (Windows retomaria el absoluto; dicho). */
void dave_box_cancel_parks(lucas_state_t *st)
{
    if (!st || !LUCAS_ABI_IS_NT(st->abi) || !st->dave) return;
    dave_box_t *b = (dave_box_t *)st->dave;
    int n = (int)(sizeof(b->park) / sizeof(b->park[0])), dropped = 0;
    for (int i = 0; i < n; ++i) {
        if (!b->park[i].in_use) continue;
        if (b->park[i].reply_cap) { gm_cap_delete(st, b->park[i].reply_cap); gm_slot_free(st, b->park[i].reply_cap); }
        if (st->waiting_reply_cap == b->park[i].reply_cap) st->waiting_reply_cap = 0;
        b->park[i].in_use = 0; b->park[i].reply_cap = 0;
        dropped++;
    }
    if (dropped) printf("[dave] pid=%d parada (SIGSTOP) · %d espera(s) canceladas; se reejecutan al continuar\n", st->synthetic_pid, dropped);
}

/* Cuantos hilos hay VIVOS · el principal mas los que la caja arranco. */
static int dave_threads_live(const dave_box_t *b)
{
    int n = 1;
    for (int i = 0; i < DAVE_TEB_POOL_N; ++i) if (b->thr[i].tid) n++;
    return n;
}

/* ── MIRAR LOS PARKS · despues de CADA syscall ───────────────────────────
 *
 * No se intenta adivinar que syscall pudo haber señalado que objeto: se
 * vuelven a mirar todas las esperas.  Son pocas y la alternativa —una lista
 * de «que despierta a quien»— es otro registro del mismo hecho que se va a
 * separar del primero.
 *
 * Si despues de mirar NO QUEDA NADIE QUE PUEDA CORRER, el reloj salta hasta
 * el vencimiento mas cercano y ese hilo despierta con TIMEOUT.  Es lo que
 * hace un planificador de verdad cuando todos duermen, y sin eso la caja se
 * queda quieta para siempre esperando un tick que nadie va a dar.
 *
 * Y si no hay ningun vencimiento, es un INTERBLOQUEO de verdad: se dice y la
 * caja muere.  Quedarse colgado tambien "no falla", pero el diagnostico
 * llegaria como un timeout de QEMU que no menciona ni la caja ni el
 * programa. */
static void dave_park_poll(dave_box_t *b)
{
    for (int pass = 0; pass < DAVE_TEB_POOL_N + 2; ++pass) {
        int woke = 0;
        for (int i = 0; i < (int)(sizeof(b->park)/sizeof(b->park[0])); ++i) {
            if (!b->park[i].in_use) continue;
            uint32_t stq = 0;
            if (dave_nt_park_ready(&b->ctx, b->park[i].tid, b->park[i].n,
                                   b->park[i].wait_all, b->park[i].obj_ids,
                                   b->park[i].nt_id, &stq)) {
                dave_park_wake(b, i, stq);
                woke = 1;
            } else if (b->park[i].has_deadline && b->park[i].deadline <= b->ctx.uptime_100ns) {
                /* SU PLAZO YA PASO · lo adelanto OTRO hilo (un Sleep avanza el reloj de la caja).  Sin esto el plazo solo se
                 * miraba cuando nadie podia correr: un hilo que duerme en bucle mantenia estacionado para siempre al que
                 * esperaba 20 ms — el servicio del threadpool, cuyo timer no vencia nunca (rtlprobe ThreadpoolTimer, medido). */
                dave_park_wake(b, i, 0x00000102u /*STATUS_TIMEOUT*/);
                woke = 1;
            }
        }
        if (!woke) break;
    }

    /* EL MURO · una espera INFINITA que sobrevive a un monton de syscalls de
     * los demas hilos no es una espera: es un objeto que nadie va a soltar.
     *
     * NT dejaria al hilo colgado para siempre y eso seria lo fiel, pero daVE
     * corre dentro de un porton con reloj: un cuelgue llega como un timeout
     * de QEMU que no menciona ni la caja ni el objeto.  Asi que se le pone un
     * tope, y cuando se cruza se DICE cual era el objeto y el hilo. */
    for (int i = 0; i < (int)(sizeof(b->park)/sizeof(b->park[0])); ++i) {
        if (!b->park[i].in_use || b->park[i].has_deadline) continue;
        if (b->n_syscalls - b->park[i].at_syscalls < DAVE_PARK_WALL) continue;
        printf("[dave] hilo %llu lleva %u syscalls esperando el objeto %llu y "
               "nadie lo suelta · se despierta con TIMEOUT\n",
               (unsigned long long)b->park[i].tid, DAVE_PARK_WALL,
               (unsigned long long)b->park[i].obj_ids[0]);
        b->n_park_walls++;
        dave_park_wake(b, i, 0x00000102u /*STATUS_TIMEOUT*/);
    }

    int parked = 0, best = -1;
    for (int i = 0; i < (int)(sizeof(b->park)/sizeof(b->park[0])); ++i) {
        if (!b->park[i].in_use) continue;
        parked++;
        if (!b->park[i].has_deadline) continue;
        if (best < 0 || b->park[i].deadline < b->park[best].deadline) best = i;
    }
    if (!parked || parked < dave_threads_live(b)) return;

    if (best < 0) {
        /* INTERBLOQUEO · nadie puede correr y nadie tiene vencimiento.
         *
         * NT dejaria el programa colgado, y eso seria lo fiel.  Pero daVE
         * existe para MIRAR, y un cuelgue no deja mirar nada mas: todo lo que
         * viniera despues se pierde.  Asi que se desbloquea a todos con
         * TIMEOUT y se DICE — es una desviacion declarada, no un silencio, y
         * cada asercion de mas abajo se sigue midiendo.
         *
         * Si vuelve a pasar demasiadas veces, el programa no va a ningun lado
         * y la caja muere: desbloquear en bucle seria cambiar un cuelgue por
         * otro. */
        b->n_deadlocks++;
        if (b->n_deadlocks <= 8)
            printf("[dave] INTERBLOQUEO · %d hilo(s) esperando para siempre y "
                   "ninguno puede correr · se los despierta con TIMEOUT "
                   "(desviacion declarada #%u)\n", parked, b->n_deadlocks);
        if (b->n_deadlocks > DAVE_DEADLOCK_MAX) {
            printf("[dave] INTERBLOQUEO #%u · la caja no progresa, muere\n",
                   b->n_deadlocks);
            b->deadlocked = 1;
            return;
        }
        for (int i = 0; i < (int)(sizeof(b->park)/sizeof(b->park[0])); ++i)
            if (b->park[i].in_use) dave_park_wake(b, i, 0x00000102u);
        return;
    }
    /* EL RELOJ SALTA · y se dice, porque es tiempo que el programa cree que
     * paso y no paso.  Un analisis que compare marcas tiene que poder ver
     * donde el modelo adelanto. */
    if (b->park[best].deadline > b->ctx.uptime_100ns) {
        uint64_t d = b->park[best].deadline - b->ctx.uptime_100ns;
        b->ctx.uptime_100ns = b->park[best].deadline;
        b->n_clock_jumps++;
        b->clock_jumped_100ns += d;
        (void)dave_kuser_write(&b->ctx, DAVE_KUSER_BASE);
    }
    /* el plazo pudo ser el de un TIMER (do_wait): con el reloj ya en su vencimiento, quien lo esperaba se despierta con el timer
     * señalado y no con TIMEOUT */
    {   uint32_t stq = 0;
        if (dave_nt_park_ready(&b->ctx, b->park[best].tid, b->park[best].n, b->park[best].wait_all, b->park[best].obj_ids,
                               b->park[best].nt_id, &stq)) { dave_park_wake(b, best, stq); return; } }
    dave_park_wake(b, best, 0x00000102u /*STATUS_TIMEOUT*/);
}

/* Parkear al hilo que acaba de llamar · la caja guarda su reply cap y no le
 * contesta.  Devuelve 0 si pudo. */
static int dave_park_record(dave_box_t *b, sot_cap_t tcb)
{
    lucas_state_t *st = b->st;
    int i = 0, n = (int)(sizeof(b->park)/sizeof(b->park[0]));
    for (; i < n; ++i) if (!b->park[i].in_use) break;
    if (i == n) { printf("[dave] sin sitio para parkear\n"); return -1; }

    sot_cap_t cslot;
    if (gm_slot_alloc(st, &cslot) != 0) {
        printf("[dave] park · no hay cslot\n"); return -1;
    }
    if (gm_save_caller(st, cslot) != 0) {
        printf("[dave] park · SaveCaller fallo\n");
        gm_slot_free(st, cslot);
        return -1;
    }
    b->park[i].in_use = 1;
    b->park[i].tid    = b->ctx.tid;
    b->park[i].tcb    = tcb;
    b->park[i].reply_cap = cslot;
    b->park[i].n         = b->ctx.park_req.n;
    b->park[i].wait_all  = b->ctx.park_req.wait_all;
    b->park[i].has_deadline = b->ctx.park_req.has_deadline;
    b->park[i].deadline  = b->ctx.park_req.deadline;
    b->park[i].nt_id     = b->ctx.park_req.nt_id;
    b->park[i].at_syscalls = b->n_syscalls;
    for (int k = 0; k < b->ctx.park_req.n; ++k)
        b->park[i].obj_ids[k] = b->ctx.park_req.obj_ids[k];
    b->n_parks++;
    return 0;
}

int dave_box_syscall(lucas_state_t *st, uint64_t rax, uint64_t r10,
                     uint64_t rdx, uint64_t r8, uint64_t r9, uint64_t rcx,
                     uint64_t rsp, uint64_t rip, uint64_t *out_rax)
{
    dave_box_t *b = (dave_box_t *)st->dave;
    /* HITO 7 · el sustrato · UNA VEZ, y AQUI y no al armar la caja.
     *
     * Al armarla, el CSpace del cliente todavia no esta configurado y
     * `TCB_Configure` falla con «CSpace cap is invalid».  La primera syscall
     * del programa es la primera señal de que la caja esta ENTERA — antes no
     * hay nada que clonar. */
    dave_compat32_probe(b);
    if (!b) { *out_rax = DAVE_NT_STATUS_INVALID_SYSCALL; return 0; }

    /* QUE HILO ESTA LLAMANDO.
     *
     * `c->tid` era SIEMPRE el del hilo principal, asi que una syscall hecha
     * por el segundo TCB se atribuia al primero.  Eso no da un error: da una
     * respuesta correcta sobre el hilo equivocado.  Lo encontro inject.exe —
     * su carga hacia `NtTerminateThread(NtCurrentThread)` y mataba el objeto
     * del hilo PRINCIPAL, dejando al que de verdad corria girando con la pila
     * en cero.
     *
     * El mapa tid → TCB ya existia para poder PARARLOS; aqui se usa al reves.
     * `cur_fault_tcb` lo deja el bucle de faults antes de despachar. */
    if (st->cur_fault_tcb) {
        b->ctx.tid = b->main_tid;
        for (int i = 0; i < DAVE_TEB_POOL_N; ++i)
            if (b->thr[i].tid && b->thr[i].tcb == st->cur_fault_tcb) {
                b->ctx.tid = (uint32_t)b->thr[i].tid;
                break;
            }
    }

    dave_nt_frame_t f;
    memset(&f, 0, sizeof(f));
    f.rax = rax; f.r10 = r10; f.rdx = rdx; f.r8 = r8; f.r9 = r9;
    f.rcx = rcx; f.rsp = rsp; f.rip = rip;

    b->n_syscalls++;
    uint64_t out = 0;
    uint32_t status = dave_nt_dispatch_frame(&b->ctx, DAVE_BUILD, &f,
                                             &b->ctx.mem, &out);
    /* QUE VA EN rax · ver el comentario de `ret_value` en nt_table.h.  Las
     * de win32k devuelven un VALOR; poner el NTSTATUS hace que crear una
     * ventana conteste 0, que es «fallo» para el que llama. */
    { const dave_nt_entry_t *ce =
          dave_nt_by_id(dave_nt_id_from_raw_syscall(DAVE_BUILD, (uint32_t)rax));
      *out_rax = (ce && ce->ret_value && status == DAVE_NT_STATUS_SUCCESS)
               ? out : status; }

    /* ¿PIDIO PARKEAR? · el modelo lo deja dicho y la caja lo ejecuta.  Se
     * mira ANTES de mirar los demas parks: el hilo que acaba de llamar
     * tambien cuenta para saber si queda alguien que pueda correr. */
    int parked_now = 0;
    if (b->ctx.park_req.active) {
        b->ctx.park_req.active = 0;
        sot_cap_t tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
        if (dave_park_record(b, tcb) == 0) parked_now = 1;
        else *out_rax = 0xC0000017u;  /* NO_MEMORY · y se dijo por que */
    }
    dave_park_poll(b);
    if (b->deadlocked) { b->deadlocked = 0; return 1; }

    if (dave_box_check_exit(b)) return 1;
    return parked_now ? 2 : 0;
}


/* ── LA ESCRITURA VIGILADA SE DETECTA EN UN FAULT ────────────────────────
 *
 * Una pagina con MEM_WRITE_WATCH esta mapeada SOLO-LECTURA en el respaldo (el
 * modelo dice su proteccion de verdad).  El primer fault de ESCRITURA la marca
 * sucia, la vuelve escribible y la anota para NtGetWriteWatch.  Se decide ANTES
 * del despachador de excepciones: no es una excepcion, es el mecanismo normal.
 *
 * Devuelve 1 si era una escritura vigilada (ya atendida) y 0 si no. */
static int dave_box_ww_fault(dave_box_t *b, uint64_t addr, uint64_t errcode)
{
    if (!b || !(errcode & 2)) return 0;   /* solo las ESCRITURAS interesan */
    uint64_t page = addr & ~(uint64_t)(DAVE_VM_PAGE - 1);
    dave_vm_query_t q;
    if (dave_vm_query(&b->vm, page, &q) != DAVE_STATUS_SUCCESS || !q.write_watch)
        return 0;

    /* Se vuelve escribible · deja de fallar y la instruccion se reintenta. */
    sot_cap_t fr = gm_frame(b->map.st, (uintptr_t)page);
    if (fr != sot_CapNull) {
        sot_CapRights_t r = sot_CapRights_new(0, 0, 1, 1);   /* R + W */
        (void)gm_map_frame(b->map.st, fr, (uintptr_t)page, r,
                           sot_X86_Default_VMAttributes | sot_X86_ExecuteNever);
    }
    /* Y se anota como sucia, sin duplicar. */
    for (uint32_t i = 0; i < b->ww_n; ++i)
        if (b->ww_dirty[i] == page) return 1;
    if (b->ww_n < DAVE_WW_MAX) b->ww_dirty[b->ww_n++] = page;
    return 1;
}

/* ── LA PILA CRECE EN UN FAULT ───────────────────────────────────────────
 *
 * Una pila de hilo se RESERVA entera y se COMPROMETE solo el final, con una
 * pagina de guardia justo debajo.  Tocar la guardia es el fault que le dice al
 * sistema «crece»: se compromete la guardia (que pasa a ser pila util), se
 * pone una guardia nueva una pagina mas abajo y el StackLimit del TEB baja.
 *
 * Esto se decide ANTES que el despachador de excepciones: un fault de guardia
 * no es una excepcion del programa, es el mecanismo normal de crecimiento, y
 * entregarlo como ACCESS_VIOLATION mataria al hilo en su primer `alloca` grande.
 *
 * Devuelve 1 si crecio (y la instruccion que falto puede reintentarse) y 0 si
 * el fault no es de pila y tiene que seguir su camino.
 */
static int dave_box_grow_stack(dave_box_t *b, uint64_t addr)
{
    if (!b) return 0;
    /* EL HILO SE ENCUENTRA POR SU PILA, no por su TCB.
     *
     * `st->cur_fault_tcb` solo lo pone el camino de SYSCALL; en un VMFault vale
     * lo del syscall anterior y no el hilo que de verdad falto.  Las pilas no
     * se solapan, asi que la direccion del fault dice de que hilo es. */
    int slot = -1;
    for (int i = 0; i < DAVE_TEB_POOL_N; ++i) {
        if (!b->thr[i].tid) continue;
        if (addr >= b->thr[i].dealloc && addr < b->thr[i].stack_top) {
            slot = i; break;
        }
    }
    if (slot < 0) return 0;

    uint64_t top    = b->thr[slot].stack_top;
    uint64_t limit  = b->thr[slot].stack_limit;
    uint64_t dealloc = b->thr[slot].dealloc;
    if (!top || !dealloc) return 0;

    /* El fault tiene que ser DEBAJO del compromiso actual (ahi vive la guardia
     * y, mas abajo, lo reservado) y DENTRO de la reserva: fuera de ella no hay
     * pila que crecer. */
    if (addr >= limit || addr < dealloc) return 0;

    uint64_t new_limit = addr & ~(uint64_t)(DAVE_VM_PAGE - 1);
    if (new_limit >= limit) return 0;
    if (new_limit < dealloc) new_limit = dealloc;

    /* 1 · comprometer [new_limit, limit) · la guardia vieja pasa a ser pila
     *     util y lo reservado de en medio tambien se compromete. */
    uint64_t cb = new_limit, cs = limit - new_limit;
    uint32_t st = dave_vm_alloc(&b->vm, &cb, &cs, 0,
                                DAVE_MEM_COMMIT, DAVE_PAGE_READWRITE);
    if (st != DAVE_STATUS_SUCCESS) return 0;
    /* 2 · ponerle respaldo de verdad. */
    if (b->ctx.vmback.commit &&
        b->ctx.vmback.commit(b->ctx.vmback.user, cb, cs / DAVE_VM_PAGE,
                             (int)dave_nt_backend_prot(&b->ctx,
                                                       DAVE_PAGE_READWRITE)) != 0)
        return 0;
    /* 3 · la guardia nueva, una pagina mas abajo, si todavia queda reserva. */
    if (new_limit > dealloc) {
        uint64_t g = new_limit - DAVE_VM_PAGE, gs = DAVE_VM_PAGE;
        st = dave_vm_alloc(&b->vm, &g, &gs, 0, DAVE_MEM_COMMIT,
                           DAVE_PAGE_READWRITE | DAVE_PAGE_GUARD);
        if (st != DAVE_STATUS_SUCCESS) return 0;
    }
    /* 4 · el StackLimit del TEB baja al nuevo fondo. */
    uint64_t teb = DAVE_TEB_POOL + (uint64_t)slot * DAVE_TEB_SIZE;
    if (b->ctx.mem.write(b->ctx.mem.user, teb + 0x10, &new_limit, 8) != 0)
        return 0;
    b->thr[slot].stack_limit = new_limit;
    return 1;
}

/* ── UN FAULT QUE PUEDE NO SER EL FINAL ───────────────────────────────────
 *
 * El porque esta en dave/nt/except.h.  Esto es la traduccion: se leen los
 * registros del TCB, se le pregunta al modelo, y si dice que despache se
 * reescriben.
 *
 * Devuelve 1 si la caja SIGUE (ya se le reescribieron los registros) y 0 si
 * no hay manejador y tiene que morir por el camino de siempre.
 */
/* ── LA PILA, NOMBRADA · una vez por caja, cuando un fault no tiene manejador ──
 *
 * Los registros dicen DONDE murio el hilo; la pila dice COMO llego ahi.  Se
 * recorre como hace un depurador sin simbolos: cada palabra de la pila que cae
 * dentro de un modulo mapeado (la imagen, ntdll, las DLL cargadas) es una
 * direccion de retorno candidata y se imprime como «modulo+offset».  Dos
 * tramos: desde rsp hacia arriba (lo ultimo que se llamo) y junto al tope (la
 * cadena desde el arranque) · un desborde de pila los separa por cientos de
 * KiB y lo interesante esta en los dos extremos.  Lo pidio el primer .exe real
 * que corrio con DLL: msvcrt se quedaba sin pila dentro de wine_dbg_log y sin
 * esto no habia forma de saber quien recursaba. */
static void dave_box_stack_dump(dave_box_t *b, lucas_state_t *st);
void dave_box_stack_dump_now(void *box, void *st) { dave_box_t *b = box; b->pila_dicha = 0; dave_box_stack_dump(b, (lucas_state_t *)st); }
static void dave_box_stack_dump(dave_box_t *b, lucas_state_t *st)
{
    if (b->pila_dicha) return;
    b->pila_dicha = 1;
    sot_cap_t tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    sot_UserContext r;
    if (gt_read_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r) != 0) return;
    struct { uint64_t from; const char *what; } T[2] = {
        { r.rsp, "desde rsp" },
        { st->stack_top > 0x2000 ? (uint64_t)st->stack_top - 0x2000 : 0, "junto al tope" },
    };
    for (int t = 0; t < 2; ++t) {
        if (!T[t].from) continue;
        printf("[dave] pila · %s (0x%llx) ·", T[t].what, (unsigned long long)T[t].from);
        int shown = 0;
        for (uint32_t i = 0; i < 1024 && shown < 24; ++i) {
            uint64_t v = 0;
            if (b->ctx.mem.read(b->ctx.mem.user, T[t].from + i * 8ull, &v, 8) != 0) break;
            for (uint32_t m = 0; m < b->ctx.n_mod; ++m) {
                uint64_t mb = b->ctx.mod[m].base, ms = b->ctx.mod[m].size;
                if (v > mb + 0x1000 && v < mb + ms) {
                    printf(" %s+0x%llx", b->ctx.mod[m].name ? b->ctx.mod[m].name : "?",
                           (unsigned long long)(v - mb));
                    shown++;
                    break;
                }
            }
        }
        printf("%s\n", shown ? "" : " (nada que caiga en un modulo)");
    }
}

int dave_box_exception(lucas_state_t *st, int label, uint64_t addr,
                       uint64_t errcode)
{
    if (!st || !LUCAS_ABI_IS_NT(st->abi) || !st->dave) return 0;
    dave_box_t *b = (dave_box_t *)st->dave;
    if (!b->ctx.mem.read) return 0;

    /* HITO 7 · el int3 de la sonda de 32 bits NO es del programa.
     *
     * Se mira ANTES que nada: si se dejara caer por el camino normal, el
     * despachador de excepciones le pondria un CONTEXT en la pila a un hilo
     * que corre en modo compatibilidad —donde ese CONTEXT no tiene sentido— y
     * el programa recibiria una excepcion que nunca lanzo. */
    /* HITO 7 · la PUERTA va antes que el veredicto · el hilo de 32 bits pasa
     * por aqui una vez por syscall y por el veredicto una sola vez, al final. */
    /* LA PUERTA DE 32 BITS · vale para el hilo de la sonda Y para el
     * programa entero cuando la imagen es un PE32.
     *
     * Se decide por el TCB que falto y no por una direccion: la sonda tiene
     * su propio hilo dentro de una caja de 64 bits, y una caja PE32 lo hace
     * con su hilo principal.  Son dos casos del mismo hecho —«este hilo corre
     * en modo compatibilidad»— y el que los distingue es el TCB. */
    {
        sot_cap_t ftcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
        if (b->is_pe32) {
            if (dave_compat32_gate(b, ftcb)) return 1;
        } else if (b->c32_gate && b->c32_tcb) {
            if (dave_compat32_gate(b, b->c32_tcb)) return 1;
        }
    }

    if (b->c32_armed) {
        /* Se lee del TCB DE LA SONDA y no del que el bucle cree que falto ·
         * `cur_fault_tcb` lo mantiene el lado de lucAs emparejando RSP, y la
         * sonda tiene una pila que no es ninguna de las suyas.  Leer del
         * equivocado daba `eax=0x2c` — el valor de OTRO hilo, perfectamente
         * plausible y completamente ajeno. */
        sot_UserContext cr;
        uint64_t rax = 0;
        if (b->c32_tcb &&
            gt_read_regs(b->c32_tcb, sizeof(cr) / sizeof(sot_word_t), &cr) == 0)
            rax = cr.rax;
        if (dave_compat32_verdict(b, addr, rax)) return 1;
    }

    /* LA PILA CRECE EN UN FAULT · se mira ANTES que el despachador de
     * excepciones, porque un fault de guardia no es una excepcion del programa:
     * es el mecanismo normal de crecimiento de la pila.  Entregarlo como
     * ACCESS_VIOLATION mataria al hilo en su primer `alloca` o `_chkstk`.
     *
     * `label == 5` es el VMFault de lucAs (LUCAS_FAULT_VM); el 3 es
     * UserException y se mira mas abajo. */
    if (label == 5) {
        if (dave_box_grow_stack(b, addr)) return 1;
        if (dave_box_ww_fault(b, addr, errcode)) return 1;
    }

    /* La lista de manejadores vive EN USUARIO (es donde vive en Windows), y
     * lo que cruza es la CUENTA · un entero que solo el lado de usuario
     * escribe.  Se lee de la imagen de ntdll, en el offset que el blob
     * publica.  Si no hay ninguno, no vale la pena pisar la pila del hilo. */
    uint32_t nveh = 0;
    uint64_t veh_at = b->ntdll_base + DAVE_NATIVE_BLOB_RVA +
                      DAVE_NATIVE_VEH_COUNT_OFF;
    /* SEH DE x64 · el fault va al despachador de usuario SIEMPRE que haya uno (PE32+ con ntdll): ademas de la VEH, el
     * despachador recorre los marcos buscando un __except, un catch de C++ o un manejador de lenguaje.  Antes se entregaba solo
     * si habia VEH, y un programa con __try/__except moria en su primer fault (medido con sehtest.exe).  Si nadie la quiere, el
     * despachador pide la SEGUNDA oportunidad (NtRaiseException con FirstChance 0) y el proceso termina con el codigo de la
     * excepcion, como en NT. */
    int frames_capable = !b->is_pe32 && b->ctx.exc_dispatcher_rva != 0;
    if (b->ctx.mem.read(b->ctx.mem.user, veh_at, &nveh, 4) != 0 || (nveh == 0 && !frames_capable)) {
        dave_box_stack_dump(b, st);
        return 0;
    }
    /* El modelo lleva su propia cuenta para poder decidir sin leer memoria
     * del cliente en cada fault · aqui se sincroniza con la de verdad. */
    b->exc.n_veh = nveh > DAVE_VEH_MAX ? DAVE_VEH_MAX : nveh;
    b->exc.seh_frames = (uint8_t)frames_capable;

    /* El TCB QUE FAULTO · ver la nota en fault_loop.c. */
    sot_cap_t tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    sot_UserContext r;
    if (gt_read_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r) != 0)
        return 0;

    /* El CODIGO de excepcion.  Un VMFault es siempre ACCESS_VIOLATION; un
     * UserException puede ser varias cosas y sotKernel no las distingue del todo,
     * asi que se mira el numero de vector que trae — 3 es int3.
     *
     * Mapear todo a ACCESS_VIOLATION seria mas simple y estaria MAL: un
     * manejador que decide por el codigo —y los de anti-debug deciden por el
     * codigo— tomaria la rama equivocada. */
    uint32_t code = DAVE_EXC_ACCESS_VIOLATION;
    if (label == 3 /* UserException */) {
        code = (errcode == 3) ? DAVE_EXC_BREAKPOINT
             : (errcode == 1) ? DAVE_EXC_SINGLE_STEP
             : (errcode == 0) ? DAVE_EXC_INT_DIVIDE_BY_ZERO
             : (errcode == 6) ? DAVE_EXC_ILLEGAL_INSTRUCTION
                              : DAVE_EXC_PRIV_INSTRUCTION;
        addr = r.rip;

        /* `int3` ES UN TRAP, no un fault · el RIP guardado apunta DESPUES de
         * la instruccion.  Windows lo RETROCEDE un byte antes de entregar la
         * excepcion, de modo que `ExceptionAddress` y `Context.Rip` señalan
         * al propio `int3`.
         *
         * No es un detalle: TODO manejador de puntos de ruptura hace
         * `ctx->Rip++` para saltarselo, porque ese es el idioma que Windows
         * hizo correcto.  Entregando el RIP ya adelantado, ese `++` salta el
         * PRIMER BYTE de la instruccion siguiente — y lo que se ejecuta
         * despues es una instruccion distinta, valida, y equivocada.  No
         * falla: hace otra cosa.
         *
         * Lo encontro seh.exe: el manejador adelantaba, la corrida volvia a
         * 0x…029 en vez de 0x…028, y el programa terminaba limpiamente sin
         * imprimir nada. */
        if (code == DAVE_EXC_BREAKPOINT && r.rip) {
            addr = r.rip - 1;
            r.rip = r.rip - 1;
        }
    }

    dave_exc_regs_t in, out;
    in.rax = r.rax; in.rcx = r.rcx; in.rdx = r.rdx; in.rbx = r.rbx;
    in.rsp = r.rsp; in.rbp = r.rbp; in.rsi = r.rsi; in.rdi = r.rdi;
    in.r8 = r.r8; in.r9 = r.r9; in.r10 = r.r10; in.r11 = r.r11;
    in.r12 = r.r12; in.r13 = r.r13; in.r14 = r.r14; in.r15 = r.r15;
    in.rip = r.rip; in.eflags = (uint32_t)r.rflags;

    uint64_t disp = b->ntdll_base + b->ctx.exc_dispatcher_rva;
    if (!b->ctx.exc_dispatcher_rva) return 0;
    if (!dave_exc_raise(&b->ctx, &b->exc, code, addr, &in, disp, &out))
        return 0;

    r.rax = out.rax; r.rcx = out.rcx; r.rdx = out.rdx; r.rbx = out.rbx;
    r.rsp = out.rsp; r.rbp = out.rbp; r.rsi = out.rsi; r.rdi = out.rdi;
    r.r8 = out.r8; r.r9 = out.r9; r.r10 = out.r10; r.r11 = out.r11;
    r.r12 = out.r12; r.r13 = out.r13; r.r14 = out.r14; r.r15 = out.r15;
    r.rip = out.rip; r.rflags = out.eflags;
    if (gt_write_regs(tcb, sizeof(r) / sizeof(sot_word_t), &r) != 0)
        return 0;
    printf("[dave] EXCEPCION 0x%x en 0x%llx · despachada a %u manejador(es)\n",
           code, (unsigned long long)addr, nveh);
    return 1;
}


/* ── LA VUELTA DE NtContinue ──────────────────────────────────────────────
 *
 * Un NtContinue NO vuelve por el camino normal de una syscall.  El camino
 * normal deja `rip = faultip + 2` —justo despues del `syscall`— y eso, dentro
 * del despachador, significa seguir ejecutando el despachador.  Lo que el
 * programa pidio es volver a DONDE DIGA EL CONTEXTO, que puede ser cualquier
 * sitio.
 *
 * Devuelve 1 si hay un continue pendiente (y llena `out`), 0 si no.  Consume
 * la señal: dejarla puesta haria que el siguiente syscall cualquiera saltara
 * al contexto de una excepcion vieja.
 */
int dave_box_take_continue(lucas_state_t *st, sot_UserContext *out)
{
    if (!st || !LUCAS_ABI_IS_NT(st->abi) || !st->dave || !out) return 0;
    dave_box_t *b = (dave_box_t *)st->dave;

    /* UN APC PENDIENTE gana · lo dejo la espera alertable o NtTestAlert, y
     * entregarlo no es volver de una syscall: es SALTAR al despachador con
     * el contexto de vuelta guardado.  Se mira antes que `continue` porque
     * los dos escriben los mismos registros y el APC es el que acaba de
     * pasar. */
    if (b->ctx.apc_pending && b->ctx.apc_dispatcher_rva) {
        b->ctx.apc_pending = 0;
        sot_UserContext r;
        if (gt_read_regs(st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb, sizeof(r) / sizeof(sot_word_t), &r) != 0)
            return 0;
        /* El hilo tiene que volver DESPUES del `syscall` que lo durmio, no
         * encima de el · si no, al volver del APC reentra en la espera. */
        dave_exc_regs_t in, o2;
        in.rax = r.rax; in.rcx = r.rcx; in.rdx = r.rdx; in.rbx = r.rbx;
        in.rsp = r.rsp; in.rbp = r.rbp; in.rsi = r.rsi; in.rdi = r.rdi;
        in.r8 = r.r8; in.r9 = r.r9; in.r10 = r.r10; in.r11 = r.r11;
        in.r12 = r.r12; in.r13 = r.r13; in.r14 = r.r14; in.r15 = r.r15;
        in.rip = r.rip + 2;            /* pasado el `syscall` */
        in.rax = DAVE_STATUS_USER_APC; /* lo que la espera devuelve */
        in.eflags = (uint32_t)r.rflags;

        dave_apc_t a = b->ctx.pending_apc;
        if (dave_apc_deliver(&b->ctx, &b->exc, &a, &in,
                             b->ntdll_base + b->ctx.apc_dispatcher_rva, &o2)) {
            out->rax = o2.rax; out->rcx = o2.rcx; out->rdx = o2.rdx;
            out->rbx = o2.rbx; out->rsp = o2.rsp; out->rbp = o2.rbp;
            out->rsi = o2.rsi; out->rdi = o2.rdi; out->r8 = o2.r8;
            out->r9 = o2.r9; out->r10 = o2.r10; out->r11 = o2.r11;
            out->r12 = o2.r12; out->r13 = o2.r13; out->r14 = o2.r14;
            out->r15 = o2.r15; out->rip = o2.rip; out->rflags = o2.eflags;
            printf("[dave] APC · rutina 0x%llx entregada al hilo %llu\n",
                   (unsigned long long)a.routine, (unsigned long long)a.tid);
            return 1;
        }
    }

    if (!b->ctx.continue_requested) return 0;
    b->ctx.continue_requested = 0;

    const dave_exc_regs_t *r = &b->cont_regs;
    out->rax = r->rax; out->rcx = r->rcx; out->rdx = r->rdx; out->rbx = r->rbx;
    out->rsp = r->rsp; out->rbp = r->rbp; out->rsi = r->rsi; out->rdi = r->rdi;
    out->r8 = r->r8; out->r9 = r->r9; out->r10 = r->r10; out->r11 = r->r11;
    out->r12 = r->r12; out->r13 = r->r13; out->r14 = r->r14; out->r15 = r->r15;
    out->rip = r->rip; out->rflags = r->eflags;
    printf("[dave] NtContinue · el hilo vuelve a 0x%llx\n",
           (unsigned long long)r->rip);
    return 1;
}
