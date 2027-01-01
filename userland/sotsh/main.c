/* SPDX-License-Identifier: MIT
 * sotsh · shell nativa del operador, en el mismo PD que orch (`sotsh_orch`).
 *
 * "Capability-first" acá significa algo concreto y comprobable:
 *  - Todo comando que actúa sobre otro PD nombra un par (`mercury`, `shadow`,
 *    `slot0`...) y sotsh solo puede alcanzarlo si el SDF le dio un canal de
 *    control hacia él. `caps` lista exactamente esos canales, leídos del
 *    manifiesto que se genera del SDF.
 *  - No hay ambiente global: no hay sistema de archivos, ni PATH, ni forma de
 *    nombrar un PD para el que no se tiene canal. `pd` muestra todos los PDs
 *    del SDF, pero de los que no alcanza dice que no los puede observar.
 *  - La salida de los otros PDs se sanea antes de ir a la terminal.
 *
 * Es guiada por eventos (Microkit no tiene llamadas bloqueantes): una línea se
 * ejecuta, los pedidos salen, y las respuestas se imprimen cuando llegan.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/mercury_status.h>
#include <sot/fs_ctl.h>
#include <sot/image.h>
#include <sot/shadow_ctl.h>
#include <sot/web.h>
#include "sha256.h"
#include "image_load.h"
#include "orch.h"
#include "history.h"
#include "sdf_manifest.h"
#include "layout.h"

uintptr_t pty_vaddr, ctl_launcher_vaddr;
uintptr_t con_slot1_vaddr;      /* consola de la nanoVM del slot 1; 0 si el SDF no la mapea */

static sot_duplex_t pty;        /* tx: salida a la terminal; rx: teclas */
static sot_duplex_t launcher;   /* rx: pedidos EXEC del lanzador */
static bool have_launcher;
static int launcher_ch = -1, term_ch = -1;

/* ---------------------------------------------------------------- salida */
static char obuf[16384];
static uint32_t ohead, otail;

static void flush(void)
{
    bool any = false;
    while (ohead != otail) {
        uint32_t off = ohead % sizeof obuf;
        uint32_t n = otail - ohead;
        if (n > sizeof obuf - off) n = sizeof obuf - off;
        uint32_t space = sot_ring_space(&pty.tx);
        if (n > space) n = space;
        if (!n) break;
        sot_ring_write(&pty.tx, obuf + off, n);
        ohead += n;
        any = true;
    }
    if (any && term_ch >= 0) microkit_notify((microkit_channel)term_ch);
}

static void out_n(const char *s, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        if (otail - ohead >= sizeof obuf) flush();
        if (otail - ohead >= sizeof obuf) return;     /* terminal atrasada: se descarta */
        obuf[otail++ % sizeof obuf] = s[i];
    }
}
static void out(const char *s) { out_n(s, (uint32_t)strlen(s)); }
static void out_u(uint64_t v)
{
    char t[24]; int k = 0;
    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k) out_n(&t[--k], 1);
}
static void out_pad(const char *s, int w)
{
    int n = (int)strlen(s);
    out(s);
    for (; n < w; n++) out(" ");
}
/* Texto que viene de otro PD: solo imprimibles y saltos de línea. */
static void out_untrusted(const char *s, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '\n') out("\r\n");
        else if (c >= 32 && c < 127) out_n(&c, 1);
        else out("?");
    }
}

/* ---------------------------------------------------------------- consola de la nanoVM */
/* sotsh es el consumidor del anillo de consola del slot 1 (la nanoVM). Lo vacía
 * siempre que el VMM avisa, para que el invitado nunca quede frenado por el
 * operador, y guarda solo la cola: `slot 1 console` la muestra, saneada como
 * todo texto que viene de otro PD. Lo que se va por el frente de la cola se
 * pierde. */
#define CON_SLOT "slot1"
#define CON_TAIL 4096u
static sot_duplex_t vmm_con;    /* rx: salida del invitado; tx: lo que escribe el operador */
static bool have_vmm_con;
static char con_tail[CON_TAIL];
static uint64_t con_total;      /* bytes recibidos en total */

static void con_drain(void)
{
    char b[256];
    uint32_t n;
    if (!have_vmm_con) return;
    while ((n = sot_ring_read(&vmm_con.rx, b, sizeof b)) > 0)
        for (uint32_t i = 0; i < n; i++) con_tail[con_total++ % CON_TAIL] = b[i];
}

static void con_show(void)
{
    uint64_t from = con_total > CON_TAIL ? con_total - CON_TAIL : 0;
    out("\033[33m[" CON_SLOT " consola: "); out_u(con_total); out(" bytes en total, se muestran los ultimos ");
    out_u(con_total - from); out("]\033[0m\r\n");
    for (uint64_t i = from; i < con_total; i++) {
        char c = con_tail[i % CON_TAIL];
        if (c != '\r') out_untrusted(&c, 1);
    }
    out("\r\n");
}

/* Manda una línea a la consola del invitado, como si se tipeara ahí. */
static void con_send(char **words, int n)
{
    for (int i = 0; i < n; i++) {
        if (i && !sot_ring_write(&vmm_con.tx, " ", 1)) break;
        if (!sot_ring_write(&vmm_con.tx, words[i], (uint32_t)strlen(words[i]))) break;
    }
    if (!sot_ring_write(&vmm_con.tx, "\n", 1)) out("sotsh: anillo de consola lleno, linea truncada\r\n");
    microkit_notify((microkit_channel)orch_peer(CON_SLOT)->ch);
}

/* ---------------------------------------------------------------- editor */
#define LINE_MAX 128
static char line[LINE_MAX];
static int llen, lpos;
static int esc_state;
static int waiting;             /* respuestas pendientes de la línea en curso */

static void prompt_redraw(void)
{
    out("\r\033[1;36msotsh\033[0m> ");
    out_n(line, (uint32_t)llen);
    out("\033[K");
    for (int i = llen; i > lpos; i--) out("\b");
}

/* ---------------------------------------------------------------- sotWeb (sot/web.h, v1.5) */

/* El panel web no manda comandos: manda números de una lista cerrada (SOT_WEB_ACT_*). La orden la
 * arma este PD, la muestra en la terminal como `[sotweb] ...` (el operador ve todo lo que el panel
 * hace) y la ejecuta por el mismo camino que si se hubiera tipeado. Lo que no está en la lista, o
 * nombra un slot que no existe, se rechaza y queda anotado. */
uintptr_t web_req_vaddr, web_state_vaddr;
static sot_ring_t web_req;
static sot_web_state_t web_mine;        /* lo que se publica: se arma acá y se copia entero */
static int web_ch = -1, zcore_ch = -1;
static bool have_web;
static char web_token[SOT_WEB_TOKEN_CHARS + 1];

static void web_publish(void)
{
    sot_web_state_t *page = (sot_web_state_t *)web_state_vaddr;
    if (!have_web) return;
    uint32_t odd = (__atomic_load_n(&page->seq, __ATOMIC_RELAXED) + 1u) | 1u;
    __atomic_store_n(&page->seq, odd, __ATOMIC_RELEASE);
    memcpy((uint8_t *)page + sizeof page->seq, (const uint8_t *)&web_mine + sizeof web_mine.seq, sizeof web_mine - sizeof web_mine.seq);
    __atomic_store_n(&page->seq, odd + 1u, __ATOMIC_RELEASE);
}

static void web_slot_state(int slot, uint8_t state)
{
    if (slot < 0 || slot >= (int)SOT_WEB_SLOTS) return;
    web_mine.slot_state[slot] = state;
    web_publish();
}

static void ask(const char *alias, uint16_t op, uint32_t a0, uint32_t a1);

/* El panel arranca CERRADO: sot_web no atiende nada de /api hasta que acá se publica el hash de un
 * token, y eso pasa recién cuando el operador lo pide con `web token`. La respuesta de sotfs trae el
 * token de este arranque: se guarda, se publica su SHA-256 y se muestra en esta terminal, que es el
 * único lugar donde se ve. true si la respuesta era esa. */
static bool web_token_reply(const orch_peer_t *p, const sot_ctl_resp_t *r)
{
    if (r->op != SOT_CTL_FS_WEBTOKEN || strcmp(p->alias, "fs")) return false;
    if (r->status != SOT_CTL_OK || r->len != SOT_WEB_TOKEN_CHARS) {
        out("todavia no hay token: sotfs no monto el disco. Sin token el panel no atiende.\r\n");
        return true;
    }
    memcpy(web_token, r->text, SOT_WEB_TOKEN_CHARS);
    web_token[SOT_WEB_TOKEN_CHARS] = 0;
    mc_sha256(web_token, SOT_WEB_TOKEN_CHARS, web_mine.token_hash);
    web_mine.token_ready = 1;
    web_publish();
    out("token de sotWeb de este arranque: \033[1m"); out(web_token); out("\033[0m\r\n"
        "El panel (puerto 9090) queda abierto para quien lo tenga. Va por HTTP en claro: solo en una red de\r\n"
        "administracion. `web off` lo cierra.\r\n");
    return true;
}

static void execute(char *cmd);

/* Arma la orden de un pedido del panel. false si no está en la lista o no se puede. */
static bool web_command(const sot_web_req_t *q, char *cmd)
{
    char slot[] = "slot0";
    slot[4] = (char)('0' + q->slot % 10);
    bool has_slot = q->slot < 10 && orch_peer(slot) != NULL;
    cmd[0] = 0;
    if (q->action == SOT_WEB_ACT_ATTENUATE && has_slot && (q->arg == SOT_WEB_ATT_NONE || q->arg == SOT_WEB_ATT_RO || q->arg == SOT_WEB_ATT_RW)) {
        strcpy(cmd, "mercury attenuate ");
        strcat(cmd, slot);
        strcat(cmd, q->arg == SOT_WEB_ATT_RW ? " rw" : q->arg == SOT_WEB_ATT_RO ? " ro" : " none");
    } else if (q->action == SOT_WEB_ACT_PROFILE && q->arg <= 1) {
        strcpy(cmd, q->arg ? "mercury profile deception" : "mercury profile hardening");
    } else if (q->action == SOT_WEB_ACT_SLOT_RESET && has_slot) {
        strcpy(cmd, "slot 0 reset");
        cmd[5] = slot[4];
    } else if (q->action == SOT_WEB_ACT_WM_RESTART && zcore_ch >= 0) {
        strcpy(cmd, "zwm restart");
    } else if (q->action == SOT_WEB_ACT_BUNDLE && orch_peer("fs")) {
        strcpy(cmd, "trace export web");
    }
    return cmd[0] != 0;
}

static void on_web(void)
{
    sot_web_req_t q;
    char cmd[48];
    int n;
    while ((n = sot_ring_get_rec(&web_req, &q, sizeof q)) > 0) {
        if (n != (int)sizeof q) continue;
        if (q.action == SOT_WEB_ACT_NOTE_DENIED) {       /* no pide nada: alguien probó el panel sin el token */
            orch_trace_arg(SOT_MEV_WEB_DENIED, SOT_TRACE_NO_SLOT, 0, q.arg);
            out("\r\033[K\033[35m[sotweb]\033[0m pedidos sin token valido hasta ahora: "); out_u(q.arg); out("\r\n");
            continue;
        }
        bool ok = web_command(&q, cmd);
        uint8_t slot = q.action == SOT_WEB_ACT_ATTENUATE || q.action == SOT_WEB_ACT_SLOT_RESET ? q.slot : SOT_TRACE_NO_SLOT;
        orch_trace_arg(ok ? SOT_MEV_WEB_ACTION : SOT_MEV_WEB_REFUSED, slot, q.action, q.arg);
        out("\r\033[K\033[35m[sotweb]\033[0m ");
        out(ok ? cmd : "pedido fuera de la lista: rechazado");
        out("\r\n");
        if (ok) execute(cmd);
        web_mine.done_seq = q.seq;
        web_mine.done_status = ok ? SOT_WEB_DONE_OK : SOT_WEB_DONE_REFUSED;
        web_publish();
    }
    if (!waiting) prompt_redraw();
}

static void cmd_web(char **av, int ac)
{
    if (!have_web) {
        out("sotsh: este sistema no tiene sotWeb\r\n");
    } else if (ac == 1 && !strcmp(av[0], "token")) {
        ask("fs", SOT_CTL_FS_WEBTOKEN, 0, 0);       /* lo contesta sotfs: ver web_token_reply */
    } else if (ac == 1 && !strcmp(av[0], "off")) {
        memset(web_token, 0, sizeof web_token);
        memset(web_mine.token_hash, 0, sizeof web_mine.token_hash);
        web_mine.token_ready = 0;
        web_publish();
        out("sotWeb cerrado: el panel no atiende hasta el proximo `web token`\r\n");
    } else if (ac == 0 || !strcmp(av[0], "status")) {
        out("sotWeb: "); out(web_mine.token_ready ? "ABIERTO (hay token)" : "cerrado (sin token: no atiende)");
        out(" | pedidos del panel atendidos: "); out_u(web_mine.done_seq); out("\r\n");
    } else {
        out("uso: web token | web off | web status\r\n");
    }
}


static void set_line(const char *s)
{
    llen = (int)strlen(s);
    if (llen >= LINE_MAX) llen = LINE_MAX - 1;
    memcpy(line, s, (size_t)llen);
    lpos = llen;
}

/* ---------------------------------------------------------------- comandos */
static int tokenize(char *s, char **argv, int max)
{
    int n = 0;
    while (*s && n < max) {
        while (*s == ' ') s++;
        if (!*s) break;
        argv[n++] = s;
        while (*s && *s != ' ') s++;
        if (*s) *s++ = 0;
    }
    return n;
}

static void need(const char *alias)
{
    out("sotsh: no tengo capacidad hacia '"); out(alias);
    out("' (el SDF no da ese canal de control)\r\n");
}

static void ask(const char *alias, uint16_t op, uint32_t a0, uint32_t a1)
{
    orch_peer_t *p = orch_peer(alias);
    if (!p) { need(alias); return; }
    if (!orch_request(p, op, a0, a1)) { out("sotsh: anillo de control lleno hacia "); out(alias); out("\r\n"); return; }
    waiting++;
}

static void cmd_help(void)
{
    out("Comandos (los que actuan sobre otro PD exigen un canal de control):\r\n"
        "  caps                         capacidades de control de este shell\r\n"
        "  pd                           PDs del sistema y cuales puedo observar\r\n"
        "  mercury status [slot<n>]     estado de la frontera, o el detalle de un slot\r\n"
        "  mercury profile <hardening|deception>\r\n"
        "  mercury attenuate [slot<n>] <rw|ro|none>   atenuacion semantica de un slot (sin slot: el 0)\r\n"
        "  mercury log                  ultimos eventos de la frontera\r\n"
        "  shadow status | shadow log   Shadow Twin\r\n"
        "  shadow inject stall          GANCHO DE PRUEBA: cuelga al gemelo en la proxima muestra (watchdog)\r\n"
        "  slots                        estado de todos los slots (0, 2 y 3: LucAs, 1: nanoVM, 4: dAVE)\r\n"
        "  slot <n> status|start|stop   ciclo de vida de un slot (start o reset lo reinician)\r\n"
        "  slot <n> load <blob>|builtin  slots 3 y 4: corre un programa firmado de sotDB, o vuelve al del sistema\r\n"
        "  slot 1 console               ultimas lineas de la consola del invitado de la nanoVM\r\n"
        "  slot 1 send <texto>          escribe una linea en la consola del invitado\r\n"
        "  fs status                    sotFS: estado del disco y de la bitacora persistente\r\n"
        "  fs log                       ultimos eventos de la frontera releidos del disco\r\n"
        "  fs mrepro [n]                ultimos .mrepro persistidos; con n, el n-esimo mas nuevo entero\r\n"
        "  fs export [n]                saca ese .mrepro numerado y firmado, para tools/verify_evidence.py\r\n"
        "  fs blobs | fs put <nombre> <texto> | fs get <nombre>   almacen verificado por SHA-256\r\n"
        "  fs snapshot [release]        sotDB: fija la generacion confirmada y la informa; release suelta las fijadas\r\n"
        "  fs verify                    sotDB: recorre y verifica el arbol entero; muestra generacion y raiz Merkle\r\n"
        "  trace tail [n] | trace slot <n>   sotTrace: lo ultimo que paso, de todas las fuentes o de un slot\r\n"
        "  trace status | trace export [n]   cuanto se junto y se perdio; y el paquete forense firmado, por el serie\r\n"
        "  web token | web off | web status  abre el panel web (puerto 9090) y muestra su token; lo cierra\r\n"
        "  zwm restart                       reinicia la politica de ventanas; el escritorio sigue\r\n"
        "  history | clear | help\r\n"
        "Teclas de Z Server: Super+Tab foco, Super+Space lanzador, Super+Esc operador, Super+1..4 escritorio\r\n"
        "  (con Shift: manda la ventana), Super+Enter autoriza un pegado entre dominios.\r\n"
        "Mosaico: Super+L reparto, Super+Left/Right division, Super+M principal, Super+T entra o sale,\r\n"
        "  Super+Shift+flecha tamano; arrastrar un borde tambien cambia el tamano. En la terminal:\r\n"
        "  Ctrl+Shift+C copia el renglon, Ctrl+Shift+V pega.\r\n");
}

static void cmd_caps(void)
{
    out("\033[1mcanal  PD                verbos\033[0m\r\n");
    for (int i = 0; sdf_chans[i].ch >= 0; i++) {
        out("  "); out_u((uint64_t)sdf_chans[i].ch); out_pad("", sdf_chans[i].ch < 10 ? 4 : 3);
        out_pad(sdf_chans[i].peer, 18);
        const char *v = "bytes (terminal)";
        for (int k = 0; k < orch_npeers(); k++)
            if (!strcmp(orch_peer_at(k)->name, sdf_chans[i].peer)) v = orch_peer_at(k)->verbs;
        if (!strcmp(sdf_chans[i].peer, "sot_launcher")) v = "recibe EXEC";
        out(v); out("\r\n");
    }
    out("Nada mas: este shell no puede nombrar ningun otro objeto del sistema.\r\n");
}

static void cmd_pd(void)
{
    out("\033[1mPD                  prio  budget/period(us)  observable desde sotsh\033[0m\r\n");
    for (int i = 0; i < SDF_NPDS; i++) {
        const sdf_pd_t *p = &sdf_pds[i];
        out(p->parent[0] ? " `" : "  ");
        out_pad(p->name, p->parent[0] ? 18 : 18);
        out_u((uint64_t)p->prio); out_pad("", p->prio >= 100 ? 3 : 4);
        out_u((uint64_t)p->budget); out("/"); out_u((uint64_t)p->period);
        out_pad("", 8);
        bool reach = false;
        for (int k = 0; k < orch_npeers(); k++) {
            orch_peer_t *q = orch_peer_at(k);
            if (q->present && !strcmp(q->name, p->name)) { reach = true; out("si, pidiendo estado..."); }
        }
        if (!strcmp(p->name, SDF_SELF)) out("(este PD)");
        else if (!reach) out(p->vm ? "no (VM invitada)" : "no: sin canal de control");
        out("\r\n");
    }
    for (int k = 0; k < orch_npeers(); k++) {
        orch_peer_t *q = orch_peer_at(k);
        if (q->present && orch_request(q, SOT_CTL_PING, 0, 0)) waiting++;
    }
}

/* `slots`: el estado de cada slot hacia el que hay canal de control. */
static void cmd_slots(void)
{
    int before = waiting;
    for (int k = 0; k < orch_npeers(); k++) {
        orch_peer_t *p = orch_peer_at(k);
        if (!strncmp(p->alias, "slot", 4) && p->present) {
            ask(p->alias, SOT_CTL_STATUS, 0, 0);
        }
    }
    if (waiting == before) {
        out("sotsh: no tengo canal de control hacia ningun slot\r\n");
    }
}

/* `slot <n> status|start|reset|stop`, y para el que tiene consola de invitado,
 * `console` y `send <texto>`. Vale lo mismo para un slot LucAs que para una
 * nanoVM: los dos hablan sot/ctl.h. */
static void cmd_slot(char **av, int ac)
{
    const char *usage = "uso: slot <n> status|start|reset|stop   en el slot 1: console | send <texto>   en los slots 3 y 4: load <blob>|builtin\r\n";
    if (ac < 2 || av[0][0] < '0' || av[0][0] > '9' || av[0][1]) {
        out(usage);
        return;
    }
    char alias[8] = "slot0";
    alias[4] = av[0][0];
    const char *verb = av[1];
    bool has_console = have_vmm_con && !strcmp(alias, CON_SLOT);
    if (!strcmp(verb, "status")) {
        ask(alias, SOT_CTL_STATUS, 0, 0);
    } else if (!strcmp(verb, "start") || !strcmp(verb, "reset")) {
        ask(alias, SOT_CTL_SLOT_START, 0, 0);
        orch_trace(SOT_MEV_SLOT_START, (uint8_t)(av[0][0] - '0'), 0);
        web_slot_state(av[0][0] - '0', SOT_SLOT_RUNNING);
    } else if (!strcmp(verb, "stop")) {
        ask(alias, SOT_CTL_SLOT_STOP, 0, 0);
        orch_trace(SOT_MEV_SLOT_STOP, (uint8_t)(av[0][0] - '0'), 0);
        web_slot_state(av[0][0] - '0', SOT_SLOT_STOPPED);
    } else if (!strcmp(verb, "load") && ac == 3 && !strcmp(av[2], "builtin")) {
        ask(alias, SOT_CTL_SLOT_IMAGE, 0, 0);       /* que olvide la imagen cargada */
    } else if (!strcmp(verb, "load") && ac == 3) {
        const char *why = image_load_start(alias, av[2]);
        if (why) { out("sotsh: "); out(why); out("\r\n"); } else waiting++;
    } else if (!strcmp(verb, "console") || !strcmp(verb, "send")) {
        if (!has_console) {
            out("sotsh: ese slot no tiene consola de invitado\r\n");
        } else if (verb[0] == 'c') {
            con_show();
        } else {
            con_send(av + 2, ac - 2);
        }
    } else {
        out(usage);
    }
}

/* Un número chico en decimal, o 0 si no lo es. */
static uint32_t parse_small(const char *s)
{
    uint32_t v = 0;
    while (*s >= '0' && *s <= '9' && v < 1000) {
        v = v * 10 + (uint32_t)(*s++ - '0');
    }
    return *s ? 0 : v;
}

/* Agrega `text` a `data` sin pasarse de `cap`. Devuelve la nueva longitud. */
static uint32_t append_text(char *data, uint32_t n, uint32_t cap, const char *text)
{
    while (*text && n < cap) {
        data[n++] = *text++;
    }
    return n;
}

/* Un pedido a sotfs con bytes detrás: el nombre, un 0 y, si hay, el contenido
 * (las palabras que siguen, separadas por un espacio). */
static void ask_fs_named(uint16_t op, const char *name, char **words, int nwords)
{
    char data[ORCH_DATA_MAX];
    orch_peer_t *p = orch_peer("fs");
    if (!p) {
        need("fs");
        return;
    }
    uint32_t n = append_text(data, 0, sizeof data - 1, name);
    data[n++] = 0;
    for (int i = 0; i < nwords; i++) {
        n = append_text(data, n, sizeof data, i ? " " : "");
        n = append_text(data, n, sizeof data, words[i]);
    }
    if (!orch_request_data(p, op, 0, 0, data, n)) {
        out("sotsh: anillo de control lleno hacia fs\r\n");
        return;
    }
    waiting++;
}

/* `fs ...`: lo persistido en sotFS. sotsh no interpreta nada: pregunta y muestra. */
static void cmd_fs(char **av, int ac)
{
    const char *sub = ac > 0 ? av[0] : "status";
    if (!strcmp(sub, "status")) {
        ask("fs", SOT_CTL_STATUS, 0, 0);
    } else if (!strcmp(sub, "log")) {
        ask("fs", SOT_CTL_LOG, 0, 0);
    } else if (!strcmp(sub, "mrepro")) {
        ask("fs", SOT_CTL_FS_MREPRO, ac > 1 ? parse_small(av[1]) : 0, 0);
    } else if (!strcmp(sub, "export") && ac < 3) {
        ask("fs", SOT_CTL_FS_EXPORT, ac > 1 ? parse_small(av[1]) : 1, 0);
    } else if (!strcmp(sub, "blobs")) {
        ask("fs", SOT_CTL_FS_BLOBS, 0, 0);
    } else if (!strcmp(sub, "put") && ac > 2) {
        ask_fs_named(SOT_CTL_FS_PUT, av[1], av + 2, ac - 2);
    } else if (!strcmp(sub, "get") && ac == 2) {
        ask_fs_named(SOT_CTL_FS_GET, av[1], 0, 0);
    } else if (!strcmp(sub, "snapshot") && ac == 1) {
        ask("fs", SOT_CTL_FS_SNAPSHOT, SOT_FS_SNAPSHOT_PIN, 0);
    } else if (!strcmp(sub, "snapshot") && ac == 2 && !strcmp(av[1], "release")) {
        ask("fs", SOT_CTL_FS_SNAPSHOT, SOT_FS_SNAPSHOT_RELEASE, 0);
    } else if (!strcmp(sub, "verify") && ac == 1) {
        ask("fs", SOT_CTL_FS_VERIFY, 0, 0);
    } else {
        out("uso: fs status|log|mrepro [n]|export [n]|blobs|put <nombre> <texto>|get <nombre>|snapshot [release]|verify\r\n");
    }
}

/* `trace ...`: sotTrace (sot/trace.h). Los registros recientes los contesta sot_trace, de su
 * memoria; el paquete firmado lo arma sotfs con lo que hay guardado en sotDB. */
static void cmd_trace(char **av, int ac)
{
    const char *sub = ac > 0 ? av[0] : "tail";
    if (!strcmp(sub, "tail") && ac <= 2) {
        ask("trace", SOT_CTL_TRACE_TAIL, ac > 1 ? parse_small(av[1]) : 0, 0);
    } else if (!strcmp(sub, "slot") && ac == 2 && av[1][0] >= '0' && av[1][0] <= '9' && !av[1][1]) {
        ask("trace", SOT_CTL_TRACE_SLOT, (uint32_t)(av[1][0] - '0'), 0);
    } else if (!strcmp(sub, "status") && ac == 1) {
        ask("trace", SOT_CTL_STATUS, 0, 0);
    } else if (!strcmp(sub, "export") && ac <= 2) {
        bool to_web = ac > 1 && !strcmp(av[1], "web");      /* lo pide el panel: va por el anillo hacia sot_web */
        ask("fs", SOT_CTL_FS_TRACE, to_web ? 0 : ac > 1 ? parse_small(av[1]) : 0, to_web);
    } else {
        out("uso: trace tail [n]|slot <n>|status|export [n]\r\n");
    }
}

/* El número de `slot<n>`, o -1 si no tiene esa forma. Qué slots existen lo decide el gate. */
static int slot_number(const char *s)
{
    return !strncmp(s, "slot", 4) && s[4] >= '0' && s[4] <= '9' && !s[5] ? s[4] - '0' : -1;
}

/* `mercury status [slot<n>]`: el estado general, o todo lo de un slot. */
static bool cmd_mercury_status(char **av, int ac)
{
    int slot = ac > 0 ? slot_number(av[0]) : 0;
    if (ac > 1 || slot < 0) return false;
    ask("mercury", SOT_CTL_STATUS, ac > 0 ? (uint32_t)slot + 1 : 0, 0);
    return true;
}

/* `mercury attenuate [slot<n>] <rw|ro|none>`: la atenuación es por slot; sin
 * nombrar uno vale para el slot 0. */
static bool cmd_attenuate(char **av, int ac)
{
    uint32_t slot = 0;
    if (ac > 0 && slot_number(av[0]) >= 0) {
        slot = (uint32_t)slot_number(av[0]);
        av++;
        ac--;
    }
    if (ac != 1) return false;
    if (!strcmp(av[0], "rw")) {
        ask("mercury", SOT_CTL_ATTENUATE, slot, SOT_ATT_READ | SOT_ATT_WRITE);
    } else if (!strcmp(av[0], "ro")) {
        ask("mercury", SOT_CTL_ATTENUATE, slot, SOT_ATT_READ);
    } else if (!strcmp(av[0], "none")) {
        ask("mercury", SOT_CTL_ATTENUATE, slot, 0);
    } else {
        return false;
    }
    return true;
}

static void execute(char *s)
{
    char *av[24];
    int ac = tokenize(s, av, 24);
    if (ac == 0) return;
    if (!strcmp(av[0], "help") || !strcmp(av[0], "?")) cmd_help();
    else if (!strcmp(av[0], "caps")) cmd_caps();
    else if (!strcmp(av[0], "pd")) cmd_pd();
    else if (!strcmp(av[0], "clear")) out("\033[2J\033[H");
    else if (!strcmp(av[0], "history")) out("usa las flechas arriba/abajo (32 entradas en RAM)\r\n");
    else if (!strcmp(av[0], "mercury")) {
        const char *sub = ac > 1 ? av[1] : "status";
        if (!strcmp(sub, "status") && cmd_mercury_status(av + 2, ac > 2 ? ac - 2 : 0)) return;
        else if (!strcmp(sub, "log")) ask("mercury", SOT_CTL_LOG, 0, 0);
        else if (!strcmp(sub, "profile") && ac > 2 && !strcmp(av[2], "hardening")) ask("mercury", SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
        else if (!strcmp(sub, "profile") && ac > 2 && !strcmp(av[2], "deception")) ask("mercury", SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
        else if (!strcmp(sub, "attenuate") && cmd_attenuate(av + 2, ac - 2)) return;
        else out("uso: mercury status [slot<n>]|log|profile <hardening|deception>|attenuate [slot<n>] <rw|ro|none>\r\n");
    } else if (!strcmp(av[0], "shadow")) {
        const char *sub = ac > 1 ? av[1] : "status";
        if (!strcmp(sub, "status")) ask("shadow", SOT_CTL_STATUS, 0, 0);
        else if (!strcmp(sub, "log")) ask("shadow", SOT_CTL_LOG, 0, 0);
        else if (!strcmp(sub, "inject") && ac > 2 && !strcmp(av[2], "stall")) ask("shadow", SOT_CTL_SHADOW_INJECT, SOT_SHADOW_INJECT_STALL, 0);
        else out("uso: shadow status|log|inject stall\r\n");
    } else if (!strcmp(av[0], "slots")) {
        cmd_slots();
    } else if (!strcmp(av[0], "slot")) {
        cmd_slot(av + 1, ac - 1);
    } else if (!strcmp(av[0], "fs")) {
        cmd_fs(av + 1, ac - 1);
    } else if (!strcmp(av[0], "trace")) {
        cmd_trace(av + 1, ac - 1);
    } else if (!strcmp(av[0], "web")) {
        cmd_web(av + 1, ac - 1);
    } else if (!strcmp(av[0], "zwm") && ac == 2 && !strcmp(av[1], "restart")) {
        if (zcore_ch >= 0) {
            microkit_notify((microkit_channel)zcore_ch);
            out("se le pidio a z_core que reinicie z_wm: el escritorio sigue con la ultima escena\r\n");
        } else {
            out("sotsh: este sistema no tiene Z Server\r\n");
        }
    } else {
        out("sotsh: comando desconocido: "); out(av[0]); out(" (proba 'help')\r\n");
    }
}

static void run_line(void)
{
    out("\r\n");
    line[llen] = 0;
    history_add(line);
    char copy[LINE_MAX];
    memcpy(copy, line, (size_t)llen + 1);
    llen = lpos = 0;
    execute(copy);
    if (!waiting) prompt_redraw();
}

static void on_byte(unsigned char c)
{
    if (esc_state == 1) { esc_state = (c == '[') ? 2 : 0; return; }
    if (esc_state == 2) {
        esc_state = 0;
        char tmp[LINE_MAX];
        if (c == 'A') { if (history_prev(tmp, sizeof tmp) >= 0) set_line(tmp); }
        else if (c == 'B') { history_next(tmp, sizeof tmp); set_line(tmp); }
        else if (c == 'C') { if (lpos < llen) lpos++; }
        else if (c == 'D') { if (lpos > 0) lpos--; }
        else if (c == 'H') lpos = 0;
        else if (c == 'F') lpos = llen;
        else if (c == '3' || c == '5' || c == '6') { esc_state = 3; return; }
        prompt_redraw();
        return;
    }
    if (esc_state == 3) { esc_state = 0; return; }    /* la '~' final */
    if (c == 3) {                                     /* Ctrl-C: abandona la espera y la línea */
        waiting = 0; llen = lpos = 0;
        image_load_abandon();
        out("^C\r\n"); prompt_redraw();
        return;
    }
    if (waiting) return;                              /* hay un comando en curso */
    if (c == 27) { esc_state = 1; return; }
    if (c == '\r' || c == '\n') { run_line(); return; }
    if (c == 12) { out("\033[2J\033[H"); prompt_redraw(); return; }
    if (c == 21) { llen = lpos = 0; prompt_redraw(); return; }
    if (c == 127 || c == 8) {
        if (lpos > 0) { memmove(line + lpos - 1, line + lpos, (size_t)(llen - lpos)); lpos--; llen--; }
        history_reset(); prompt_redraw(); return;
    }
    if (c >= 32 && c < 127 && llen < LINE_MAX - 1) {
        memmove(line + lpos + 1, line + lpos, (size_t)(llen - lpos));
        line[lpos++] = (char)c; llen++;
        history_reset(); prompt_redraw();
    }
}

static void on_response(orch_peer_t *p)
{
    static sot_ctl_resp_t r;
    while (orch_poll(p, &r)) {
        if (web_token_reply(p, &r)) {               /* el token de sotWeb: lo muestra esa función, con su aviso */
            if (waiting) waiting--;
            if (waiting == 0) prompt_redraw();
            continue;
        }
        image_load_step_t load = image_load_step(p, &r);
        if (load == IMAGE_LOAD_GOING) continue;
        if (load == IMAGE_LOAD_NOT_MINE && r.op == SOT_CTL_FS_CHUNK) continue;   /* de una carga abandonada con Ctrl-C */
        if (r.op == SOT_CTL_EVENT) {
            out("\r\033[K");
            int slot = slot_number(p->alias);
            if (slot >= 0) {
                orch_trace(SOT_MEV_SLOT_STATE, (uint8_t)slot, r.status);
                web_slot_state(slot, (uint8_t)r.status);
            }
        }
        out("\033[33m["); out(p->alias); out("]\033[0m ");
        if (r.status != SOT_CTL_OK) { out("\033[31mrechazado ("); out_u(r.status); out(")\033[0m "); }
        out_untrusted(r.text, r.len);
        if (r.len == 0 || r.text[r.len - 1] != '\n') out("\r\n");
        bool unsolicited = r.op == SOT_CTL_EVENT || waiting == 0;   /* aviso, o respuesta tras Ctrl-C */
        if (!unsolicited) {
            waiting--;
        }
        if (waiting == 0) {
            prompt_redraw();
        }
    }
}

static void on_launcher(void)
{
    static char rec[sizeof(sot_ctl_req_t) + LINE_MAX];
    int n;
    while ((n = sot_ring_get_rec(&launcher.rx, rec, sizeof rec - 1)) > (int)sizeof(sot_ctl_req_t)) {
        sot_ctl_req_t *q = (sot_ctl_req_t *)rec;
        if (q->op != SOT_CTL_EXEC) continue;
        char *cmd = rec + sizeof(sot_ctl_req_t);
        int len = n - (int)sizeof(sot_ctl_req_t);
        cmd[len] = 0;
        for (int i = 0; i < len; i++) if (cmd[i] < 32 || cmd[i] >= 127) cmd[i] = ' ';
        out("\r\033[K\033[35m[sot-launcher]\033[0m "); out(cmd); out("\r\n");
        execute(cmd);
        if (!waiting) prompt_redraw();
    }
}

void init(void)
{
    sot_duplex_open(&pty, (void *)pty_vaddr, L_PTY_RING, 0);
    for (int i = 0; sdf_chans[i].ch >= 0; i++) {
        if (!strcmp(sdf_chans[i].peer, "sotos_term")) term_ch = sdf_chans[i].ch;
        if (!strcmp(sdf_chans[i].peer, "serial_term")) term_ch = sdf_chans[i].ch;   /* perfil sin escritorio */
        if (!strcmp(sdf_chans[i].peer, "sot_launcher")) launcher_ch = sdf_chans[i].ch;
    }
    if (ctl_launcher_vaddr && launcher_ch >= 0) { sot_duplex_open(&launcher, (void *)ctl_launcher_vaddr, L_CTL_RING, 1); have_launcher = true; }
    orch_init();
    for (int i = 0; sdf_chans[i].ch >= 0; i++) {
        if (!strcmp(sdf_chans[i].peer, "sot_web")) web_ch = sdf_chans[i].ch;
        if (!strcmp(sdf_chans[i].peer, "z_core")) zcore_ch = sdf_chans[i].ch;
    }
    if (web_req_vaddr && web_state_vaddr && web_ch >= 0) {
        sot_ring_attach(&web_req, (void *)web_req_vaddr, L_WEB_REQ_RING);
        have_web = true;
        web_mine.magic = SOT_WEB_STATE_MAGIC;
        web_mine.nslots = L_SLOT_COUNT;
        web_mine.has_zserver = zcore_ch >= 0;
        for (unsigned i = 0; i < SOT_WEB_SLOTS; i++) {
            char alias[] = "slot0";
            alias[4] = (char)('0' + i);
            web_mine.slot_state[i] = i < 10 && orch_peer(alias) ? SOT_SLOT_RUNNING : 0xff;     /* arrancan solos */
        }
        web_publish();
    }
    if (con_slot1_vaddr && orch_peer(CON_SLOT)) { sot_duplex_open(&vmm_con, (void *)con_slot1_vaddr, L_CON_RING, 0); have_vmm_con = true; }
    out("\033[1msotOs \"Clementina\"\033[0m  seL4 + Microkit, sin modificar\r\n"
        "Consola de operador. 'help' lista los comandos, 'caps' tu autoridad.\r\n");
    prompt_redraw();
    flush();
}

void notified(microkit_channel ch)
{
    if ((int)ch == term_ch) {
        unsigned char b[64];
        uint32_t n;
        while ((n = sot_ring_read(&pty.rx, b, sizeof b)) > 0)
            for (uint32_t i = 0; i < n; i++) on_byte(b[i]);
    } else if (have_launcher && (int)ch == launcher_ch) {
        on_launcher();
    } else if (have_web && (int)ch == web_ch) {
        on_web();
    } else {
        orch_peer_t *p = orch_peer_by_ch((int)ch);
        if (p) on_response(p);
        if (p && have_vmm_con && p == orch_peer(CON_SLOT)) con_drain();
    }
    flush();
}
