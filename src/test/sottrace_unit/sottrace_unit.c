/* Host unit test for the sottrace ring. Compile + run on the host:
 *   cc -I include src/sottrace/trace.c src/test/sottrace_unit/sottrace_unit.c \
 *      -o /tmp/sottrace_unit && /tmp/sottrace_unit
 * Exercises publish ordering and snapshot newest-first semantics. */
#include <sottrace/trace.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

/* Rellena un char[64] (63 + NUL) con el contenido que elegiria un atacante para romper una linea de auditoria:
 *   0: 63 bytes de control        -> cada uno se escapa a 6 caracteres (`\\u0001`): el peor caso de LARGO
 *   1: 63 bytes 0xFF              -> no son UTF-8 valido: no pueden salir crudos
 *   2: 63 comillas               -> se escapan a 2 caracteres
 *   3: «é» x31 + un 0xC3 suelto   -> UTF-8 VALIDO que tiene que pasar tal cual, y una secuencia cortada al final
 *   4: 63 'a'                    -> el caso normal */
static void hostile_fill(char *dst, int mode) {
    memset(dst, 0, 64);
    switch (mode) {
    case 0: memset(dst, 0x01, 63); break;
    case 1: memset(dst, 0xFF, 63); break;
    case 2: memset(dst, '"', 63); break;
    case 3: for (int i = 0; i < 31; ++i) { dst[2 * i] = (char)0xC3; dst[2 * i + 1] = (char)0xA9; } dst[62] = (char)0xC3; break;
    default: memset(dst, 'a', 63); break;
    }
}

/* Un evento del tipo `kind` con TODOS los campos numericos al maximo y el texto hostil de `mode`. */
static void worst_event(sotguard_event_t *e, uint16_t kind, int mode) {
    memset(e, 0, sizeof *e);
    e->type = kind; e->pid = 0xFFFFFFFFu; e->conn_id = 0xFFFF;
    e->timestamp = ~0ULL; e->id = ~0ULL; e->parent = ~0ULL;
    switch (kind) {
    case SG_EV_FS_READ: case SG_EV_FS_WRITE: case SG_EV_FS_OPEN: case SG_EV_CANARY_READ:
    case SG_EV_ISOLATED_WRITE_DROP: case SG_EV_PERSISTENCE_INSTALL: case SG_EV_PACKAGE_INSTALL:
    case SG_EV_LATERAL_PIVOT:
        e->detail.fs.fd = ~0ULL; e->detail.fs.bytes = ~0ULL; hostile_fill(e->detail.fs.path, mode); break;
    case SG_EV_NET_CONNECT: case SG_EV_NET_SEND: case SG_EV_NET_RECV:
    case SG_EV_INBOUND_ACCEPT: case SG_EV_CONN_CLOSE:
        e->detail.net.ip_be = 0xFFFFFFFFu; e->detail.net.port_be = 0xFFFF; e->detail.net.pad = 0xFFFF;
        e->detail.net.len = ~0ULL; break;
    case SG_EV_DNS_LOOKUP:
        hostile_fill(e->detail.dns.domain, mode); e->detail.dns.ip_be = 0xFFFFFFFFu; break;
    case SG_EV_TIER_ASSIGN: case SG_EV_LIFECYCLE_STATE:
        e->detail.tier.old_tier = 0xFFFFFFFFu; e->detail.tier.new_tier = 0xFFFFFFFFu; break;
    case SG_EV_SYSCALL_ENTER: case SG_EV_SYSCALL_EXIT:
        e->detail.syscall.sysno = 0xFFFFFFFFu; e->detail.syscall.ret = (int64_t)(-9223372036854775807LL - 1);
        e->detail.syscall.rip = ~0ULL; for (int i = 0; i < 6; ++i) e->detail.syscall.args[i] = ~0ULL; break;
    case SG_EV_INPUT_CADENCE:
        e->detail.cadence.bytes = e->detail.cadence.span_ticks = e->detail.cadence.max_gap_ticks =
            e->detail.cadence.idle_ticks = ~0ULL;
        e->detail.cadence.backspaces = 0xFFFFFFFFu; e->detail.cadence.flags = 0xFFFFFFFFu; break;
    case SG_EV_DNS_TUNNEL:
        e->detail.tunnel.queries = 0xFFFFFFFFu; e->detail.tunnel.bytes = 0xFFFFFFFFu; break;
    case SG_EV_ENV_PROBE:
        e->detail.probe.rdtsc = 0xFFFFFFFFu; e->detail.probe.cpuid = 0xFFFFFFFFu; break;
    case SG_EV_PROC_SPAWN:
        e->detail.spawn.child_pid = 0xFFFFFFFFu; e->detail.spawn.synth = 1; break;
    case SG_EV_DAVE_PROV:
        e->detail.dprov.dseq = e->detail.dprov.object = e->detail.dprov.capset = e->detail.dprov.extra = e->detail.dprov.plost = ~0ULL;
        e->detail.dprov.status = e->detail.dprov.tid = e->detail.dprov.npid = 0xFFFFFFFFu;
        e->detail.dprov.nt_id = 0xFFFF; e->detail.dprov.pred = 0xFF; e->detail.dprov.objkind = 0xFF; break;
    case SG_EV_SSH_CLIENT: {       /* la version y el TERM los escribe el cliente: el mismo texto hostil, cortado a su campo */
        char text[64]; hostile_fill(text, mode);
        memset(&e->detail.sshcli, 0xFF, sizeof e->detail.sshcli);
        memcpy(e->detail.sshcli.version, text, sizeof e->detail.sshcli.version);
        memcpy(e->detail.sshcli.term, text, sizeof e->detail.sshcli.term); break; }
    default: break;
    }
}

int main(void) {
    uint64_t args[6] = {1, 2, 3, 4, 5, 6};

    /* publish 3 events on slot 0: enter, exit, tier */
    trace_emit_enter(0, 7, 2 /*open*/, args, 0x400000);
    trace_emit_exit (0, 7, 2, 5 /*fd*/, 0x400000);
    trace_emit_tier (0, 7, 0, 1);
    trace_emit_lifecycle_state(0, 7, 0, 2);

    sotguard_event_t out[8];
    uint32_t total = 0;
    uint32_t n = sottrace_peek_recent(out, 8, &total);

    assert(n == 4);
    assert(total == 4);
    /* newest-first: lifecycle, tier, exit, enter */
    assert(out[0].type == SG_EV_LIFECYCLE_STATE);
    assert(out[1].type == SG_EV_TIER_ASSIGN);
    assert(out[2].type == SG_EV_SYSCALL_EXIT);
    assert(out[3].type == SG_EV_SYSCALL_ENTER);
    assert(out[0].detail.tier.old_tier == 0);
    assert(out[0].detail.tier.new_tier == 2);
    assert(out[2].detail.syscall.ret == 5);
    assert(out[3].detail.syscall.args[0] == 1);

    /* overflow: push > N events on slot 1, peek caps at max and stays newest-first */
    for (int i = 0; i < SOTTRACE_RING_N + 50; ++i)
        trace_emit_exit(1, 9, 1, i, 0);
    n = sottrace_peek_recent(out, 4, &total);
    assert(n == 4);
    assert(out[0].timestamp >= out[1].timestamp);   /* sorted desc; rdtsc ties are legal */

    /* loss visibility (spec §8 crit 7): ring 1 now holds N+50 undrained events
     * (tail=0, head=N+50 ⇒ lag > N), so the live drain MUST report the drop.
     * Capture stdout to a file and assert the "(lost " line appears. */
    g_trace_live = 1;
    freopen("/tmp/sottrace_drain.txt", "w", stdout);
    sottrace_drain_to_serial();
    fflush(stdout);
    FILE *rf = fopen("/tmp/sottrace_drain.txt", "r");
    char fbuf[8192];
    size_t got = rf ? fread(fbuf, 1, sizeof(fbuf) - 1, rf) : 0;
    if (rf) fclose(rf);
    fbuf[got] = 0;
    int loss_ok = (strstr(fbuf, "(lost ") != NULL);

    /* v2.8 · dashboard formatter (the `watch` deception monitor view). */
    sotguard_event_t cev; memset(&cev, 0, sizeof cev);
    cev.type = SG_EV_CANARY_READ; cev.pid = 7;
    strncpy(cev.detail.fs.path, "/etc/passwd", sizeof(cev.detail.fs.path) - 1);
    char dl[160]; sottrace_format_dashboard_line(dl, sizeof dl, &cev);
    int dash_ok = (strstr(dl, "CANARY READ") != NULL) && (strstr(dl, "/etc/passwd") != NULL)
                  && (strstr(dl, "tsc=") == NULL);   /* clean view · no raw tsc */
    sotguard_event_t sev; memset(&sev, 0, sizeof sev);
    sev.type = SG_EV_SYSCALL_ENTER;                  /* syscall flood → not surfaced */
    sottrace_format_dashboard_line(dl, sizeof dl, &sev);
    dash_ok = dash_ok && (dl[0] == '\0');

    sotguard_event_t lev; memset(&lev, 0, sizeof lev);
    lev.type = SG_EV_LIFECYCLE_STATE;
    lev.pid = 7;
    lev.detail.tier.old_tier = 0;
    lev.detail.tier.new_tier = 2;
    char ll[160];
    sottrace_format_line(ll, sizeof ll, &lev);
    int lifecycle_ok = (strstr(ll, "STATE") != NULL) && (strstr(ll, "0->2") != NULL);
    sottrace_format_dashboard_line(dl, sizeof dl, &lev);
    lifecycle_ok = lifecycle_ok && (strstr(dl, "LIFECYCLE") != NULL);

    for (int slot = 0; slot < SOTTRACE_MAX_SLOTS; ++slot) sottrace_reset_slot(slot);
    trace_emit_lifecycle_state(2, 11, 15, 16);
    for (int i = 0; i < SOTTRACE_RING_N + 16; ++i)
        trace_emit_exit(2, 11, 1, i, 0);
    sotguard_event_t bp[8];
    uint32_t bp_total = 0;
    uint32_t bp_n = sottrace_peek_recent(bp, 8, &bp_total);
    int backpressure_ok = 0;
    for (uint32_t i = 0; i < bp_n; ++i) {
        if (bp[i].type == SG_EV_LIFECYCLE_STATE &&
            bp[i].detail.tier.old_tier == 15 &&
            bp[i].detail.tier.new_tier == 16) {
            backpressure_ok = 1;
            break;
        }
    }

    /* Hito 1 · structured export.  Render one sample per mapped class into an
     * NDJSON file; `just test-sottrace-unit` then parses it with a real JSON
     * parser, so the escaping is checked by something stricter than strstr. */
    sotguard_event_t jev[6];
    memset(jev, 0, sizeof jev);
    /* Estos eventos NO pasan por ring_publish, asi que nadie les pone el `id`: sin esto salian con uid 0, que el
     * contrato declara invalido (0 significa «sin padre» en `parent`, y un evento sin id no es un nodo). */
    for (int i = 0; i < 6; ++i) jev[i].id = (uint64_t)i + 1;
    /* a path carrying the three things that break naive JSON emitters:
     * a quote, a backslash and a control byte */
    jev[0].type = SG_EV_CANARY_READ; jev[0].pid = 7;
    jev[0].detail.fs.bytes = 128;
    strncpy(jev[0].detail.fs.path, "/home/ops/\"weird\"\\path\x01/id_rsa",
            sizeof(jev[0].detail.fs.path) - 1);
    jev[1].type = SG_EV_NET_CONNECT; jev[1].pid = 2;
    jev[1].detail.net.ip_be = 0x30209126u;            /* 38.145.32.48 */
    jev[1].detail.net.port_be = __builtin_bswap16(443);
    jev[1].detail.net.len = 4096;
    jev[2].type = SG_EV_DNS_LOOKUP; jev[2].pid = 2;
    strncpy(jev[2].detail.dns.domain, "mirrors.fedoraproject.org",
            sizeof(jev[2].detail.dns.domain) - 1);
    jev[3].type = SG_EV_TIER_ASSIGN; jev[3].pid = 2;
    jev[3].detail.tier.old_tier = 1; jev[3].detail.tier.new_tier = 2;
    jev[4].type = SG_EV_ISOLATED_WRITE_DROP; jev[4].pid = 2;
    strncpy(jev[4].detail.fs.path, "/etc/crontab", sizeof(jev[4].detail.fs.path) - 1);
    jev[5].type = SG_EV_SYSCALL_ENTER; jev[5].pid = 2;
    jev[5].detail.syscall.sysno = 59;

    FILE *jf = fopen("/tmp/sottrace_json_sample.ndjson", "w");
    int json_ok = (jf != NULL);
    for (size_t i = 0; jf && i < sizeof(jev) / sizeof(jev[0]); ++i) {
        char jl[SOTTRACE_JSON_LINE_MAX];   /* el tamaño REAL del drenaje: con 512 una linea ya no entraba al sumar `device` */
        sottrace_format_json(jl, sizeof jl, &jev[i]);
        size_t jlen = strlen(jl);
        /* NDJSON invariants the parser downstream cannot recover from */
        if (jlen < 2 || jl[0] != '{' || jl[jlen - 1] != '}') json_ok = 0;
        if (strchr(jl, '\n') != NULL) json_ok = 0;
        fprintf(jf, "%s\n", jl);
    }
    if (jf) fclose(jf);
    /* the honeytoken read must carry its OCSF class and the vendor flag */
    {
        char jl[SOTTRACE_JSON_LINE_MAX];   /* el tamaño REAL del drenaje: con 512 una linea ya no entraba al sumar `device` */
        sottrace_format_json(jl, sizeof jl, &jev[0]);
        json_ok = json_ok && strstr(jl, "\"class_uid\":1001") != NULL
                          && strstr(jl, "\"type_uid\":100102") != NULL
                          && strstr(jl, "\"honeytoken\":true") != NULL
                          && strstr(jl, "\\\"weird\\\"") != NULL;   /* quote escaped */
        /* a contained write is reported as Denied, not as a successful write */
        sottrace_format_json(jl, sizeof jl, &jev[4]);
        json_ok = json_ok && strstr(jl, "\"action_id\":2") != NULL;
        /* truncation must still leave a NUL-terminated, newline-free string */
        char tiny[40];
        sottrace_format_json(tiny, sizeof tiny, &jev[0]);
        json_ok = json_ok && strlen(tiny) < sizeof(tiny)
                          && strchr(tiny, '\n') == NULL;
    }

    /* ── CAUSALIDAD · el padre es el ULTIMO EVENTO DE LA MISMA CONEXION ─────────────────────────────────────────
     *
     * Se arman dos conversaciones intercaladas y una celda sin conexion.  Lo que se exige:
     *   - todo evento tiene id propio, y los ids crecen (0 no es un id valido);
     *   - el primero de una conexion no tiene padre (0), y no se le inventa uno;
     *   - el segundo apunta al primero AUNQUE EN MEDIO haya pasado otra conexion -- si la cadena fuera «el evento
     *     anterior» en vez de «el anterior de esta conexion», aca se cruzarian las dos conversaciones;
     *   - un evento sin conexion queda sin padre;
     *   - la conexion de la CELDA alcanza a los emisores que no la reciben por parametro (un FS sale con conexion). */
    int causal_ok = 0;
    {
        sotguard_event_t c[16];
        uint32_t c_total = 0, c_n;
        uint64_t a1 = 0, a2 = 0, b1 = 0, b2 = 0, fsid = 0, fsparent = 0;

        /* slot 3 es la conexion 0x101; slot 4 es la 0x202 · intercaladas a proposito */
        sottrace_set_slot_conn(3, 0x101);
        sottrace_set_slot_conn(4, 0x202);
        trace_emit_tier(3, 31, 0, 1);          /* A1 */
        trace_emit_tier(4, 41, 0, 1);          /* B1 · otra conversacion en medio */
        trace_emit_tier(3, 31, 1, 2);          /* A2 · su padre tiene que ser A1, no B1 */
        trace_emit_tier(4, 41, 1, 2);          /* B2 */
        trace_emit_fs(3, 31, SG_EV_FS_READ, 128, "/root/.ssh/id_rsa");  /* un emisor que NO recibe conn_id */
        sottrace_set_slot_conn(5, 0);          /* celda sin conexion */
        trace_emit_tier(5, 51, 0, 1);

        c_n = sottrace_peek_recent(c, 16, &c_total);
        for (uint32_t i = 0; i < c_n; ++i) {
            if (c[i].pid == 31 && c[i].type == SG_EV_TIER_ASSIGN) {
                if (c[i].detail.tier.new_tier == 1) a1 = c[i].id;
                else { a2 = c[i].id; }
            }
            if (c[i].pid == 41 && c[i].type == SG_EV_TIER_ASSIGN) {
                if (c[i].detail.tier.new_tier == 1) b1 = c[i].id;
                else b2 = c[i].id;
            }
            if (c[i].pid == 31 && c[i].type == SG_EV_FS_READ) {
                fsid = c[i].id; fsparent = c[i].parent;
            }
        }
        uint64_t a2_parent = 0, b2_parent = 0, nocon_parent = 1, nocon_id = 0;
        uint16_t fsconn = 0;
        for (uint32_t i = 0; i < c_n; ++i) {
            if (c[i].id == a2) a2_parent = c[i].parent;
            if (c[i].id == b2) b2_parent = c[i].parent;
            if (c[i].pid == 51) { nocon_parent = c[i].parent; nocon_id = c[i].id; }
            if (c[i].id == fsid) fsconn = c[i].conn_id;
        }
        causal_ok = a1 && a2 && b1 && b2 && fsid && nocon_id      /* todos tienen id */
                 && a2_parent == a1                               /* la cadena no se cruza */
                 && b2_parent == b1
                 && nocon_parent == 0                             /* sin conexion, sin padre */
                 && fsconn == 0x101                               /* la celda le presto su conexion */
                 && fsparent == a2                                /* y entro en la cadena de esa conexion */
                 && sottrace_conn_chain_breaks() == 0;            /* sin colisiones en esta corrida */
        if (!causal_ok)
            fprintf(stderr, "causal: a1=%llu a2=%llu(p=%llu) b1=%llu b2=%llu(p=%llu) "
                            "fs=%llu(p=%llu conn=%u) nocon=%llu(p=%llu) breaks=%llu\n",
                    (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a2_parent,
                    (unsigned long long)b1, (unsigned long long)b2, (unsigned long long)b2_parent,
                    (unsigned long long)fsid, (unsigned long long)fsparent, fsconn,
                    (unsigned long long)nocon_id, (unsigned long long)nocon_parent,
                    (unsigned long long)sottrace_conn_chain_breaks());
    }

    /* ── EL CONTRATO DEL FLUJO · toda linea es JSON valido, UTF-8 valido, y entra en el buffer real ────────────
     *
     * Todos los tipos x 5 contenidos hostiles, formateados en un buffer del TAMAÑO REAL del drenaje
     * (SOTTRACE_JSON_LINE_MAX).  Si una linea llena el buffer entero es que se TRUNCO -- y una linea truncada es un
     * evento que miente: se le va el bloque `unmapped` del final (sot_kind, conn_id, parent_uid).  Era posible con
     * un buffer de 512 B y un nombre de archivo de bytes de control.  Lo que sale lo valida despues
     * tools/sottrace_schema.py (la receta lo corre), que lee BYTES y decodifica UTF-8 estricto. */
    int worst_ok = 1;
    size_t worst_len = 0;
    {
        FILE *wf = fopen("/tmp/sottrace_json_all.ndjson", "wb");
        worst_ok = (wf != NULL);
        for (uint16_t kind = 1; wf && kind <= SG_EV_DNS_TUNNEL; ++kind) {
            for (int mode = 0; mode < 5; ++mode) {
                sotguard_event_t we; char wl[SOTTRACE_JSON_LINE_MAX];
                worst_event(&we, kind, mode);
                sottrace_format_json(wl, sizeof wl, &we);
                size_t n = strlen(wl);
                if (n > worst_len) worst_len = n;
                if (n + 1 >= sizeof wl) worst_ok = 0;          /* lleno hasta el NUL: se trunco */
                if (strchr(wl, '\n') != NULL || wl[0] != '{' || wl[n - 1] != '}') worst_ok = 0;
                fprintf(wf, "%s\n", wl);
            }
        }
        if (wf) fclose(wf);
        /* margen: un campo nuevo que acerque el peor caso al limite rompe ESTE test antes que una linea real */
        if (worst_len > SOTTRACE_JSON_LINE_MAX - 64) worst_ok = 0;
        fprintf(stderr, "sottrace_unit: peor linea NDJSON = %zu B de %d (margen minimo 64)%s\n",
                worst_len, SOTTRACE_JSON_LINE_MAX, worst_ok ? "" : "  <-- FALLA");
    }

    /* El aviso de PERDIDA en modo JSON tambien es JSON.  Antes salia como `[sottrace] (lost N events...)` en texto
     * plano dentro del flujo NDJSON: justo la linea que dice que se perdieron eventos no parseaba. */
    {
        extern int g_trace_json;
        for (int i = 0; i < SOTTRACE_RING_N + 20; ++i)
            trace_emit_tier(6, 61, 0, 1);
        g_trace_json = 1;
        freopen("/tmp/sottrace_drain_json.txt", "w", stdout);
        sottrace_drain_to_serial();
        fflush(stdout);
        g_trace_json = 0;
    }

    /* ── LA PERSONALIDAD · daVE entra al pipe como Windows ───────────────────────────────────────────────────────────
     *
     * El SO que la celda afirma ser sale como OCSF `device.os.type_id` (Windows 100 · Linux 200).  Lo sella sottrace al PUBLICAR segun la celda --no el
     * emisor--, asi que un evento de una caja NT no puede salir como Linux por un olvido.  Y cada evento es de UNA personalidad: la etiqueta de una celda
     * no se filtra a las otras. */
    int os_ok = 1;
    {
        sottrace_set_slot_os(5, SOTGUARD_OS_WINDOWS);
        trace_emit_exit(5, 710051, 1, 0, 0);                 /* celda 5: etiquetada Windows */
        trace_emit_exit(6, 710061, 1, 0, 0);                 /* celda 6: nadie la etiqueto */
        sotguard_event_t pv[4]; uint32_t ptotal = 0;
        sottrace_peek_recent(pv, 4, &ptotal);
        const sotguard_event_t *win = NULL, *lin = NULL;
        for (int i = 0; i < 4; ++i) { if (pv[i].pid == 710051) win = &pv[i]; if (pv[i].pid == 710061) lin = &pv[i]; }
        if (!(win && lin)) fprintf(stderr, "sottrace_unit: personalidad · no aparecieron los eventos de prueba (win=%p lin=%p)\n", (const void *)win, (const void *)lin);
        os_ok &= (win && win->os == SOTGUARD_OS_WINDOWS) && (lin && lin->os == SOTGUARD_OS_LINUX);
        char wl[SOTTRACE_JSON_LINE_MAX], ll[SOTTRACE_JSON_LINE_MAX];
        if (win && lin) { sottrace_format_json(wl, sizeof wl, win); sottrace_format_json(ll, sizeof ll, lin); }
        else { wl[0] = ll[0] = '\0'; }
        if (!strstr(wl, "\"device\":{\"os\":{\"type_id\":100}}")) fprintf(stderr, "sottrace_unit: personalidad · la linea de la celda Windows no trae type_id 100: %.200s\n", wl);
        if (!strstr(ll, "\"device\":{\"os\":{\"type_id\":200}}")) fprintf(stderr, "sottrace_unit: personalidad · la linea de la celda Linux no trae type_id 200: %.200s\n", ll);
        os_ok &= strstr(wl, "\"device\":{\"os\":{\"type_id\":100}}") != NULL;
        os_ok &= strstr(ll, "\"device\":{\"os\":{\"type_id\":200}}") != NULL;
        /* re-etiquetar la celda (se reusa con otro ABI): los eventos NUEVOS cambian, los viejos no */
        sottrace_set_slot_os(5, SOTGUARD_OS_LINUX);
        trace_emit_exit(5, 710052, 1, 0, 0);
        sotguard_event_t pv2[4];
        sottrace_peek_recent(pv2, 4, &ptotal);
        for (int i = 0; i < 4; ++i) {
            if (pv2[i].pid == 710052) os_ok &= pv2[i].os == SOTGUARD_OS_LINUX;
            if (pv2[i].pid == 710051) os_ok &= pv2[i].os == SOTGUARD_OS_WINDOWS;     /* el viejo sigue siendo Windows */
        }
        sottrace_set_slot_os(5, 99);                      /* un valor fuera de rango cae a Linux, no a un valor sin definir */
        trace_emit_exit(5, 710053, 1, 0, 0);
        sotguard_event_t pv3[4];
        sottrace_peek_recent(pv3, 4, &ptotal);
        for (int i = 0; i < 4; ++i) if (pv3[i].pid == 710053) os_ok &= pv3[i].os == SOTGUARD_OS_LINUX;
        /* las dos lineas tambien van al archivo que valida tools/sottrace_schema.py: el valor 100 tiene que pasar el esquema */
        FILE *wf = fopen("/tmp/sottrace_json_all.ndjson", "ab");
        if (wf && win && lin) { fprintf(wf, "%s\n%s\n", wl, ll); }
        if (wf) fclose(wf);
        fprintf(stderr, "sottrace_unit: personalidad (Windows 100 / Linux 200 / re-etiquetado / fuera de rango) %s\n", os_ok ? "ok" : "<-- FALLA");
    }

    /* La procedencia de daVE (una por llamada NT) es parte del flujo JSON y NO del texto.  En la consola compartida (COM1) el texto se mezclaba, caracter
     * a caracter, con lo que imprime un PE: `CPUID brand string = "[sottrace] tsc=... PROV nt=18 ...` -- lo vieron en rojo el dave-cpuevade-gate y el
     * dave-hwident-gate, que leen esa salida.  Antes de la Fase 3 esos eventos no salian nunca por serie; siguen en el anillo (`sottrace recent`). */
    int prov_ok = 1;
    {
        extern int g_trace_json;
        char tbuf[4096], jbuf[4096];
        trace_emit_dave_prov(8, 810001, 1, 777, 3, 1, 0, 0x1234, 0, 0, 810002, 1, 0);
        g_trace_json = 0;
        freopen("/tmp/sottrace_prov_text.txt", "w", stdout);
        sottrace_drain_to_serial();
        fflush(stdout);
        trace_emit_dave_prov(8, 810001, 2, 778, 3, 1, 0, 0x1234, 0, 0, 810002, 1, 0);
        g_trace_json = 1;
        freopen("/tmp/sottrace_prov_json.txt", "w", stdout);
        sottrace_drain_to_serial();
        fflush(stdout);
        g_trace_json = 0;
        FILE *tf = fopen("/tmp/sottrace_prov_text.txt", "r"), *jf = fopen("/tmp/sottrace_prov_json.txt", "r");
        size_t tn = tf ? fread(tbuf, 1, sizeof tbuf - 1, tf) : 0, jn = jf ? fread(jbuf, 1, sizeof jbuf - 1, jf) : 0;
        if (tf) fclose(tf);
        if (jf) fclose(jf);
        tbuf[tn] = 0; jbuf[jn] = 0;
        prov_ok &= strstr(tbuf, "PROV") == NULL && strstr(tbuf, "nt=777") == NULL;        /* texto: ni una linea de procedencia */
        prov_ok &= strstr(jbuf, "\"nt\":778") != NULL;                                     /* JSON: la segunda, completa */
        fprintf(stderr, "sottrace_unit: procedencia de daVE (fuera del texto, dentro del JSON) %s\n", prov_ok ? "ok" : "<-- FALLA");
    }

    int ok = loss_ok && dash_ok && lifecycle_ok && backpressure_ok && json_ok && causal_ok && worst_ok && os_ok && prov_ok;
    /* final status to stderr (stdout was redirected to the capture file) */
    fprintf(stderr, "sottrace_unit %s\n",
            ok ? "OK (publish/peek/overflow/loss-report/dashboard verified)"
               : (!prov_ok ? "FAIL (la procedencia de daVE salio en el texto de la consola, o no salio en el JSON)"
               : (!os_ok ? "FAIL (la personalidad: un evento de una celda Windows no sale como Windows, o la etiqueta se filtra)"
               : (!worst_ok ? "FAIL (una linea NDJSON se trunca, tiene saltos de linea o no entra en el buffer)"
               : (!causal_ok ? "FAIL (la cadena causal por conexion)"
               : (!loss_ok ? "FAIL (drain did not report loss)"
                            : (!backpressure_ok ? "FAIL (critical event lost under backpressure)"
                                                : "FAIL (dashboard format)")))))));
    return ok ? 0 : 1;
}
