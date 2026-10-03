/* Host unit test for the sottrace ring. Compile + run on the host:
 *   cc -I include src/sottrace/trace.c src/test/sottrace_unit/sottrace_unit.c \
 *      -o /tmp/sottrace_unit && /tmp/sottrace_unit
 * Exercises publish ordering and snapshot newest-first semantics. */
#include <sottrace/trace.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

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
        char jl[512];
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
        char jl[512];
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

    int ok = loss_ok && dash_ok && lifecycle_ok && backpressure_ok && json_ok && causal_ok;
    /* final status to stderr (stdout was redirected to the capture file) */
    fprintf(stderr, "sottrace_unit %s\n",
            ok ? "OK (publish/peek/overflow/loss-report/dashboard verified)"
               : (!causal_ok ? "FAIL (la cadena causal por conexion)"
               : (!loss_ok ? "FAIL (drain did not report loss)"
                            : (!backpressure_ok ? "FAIL (critical event lost under backpressure)"
                                                : "FAIL (dashboard format)"))));
    return ok ? 0 : 1;
}
