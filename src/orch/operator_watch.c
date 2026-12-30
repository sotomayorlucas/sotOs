/*
 * sotOs · las ordenes de la consola que MIRAN o CONTIENEN: que cajas hay, que red usan, que vio anomaly, la
 * traza, subir una caja de nivel, terminarla, apagar la maquina, y las teclas y la pantalla de la consola.
 *
 * Se contestan en el acto, sin otro bucle adentro, y por eso las atienden los dos bucles de orch: el de la
 * ventana de comandos (main.c) y el que corre mientras hay un atacante conectado (fault_loop.c).  Hasta el
 * 2026-12-30 el segundo solo atendia `sotctl` y a lo demas le contestaba un error que nadie miraba: con una
 * sesion SSH abierta la consola de teclado no recibia ni las teclas, y por el puerto serie `list` decia
 * «0 entries» con el atacante adentro (S-037).
 */
#include <stdio.h>
#include <string.h>
#include <sot/types.h>
#include <sot/ipc.h>
#include <orch/proto.h>
#include <orch/sotbox.h>
#include <orch/anomaly_log.h>
#include <orch/console_fb.h>
#include <orch/virtio_input.h>
#include <sotnet/sotnet.h>
#include <sotnet/synth.h>
#include <sotguard/event.h>
#include <sottrace/trace.h>
#include "operator_watch.h"
#include "poweroff.h"

extern int       lucas_set_tier(struct lucas_state *st, int tier);
extern sot_cap_t orch_get_anomaly_ep(void);
extern void      lucas_threads_suspend_all(struct lucas_state *st);
extern void      lucas_proc_terminate_by_signal(struct lucas_state *st, int signo);

/* `size` bytes de una respuesta, palabra por palabra. */
static void send(sot_msg_t *msg, const void *reply, size_t size)
{
    const sot_word_t *w = reply;
    const size_t n = size / sizeof(sot_word_t);
    sot_msg_init(msg, 0);
    for (size_t i = 0; i < n; ++i) sot_msg_set(msg, i, (uint64_t)w[i]);
    msg->label = 0;
    msg->len = n;
    sot_msg_reply(msg);
}

static void done(sot_msg_t *msg, uint64_t label)
{
    sot_msg_init(msg, 0);
    msg->label = label;
    msg->len = 0;
    sot_msg_reply(msg);
}

int orch_operator_watch_dispatch(sot_word_t op, sot_msg_t *msg)
{
    switch (op) {
    case ORCH_OP_QUERY_STATUS: {
        orch_status_reply_t reply;
        sotbox_status_snapshot((uint32_t)sot_msg_get(msg, 0), &reply);

        send(msg, &reply, sizeof reply);
        printf("[orch] sotShell QUERY_STATUS served (%u entries)\n",
               reply.entry_count);
        return 1;
    }
    case ORCH_OP_PROMOTE_TIER: {
        orch_promote_msg_t pmsg;
        pmsg.pid  = (int)sot_msg_get(msg, 0);
        pmsg.tier = (int)sot_msg_get(msg, 1);
        if (pmsg.pid < 1 || pmsg.pid > SOTBOX_MAX_SLOTS) {
            printf("[orch] PROMOTE pid=%d out of range\n", pmsg.pid);
            done(msg, 1);
        } else {
            lucas_state_t *st = sotbox_get_slot(pmsg.pid - 1);
            if (!st) {
                printf("[orch] PROMOTE pid=%d not found\n", pmsg.pid);
                done(msg, 2);
            } else {
                printf("[orch] PROMOTE pid=%d tier %d -> %d\n",
                       pmsg.pid, st->tier, pmsg.tier);
                const int recorded = lucas_set_tier(st, pmsg.tier) == 0;
                /* Anomaly audit trail · Path D */
                if (orch_get_anomaly_ep() != 0) {
                    sot_msg_init(msg, 0);
                    sot_msg_set(msg, 0, (uint64_t)((sot_word_t)pmsg.pid));
                    sot_msg_set(msg, 1, (uint64_t)((sot_word_t)ANOMALY_EV_OPERATOR_PROMOTE));
                    sot_msg_set(msg, 2, (uint64_t)((sot_word_t)pmsg.tier));
                    msg->label = ORCH_OP_ANOMALY_EVENT;
                    msg->len = 3;
                    sot_msg_call(orch_get_anomaly_ep(), msg);
                }
                /* ANOMALY-DASHBOARD · also stash event in
                 * orch's local ring so sotShell can read it
                 * back via `anomaly-log`. */
                orch_anomaly_log_append((uint32_t)pmsg.pid,
                                         (uint16_t)ANOMALY_EV_OPERATOR_PROMOTE,
                                         (uint64_t)pmsg.tier, 0);
                done(msg, recorded ? 0 : ORCH_PROMOTE_UNRECORDED);
            }
        }
        return 1;
    }
    case ORCH_OP_KILL: {
        const int pid = (int)sot_msg_get(msg, 0);
        lucas_state_t *st = pid >= 1 && pid <= SOTBOX_MAX_SLOTS ? sotbox_get_slot(pid - 1) : NULL;
        if (pid < 1 || pid > SOTBOX_MAX_SLOTS) { done(msg, 1); return 1; }
        if (!st || st->exited)                 { done(msg, 2); return 1; }
        printf("[orch] KILL pid=%d · a mano, por el operador\n", pid);
        lucas_threads_suspend_all(st);
        lucas_proc_terminate_by_signal(st, 9);      /* la cosecha el barrido de marked_for_teardown */
        done(msg, 0);
        return 1;
    }
    case ORCH_OP_POWEROFF:
        orch_poweroff(msg);
        return 1;
    case ORCH_OP_QUERY_NET_FLOWS: {
        orch_net_flows_reply_t net_reply;
        memset(&net_reply, 0, sizeof(net_reply));
        net_reply.flow_count = (uint32_t)sotnet_get_flows(
            net_reply.flows, SOTNET_MAX_FLOWS);
        send(msg, &net_reply, sizeof net_reply);
        printf("[orch] sotShell QUERY_NET_FLOWS served (%u flows)\n",
               net_reply.flow_count);
        return 1;
    }
    case ORCH_OP_DNS_LIST: {
        extern int dns_list(dns_list_entry_t *, int);
        orch_dns_list_reply_t dns_reply;
        memset(&dns_reply, 0, sizeof(dns_reply));
        dns_reply.entry_count = (uint32_t)dns_list(dns_reply.entries, ORCH_DNS_MAX_ENTRIES);
        send(msg, &dns_reply, sizeof dns_reply);
        printf("[orch] sotShell DNS_LIST served (%u entries)\n",
               dns_reply.entry_count);
        return 1;
    }
    case ORCH_OP_SYNTH_QUEUE_DUMP: {
        /*  Phase 3-D-2 · sotShell `synth-queue` cmd:
         * dump in-orch sotnet pending_recv table.  No
         * payload either direction · printing happens
         * orch-side via sotnet_recv_dump(). */
        printf("[orch] sotShell SYNTH_QUEUE_DUMP\n");
        sotnet_recv_dump();
        done(msg, 0);
        return 1;
    }
    case ORCH_OP_QUERY_ANOMALY_LOG: {
        orch_anomaly_log_reply_t slog_reply;
        /* S-PID · attaches the OBSD- display_pid the sotbox sees
         * through getpid() at snapshot/read time, so the on-wire
         * producer side (orch_anomaly_log_append) keeps storing
         * only synthetic_pid · the load-bearing ring/state index. */
        orch_anomaly_log_read_reply(&slog_reply);
        send(msg, &slog_reply, sizeof slog_reply);
        printf("[orch] sotShell QUERY_ANOMALY_LOG served (%u entries)\n",
               slog_reply.count);
        return 1;
    }
    case ORCH_OP_QUERY_TRACE_RING: {
        sotguard_event_t recent[ORCH_TRACE_REPLY_MAX];
        uint32_t total = 0;
        uint32_t n = sottrace_peek_recent(recent,
                        ORCH_TRACE_REPLY_MAX, &total);
        orch_trace_reply_t tr;
        memset(&tr, 0, sizeof(tr));
        tr.count = n;
        tr.total = total;
        for (uint32_t k = 0; k < n; ++k) {
            const sotguard_event_t *e = &recent[k];
            tr.entries[k].seq  = e->timestamp;
            tr.entries[k].pid  = e->pid;
            tr.entries[k].kind = e->type;
            tr.entries[k].pad  = e->conn_id;  /* v1 · session correlation id */
            switch (e->type) {
                case SG_EV_SYSCALL_ENTER:
                    tr.entries[k].a = e->detail.syscall.sysno;
                    tr.entries[k].b = e->detail.syscall.args[0];
                    break;
                case SG_EV_SYSCALL_EXIT:
                    tr.entries[k].a = e->detail.syscall.sysno;
                    tr.entries[k].b = (uint64_t)e->detail.syscall.ret;
                    break;
                case SG_EV_TIER_ASSIGN:
                    tr.entries[k].a = e->detail.tier.old_tier;
                    tr.entries[k].b = e->detail.tier.new_tier;
                    break;
                case SG_EV_LIFECYCLE_STATE:
                    tr.entries[k].a = e->detail.tier.old_tier;
                    tr.entries[k].b = e->detail.tier.new_tier;
                    break;
                case SG_EV_DNS_LOOKUP:
                    tr.entries[k].a = e->detail.dns.ip_be;
                    break;
                case SG_EV_INBOUND_ACCEPT:
                    tr.entries[k].a = e->detail.net.ip_be;
                    tr.entries[k].b = ((uint64_t)e->detail.net.port_be << 16)
                                      | e->detail.net.pad;
                    break;
                case SG_EV_CONN_CLOSE:
                    tr.entries[k].a = e->detail.net.len;      /* rx */
                    tr.entries[k].b = e->detail.net.ip_be;    /* tx */
                    break;
                default: break;
            }
        }
        send(msg, &tr, sizeof tr);
        printf("[orch] sotShell QUERY_TRACE_RING served (%u of %u)\n",
               tr.count, tr.total);
        return 1;
    }
    case ORCH_OP_TRACE_LIVE: {
        /* MR(0) bits: 1=live drain (serial), 2=render the clean
         * dashboard feed to the framebuffer, 4=quiet (suppress the
         * per-packet/syscall/mmap firehose), 8=force live text
         * to COM1 for a serial operator's `watch`, 16=render the
         * drain as OCSF-shaped NDJSON instead of the human line
         * (SIEM / Graph Hunter ingest · see TRACE_LIVE_JSON_BIT
         * in sotshell/commands_observe.c — it must not share bit
         * 8 with the serial-watch selector). */
        sot_word_t m = sot_msg_get(msg, 0);
        g_trace_live  = (m & 1u) ? 1 : 0;
        g_trace_to_fb = (m & 2u) ? 1 : 0;
        g_orch_quiet  = (m & 4u) ? 1 : 0;
        g_trace_json  = (m & 16u) ? 1 : 0;
        extern int com2_present(void);
        extern void com2_trace_sink(const char *line);
        /* Restore the configured multi-pane route on OFF
         * or ordinary `sottrace on`; serial watch overrides
         * it only for the duration of that command. */
        if (m & 8u) sottrace_set_text_sink(NULL);
        else sottrace_set_text_sink(com2_present() ? com2_trace_sink : NULL);
        done(msg, 0);
        printf("[orch] sottrace live drain %s%s%s%s\n",
               g_trace_live ? "ON" : "OFF",
               g_trace_to_fb ? " +fb" : "",
               g_orch_quiet ? " +quiet" : "",
               g_trace_json ? " +json" : "");
        /* The serial is not atomic between processes: with no
         * dedicated sink the drain shares COM1 with sotshell and
         * the guest, and a concurrent printf can cut a line in
         * half.  That merely uglifies the human format, but it
         * makes a JSON line unparsable — so say so loudly rather
         * than hand a consumer a stream that is silently corrupt. */
        if (g_trace_json && !sottrace_has_text_sink())
            printf("[orch] WARNING · structured export is sharing COM1 · "
                   "other processes' printfs WILL corrupt JSON lines. "
                   "Boot with a second serial (just run-3pane / "
                   "-serial file:...) so the drain owns COM2.\n");
        return 1;
    }
    case ORCH_OP_QUERY_TRACE_PAYLOAD: {
        /* sottrace payload <conn_id> · paginated dump of the
         * T8 forensic capture store. MR(0)=conn_id, MR(1)=offset
         * with bit31 = stream selector (0=IN, 1=OUT); cap=4096
         * so bit31 of a real offset is always free (no MR(2)). */
        uint16_t conn_id = (uint16_t)sot_msg_get(msg, 0);
        uint32_t raw = (uint32_t)sot_msg_get(msg, 1);
        int dir = (raw >> 31) & 1;
        uint32_t offset = raw & 0x7fffffffu;
        const sottrace_capture_t *c = sottrace_capture_get(conn_id);
        orch_trace_payload_reply_t pr;
        memset(&pr, 0, sizeof(pr));
        pr.conn_id = conn_id;
        if (c) {
            const uint8_t *src_buf = (dir == SOTTRACE_DIR_OUT) ? c->buf_out : c->buf;
            uint32_t       src_len = (dir == SOTTRACE_DIR_OUT) ? c->len_out : c->len;
            uint32_t       src_drp = (dir == SOTTRACE_DIR_OUT) ? c->dropped_out : c->dropped;
            pr.found = 1; pr.total_len = src_len; pr.dropped = src_drp;
            if (offset < src_len) {
                uint32_t avail = src_len - offset;
                pr.page_len = avail < ORCH_TRACE_PAYLOAD_PAGE ? avail : ORCH_TRACE_PAYLOAD_PAGE;
                memcpy(pr.page, src_buf + offset, pr.page_len);
            }
        }
        send(msg, &pr, sizeof pr);
        printf("[orch] QUERY_TRACE_PAYLOAD conn=%u found=%u total=%u page=%u\n",
               conn_id, pr.found, pr.total_len, pr.page_len);
        return 1;
    }
    case ORCH_OP_QUERY_TRACE_GRAPH: {
        /* sottrace graph · paginated dump of the process->file
         * FS-mutation graph. MR(0)=1 raw dump (else sotboxes
         * only); MR(1)=offset; build on offset==0. */
        static char g_graph_buf[32 * 1024];
        static uint32_t g_graph_len = 0;
        uint32_t offset = (uint32_t)sot_msg_get(msg, 1);
        if (offset == 0)
            g_graph_len = (uint32_t)sottrace_graph_build(
                g_graph_buf, sizeof(g_graph_buf),
                sot_msg_get(msg, 0) == 1);
        orch_trace_payload_reply_t gr;
        memset(&gr, 0, sizeof(gr));
        gr.found = 1;
        gr.total_len = g_graph_len;
        if (offset < g_graph_len) {
            uint32_t avail = g_graph_len - offset;
            gr.page_len = avail < ORCH_TRACE_PAYLOAD_PAGE ? avail : ORCH_TRACE_PAYLOAD_PAGE;
            memcpy(gr.page, g_graph_buf + offset, gr.page_len);
        }
        send(msg, &gr, sizeof gr);
        printf("[orch] QUERY_TRACE_GRAPH offset=%u total=%u page=%u\n",
               offset, gr.total_len, gr.page_len);
        return 1;
    }
    case ORCH_OP_QUERY_NET: {
        /* v2.9 · headless keepalive · reply MR(0) = count of
         * inbound conns that reached ESTABLISHED.  sotShell's
         * post-demo idle loop polls this: a climbing count means
         * the host is being probed/attacked → keep it alive;
         * a stable count means the network is idle → poweroff. */
        extern uint32_t tcp_inbound_total(void);
        extern uint32_t sotnet_inbound_activity(void);
        sot_msg_init(msg, 0);
        /* ESTABLISHED conns + any inbound probe (ping/ARP/SYN)
         * → the host stays alive while actively scanned, not
         * only while a full TCP session is open (the tap fix). */
        sot_msg_set(msg, 0, (uint64_t)((sot_word_t)(tcp_inbound_total()
                                  + sotnet_inbound_activity())));
        msg->label = 0;
        msg->len = 1;
        sot_msg_reply(msg);
        return 1;
    }
    case ORCH_OP_FB_PUTS: {
        /* F12 toggle · render the operator console's stdout to
         * the GTK framebuffer (sotShell tees it here). */
        sot_word_t cnt = sot_msg_get(msg, 0);
        if (cnt > 64) cnt = 64;
        char fbbuf[64];
        for (int i = 0; i < 8; ++i) {
            sot_word_t w = sot_msg_get(msg, 1 + i);
            memcpy(fbbuf + i * 8, &w, 8);
        }
        for (sot_word_t i = 0; i < cnt; ++i)
            console_fb_putc(fbbuf[i]);
        done(msg, 0);
        return 1;
    }
    case ORCH_OP_GETKEY: {
        /* F12 toggle · the operator console polls orch for a
         * keyboard byte (the GTK keyboard feeds the virtio ring,
         * not the UART sotShell reads).  Drain virtio events,
         * then reply: label 2 = F12 (switch to canary shell),
         * label 1 = byte in MR(0), label 0 = nothing pending. */
        kbd_poll();
        if (kbd_f12_take()) {
            done(msg, 2);
        } else {
            int kb = kbd_getbyte();
            if (kb >= 0) {
                sot_msg_init(msg, 0);
                sot_msg_set(msg, 0, (uint64_t)((sot_word_t)kb));
                msg->label = 1;
                msg->len = 1;
                sot_msg_reply(msg);
            } else {
                done(msg, 0);
            }
        }
        return 1;
    }
    default:
        return 0;
    }
}
