# N2-R · Inbound Persona Responder (HTTP + SSH + HTTPS) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Answer an inbound adversary connection with a protocol-credible fake service — HTTP/Nginx on :80, server-speaks-first SSH on :22, and real HTTPS on :443 (terminate TLS per-conn, serve the HTTP router inside the tunnel) — with a `PERSONA_SERVED` sottrace event closing the request-captured↔persona-served loop.

**Architecture:** Replace the N2-T throwaway echo branch (`net-phantom main.c`) with a `persona_for_port` dispatcher. Phase A's `inbound_http.c` (`http_route`) is the reusable unit Phase C serves inside the TLS tunnel. Phase C re-keys the SHIPPED `br_ssl_server` engine by `conn_id` and reuses the shipped record-pump. SSH greets via a `len=0` frame orch pushes on ESTABLISHED.

**Tech Stack:** C, seL4, BearSSL (shipped TLS-server engine + cert), QEMU `hostfwd`, boot+`ncat` gates.

**Spec:** `docs/superpowers/specs/2026-05-31-n2r-inbound-persona-responder-design.md`
**Branch:** `n2-responder` (off `main` = v0.62.0-n2t-inbound-transport)

---

## Conventions for every task
- **Build:** `just build`. **Gate boots:** `just run-honeypot 150 /tmp/n2r-tN.log` (background QEMU) + host `ncat` (nmap — use `ncat -w<secs>`, and `ncat --ssl` for TLS; NOT GNU `nc -N`).
- **Inspect serial:** `LC_ALL=C grep -a '<pat>' <log>`. Judge by **regression-delta vs parent**, not exit code.
- **Operator QEMU lock:** if `just run-*` fails on the `sotfs.img` write-lock, **report BLOCKED — never `pkill`**. (`run-honeypot` carries NO pkill; keep it that way.)
- **One step at a time for boot/verify/commit** — do NOT batch a gate-boot with its analysis + commit + next dispatch (a lesson from N2-T).
- **Commit** after each task with the shown message + the `Co-Authored-By` trailer.
- **net-phantom can NOT emit sottrace** (separate process, doesn't link sotos-sottrace) — all `trace_emit_*` is orch-side.

---

## File Structure
**Create:** `src/net-phantom/inbound_http.c` + `include/net-phantom/inbound_http.h` (the `http_route` unit, transport/TLS-agnostic, host-testable); `src/net-phantom/inbound_ssh.c` + `.h` (the SSH state machine); `src/test/inbound_http_unit/inbound_http_unit.c` (host test).
**Modify:** `src/net-phantom/main.c` (echo→dispatcher; the inbound TLS responder; refactor `tls_sess_get`→shared init + `tls_sess_get_inbound`); `src/net-phantom/CMakeLists.txt` (+the 2 new TUs); `src/sotnet/tcp_server.c` (the :22 greet on ESTABLISHED); `src/orch/bootstrap.c` (+:443 LISTEN); `src/sotnet/tcp_data.c` (+443 in the bridge predicate); `include/sotguard/event.h` (`SG_EV_PERSONA_SERVED=19`); `include/sottrace/trace.h`+`src/sottrace/trace.c` (`trace_emit_persona`+format); `src/orch/main.c` (`trace_emit_persona` in `orch_bytepipe_drain_in_p2c`); `justfile` (+hostfwd :443).

---

# PHASE A — HTTP/Nginx persona (:80)

## Task A1: `inbound_http.c` — http_route + host unit test

**Files:** Create `include/net-phantom/inbound_http.h`, `src/net-phantom/inbound_http.c`, `src/test/inbound_http_unit/inbound_http_unit.c`

- [ ] **Step 1: header.** Create `include/net-phantom/inbound_http.h`:
```c
/* sotOs · net-phantom · N2-R Phase A · inbound HTTP persona router.
 * Pure + transport/TLS-agnostic: takes a raw request buffer, writes a complete
 * HTTP/1.1 response into out[]. Reused by Phase C INSIDE the TLS tunnel. */
#ifndef NET_PHANTOM_INBOUND_HTTP_H
#define NET_PHANTOM_INBOUND_HTTP_H
#include <stdint.h>
#include <stddef.h>
/* Parse the request line of `req` (method+path), build a credible Nginx
 * response into out[0..outmax). Returns the response length (>0), never 0
 * (a lenient honeypot always answers). */
uint32_t http_route(const uint8_t *req, uint32_t reqlen, uint8_t *out, uint32_t outmax);
#endif
```

- [ ] **Step 2: implementation.** Create `src/net-phantom/inbound_http.c`:
```c
#include <net-phantom/inbound_http.h>
#include <string.h>
#include <stdio.h>

/* Build one complete HTTP/1.1 response (status line + Server/Date/Content-Type
 * + computed Content-Length + body). Fixed Date (no RTC). Returns length. */
static uint32_t build_resp(uint8_t *out, uint32_t outmax,
                           const char *status, const char *ctype, const char *body) {
    size_t blen = strlen(body);
    int n = snprintf((char *)out, outmax,
        "HTTP/1.1 %s\r\n"
        "Server: nginx/1.18.0\r\n"
        "Date: Mon, 01 Jun 2026 00:00:00 GMT\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
        "%s",
        status, ctype, blen, body);
    if (n < 0) return 0;
    return (uint32_t)((size_t)n < outmax ? (size_t)n : outmax - 1);  /* snprintf truncation: don't count the NUL */
}

uint32_t http_route(const uint8_t *req, uint32_t reqlen, uint8_t *out, uint32_t outmax) {
    /* Bounded request-line parse: method = first token, path = second token. */
    char method[8] = {0}, path[128] = {0};
    uint32_t i = 0, j = 0;
    while (i < reqlen && req[i] != ' ' && req[i] != '\r' && j < sizeof(method) - 1)
        method[j++] = (char)req[i++];
    while (i < reqlen && req[i] == ' ') i++;
    j = 0;
    while (i < reqlen && req[i] != ' ' && req[i] != '\r' && j < sizeof(path) - 1)
        path[j++] = (char)req[i++];

    int is_post = (strcmp(method, "POST") == 0);
    int is_admin = (strncmp(path, "/admin", 6) == 0 || strncmp(path, "/login", 6) == 0);

    if (is_admin && is_post)
        return build_resp(out, outmax, "200 OK", "text/html",
            "<html><body>Login successful. Redirecting to /dashboard...</body></html>");
    if (is_admin)
        return build_resp(out, outmax, "200 OK", "text/html",
            "<html><body><h1>Admin Login</h1>"
            "<form method=\"post\" action=\"/login\">"
            "<input name=\"user\"><input name=\"pass\" type=\"password\">"
            "<button>Sign in</button></form></body></html>");
    if (strcmp(path, "/") == 0)
        return build_resp(out, outmax, "200 OK", "text/html",
            "<html><head><title>Welcome to nginx!</title></head>"
            "<body><h1>Welcome to nginx!</h1>"
            "<p>If you see this page, the nginx web server is successfully installed.</p>"
            "</body></html>");
    /* generic 200 (lenient · keep the adversary engaged) */
    return build_resp(out, outmax, "200 OK", "text/html",
        "<html><body>OK</body></html>");
}
```

- [ ] **Step 3: host unit test.** Create `src/test/inbound_http_unit/inbound_http_unit.c`:
```c
/* Host test: cc -I include src/net-phantom/inbound_http.c src/test/inbound_http_unit/inbound_http_unit.c -o /tmp/ihu && /tmp/ihu */
#include <net-phantom/inbound_http.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    uint8_t out[1024];
    const char *get_root = "GET / HTTP/1.0\r\n\r\n";
    uint32_t n = http_route((const uint8_t*)get_root, (uint32_t)strlen(get_root), out, sizeof out);
    out[n < sizeof out ? n : sizeof out - 1] = 0;
    assert(n > 0);
    assert(strstr((char*)out, "HTTP/1.1 200 OK"));
    assert(strstr((char*)out, "Server: nginx/1.18.0"));
    assert(strstr((char*)out, "Welcome to nginx"));
    assert(strstr((char*)out, "Content-Length:"));

    const char *get_admin = "GET /admin HTTP/1.0\r\n\r\n";
    n = http_route((const uint8_t*)get_admin, (uint32_t)strlen(get_admin), out, sizeof out); out[n]=0;
    assert(strstr((char*)out, "Admin Login") && strstr((char*)out, "<form"));

    const char *post_login = "POST /login HTTP/1.0\r\n\r\nuser=root&pass=x";
    n = http_route((const uint8_t*)post_login, (uint32_t)strlen(post_login), out, sizeof out); out[n]=0;
    assert(strstr((char*)out, "Login successful"));

    const char *junk = "FOO /x";   /* malformed/unknown → still a 200 */
    n = http_route((const uint8_t*)junk, (uint32_t)strlen(junk), out, sizeof out); out[n]=0;
    assert(strstr((char*)out, "HTTP/1.1 200 OK"));

    fprintf(stderr, "inbound_http_unit OK\n");
    return 0;
}
```

- [ ] **Step 4: run the host test.** `cc -I include src/net-phantom/inbound_http.c src/test/inbound_http_unit/inbound_http_unit.c -o /tmp/ihu && /tmp/ihu; echo exit=$?` → `exit=0`, `inbound_http_unit OK` on stderr. (Confirm inbound_http.c is host-clean: only string.h/stdio.h.)

- [ ] **Step 5: add to the build.** In `src/net-phantom/CMakeLists.txt`, add `inbound_http.c` to the `add_executable(sotOs-net-phantom ...)` source list.

- [ ] **Step 6: build.** `just build 2>&1 | tail -5` → success (compiles, not called yet).

- [ ] **Step 7: commit.**
```bash
git add include/net-phantom/inbound_http.h src/net-phantom/inbound_http.c src/test/inbound_http_unit/ src/net-phantom/CMakeLists.txt
git commit -m "feat(n2r-A): inbound HTTP router (http_route) + host unit test

Pure, transport/TLS-agnostic http_route(method/path → credible Nginx response):
/ → nginx index, /admin|/login → fake login form, POST → login-success stub,
else → generic 200 (lenient). Reused verbatim by Phase C inside the TLS tunnel.
Host test covers root/admin/POST/malformed. Not wired yet.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

## Task A2: wire the inbound dispatcher (replace echo) — HTTP path

**Files:** Modify `src/net-phantom/main.c`

- [ ] **Step 1: replace the echo branch.** The current `ORCH_OP_PHANTOM_INBOUND` branch (`main.c:339-354`) echoes. Replace its body with a per-port dispatch. Add `#include <net-phantom/inbound_http.h>` near the top. The new branch:
```c
        } else if (op == ORCH_OP_PHANTOM_INBOUND) {
            /* N2-R · drain inbound request frames from in_c2p; respond per
             * local_port with a protocol-credible persona. orch drains in_p2c
             * by poll (no callback NBSend). */
            if (g_bytepipe2_ready) {
                bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
                bytepipe_ring_t *in_p2c = (bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR;
                bytepipe_frame_hdr_t fh;
                static uint8_t fbuf[BYTEPIPE_DATA_BYTES];
                static uint8_t rbuf[BYTEPIPE_DATA_BYTES];
                while (bytepipe_pull_frame(in_c2p, &g_in_c2p_rd, &fh, fbuf, sizeof fbuf)) {
                    if (fh.local_port == 80) {
                        uint32_t rlen = http_route(fbuf, fh.len, rbuf, sizeof rbuf);
                        bytepipe_push_frame(in_p2c, fh.conn_id, fh.local_port, rbuf, rlen);
                        printf("[phantom-srv] inbound HTTP · conn=%u %u→%u bytes\n",
                               fh.conn_id, fh.len, rlen);
                    } else {
                        /* B/C add :22 / :443 here. Until then, echo (harmless). */
                        bytepipe_push_frame(in_p2c, fh.conn_id, fh.local_port, fbuf, fh.len);
                    }
                }
            }
```
(Phases B and C extend the `else` into `local_port == 22` / `== 443` cases.)

- [ ] **Step 2: build.** `just build 2>&1 | tail -5` → success.

- [ ] **Step 3: HTTP gate boot.** Run ONE script (no parallel siblings):
```bash
rm -f /tmp/n2r-a2.log /tmp/a2.txt
just run-honeypot 130 /tmp/n2r-a2.log >/dev/null 2>&1 &
QEMU=$!
for i in $(seq 1 60); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2r-a2.log && break; sleep 2; done
sleep 4
printf 'GET / HTTP/1.0\r\n\r\n' | ncat -w8 127.0.0.1 18080 > /tmp/a2.txt 2>/dev/null
wait $QEMU 2>/dev/null
echo "client got:"; cat /tmp/a2.txt
LC_ALL=C grep -a 'inbound HTTP · conn=' /tmp/n2r-a2.log
echo "panics: $(LC_ALL=C grep -ac 'panic\|assert' /tmp/n2r-a2.log)"
```
Expected: the client's received bytes contain `HTTP/1.1 200 OK` + `Server: nginx/1.18.0` + `Welcome to nginx`; a `[phantom-srv] inbound HTTP · conn=...` line; 0 panics. (If host hostfwd is flaky, retry once; proven reachable in N2-T.)

- [ ] **Step 4: commit.**
```bash
git add src/net-phantom/main.c
git commit -m "feat(n2r-A): wire inbound dispatcher — HTTP persona on :80

Replace the N2-T echo branch with a per-local-port dispatch: :80 → http_route
(credible Nginx response), other ports → echo (B/C add :22/:443). Gate: a host
GET / receives the Nginx index over the wire.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

## Task A3: PERSONA_SERVED sottrace event (orch-side)

**Files:** Modify `include/sotguard/event.h`, `include/sottrace/trace.h`, `src/sottrace/trace.c`, `src/orch/main.c`

- [ ] **Step 1: event kind.** In `include/sotguard/event.h`, append after `SG_EV_MIRROR_DROP = 18`:
```c
    SG_EV_PERSONA_SERVED = 19,  /* sottrace · inbound persona reply sent (port→persona) */
```
(Above `SOTGUARD_EMIT_MAX_KIND` = `SG_EV_HONEY_READ` → ring-only, never WAL. Do NOT change the ceiling.)

- [ ] **Step 2: producer decl + body.** In `include/sottrace/trace.h` (after the other `trace_emit_*` decls):
```c
void trace_emit_persona(int slot, uint16_t conn_id, uint16_t local_port, uint32_t reply_len);
```
In `src/sottrace/trace.c` (after `trace_emit_close`, mirroring its pattern):
```c
void trace_emit_persona(int slot, uint16_t conn_id, uint16_t local_port, uint32_t reply_len) {
    sotguard_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.pid = 0; ev.type = SG_EV_PERSONA_SERVED;
    ev.conn_id = conn_id; ev.timestamp = ++g_trace_seq;
    ev.detail.net.port_be = local_port;     /* host-order local port → persona kind */
    ev.detail.net.len = (uint64_t)reply_len;
    ring_publish(ring_of(slot), &ev);
}
```

- [ ] **Step 3: format case.** In `sottrace_format_line` (`src/sottrace/trace.c`), add before `default:`:
```c
        case SG_EV_PERSONA_SERVED: {
            const char *p = e->detail.net.port_be == 80 ? "HTTP"
                          : e->detail.net.port_be == 22 ? "SSH"
                          : e->detail.net.port_be == 443 ? "HTTPS" : "?";
            snprintf(buf, n, "[sottrace] seq=%llu conn=%u PERSONA %s port=%u len=%llu",
                (unsigned long long)e->timestamp, e->conn_id, p,
                e->detail.net.port_be, (unsigned long long)e->detail.net.len);
            break; }
```

- [ ] **Step 4: emit in the drain.** In `src/orch/main.c` `orch_bytepipe_drain_in_p2c`, after the `tcp_send_data(c, rbuf, (size_t)fh.len)` line, add:
```c
        trace_emit_persona(-1, fh.conn_id, fh.local_port, fh.len);
```
(orch already includes `<sottrace/trace.h>` (main.c:22) where Step 2 adds the decl — NO inline extern. slot −1 → system ring; `conn_id` correlates to the v1 request capture.)

- [ ] **Step 5: build + gate.** `just build 2>&1 | tail -5`. Then the A2 gate boot again, plus add a `"sottrace"` snapshot is NOT needed (live drain off) — instead confirm the orch-side emit path compiles + the HTTP gate still passes + 0 panics. (PERSONA_SERVED visibility is confirmed via the live drain or a snapshot in the final integration task A-int below; here the gate is: HTTP still works + clean build/boot.)
```bash
rm -f /tmp/n2r-a3.log /tmp/a3.txt
just run-honeypot 130 /tmp/n2r-a3.log >/dev/null 2>&1 &
QEMU=$!
for i in $(seq 1 60); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2r-a3.log && break; sleep 2; done
sleep 4
printf 'GET / HTTP/1.0\r\n\r\n' | ncat -w8 127.0.0.1 18080 > /tmp/a3.txt 2>/dev/null
wait $QEMU 2>/dev/null
grep -q 'nginx' /tmp/a3.txt && echo "HTTP still OK"
echo "panics: $(LC_ALL=C grep -ac 'panic\|assert' /tmp/n2r-a3.log)"
```
Expected: `HTTP still OK`, 0 panics.

- [ ] **Step 6: commit.**
```bash
git add include/sotguard/event.h include/sottrace/trace.h src/sottrace/trace.c src/orch/main.c
git commit -m "feat(n2r-A): PERSONA_SERVED sottrace event (orch-side, kind 19)

Emitted in orch_bytepipe_drain_in_p2c (net-phantom can't reach the rings) for every
inbound reply: conn_id + local_port→persona + reply len. Closes the loop with the v1
forensic request capture. Ring-only (above SOTGUARD_EMIT_MAX_KIND).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

# PHASE B — SSH persona (:22, server-speaks-first)

## Task B1: the len=0 greet on ESTABLISHED (orch)

**Files:** Modify `src/sotnet/tcp_server.c`

- [ ] **Step 1: greet a :22 conn on ESTABLISHED.** In `tcp_server_on_ack`, after the existing `lucas_accept_wake_waiter();` call (and the conn is now ESTABLISHED), add — converting the conn's local port to host order:
```c
    /* N2-R · SSH is server-speaks-first: the moment a :22 conn is ESTABLISHED,
     * prompt the persona engine to send its banner BEFORE the client sends data.
     * A zero-length frame on port 22 is the greet signal (no new opcode). */
    extern void orch_inbound_push(uint16_t, uint16_t, const uint8_t *, uint32_t);
    if (srv_ntohs_(conn->local_port_be) == 22) {
        orch_inbound_push(conn->conn_id, 22, (const uint8_t *)0, 0);
    }
```
(`srv_ntohs_` is the file-local byte-swap helper already used in this function for the printf; confirm by reading. `orch_inbound_push` is defined in orch/main.c — net-phantom isn't involved; tcp_server.c compiles into the orch executable.)

- [ ] **Step 2: build.** `just build 2>&1 | tail -5` → success.

- [ ] **Step 3: boot (greet fires, echoes for now).** Phase A's dispatcher still echoes :22 (B2 adds the SSH responder). So a :22 connect should produce a `[phantom-srv] inbound ... conn=... port=22 0 bytes` (the len=0 greet echoed) — proving the greet trigger fires. Gate boot:
```bash
rm -f /tmp/n2r-b1.log
just run-honeypot 120 /tmp/n2r-b1.log >/dev/null 2>&1 &
QEMU=$!
for i in $(seq 1 55); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2r-b1.log && break; sleep 2; done
sleep 4
ncat -w6 127.0.0.1 18022 < /dev/null > /dev/null 2>&1 || true
wait $QEMU 2>/dev/null
LC_ALL=C grep -a 'port=22' /tmp/n2r-b1.log
echo "panics: $(LC_ALL=C grep -ac 'panic\|assert' /tmp/n2r-b1.log)"
```
Expected: a `port=22` line (the greet reached phantom on ESTABLISHED, before the client sent anything); 0 panics.

- [ ] **Step 4: commit.**
```bash
git add src/sotnet/tcp_server.c
git commit -m "feat(n2r-B): SSH server-speaks-first greet (len=0 frame on ESTABLISHED)

tcp_server_on_ack, for a :22 conn reaching ESTABLISHED, pushes a zero-length greet
frame {conn_id,22,len=0} via orch_inbound_push — prompts the persona engine to send
the SSH banner before any client data. No new opcode (port22+len0 = greet signal).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

## Task B2: the SSH state machine (net-phantom)

**Files:** Create `include/net-phantom/inbound_ssh.h`, `src/net-phantom/inbound_ssh.c`; modify `src/net-phantom/main.c`, `src/net-phantom/CMakeLists.txt`

- [ ] **Step 1: header.** Create `include/net-phantom/inbound_ssh.h`:
```c
/* sotOs · net-phantom · N2-R Phase B · server-speaks-first SSH persona. */
#ifndef NET_PHANTOM_INBOUND_SSH_H
#define NET_PHANTOM_INBOUND_SSH_H
#include <stdint.h>
#include <stddef.h>
/* Drive the SSH persona for one inbound frame on a :22 conn. `req`/`reqlen` is
 * the client's bytes (len==0 = the ESTABLISHED greet). Writes the reply into
 * out[]; returns reply length (0 = nothing to send this frame). */
uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax);
#endif
```

- [ ] **Step 2: implementation.** Create `src/net-phantom/inbound_ssh.c`:
```c
#include <net-phantom/inbound_ssh.h>
#include <string.h>

#define SSH_SESS_MAX 8
enum { SSH_PHASE_FRESH = 0, SSH_PHASE_BANNER, SSH_PHASE_DONE };
static struct { uint16_t conn_id; int used; int phase; } g_ssh_sess[SSH_SESS_MAX];

static int ssh_slot(uint16_t conn_id) {
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh_sess[i].used && g_ssh_sess[i].conn_id == conn_id) return i;
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (!g_ssh_sess[i].used) {
            g_ssh_sess[i].used = 1; g_ssh_sess[i].conn_id = conn_id;
            g_ssh_sess[i].phase = SSH_PHASE_FRESH; return i;
        }
    /* full → reuse slot 0 (a handful of concurrent :22 conns suffices) */
    g_ssh_sess[0].conn_id = conn_id; g_ssh_sess[0].phase = SSH_PHASE_FRESH;
    return 0;
}

/* A minimal-but-plausible SSH binary packet: 4-byte length + 1-byte padlen +
 * payload + padding. KEXINIT (msg 20) with empty algorithm name-lists + a
 * 16-byte cookie — credible to a banner/version scanner; no real kex. */
/* Frame an SSH binary packet (RFC 4253 §6): uint32 pktlen + byte padlen +
 * payload + padding, total 4+pktlen a multiple of 8. Returns bytes written
 * (0 if it would not fit). */
static uint32_t ssh_pkt(uint8_t *out, uint32_t outmax, const uint8_t *payload, uint32_t plen) {
    uint8_t padlen = (uint8_t)(8 - ((plen + 5) % 8)); if (padlen < 4) padlen += 8;
    uint32_t pktlen = 1 + plen + padlen;   /* padlen byte + payload + padding */
    if (4 + pktlen > outmax) return 0;
    out[0] = (uint8_t)(pktlen >> 24); out[1] = (uint8_t)(pktlen >> 16);
    out[2] = (uint8_t)(pktlen >> 8);  out[3] = (uint8_t)pktlen;
    out[4] = padlen;
    memcpy(out + 5, payload, plen);
    memset(out + 5 + plen, 0, padlen);
    return 4 + pktlen;
}

/* KEXINIT (msg 20): cookie(16) + 10 empty name-list length fields(40) +
 * first_kex_packet_follows(1) + reserved(4). Credible to a scanner; no real kex. */
static uint32_t ssh_kexinit(uint8_t *out, uint32_t outmax) {
    uint8_t payload[1 + 16 + 40 + 1 + 4];
    memset(payload, 0, sizeof payload);
    payload[0] = 20;                       /* SSH_MSG_KEXINIT */
    for (int i = 0; i < 16; ++i) payload[1 + i] = (uint8_t)(0x41 + i); /* cookie */
    return ssh_pkt(out, outmax, payload, (uint32_t)sizeof payload);
}

/* DISCONNECT (msg 1): uint32 reason + string(uint32 len + bytes) + string(lang, empty). */
static uint32_t ssh_disconnect(uint8_t *out, uint32_t outmax) {
    static const char msg[] = "shutting down";
    uint8_t payload[1 + 4 + 4 + sizeof(msg) - 1 + 4];
    uint32_t p = 0;
    payload[p++] = 1;                                  /* SSH_MSG_DISCONNECT */
    payload[p++]=0; payload[p++]=0; payload[p++]=0; payload[p++]=11; /* reason=11 (by application) */
    uint32_t ml = (uint32_t)(sizeof(msg) - 1);
    payload[p++]=(uint8_t)(ml>>24); payload[p++]=(uint8_t)(ml>>16);
    payload[p++]=(uint8_t)(ml>>8);  payload[p++]=(uint8_t)ml;
    memcpy(payload + p, msg, ml); p += ml;
    payload[p++]=0; payload[p++]=0; payload[p++]=0; payload[p++]=0; /* lang string, empty */
    return ssh_pkt(out, outmax, payload, p);
}

uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax) {
    (void)req;
    int s = ssh_slot(conn_id);
    if (g_ssh_sess[s].phase == SSH_PHASE_FRESH) {
        /* greet (len==0) or first data → send the banner */
        const char *banner = "SSH-2.0-OpenSSH_9.6\r\n";
        uint32_t bl = (uint32_t)strlen(banner);
        if (bl > outmax) bl = outmax;
        memcpy(out, banner, bl);
        g_ssh_sess[s].phase = SSH_PHASE_BANNER;
        return bl;
    }
    if (g_ssh_sess[s].phase == SSH_PHASE_BANNER && reqlen > 0) {
        /* client sent its version string → KEXINIT + a clean DISCONNECT, then done.
         * Both packets concatenated into out (spec: banner → KEXINIT → disconnect). */
        uint32_t kl = ssh_kexinit(out, outmax);
        uint32_t dl = ssh_disconnect(out + kl, outmax - kl);
        g_ssh_sess[s].phase = SSH_PHASE_DONE;
        return kl + dl;
    }
    return 0;  /* DONE / nothing to send */
}
```

- [ ] **Step 3: dispatch the :22 case.** In `src/net-phantom/main.c`'s inbound branch (A2), add `#include <net-phantom/inbound_ssh.h>` and a `local_port == 22` arm before the echo `else`:
```c
                    } else if (fh.local_port == 22) {
                        uint32_t rlen = ssh_respond(fh.conn_id, fbuf, fh.len, rbuf, sizeof rbuf);
                        if (rlen) {
                            bytepipe_push_frame(in_p2c, fh.conn_id, 22, rbuf, rlen);
                            printf("[phantom-srv] inbound SSH · conn=%u %u→%u bytes\n",
                                   fh.conn_id, fh.len, rlen);
                        }
                    } else {
```

- [ ] **Step 4: build.** Add `inbound_ssh.c` to `src/net-phantom/CMakeLists.txt`. `just build 2>&1 | tail -5` → success.

- [ ] **Step 5: SSH gate boot.**
```bash
rm -f /tmp/n2r-b2.log /tmp/b2.txt
just run-honeypot 130 /tmp/n2r-b2.log >/dev/null 2>&1 &
QEMU=$!
for i in $(seq 1 60); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2r-b2.log && break; sleep 2; done
sleep 4
ncat -w8 127.0.0.1 18022 < /dev/null > /tmp/b2.txt 2>/dev/null
wait $QEMU 2>/dev/null
echo "client got:"; cat /tmp/b2.txt
LC_ALL=C grep -a 'inbound SSH · conn=' /tmp/n2r-b2.log
echo "panics: $(LC_ALL=C grep -ac 'panic\|assert' /tmp/n2r-b2.log)"
```
Expected: the client's received bytes START with `SSH-2.0-OpenSSH_9.6` (the server-speaks-first banner, with `ncat` sending NOTHING — the headline proof); an `inbound SSH · conn=...` line; 0 panics.

- [ ] **Step 6: commit.**
```bash
git add include/net-phantom/inbound_ssh.h src/net-phantom/inbound_ssh.c src/net-phantom/main.c src/net-phantom/CMakeLists.txt
git commit -m "feat(n2r-B): SSH persona state machine (banner → KEXINIT → done)

g_ssh_sess[conn_id]: FRESH (greet/first-data) → send SSH-2.0-OpenSSH_9.6 banner;
BANNER + client version → canned KEXINIT; then done. Server-speaks-first: the banner
goes out on the ESTABLISHED greet before the client sends anything. No real crypto —
banner/version fingerprint fidelity. Gate: ncat :22 </dev/null receives the OpenSSH banner.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

# PHASE C — real HTTPS (:443)

## Task C1: refactor tls_sess_get → shared engine-init + conn_id-keyed inbound variant

**Files:** Modify `src/net-phantom/main.c`

- [ ] **Step 1: extract the engine-init helper.** `tls_sess_get` (`main.c:71-100`) does the init (init_minr2g → set_buffer → inject_entropy → reset). Extract that into a helper so both the outbound `(pid,ip,port)` session and the new inbound `conn_id` session share it (no duplicated cert/seed logic):
```c
static void tls_engine_init(tls_sess_t *s) {
    s->announced = 0; s->app_replied = 0;
    br_ssl_server_init_minr2g(&s->sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
    br_ssl_engine_set_buffer(&s->sc.eng, s->iobuf, sizeof s->iobuf, 1);
    uint8_t seed[32];
    tls_rng_fill(seed, sizeof seed);
    br_ssl_engine_inject_entropy(&s->sc.eng, seed, sizeof seed);  /* before reset */
    br_ssl_server_reset(&s->sc);
}
```
Replace the init lines inside `tls_sess_get` with `tls_engine_init(s);` (keeping its LRU + `s->used=1; s->pid=...` bookkeeping + the existing "TLS session open" printf).

- [ ] **Step 2: add a conn_id field + the inbound getter.** Add `uint16_t conn_id;` to `tls_sess_t`. Add a SEPARATE inbound LRU table + getter (keyed by conn_id; reuses `tls_engine_init`):
```c
static tls_sess_t g_tls_in_sess[TLS_SESS_MAX];
static uint32_t   g_tls_in_clock;
static tls_sess_t *tls_sess_get_inbound(uint16_t conn_id) {
    g_tls_in_clock++;
    tls_sess_t *lru = &g_tls_in_sess[0];
    for (int i = 0; i < TLS_SESS_MAX; i++) {
        tls_sess_t *s = &g_tls_in_sess[i];
        if (s->used && s->conn_id == conn_id) { s->last_seen = g_tls_in_clock; return s; }
        if (!s->used) lru = s;
        else if (lru->used && s->last_seen < lru->last_seen) lru = s;
    }
    tls_sess_t *s = lru;
    s->used = 1; s->conn_id = conn_id; s->last_seen = g_tls_in_clock;
    tls_engine_init(s);
    printf("[phantom-srv] inbound TLS session open · conn=%u slot=%ld\n",
           conn_id, (long)(s - g_tls_in_sess));
    return s;
}
```
(Separate table so inbound and the shipped outbound TLS don't evict each other.)

- [ ] **Step 3: build.** `just build 2>&1 | tail -5` → success (the outbound path still uses `tls_sess_get` unchanged behaviorally; inbound getter not called yet).

- [ ] **Step 4: regression boot — outbound TLS still works.** `just run-headless 200 /tmp/n2r-c1.log`; confirm the shipped outbound TLS gate still appears (`LC_ALL=C grep -a 'TLS handshake complete\|TLS session open\|SOTNET' /tmp/n2r-c1.log | head`); 0 panics. (The refactor must not regress the outbound fake-C2/TLS path.)

- [ ] **Step 5: commit.**
```bash
git add src/net-phantom/main.c
git commit -m "refactor(n2r-C): share TLS engine-init + add conn_id-keyed inbound TLS session

Extract tls_engine_init (init_minr2g→set_buffer→inject_entropy→reset) shared by the
outbound (pid,ip,port) session and a new tls_sess_get_inbound(conn_id) with its own
LRU table (so inbound + outbound TLS don't evict each other). Outbound path
behaviorally unchanged — regression boot confirms the shipped TLS gate still fires.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

## Task C2: :443 LISTEN + bridge predicate + the inbound TLS responder

**Files:** Modify `src/orch/bootstrap.c`, `src/sotnet/tcp_data.c`, `src/net-phantom/main.c`, `justfile`

- [ ] **Step 1: :443 LISTEN.** In `src/orch/bootstrap.c`'s N2 LISTEN block (the `tcp_passive_open(__builtin_bswap16(80))`/`(22)` calls), add:
```c
    (void)tcp_passive_open(__builtin_bswap16(443));  /* N2 honey HTTPS */
```
And update the printf to `:80 :22 :443`.

- [ ] **Step 2: bridge predicate += 443.** In `src/sotnet/tcp_data.c`, the `if (lport == 80 || lport == 22)` block → `if (lport == 80 || lport == 22 || lport == 443)`.

- [ ] **Step 3: hostfwd :443.** In `justfile` `run-honeypot`, the `-netdev` line → append `,hostfwd=tcp::18443-:443`.

- [ ] **Step 4: the inbound TLS responder branch (net-phantom).** In `main.c`'s inbound dispatch, add a `local_port == 443` arm (before the echo `else`) that re-keys by conn_id and reuses the shipped record-pump — feed `fbuf` into `recvrec`, on decrypted app-data run `http_route` and `sendapp`+flush, drain `sendrec` to a reply frame:
```c
                    } else if (fh.local_port == 443) {
                        tls_sess_t *s = tls_sess_get_inbound(fh.conn_id);
                        br_ssl_engine_context *eng = &s->sc.eng;
                        /* feed the client's record bytes (handshake or app-data) */
                        uint32_t fed = 0;
                        while (fed < fh.len) {
                            size_t rl = 0; unsigned char *rb = br_ssl_engine_recvrec_buf(eng, &rl);
                            if (rl == 0) break;
                            size_t k = (fh.len - fed < rl) ? (size_t)(fh.len - fed) : rl;
                            memcpy(rb, fbuf + fed, k); br_ssl_engine_recvrec_ack(eng, k);
                            fed += (uint32_t)k;
                        }
                        /* decrypted request? → route via the Phase-A HTTP router, encrypt the reply */
                        /* Drain ALL decrypted app-data this doorbell (a request may
                         * span multiple TLS records in one frame). recvapp-once would
                         * leave a leftover chunk → a spurious 2nd response next doorbell. */
                        for (;;) {
                            size_t al = 0; unsigned char *ab = br_ssl_engine_recvapp_buf(eng, &al);
                            if (!ab || al == 0) break;
                            uint32_t rlen = http_route(ab, (uint32_t)al, rbuf, sizeof rbuf);
                            br_ssl_engine_recvapp_ack(eng, al);
                            size_t off = 0;
                            while (off < rlen) {
                                size_t wl = 0; unsigned char *wb = br_ssl_engine_sendapp_buf(eng, &wl);
                                if (!wb || wl == 0) break;
                                size_t k = (rlen - off < wl) ? (rlen - off) : wl;
                                memcpy(wb, rbuf + off, k); br_ssl_engine_sendapp_ack(eng, k);
                                off += k;
                            }
                            br_ssl_engine_flush(eng, 0);
                        }
                        /* drain TLS records (handshake and/or encrypted reply) to in_p2c.
                         * The ring has NO backpressure (bytepipe_push always writes + overwrites);
                         * bytepipe_push_frame returns 0 ONLY for payload > BYTEPIPE_DATA_BYTES-8.
                         * So cap each record to the frameable size and ALWAYS ack what BearSSL
                         * offered (never under-ack → no infinite re-offer stall). */
                        uint32_t pushed = 0;
                        const uint32_t push_limit = BYTEPIPE_DATA_BYTES - BYTEPIPE_FRAME_HDR_SZ;
                        for (;;) {
                            size_t sl = 0; unsigned char *sb = br_ssl_engine_sendrec_buf(eng, &sl);
                            if (sl == 0) break;
                            uint32_t k = (uint32_t)(sl > push_limit ? push_limit : sl);
                            (void)bytepipe_push_frame(in_p2c, fh.conn_id, 443, sb, k);
                            br_ssl_engine_sendrec_ack(eng, (size_t)k);
                            pushed += k;
                        }
                        unsigned st = br_ssl_engine_current_state(eng);
                        if (!s->announced && (st & BR_SSL_SENDAPP) && br_ssl_engine_last_error(eng) == 0) {
                            printf("[phantom-srv] inbound TLS handshake complete · conn=%u\n", fh.conn_id);
                            s->announced = 1;
                        }
                        int terr = br_ssl_engine_last_error(eng);
                        if (terr != 0) { printf("[phantom-srv] inbound TLS error · conn=%u err=%d\n", fh.conn_id, terr); s->used = 0; }
                        if (pushed) printf("[phantom-srv] inbound HTTPS · conn=%u pushed=%u bytes\n", fh.conn_id, pushed);
                    } else {
```
NOTE: the byte-pipe has **no backpressure** — `bytepipe_push` always writes all bytes (overwriting stale data if the consumer lags); `bytepipe_push_frame` returns 0 ONLY when the payload exceeds `BYTEPIPE_DATA_BYTES - 8` (16312 B). So the drain caps each sendrec buffer to `push_limit` and **always acks `k`** (what it consumed) — never under-acks, so BearSSL never re-offers the same record forever (the stall the naive `break on 0` would cause). For this arc no `http_route` response or the honeypot cert flight approaches 16312 B, so the cap never actually truncates; it's robustness. The handshake flight may span several sendrec buffers — each becomes its own frame, sent in order on the same `conn_id`.

- [ ] **Step 5: build.** `just build 2>&1 | tail -5` → success.

- [ ] **Step 6: HTTPS gate boot (real TLS handshake).**
```bash
rm -f /tmp/n2r-c2.log /tmp/c2.txt
just run-honeypot 160 /tmp/n2r-c2.log >/dev/null 2>&1 &
QEMU=$!
for i in $(seq 1 70); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2r-c2.log && break; sleep 2; done
sleep 4
printf 'GET / HTTP/1.0\r\n\r\n' | ncat --ssl -w12 127.0.0.1 18443 > /tmp/c2.txt 2>/dev/null
wait $QEMU 2>/dev/null
echo "client got (decrypted):"; cat /tmp/c2.txt
LC_ALL=C grep -a 'inbound TLS handshake complete\|inbound HTTPS · conn=' /tmp/n2r-c2.log
echo "panics: $(LC_ALL=C grep -ac 'panic\|assert' /tmp/n2r-c2.log)"
```
Expected: `ncat --ssl` completes a real TLS handshake against the honeypot cert and `/tmp/c2.txt` contains the decrypted `HTTP/1.1 200 OK ... Server: nginx`; `[phantom-srv] inbound TLS handshake complete · conn=...` + `inbound HTTPS · conn=...` in the log; 0 panics. **If `ncat --ssl` is environmentally flaky** (TLS version/cipher mismatch with BearSSL minr2g): retry once; if still failing, the handshake-complete log + the record bytes egressing (pcap) are the fallback gate — note it as DONE_WITH_CONCERNS and the operator validates `--ssl` manually. The TLS engine itself is the SHIPPED, proven one.

- [ ] **Step 7: commit.**
```bash
git add src/orch/bootstrap.c src/sotnet/tcp_data.c src/net-phantom/main.c justfile
git commit -m "feat(n2r-C): real HTTPS on :443 — terminate TLS per conn, serve http_route in the tunnel

orch LISTENs :443 + the bridge forwards it. net-phantom terminates TLS per conn_id
(tls_sess_get_inbound + the shipped recvrec/recvapp/sendapp/sendrec record-pump),
runs the Phase-A http_route on the DECRYPTED request, and encrypts the response back.
A host ncat --ssl completes a real handshake against the honeypot cert and receives the
Nginx response. run-honeypot += hostfwd :18443-:443. 'Authenticate over HTTPS' works.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task INT: final 3-protocol integration + regression

**Files:** verify only (+ demo tweak if needed)

- [ ] **Step 1: all three concurrently + PERSONA_SERVED.** One script:
```bash
rm -f /tmp/n2r-int.log /tmp/i80.txt /tmp/i22.txt /tmp/i443.txt
just run-honeypot 170 /tmp/n2r-int.log >/dev/null 2>&1 &
QEMU=$!
for i in $(seq 1 75); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2r-int.log && break; sleep 2; done
sleep 4
( printf 'GET / HTTP/1.0\r\n\r\n' | ncat -w10 127.0.0.1 18080 > /tmp/i80.txt 2>/dev/null ) &
( ncat -w10 127.0.0.1 18022 < /dev/null > /tmp/i22.txt 2>/dev/null ) &
( printf 'GET /admin HTTP/1.0\r\n\r\n' | ncat --ssl -w12 127.0.0.1 18443 > /tmp/i443.txt 2>/dev/null ) &
wait %2 %3 %4 2>/dev/null
wait $QEMU 2>/dev/null
echo ":80=[$(head -c40 /tmp/i80.txt)]"; echo ":22=[$(head -c25 /tmp/i22.txt)]"; echo ":443=[$(head -c40 /tmp/i443.txt)]"
LC_ALL=C grep -a 'inbound HTTP · conn=\|inbound SSH · conn=\|inbound HTTPS · conn=\|TLS handshake complete' /tmp/n2r-int.log
echo "panics: $(LC_ALL=C grep -ac 'panic\|assert' /tmp/n2r-int.log)"
```
Expected: :80 → Nginx 200, :22 → `SSH-2.0-OpenSSH_9.6`, :443 → decrypted Nginx 200 (the `/admin` form); each demuxed by its own conn_id; 0 panics.

- [ ] **Step 2: PERSONA_SERVED visible.** Add a temporary `"sottrace"` to `demo_commands[]` (or rely on `sottrace on` early), reboot, and confirm `PERSONA conn=N port=80/22/443` lines appear in the snapshot/drain. Revert the temp edit. (If timing makes the snapshot miss them, the per-protocol `[phantom-srv] inbound ...` + `[orch] inbound reply` logs already prove the served replies; note it.)

- [ ] **Step 3: regression.** Outbound fake-C2/TLS persona path still works (`LC_ALL=C grep -a 'phantom-srv] persona\|c2p magic.*live\|SOTNET' /tmp/n2r-int.log`); dynamic-linker gates fire on a plain `just run-headless`; host unit tests green (`/tmp/ihu`, plus the v0/v1 ring + capture tests). 0 panics.

- [ ] **Step 4: commit** (if any demo tweak).
```bash
git add -A
git commit -m "feat(n2r): final 3-protocol integration gate

HTTP :80 + SSH :22 + real HTTPS :443 served concurrently, each demuxed by conn_id,
each with a PERSONA_SERVED event. Outbound deception + dyn-linker intact. v0.63 candidate.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review checklist
- **Spec coverage:** Phase A (HTTP)→A1/A2/A3; Phase B (SSH)→B1/B2; Phase C (HTTPS)→C1/C2; PERSONA_SERVED→A3; integration→INT. ✓
- **Type consistency:** `http_route`, `ssh_respond`, `tls_engine_init`/`tls_sess_get_inbound`, `trace_emit_persona`, `SG_EV_PERSONA_SERVED=19`, `persona_for_port` (the dispatch is inline by-port, no separate fn — consistent), `orch_inbound_push` (existing). ✓
- **Adversarial 4-critic review APPLIED (go-after-fixes, no surviving blockers):** Phase-C sendrec drain now caps to the frameable size + ALWAYS acks `k` (fixes the infinite-stall the naive break-on-0 would cause; the ring has no backpressure — it overwrites); the recvapp block is now a drain-ALL loop (fixes the multi-record double-response); SSH now sends KEXINIT **+ a clean DISCONNECT** (spec's banner→KEXINIT→disconnect, via a shared `ssh_pkt` framer); build_resp truncation returns `outmax-1`; the dead inline `trace_emit_persona` extern dropped (orch already includes the header). Verified by the review: kind 19 is free + ring-only; `tcp_server.c` + `orch/main.c` both compile into `sotOs-lucas-orch` so `orch_inbound_push` links; the len=0 greet round-trips (8-byte header pushed, `tcp_send_data` returns 0 at len 0); the sendrec ack-of-bytes is correct per BearSSL; all anchors accurate.
- **Documented env risk (not a code fix):** the Phase-C gate's `ncat --ssl` may refuse BearSSL minr2g's static-RSA-only suite (no PFS) on a hardened host OpenSSL — C2 Step 6 has the retry + manual-operator + handshake-complete-log fallback.
- **Phase independence:** A boots+gates without B/C (echo for :22/:443); B without C (echo for :443); each phase's gate is self-contained. ✓
- **Reuse not rebuild:** Phase C reuses the SHIPPED TLS engine + record-pump + `tls_cert.h` cert + Phase-A `http_route`; only the conn_id re-key + the inbound branch are new. ✓
