# sotNet γ-3-γ-2c · encrypted app-data over the TLS session · Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Over the TLS 1.2 session established in 2b, the sandboxed `sotOs-tls-probe` client sends an encrypted beacon the internal responder decrypts + logs, and the responder replies with an encrypted persona "tasking" body the client decrypts + verifies — a bidirectional encrypted app-data exchange, every byte crossing the byte-pipe.

**Architecture:** 2b moves TLS *records* (recvrec/sendrec ↔ c2p/p2c) through a per-connection `br_ssl_server_context`. 2c layers the *application-data* API (recvapp/sendapp/flush) on top of that already-proven record pump and transport. The responder gains a once-per-session reply guard (`tls_sess_t.app_replied`); the client gains a post-handshake send-beacon → pump → recv-reply phase. No new files; reuses the byte-pipe, the session table, the spin-yield recv, and `persona_get_payload`.

**Tech Stack:** seL4 (non-MCS x86_64), BearSSL 0.6 (static-RSA · suite 0x009c TLS_RSA_WITH_AES_128_GCM_SHA256), the γ-3-γ-1 cross-vspace byte-pipe, two musls (responder = OS `external/musllibc`; guest fixture = Alpine `src/test/musl-x86_64`, host-prebuilt `.bin`).

**Verification model (read before starting):** This is on-target seL4 code — there is no unit-test harness. The "test" for each behavioral task is a **fresh-image headless boot + serial-log eyeball** (the established sotOs pattern; see memory `eyeball-observability-output` and `sandbox-smoke-baseline`). Success is **regression-delta vs the v0.53.0 parent**, NOT exit 0. The three new gate lines are the proof; the 2b/bytepipe/self-test lines must still fire (no regression). Boot depth varies run-to-run — judge by the gate lines + clean POWEROFF + no rootserver fault, not by total line count.

---

## File Structure

| File | Change | Responsibility |
|---|---|---|
| `src/net-phantom/main.c` | Modify (struct ~L53-61; pump branch ~L183-232) | Responder: add `app_replied`; in the TLS pump, after feeding recvrec, service `recvapp` (log beacon) + once-per-session `sendapp`(persona)+`flush`; existing sendrec drain carries the encrypted reply to p2c. |
| `src/test/sotOs-tls-probe/tls_probe.c` | Modify (tail ~L73-83) | Client: after the handshake completes, `sendapp`(beacon)+`flush`, pump records, `recvapp`(verify the decrypted persona). |
| `src/test/sotOs-tls-probe/tls_probe.bin` | Rebuild (host · `make -f Makefile.fixture`) | The committed guest binary. **`*.bin` is gitignored → `git add -f`.** |
| `src/test/sotOs-tls-probe/README.md` | Modify | Update the Stage description: app-data round-trip is now part of the fixture. |
| `docs/superpowers/plans/...` / spec | (this plan) | — |

**Branch:** `sotnet-tls-bearssl-2c` (already created off `main` @ v0.53.0). `main` stays at v0.53.0 until 2c ships as its own super-PR. Do NOT commit to `main` directly.

---

## Task C1: Responder app-data (recvapp log + once-per-session sendapp persona)

**Files:**
- Modify: `src/net-phantom/main.c` (struct `tls_sess_t` ~L53-61; init in `tls_sess_get` ~L82; TLS pump branch ~L183-232)

- [ ] **Step 1: Add the `app_replied` one-shot guard to the session struct**

In `src/net-phantom/main.c`, the `tls_sess_t` definition (~L53-61) currently is:

```c
typedef struct {
    int      used;
    int      announced;            /* logged "handshake complete" once */
    uint32_t pid, dst_ip_be;
    uint16_t dst_port_be;
    uint32_t last_seen;            /* LRU tick */
    br_ssl_server_context sc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
} tls_sess_t;
```

Add `app_replied` right after `announced`:

```c
typedef struct {
    int      used;
    int      announced;            /* logged "handshake complete" once */
    int      app_replied;          /* γ-3-γ-2c · sent the persona reply once */
    uint32_t pid, dst_ip_be;
    uint16_t dst_port_be;
    uint32_t last_seen;            /* LRU tick */
    br_ssl_server_context sc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
} tls_sess_t;
```

- [ ] **Step 2: Reset `app_replied` on (re)init of an LRU/free slot**

In `tls_sess_get` (~L82), the slot-init line currently is:

```c
    s->used = 1; s->announced = 0;
```

Change it to also clear the new guard (so a reused slot does not suppress its reply):

```c
    s->used = 1; s->announced = 0; s->app_replied = 0;
```

- [ ] **Step 3: Service the decrypted app stream in the TLS pump**

In the `else if (g_bytepipe_ready && got > 0)` branch, the code currently feeds the client flight into recvrec, then immediately drains sendrec. Locate the end of the recvrec feed loop and the start of the sendrec drain (~L189-201):

```c
                    tls_sess_t *s = tls_sess_get(pid, dst_ip_be, dst_port_be);
                    br_ssl_engine_context *eng = &s->sc.eng;
                    uint32_t fed = 0;
                    while (fed < got) {
                        size_t rlen = 0;
                        unsigned char *rbuf = br_ssl_engine_recvrec_buf(eng, &rlen);
                        if (rlen == 0) break;        /* engine must flush output first */
                        size_t n = (got - fed < rlen) ? (size_t)(got - fed) : rlen;
                        memcpy(rbuf, c2p_rx + fed, n);
                        br_ssl_engine_recvrec_ack(eng, n);
                        fed += (uint32_t)n;
                    }
                    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
```

Insert the app-data service block **between** the recvrec feed loop and the `bytepipe_ring_t *p2c = ...` line — i.e. right after the closing `}` of the `while (fed < got)` loop:

```c
                    /* γ-3-γ-2c · service the decrypted application stream on top
                     * of the proven record pump. The client's encrypted beacon
                     * record was just fed into recvrec; the engine has decrypted
                     * it, so recvapp now yields the plaintext (deception
                     * evidence). Reply once with the persona "tasking", encrypted
                     * via sendapp + flush; the existing sendrec drain below carries
                     * those records to p2c in this same iteration. */
                    {
                        size_t alen = 0;
                        unsigned char *abuf = br_ssl_engine_recvapp_buf(eng, &alen);
                        if (abuf && alen > 0) {
                            char beacon[41];
                            uint32_t bn = alen < 40 ? (uint32_t)alen : 40;
                            memcpy(beacon, abuf, bn);
                            beacon[bn] = '\0';
                            printf("[phantom-srv] TLS app-data rx · pid=%u '%s'\n",
                                   pid, beacon);
                            br_ssl_engine_recvapp_ack(eng, alen);

                            if (!s->app_replied) {
                                char banner[128], body[256];
                                if (persona_get_payload(dst_ip_be, dst_port_be,
                                                        banner, sizeof banner,
                                                        body,   sizeof body) != 0) {
                                    /* persona miss → short fixed body so the
                                     * round-trip still completes (spec error path) */
                                    strcpy(body, "sotos-phantom: ack\n");
                                }
                                size_t blen = strlen(body), off = 0;
                                while (off < blen) {
                                    size_t wlen = 0;
                                    unsigned char *wbuf =
                                        br_ssl_engine_sendapp_buf(eng, &wlen);
                                    if (!wbuf || wlen == 0) break; /* not writable yet */
                                    size_t n = (blen - off < wlen)
                                               ? (blen - off) : wlen;
                                    memcpy(wbuf, body + off, n);
                                    br_ssl_engine_sendapp_ack(eng, n);
                                    off += n;
                                }
                                br_ssl_engine_flush(eng, 0);
                                s->app_replied = 1;
                                printf("[phantom-srv] TLS app-data tx · pid=%u persona %zu B (encrypted)\n",
                                       pid, blen);
                            }
                        }
                    }
                    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
```

Leave the rest of the branch (the sendrec drain loop, the `announced` handshake-complete log, and the `terr` error check) **unchanged** — the sendrec drain now also pushes the encrypted app-data records to p2c, and the error check still drops the slot on any engine error (covers a recvapp/sendapp failure too, per the spec error path).

- [ ] **Step 4: Build — verify the responder compiles**

Run: `cd /home/lkz/sotOs && just build 2>&1 | tail -30`

Expected: build completes; `src/net-phantom/main.c` compiles with no error (it links BearSSL `recvapp_buf`/`recvapp_ack`/`sendapp_buf`/`sendapp_ack`/`flush`, all in the already-linked `bearssl` lib). A successful build ends without a CMake/ninja error and (re)produces `build/images/sotfs.img`. If you see `implicit declaration of function 'br_ssl_engine_recvapp_buf'`, confirm `#include <bearssl.h>` is present (~L48) — it already is.

- [ ] **Step 5: Commit**

```bash
cd /home/lkz/sotOs
git add src/net-phantom/main.c
git commit -m "feat(sotnet): responder TLS app-data — recvapp(log beacon) + once-per-session sendapp(persona)

γ-3-γ-2c task C1. Layers the BearSSL application-data API on the 2b
record pump: after feeding the client flight into recvrec, service
recvapp (log the decrypted beacon · deception evidence) and, once per
session (app_replied guard), reply with the persona body via
sendapp+flush — the existing sendrec drain carries the encrypted
records to p2c. Persona miss falls back to a short fixed body.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C2: Client app-data (post-handshake sendapp beacon → pump → recvapp verify) + rebuild `.bin`

**Files:**
- Modify: `src/test/sotOs-tls-probe/tls_probe.c` (the tail, ~L73-83)
- Modify: `src/test/sotOs-tls-probe/README.md`
- Rebuild: `src/test/sotOs-tls-probe/tls_probe.bin` (host · `make -f Makefile.fixture`)

- [ ] **Step 1: Replace the handshake-only tail with handshake + app-data round-trip**

In `src/test/sotOs-tls-probe/tls_probe.c`, the current tail (~L73-83) is:

```c
    int err = br_ssl_engine_last_error(&cc.eng);
    unsigned st = br_ssl_engine_current_state(&cc.eng);
    if ((st & BR_SSL_SENDAPP) && err == 0) {
        br_ssl_session_parameters sp;
        br_ssl_engine_get_session_parameters(&cc.eng, &sp);
        printf("[tls-probe] handshake OK · suite=0x%04x\n", (unsigned)sp.cipher_suite);
        return 0;
    }
    printf("[tls-probe] handshake FAILED · err=%d state=0x%x\n", err, st);
    return 1;
}
```

Replace it with (keep the handshake-OK log as the 2b regression line, then add the 2c app-data phase):

```c
    int err = br_ssl_engine_last_error(&cc.eng);
    unsigned st = br_ssl_engine_current_state(&cc.eng);
    if (!((st & BR_SSL_SENDAPP) && err == 0)) {
        printf("[tls-probe] handshake FAILED · err=%d state=0x%x\n", err, st);
        return 1;
    }
    br_ssl_session_parameters sp;
    br_ssl_engine_get_session_parameters(&cc.eng, &sp);
    printf("[tls-probe] handshake OK · suite=0x%04x\n", (unsigned)sp.cipher_suite);

    /* γ-3-γ-2c · encrypted app-data round-trip over the established session.
     * Send a beacon, flush, then pump records (same blocking send()/recv() as
     * the handshake · they cross the byte-pipe to the responder) until the
     * responder's encrypted persona reply has been decrypted. */
    static const char beacon[] = "BEACON sotos-probe v1";
    {
        size_t off = 0, blen = sizeof(beacon) - 1;
        while (off < blen) {
            size_t wlen; unsigned char *wbuf = br_ssl_engine_sendapp_buf(&cc.eng, &wlen);
            if (!wbuf || wlen == 0) break;
            size_t n = (blen - off < wlen) ? (blen - off) : wlen;
            memcpy(wbuf, beacon + off, n);
            br_ssl_engine_sendapp_ack(&cc.eng, n);
            off += n;
        }
        br_ssl_engine_flush(&cc.eng, 0);
    }

    char got[64]; int gotlen = -1;
    for (;;) {
        unsigned s2 = br_ssl_engine_current_state(&cc.eng);
        if (s2 & BR_SSL_CLOSED) break;
        if (s2 & BR_SSL_RECVAPP) {                /* responder's decrypted reply */
            size_t len; unsigned char *abuf = br_ssl_engine_recvapp_buf(&cc.eng, &len);
            gotlen = (int)(len < sizeof(got) - 1 ? len : sizeof(got) - 1);
            memcpy(got, abuf, gotlen);
            got[gotlen] = '\0';
            br_ssl_engine_recvapp_ack(&cc.eng, len);
            break;
        }
        if (s2 & BR_SSL_SENDREC) {                /* push our encrypted beacon out first */
            size_t len; unsigned char *buf = br_ssl_engine_sendrec_buf(&cc.eng, &len);
            int w = (int)send(fd, buf, len, 0);
            if (w <= 0) break;
            br_ssl_engine_sendrec_ack(&cc.eng, (size_t)w);
            continue;
        }
        if (s2 & BR_SSL_RECVREC) {                /* pull the reply record (spin-yield EOF) */
            size_t len; unsigned char *buf = br_ssl_engine_recvrec_buf(&cc.eng, &len);
            int r = (int)recv(fd, buf, len, 0);
            if (r <= 0) break;
            br_ssl_engine_recvrec_ack(&cc.eng, (size_t)r);
            continue;
        }
        break;
    }

    if (gotlen > 0) {
        printf("[tls-probe] app-data OK · got '%s'\n", got);
        return 0;
    }
    printf("[tls-probe] app-data FAILED · state=0x%x err=%d\n",
           br_ssl_engine_current_state(&cc.eng), br_ssl_engine_last_error(&cc.eng));
    return 1;
}
```

Note the pump check order — `RECVAPP` first (exit when the reply is decrypted), then `SENDREC` (flush our beacon out before blocking on recv), then `RECVREC` (read the reply; the spin-yield recv returns 0/EOF on timeout → graceful `app-data FAILED`, no boot hang).

- [ ] **Step 2: Rebuild the committed guest binary on the host**

Run: `cd /home/lkz/sotOs/src/test/sotOs-tls-probe && make -f Makefile.fixture`

Expected: `built tls_probe.bin (NNNNN bytes)` (a few hundred KB — BearSSL + musl, statically linked). If `make` reports `external/bearssl` missing, run `cd /home/lkz/sotOs && ./bootstrap.sh` first (it fetches BearSSL 0.6 into the gitignored `external/`).

- [ ] **Step 3: Smoke the fixture natively (raw-syscall static ELF runs on the host)**

Run: `cd /home/lkz/sotOs/src/test/sotOs-tls-probe && ./tls_probe.bin; echo "exit=$?"`

Expected: it prints `[tls-probe] socket failed` or `connect failed` and a non-zero exit — that is FINE and EXPECTED. Natively there is no byte-pipe/responder, so the socket/connect path fails immediately; this only confirms the ELF loads and runs (no SIGILL/SIGSEGV from a bad build). The real verification is the on-target boot in Task C3. Do NOT treat the native non-zero exit as a failure.

- [ ] **Step 4: Update the fixture README**

In `src/test/sotOs-tls-probe/README.md`, the second paragraph currently reads:

```
Stage 1 (current) is a BearSSL **build smoke**: it hashes `"abc"` and prints the
SHA-256 digest, proving BearSSL links + runs in a guest. Stage 2 (γ-3-γ-2b
task 4) replaces `main()` with the real `br_ssl_client` handshake.
```

Replace that paragraph with:

```
The fixture drives a real `br_ssl_client`: handshake (γ-3-γ-2b) then an
encrypted app-data round-trip (γ-3-γ-2c) — it sends the beacon
`"BEACON sotos-probe v1"`, then decrypts + verifies the responder's encrypted
persona reply. Proofs: `[tls-probe] handshake OK · suite=0x...` then
`[tls-probe] app-data OK · got '...'`.
```

- [ ] **Step 5: Commit (force-add the gitignored `.bin`)**

```bash
cd /home/lkz/sotOs
git add src/test/sotOs-tls-probe/tls_probe.c src/test/sotOs-tls-probe/README.md
git add -f src/test/sotOs-tls-probe/tls_probe.bin
git commit -m "feat(sotnet): tls-probe app-data — sendapp(beacon)+pump+recvapp(verify)

γ-3-γ-2c task C2. After the handshake completes, the client sends the
encrypted beacon \"BEACON sotos-probe v1\", flushes, pumps records over
the byte-pipe, and decrypts + verifies the responder's encrypted persona
reply (recvapp). Pump checks RECVAPP→SENDREC→RECVREC; the spin-yield recv
EOF makes a missing reply a graceful failure, not a boot hang. Rebuilt
tls_probe.bin (git add -f · *.bin is gitignored).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

Verify the binary actually landed in the commit (the `*.bin` gitignore gotcha bit 2b):

Run: `git show HEAD:src/test/sotOs-tls-probe/tls_probe.bin | wc -c`
Expected: the byte count printed by `make` in Step 2 (NOT 0). If it is 0, the `git add -f` was missed — `git add -f ...bin && git commit --amend --no-edit`.

---

## Task C3: Boot verification, regression-delta, docs, super-PR + tag

**Files:**
- Modify: `docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2c-design.md` (status → SHIPPED)
- Modify: memory `project_sotnet_phantom.md` + `MEMORY.md` (record v0.54.0)

- [ ] **Step 1: Fresh image build**

Run: `cd /home/lkz/sotOs && rm -f build/images/sotfs.img && just build 2>&1 | tail -20`
Expected: clean build; `build/images/sotfs.img` regenerated (a stale image silently boots old binaries — always fresh-build before a gate boot; see memory `sandbox-smoke-baseline`).

- [ ] **Step 2: Headless boot to a known log path**

Run: `cd /home/lkz/sotOs && just run-headless 90 /tmp/2c-boot.log` (allow more time — the fixture now does a full handshake + app-data round-trip after boot reaches the demo phase). If the operator's QEMU is holding the image write-lock, the build/boot will block — **ask the operator to exit their QEMU; NEVER `pkill` it** (memory `feedback_qemu_writelock`).

- [ ] **Step 3: Eyeball the gate `PHANTOM·tls` — the three new lines**

Run: `grep -nE 'TLS app-data (rx|tx)|app-data OK|handshake (OK|complete)|suite=0x' /tmp/2c-boot.log`

Expected (the gate is the conjunction of these three NEW lines, in addition to the 2b handshake lines):
```
[phantom-srv] TLS app-data rx · pid=… 'BEACON sotos-probe v1'
[phantom-srv] TLS app-data tx · pid=… persona NN B (encrypted)
[tls-probe] app-data OK · got '…'
```
The decrypted beacon at the responder proves the client→responder encrypted leg; the `app-data OK` at the client proves the responder→client encrypted leg. Read the actual lines (do not trust a substring count) — confirm the beacon text is exactly `BEACON sotos-probe v1` and the client's `got '...'` is a non-empty persona prefix. If `app-data FAILED` appears instead, capture the `state=`/`err=` and debug before shipping (do NOT tag).

- [ ] **Step 4: Regression-delta vs v0.53.0 — the 2b/bytepipe/self-test lines still fire**

Run: `grep -nE 'self-handshake OK|SOTNET·bytepipe OK|TLS handshake complete|TLS session open|POWEROFF|rootserver|fault' /tmp/2c-boot.log`

Expected: the 2a self-handshake (`[bearssl] self-handshake OK · suite=0x009c`), the bytepipe echo (`SOTNET·bytepipe OK`), the 2b handshake-complete (`[phantom-srv] TLS handshake complete · ... suite=0x009c`), and a clean `POWEROFF` all present; NO unexpected `rootserver fault`. Known-flaky tails (a `deriving-cap` ~15 or a lone `lucas` VMFault ~22) are pre-existing noise, not a 2c regression — compare against a v0.53.0 baseline boot if in doubt. Judge by **delta vs parent**, not exit 0.

- [ ] **Step 5: Update the spec status and memory**

In `docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2c-design.md`, change the status line:

```
> **Status**: DESIGNED · operator-approved (2026-05-30) · execution-ready.
```
to:
```
> **Status**: SHIPPED · v0.54.0-sotnet-tls-appdata (2026-05-30). γ-3-γ-2 arc complete.
```

Then update memory `~/.claude/projects/-home-lkz-sotOs/memory/project_sotnet_phantom.md` to record: γ-3-γ-2c SHIPPED v0.54.0 (bidirectional encrypted app-data · recvapp beacon at responder + sendapp persona / client sendapp beacon + recvapp verify · gate PHANTOM·tls · `app_replied` one-shot guard · reused 2b machinery · regression-delta 0). Note the γ-3-γ-2 arc (2a/2b/2c) is now complete; next is γ-3-γ-3 (per the standing order, or whatever the operator chooses). Add/refresh the matching one-line pointer in `MEMORY.md` (no new file needed — append to the existing `project_sotnet_phantom.md` entry's hook).

- [ ] **Step 6: Commit docs + memory**

```bash
cd /home/lkz/sotOs
git add docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2c-design.md
git commit -m "docs(sotnet): mark γ-3-γ-2c SHIPPED · v0.54.0 · arc complete

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```
(Memory files live under `~/.claude/...`, outside the repo — they are not committed; just write them.)

- [ ] **Step 7: Super-PR — squash the arc onto `main` + annotated tag + push + prune**

This follows the established stacked-PR super-PR workflow (memory `project_release_workflow`). Confirm the gate + regression-delta passed (Steps 3-4) BEFORE this step — main must stay pristine until 2c is verified.

```bash
cd /home/lkz/sotOs
git checkout main
git merge --squash sotnet-tls-bearssl-2c
git commit -m "feat(sotnet): TLS app-data · v0.54.0-sotnet-tls-appdata · super-PR

γ-3-γ-2c — bidirectional encrypted application data over the TLS 1.2
session built in 2b. The sandboxed tls-probe sends an encrypted beacon
the internal responder decrypts + logs; the responder replies with an
encrypted persona body the client decrypts + verifies. Every byte
crosses the γ-3-γ-1 byte-pipe; suite 0x009c. Completes the γ-3-γ-2 arc
(2a engine · 2b handshake · 2c app-data). Defensive honeypot — a
contained sample believes it holds a live encrypted session.

Gate PHANTOM·tls: TLS app-data rx (beacon decrypted at responder) ·
TLS app-data tx (persona encrypted) · client app-data OK. Regression
-delta 0 vs v0.53.0 (self-handshake, bytepipe echo, 2b handshake,
clean POWEROFF all intact).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
git tag -a v0.54.0-sotnet-tls-appdata -m "sotNet γ-3-γ-2c · encrypted TLS app-data · arc γ-3-γ-2 complete"
git push origin main --tags
```

Then prune the feature branch:
```bash
git branch -D sotnet-tls-bearssl-2c
```

- [ ] **Step 8: Confirm `main` carries the rebuilt `.bin`**

Run: `git show HEAD:src/test/sotOs-tls-probe/tls_probe.bin | wc -c`
Expected: the same non-zero byte count as Task C2 Step 5 (the squash must preserve the force-added binary). If 0, the binary was lost in the squash — restore it (`git checkout <feature-sha> -- ...bin && git add -f && git commit --amend`) before considering the arc shipped.

---

## Self-Review

**1. Spec coverage** (against `2026-05-30-sotnet-tls-bearssl-2c-design.md`):
- C1 responder recvapp(log)/sendapp(persona)/flush + `app_replied` guard → **Task C1** (Steps 1-3). ✓
- Persona miss → short fixed body → C1 Step 3 (`strcpy(body, "sotos-phantom: ack\n")`). ✓
- C2 client post-handshake sendapp(beacon)+flush, pump, recvapp(verify) + rebuild `.bin` → **Task C2**. ✓
- Client graceful failure on no reply (spin-yield EOF → `app-data FAILED`, no hang) → C2 Step 1 (`r <= 0 break`). ✓
- Gate `PHANTOM·tls` (three lines) → C3 Step 3. ✓
- Regression-delta vs v0.53.0 (self-handshake, bytepipe, 2b handshake, POWEROFF) → C3 Step 4. ✓
- Docs + super-PR + tag `v0.54.0-sotnet-tls-appdata` → C3 Steps 5-8. ✓
- Non-goals (close_notify, re-keying, multi-message, Python `_ssl`) → correctly absent from all tasks. ✓
- One-shot `app_replied` resets on slot reuse → C1 Step 2 (reset alongside `announced`). ✓
- App-buffer chunking for >buffer body → C1 Step 3 + C2 Step 1 both loop `sendapp_buf` defensively (body <256 B → one chunk in practice). ✓

**2. Placeholder scan:** No TBD/TODO/"handle errors"/"similar to" — every code step carries complete, copy-pasteable code and exact paths/commands. ✓

**3. Type consistency:** `app_replied` (int) declared C1-S1, reset C1-S2, read/set C1-S3 — consistent. BearSSL symbols used (`br_ssl_engine_recvapp_buf`/`_ack`, `sendapp_buf`/`_ack`, `br_ssl_engine_flush`, `BR_SSL_RECVAPP`/`SENDAPP`/`SENDREC`/`RECVREC`/`CLOSED`, `current_state`, `last_error`, `get_session_parameters`) all exist in BearSSL 0.6 and are already linked (2b). `persona_get_payload(ip,port,banner,sz,body,sz)→0 on success` matches the existing call at main.c ~L235. Gate log strings match the spec verbatim. ✓
