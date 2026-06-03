# SSH Channel Layer (Phase A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.
> Spec: `docs/superpowers/specs/2026-06-03-ssh-interactive-honey-shell-design.md` (Phase A).
> Parent: main = v0.82.0. Branch: `ssh-shell`. One super-PR → `v0.83.0-ssh-channel`.

**Goal:** A real `ssh -tt` to the honeypot's `:22`, after 1–2 failed password attempts, logs in,
opens a session channel + pty + shell, and gets its typed bytes **echoed back** over the encrypted
SSH transport. (Phase B replaces the echo with a real busybox.)

**Architecture:** Extend `consume()` in `src/net-phantom/ssh_transport.c` — all in net-phantom,
no orch/cross-process work yet. Add per-conn auth-fail counting (accept on the 3rd attempt), the
RFC 4254 connection protocol (CHANNEL_OPEN→CONFIRMATION, CHANNEL_REQUEST pty-req/shell→SUCCESS,
GLOBAL_REQUEST→FAILURE, WINDOW_ADJUST), and a CHANNEL_DATA echo. Reuses the ζ codec
(`ssh_emit`/`ssh_next_packet`) + the `ssh_put_*`/`be32` wire helpers.

**Tech stack:** SSH-2.0 connection protocol (RFC 4254), the ζ AES-CTR/HMAC codec, `ssh_wire.c` encoders.

---

## File structure

- `include/net-phantom/ssh_transport.h` — new `ssh_conn_t` fields + SSH connection-protocol msg #defines.
- `src/net-phantom/ssh_transport.c` — auth-accept + channel handlers + echo in `consume()`; new
  `emit_userauth_success` + small channel-reply helpers.
- `tools/ssh-shell-gate.sh` — Phase A gate (real `ssh -tt`, scripted, asserts fails→login→channel→echo).

Reference (read first): `consume()` at `ssh_transport.c:290-360` (the packet loop +
USERAUTH_REQUEST handler); `emit_userauth_failure` (`:278`); `ssh_emit` (`:67`); the wire helpers in
`include/net-phantom/ssh_wire.h` (`ssh_put_byte/u32/bytes/string/cstr`, `be32`, `SSH_WIRE_ERR`);
the existing SSH_MSG #defines + `SSH_PHASE_*` enum in `ssh_transport.h`.

---

### Task 1: ssh_conn_t fields + connection-protocol msg constants

**Files:** `include/net-phantom/ssh_transport.h`.

- [ ] **Step 1: Add the msg #defines** after `#define SSH_MSG_USERAUTH_BANNER 53`:
```c
#define SSH_MSG_USERAUTH_SUCCESS       52
#define SSH_MSG_GLOBAL_REQUEST         80
#define SSH_MSG_REQUEST_FAILURE        82
#define SSH_MSG_CHANNEL_OPEN           90
#define SSH_MSG_CHANNEL_OPEN_CONFIRM   91
#define SSH_MSG_CHANNEL_OPEN_FAILURE   92
#define SSH_MSG_CHANNEL_WINDOW_ADJUST  93
#define SSH_MSG_CHANNEL_DATA           94
#define SSH_MSG_CHANNEL_EOF            96
#define SSH_MSG_CHANNEL_CLOSE          97
#define SSH_MSG_CHANNEL_REQUEST        98
#define SSH_MSG_CHANNEL_SUCCESS        99
#define SSH_MSG_CHANNEL_FAILURE        100
```

- [ ] **Step 2: Add `ssh_conn_t` fields** (in the struct, after `pl[SSH_PL_MAX]`):
```c
    uint8_t  auth_fails;     /* password attempts rejected so far (accept on the 3rd) */
    uint8_t  shell_active;   /* a "shell"/"exec" CHANNEL_REQUEST succeeded */
    uint32_t peer_chan;      /* the client's sender-channel id (recipient for our channel msgs) */
    uint32_t peer_window;    /* client's advertised receive window (we decrement as we send DATA) */
```
  (`our_chan` is always 0 — we only ever have one channel; hardcode 0 in replies.)

- [ ] **Step 3: Build.** `ps -C qemu-system-x86_64 --no-headers` first (BLOCKED if operator QEMU).
  `just build`. Expected: clean (header-only change).

- [ ] **Step 4: Commit.** `feat(ssh): channel-protocol msg constants + conn fields`.

---

### Task 2: Bounded wire-readers + auth — accept after 2 failures

**Files:** `src/net-phantom/ssh_transport.c`.

> **5-critic blocker (wire-parse, high-confidence):** every `be32` length in the payload walk is
> attacker-controlled; naive `q += 4 + len` integer-WRAPS on a hostile length (e.g. `0xFFFFFFFB`),
> bypassing later `pllen` checks → OOB read. ALL parsing below MUST go through bounded readers.

- [ ] **Step 0: Add wrap-safe bounded readers** near the top of `ssh_transport.c` (static):
```c
/* Bounded SSH-wire readers over pl[0..pllen). Each advances *off and returns 0,
 * or -1 if the field would read past pllen (wrap-safe). */
static int ssh_rd_u32(const uint8_t *pl, uint32_t pllen, uint32_t *off, uint32_t *v) {
    uint32_t o = *off;
    if (o > pllen || pllen - o < 4) return -1;       /* o<=pllen first, so pllen-o can't wrap */
    *v = be32(pl + o); *off = o + 4; return 0;
}
static int ssh_rd_byte(const uint8_t *pl, uint32_t pllen, uint32_t *off, uint8_t *v) {
    uint32_t o = *off;
    if (o >= pllen) return -1;
    *v = pl[o]; *off = o + 1; return 0;
}
/* string = u32 len + len bytes. Sets *ptr/*len, advances *off past the body. */
static int ssh_rd_str(const uint8_t *pl, uint32_t pllen, uint32_t *off,
                      const uint8_t **ptr, uint32_t *len) {
    uint32_t o = *off, n;
    if (ssh_rd_u32(pl, pllen, &o, &n) != 0) return -1;
    if (n > pllen - o) return -1;                    /* o<=pllen (rd_u32 advanced ≤pllen) → no wrap */
    *ptr = pl + o; *len = n; *off = o + n; return 0;
}
```

- [ ] **Step 1: Add `emit_userauth_success`** next to `emit_userauth_failure` (`:278`):
```c
/* USERAUTH_SUCCESS = byte 52 (no fields). */
static uint32_t emit_userauth_success(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint8_t pl[4]; uint32_t p = 0;
    p = ssh_put_byte(pl, p, sizeof pl, SSH_MSG_USERAUTH_SUCCESS);
    if (p == SSH_WIRE_ERR) { c->aborted = 1; return 0; }
    return ssh_emit(c, out, outmax, pl, p);
}
```

- [ ] **Step 2: Replace the USERAUTH_REQUEST handler** in `consume()`. The current branch
  unconditionally calls `emit_userauth_failure`. The packet payload is
  `byte 50 || string user || string service || string method || …`. Parse the method name; the
  client's first probe uses method `"none"` (always fail it to advertise "password"); count only
  `"password"` attempts; accept on the 3rd. Replace:
```c
        } else if (msg == SSH_MSG_USERAUTH_REQUEST && c->recv_enc) {
            if (c->phase != SSH_PHASE_AUTH) {
                c->phase = SSH_PHASE_AUTH;
                printf("[phantom-srv] inbound SSH userauth · conn=%u\n", (unsigned)c->conn_id);
            }
            /* byte 50 || string user || string service || string method [|| bool || string pw].
             * All reads via the bounded helpers (wrap-safe). */
            uint32_t q = 1;
            const uint8_t *user = NULL, *method = NULL, *pw = NULL;
            uint32_t ulen = 0, svlen = 0, mlen = 0, pwlen = 0; uint8_t pwbool = 0;
            const uint8_t *svc = NULL;
            int is_password = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &user, &ulen) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &svc, &svlen) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &method, &mlen) == 0) {
                is_password = (mlen == 8 && memcmp(method, "password", 8) == 0);
                /* honeypot credential capture: bounded user + (password only) cleartext pw. */
                if (is_password &&
                    ssh_rd_byte(c->pl, c->pllen, &q, &pwbool) == 0 &&
                    ssh_rd_str (c->pl, c->pllen, &q, &pw, &pwlen) == 0) {
                    int ul = ulen > 64 ? 64 : (int)ulen;
                    int pl_ = pwlen > 64 ? 64 : (int)pwlen;
                    printf("[phantom-srv] SSH cred conn=%u user=%.*s pass=%.*s\n",
                           (unsigned)c->conn_id, ul, user, pl_, pw);
                }
            }
            if (is_password && c->auth_fails >= 2) {
                off += emit_userauth_success(c, out + off, outmax - off);  /* 3rd attempt → in */
            } else {
                if (is_password) c->auth_fails++;
                off += emit_userauth_failure(c, out + off, outmax - off);   /* none/early → fail */
            }
        }
```

- [ ] **Step 3: Build.** (`ps -C` guard.) `just build`. Expected: clean.

- [ ] **Step 4: Commit.** `feat(ssh): accept password auth after 2 failures (+ credential capture)`.

---

### Task 3: Connection protocol — CHANNEL_OPEN / REQUEST / GLOBAL_REQUEST / WINDOW_ADJUST

**Files:** `src/net-phantom/ssh_transport.c`.

- [ ] **Step 1: Add channel-reply handlers** to the `consume()` packet loop, AFTER the
  USERAUTH_REQUEST branch (all gated on `c->recv_enc`):
```c
        } else if (msg == SSH_MSG_GLOBAL_REQUEST && c->recv_enc) {
            /* byte 80 || string request-name || bool want_reply [|| ...] · we want no globals. */
            uint32_t q = 1; const uint8_t *rn; uint32_t rnlen; uint8_t want = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &rn, &rnlen) == 0)
                (void)ssh_rd_byte(c->pl, c->pllen, &q, &want);
            if (want) {
                uint8_t rep[4]; uint32_t r = ssh_put_byte(rep, 0, sizeof rep, SSH_MSG_REQUEST_FAILURE);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_OPEN && c->recv_enc) {
            /* byte 90 || string chan-type || u32 sender-chan || u32 init-window || u32 max-pkt */
            uint32_t q = 1; const uint8_t *ct; uint32_t ctlen, sender = 0, win = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &ct, &ctlen) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &sender) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &win) == 0) {
                c->peer_chan = sender; c->peer_window = win;
                /* CONFIRMATION: recipient=peer, sender=0, our window 1 MiB, max packet 32 KiB */
                uint8_t rep[20]; uint32_t r = 0;
                r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_OPEN_CONFIRM);
                r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                r = ssh_put_u32 (rep, r, sizeof rep, 0);
                r = ssh_put_u32 (rep, r, sizeof rep, 0x00100000);
                r = ssh_put_u32 (rep, r, sizeof rep, 0x00008000);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_REQUEST && c->recv_enc) {
            /* byte 98 || u32 recipient || string req-type || bool want_reply [|| type-specific] */
            uint32_t q = 1, recip = 0; const uint8_t *rtype; uint32_t rtlen; uint8_t want = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &rtype, &rtlen) == 0) {
                (void)ssh_rd_byte(c->pl, c->pllen, &q, &want);
                int is_shell = (rtlen == 5 && memcmp(rtype, "shell", 5) == 0) ||
                               (rtlen == 4 && memcmp(rtype, "exec", 4) == 0);
                if (is_shell) c->shell_active = 1;
                if (want) {  /* pty-req / shell / exec / env / window-change → SUCCESS */
                    uint8_t rep[8]; uint32_t r = 0;
                    r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_SUCCESS);
                    r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                    if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                        if (!n) { c->aborted = 1; return off; } off += n; }
                }
            }
        } else if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST && c->recv_enc) {
            uint32_t q = 1, recip = 0, add = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &add) == 0)
                c->peer_window += add;   /* client granted us more send room */
        }
```

- [ ] **Step 2: Build.** (`ps -C` guard.) `just build`. Expected: clean.

- [ ] **Step 3: Commit.** `feat(ssh): connection protocol — channel open / request / global / window`.

---

### Task 4: CHANNEL_DATA echo (Phase A milestone) + EOF/CLOSE teardown

**Files:** `src/net-phantom/ssh_transport.c`.

- [ ] **Step 1: Add the CHANNEL_DATA echo + teardown handlers** after the WINDOW_ADJUST branch:
```c
        } else if (msg == SSH_MSG_CHANNEL_DATA && c->recv_enc) {
            /* byte 94 || u32 recipient || string data.  Phase A: echo `data` back as our own
             * CHANNEL_DATA to the client's channel (proves the encrypted channel round-trips).
             * Phase B replaces this with the busybox shell_in/shell_out rings. */
            uint32_t q = 1, recip = 0; const uint8_t *data = NULL; uint32_t dlen = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &data, &dlen) == 0 &&
                dlen > 0 && dlen <= 1024) {
                uint8_t rep[1024 + 16]; uint32_t r = 0;
                r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_CHANNEL_DATA);
                r = ssh_put_u32   (rep, r, sizeof rep, c->peer_chan);
                r = ssh_put_string(rep, r, sizeof rep, data, dlen);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_EOF && c->recv_enc) {
            /* client signalled no-more-data; nothing to flush in Phase A. */
        } else if (msg == SSH_MSG_CHANNEL_CLOSE && c->recv_enc) {
            uint8_t rep[8]; uint32_t r = 0;
            r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_CLOSE);
            r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
            if (r != SSH_WIRE_ERR) {
                uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (!n) { c->aborted = 1; return off; } off += n;
            }
            c->shell_active = 0;
        }
```

- [ ] **Step 2: Build.** (`ps -C` guard.) `just build`. Expected: clean.

- [ ] **Step 3: Commit.** `feat(ssh): CHANNEL_DATA echo + EOF/CLOSE teardown (Phase A milestone)`.

---

### Task 5: Phase A gate (CONTROLLER-run)

**Files:** `tools/ssh-shell-gate.sh`.

- [ ] **Step 1: Gate script.** Model on `tools/ssh-auth-gate.sh`. It boots the honeypot
  (`run-honeypot` style, NO pkill — `ps -C` guard, BLOCKED if operator QEMU), waits for the `:22`
  LISTEN marker, then drives ONE `ssh` (the responder is one-shot per boot):
```bash
sshpass -p hunter2 ssh -tt -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=3 \
  root@127.0.0.1 <<< $'echo SOTMARKER-$((1+1))\n'
```
  `-tt` forces a pty (so the client sends pty-req + shell); `NumberOfPasswordPrompts=3` lets the
  client retry past the 2 rejections. Capture client stderr/stdout + the serial log. Assert
  (`LC_ALL=C grep -a`): the serial shows `[phantom-srv] SSH cred conn=` (credential capture) AND
  the client side reaches an open channel (it stops getting "Permission denied" by the 3rd prompt)
  AND the echoed `SOTMARKER-2`-style bytes come back. `tools/ssh_probe.py` still PASSES (host-key
  signature unbroken). If `ssh` exits before auth → the SUCCESS/channel encoding is off.

- [ ] **Step 2 (CONTROLLER):** `ps -C qemu-system-x86_64 --no-headers` (BLOCKED if operator QEMU).
  `rm build/images/sotfs.img && just build` if a stale binstore may shadow net-phantom. Run the
  gate. Judge by regression-delta (the existing ζ `ssh-auth-gate.sh` may now show "Authenticated"
  instead of "Permission denied" — that's the intended change, note it). Triage: client hangs after
  auth → CHANNEL_OPEN_CONFIRMATION window/encoding; no echo → CHANNEL_DATA framing/segmentation.

- [ ] **Step 3:** Commit `tools/ssh-shell-gate.sh`.

---

### Task 6: Super-PR + tag + memory

- [ ] Push `ssh-shell`; PR → main; squash-merge; tag `v0.83.0-ssh-channel`.
- [ ] Memory: update `project_ssh_transport` (Phase A: auth-accept + RFC 4254 channel layer +
  CHANNEL_DATA echo; credential capture; Phase B = the busybox bridge, next). Update `MEMORY.md`.

---

## Risks (the 5-critic reviews this plan before execution)

1. **Auth parse bounds** — the USERAUTH_REQUEST payload walk (user/service/method/password) must
   bounds-check every `be32` length against `c->pllen` (hostile/malformed input); a wrong offset
   reads OOB or mis-counts attempts. The proposed code guards each step — verify no path indexes
   past `pllen`.
2. **Channel-msg framing** — recipient/sender channel ids, the CONFIRMATION window/maxpkt, and the
   CHANNEL_DATA `string` (u32-len + bytes) must be byte-exact or the client aborts. `ssh -tt`'s
   pty-req carries a big modes blob — we ignore it (reply SUCCESS only); confirm the parse of
   req-type + want_reply doesn't depend on the trailing modes.
3. **CHANNEL_DATA size / segmentation** — Phase A caps echo at 1024 B; the encrypted flight still
   hits the N2-R `tcp_send` 256-B cap downstream (orch segments the reply) — confirm large replies
   segment (this is orch-side, pre-existing; just don't emit > the out buffer).
4. **`-tt` + NumberOfPasswordPrompts** — the client must be allowed ≥3 password prompts to get past
   the 2 rejections; the gate sets it. A real attacker's client retries by default.
5. **One-shot responder per boot** — the SSH persona is sole-connection per boot (ζ note); the gate
   makes exactly one connection.
6. **recv_enc gating** — every new handler is gated on `c->recv_enc` (post-NEWKEYS), matching the
   existing SERVICE/USERAUTH handlers; a pre-encryption channel msg is a protocol violation (ignore).

---

## Resolved 5-critic findings (baked into the tasks above)

- **Wire-parse OOB / integer-wrap (the dominant blocker, 6 findings):** every payload length is
  now read through the wrap-safe `ssh_rd_u32`/`ssh_rd_byte`/`ssh_rd_str` helpers (Task 2 Step 0);
  Tasks 2/3/4 use ONLY those — no raw `q += 4 + be32(...)` arithmetic, no unconditional
  `c->pl + 9` pointer assignments. This eliminates the whole class.
- **Auth flow (RFC 4252) is correct — clarified:** the client sends SERVICE_REQUEST(`ssh-userauth`)
  → our existing handler replies SERVICE_ACCEPT → THEN USERAUTH_REQUEST arrives (all post-NEWKEYS,
  recv_enc=1). `auth_fails` increments ONLY on `method=="password"` (the initial `method=="none"`
  probe fails without counting); accept on the 3rd password (`auth_fails >= 2`). No code change —
  the existing SERVICE_ACCEPT path (`:327`) already precedes auth.
- **codec/integration VERIFIED CLEAN by the critic:** multiple `ssh_emit` per `consume()` pass keep
  `seq_out`/`cc_out` coherent; the responder `out` buffer (~16 KiB) holds the channel replies; all
  new handlers gate on `recv_enc`; abort-on-overflow leaves the conn coherent. No change needed.
- **`ssh-auth-gate.sh` is SUPERSEDED for the inbound-SSH check:** it asserts "Permission denied",
  which Phase A intentionally changes to auth-success on the 3rd attempt. `tools/ssh-shell-gate.sh`
  (Task 5) replaces it for the inbound path; leave `ssh-auth-gate.sh` in the tree but note in the
  commit/memory that its "Permission denied" expectation no longer holds against a live boot.
- **scope-security: SHIP** — the credential-capture printf is bounded (`%.*s`, capped at 64), no
  format-string injection (attacker bytes are arguments, not the format), no cross-process work
  (Phase A is net-phantom-only → independently shippable), `auth_fails` resets on a fresh conn
  (`ssh_slot(..., reqlen==0)` new-conn path). `shell_active` is set-but-unused in Phase A (wired in
  Phase B) — acceptable.
