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

### Task 2: Auth — accept after 2 failures

**Files:** `src/net-phantom/ssh_transport.c`.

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
            /* parse: byte || string user || string service || string method [|| bool || string pw] */
            uint32_t q = 1;
            uint32_t ulen = (c->pllen >= q + 4) ? be32(c->pl + q) : 0;
            const uint8_t *user = c->pl + q + 4; q += 4 + ulen;
            uint32_t svlen = (c->pllen >= q + 4) ? be32(c->pl + q) : 0; q += 4 + svlen;
            uint32_t mlen = (c->pllen >= q + 4) ? be32(c->pl + q) : 0;
            const uint8_t *method = c->pl + q + 4; q += 4 + mlen;
            int is_password = (mlen == 8 && memcmp(method, "password", 8) == 0);
            /* honeypot credential capture: log user + (password method only) the cleartext pw. */
            if (is_password && ulen <= 64 && ulen + q <= c->pllen) {
                uint32_t pwlen = (c->pllen >= q + 1 + 4) ? be32(c->pl + q + 1) : 0;  /* skip bool */
                const uint8_t *pw = c->pl + q + 1 + 4;
                if (pwlen <= 64 && (q + 1 + 4 + pwlen) <= c->pllen)
                    printf("[phantom-srv] SSH cred conn=%u user=%.*s pass=%.*s\n",
                           (unsigned)c->conn_id, (int)ulen, user, (int)pwlen, pw);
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
            uint32_t rnlen = (c->pllen >= 5) ? be32(c->pl + 1) : 0;
            uint8_t want = (c->pllen > 5 + rnlen) ? c->pl[5 + rnlen] : 0;
            if (want) {
                uint8_t rep[4]; uint32_t r = ssh_put_byte(rep, 0, sizeof rep, SSH_MSG_REQUEST_FAILURE);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_OPEN && c->recv_enc) {
            /* byte 90 || string chan-type || u32 sender-chan || u32 init-window || u32 max-pkt */
            uint32_t tnlen = (c->pllen >= 5) ? be32(c->pl + 1) : 0;
            uint32_t qq = 5 + tnlen;
            c->peer_chan   = (c->pllen >= qq + 4) ? be32(c->pl + qq) : 0;
            c->peer_window = (c->pllen >= qq + 8) ? be32(c->pl + qq + 4) : 0;
            /* CHANNEL_OPEN_CONFIRMATION: recipient=peer, sender=0, our window=1MiB, maxpkt=32KiB */
            uint8_t rep[20]; uint32_t r = 0;
            r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_OPEN_CONFIRM);
            r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);   /* recipient channel */
            r = ssh_put_u32 (rep, r, sizeof rep, 0);              /* our (sender) channel = 0 */
            r = ssh_put_u32 (rep, r, sizeof rep, 0x00100000);     /* initial window 1 MiB */
            r = ssh_put_u32 (rep, r, sizeof rep, 0x00008000);     /* max packet 32 KiB */
            if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (!n) { c->aborted = 1; return off; } off += n; }
        } else if (msg == SSH_MSG_CHANNEL_REQUEST && c->recv_enc) {
            /* byte 98 || u32 recipient || string req-type || bool want_reply [|| type-specific] */
            uint32_t rtlen = (c->pllen >= 9) ? be32(c->pl + 5) : 0;
            const uint8_t *rtype = c->pl + 9;
            uint8_t want = (c->pllen > 9 + rtlen) ? c->pl[9 + rtlen] : 0;
            int is_shell = (rtlen == 5 && memcmp(rtype, "shell", 5) == 0) ||
                           (rtlen == 4 && memcmp(rtype, "exec", 4) == 0);
            if (is_shell) c->shell_active = 1;
            /* pty-req / shell / exec / env / window-change → CHANNEL_SUCCESS if a reply is wanted. */
            if (want) {
                uint8_t rep[8]; uint32_t r = 0;
                r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_SUCCESS);
                r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST && c->recv_enc) {
            uint32_t add = (c->pllen >= 9) ? be32(c->pl + 5) : 0;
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
            uint32_t dlen = (c->pllen >= 9) ? be32(c->pl + 5) : 0;
            const uint8_t *data = c->pl + 9;
            if (dlen > 0 && (uint32_t)9 + dlen <= c->pllen && dlen <= 1024) {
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
            if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (n) off += n; }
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
