# sotNet-γ-3-ε · operator persona planting · Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the operator plant a per-destination phantom persona live from sotShell (`phantom-plant <a.b.c.d> <port> <persona>`), so a Tier-2 sotbox beaconing to that destination receives that persona's scripted response instead of falling through to the static default.

**Architecture:** A runtime persona table in the long-lived phantom process, consulted before the static `g_persona_table`. The operator types `phantom-plant`; sotShell maps the persona name → a `persona_kind_t` id and `seL4_Call`s orch with a new `ORCH_OP_PHANTOM_PLANT` op; orch relays it to the phantom's EP via `seL4_NBSend` (fire-and-forget, mirroring the existing redirect path, avoiding the non-MCS nested reply-cap clobber); the phantom inserts into its runtime table.

**Tech Stack:** C (C11), seL4 (non-MCS x86_64), the existing sotNet-γ phantom (`src/net-phantom/`, `src/sotnet/phantom.c`), sotShell command pattern, just + cmake + ninja, QEMU boot-driven demo + smoke.

**Spec:** `docs/superpowers/specs/2026-05-30-sotnet-phantom-plant-design.md`

> **CLI concretization vs spec:** the spec wrote `phantom plant <ip:port> <persona>` conceptually. The concrete command is **`phantom-plant <a.b.c.d> <port> <persona>`** — hyphenated and with separate ip/port args, because (a) `phantom <pid>` is already taken (phantom-tier promotion) and (b) the sibling network commands are `phantom-trigger <ip> <port>` / `phantom-queue`. Same feature; this mirrors the established pattern.

---

## Pre-flight facts (verified)

- **Next free opcode is 31** (`ORCH_OP_POWEROFF = 30` is the highest in the main block of `include/orch/proto.h`).
- **The phantom deception loop already works end-to-end** (Tier-2 redirect → persona response → malware `recv()`, zero wire egress). This adds only the operator-driven persona table.
- **Relay must be `NBSend`, not `Call`.** The existing `ORCH_OP_PHANTOM_TRIGGER` handler (`src/orch/main.c:1374-1388`) reaches the phantom via `phantom_record_redirect → phantom_redirect_emit → seL4_NBSend` then replies to sotShell. A nested `seL4_Call` to the phantom while holding sotShell's reply cap would clobber the implicit reply cap on non-MCS seL4. The plant is therefore best-effort (orch replies "ok" to sotShell without the phantom's rc); verification is observational (the planted persona served on the next redirect).
- **Persona name↔id must be shared** between sotShell and the phantom. `persona_kind_t` currently lives in `src/net-phantom/personae.c`; it moves to the already-shared header `include/net-phantom/personae.h`, with an inline `persona_name_to_kind` so sotShell maps the name without linking the phantom's `.c`.
- **Boot-driven proof:** sotShell runs an auto-command sequence at boot (`src/sotshell/main.c` ~`:3274`, includes `"phantom-trigger 10.0.2.15 80"`). Adding a `phantom-plant` + a matching `phantom-trigger` there makes the feature exercised + verifiable in the unattended boot (the deep operator phantom gates otherwise don't fire in smoke).

---

## File Structure

| File | Action | Responsibility |
|------|--------|----------------|
| `include/orch/proto.h` | Modify | Add `ORCH_OP_PHANTOM_PLANT 31` + MR-layout comment. |
| `include/net-phantom/personae.h` | Modify | Move `persona_kind_t` here (shared); add inline `persona_name_to_kind`; declare `persona_plant` + `persona_template`. |
| `src/net-phantom/personae.c` | Modify | Runtime table `g_runtime_personae[16]`; `persona_template(kind,…)`; `persona_plant(ip,port,kind)`; runtime-first lookup in `persona_get_payload` + `persona_dispatch`. |
| `src/net-phantom/main.c` | Modify | Handle `ORCH_OP_PHANTOM_PLANT` in the recv loop → `persona_plant`. |
| `src/sotnet/phantom.c` | Modify | `phantom_plant_emit(ip,port,kind)` — `NBSend` the plant to the phantom EP (mirrors `phantom_redirect_emit`). |
| `src/orch/main.c` | Modify | Shell-op dispatch: `ORCH_OP_PHANTOM_PLANT` → `phantom_plant_emit` + reply ok. |
| `src/sotshell/main.c` | Modify | `cmd_phantom_plant` + forward decl + dispatch + help line + auto-demo sequence entry. |
| `scripts/smoke-procd.sh` | Modify | `PHANTOM·plant` gate. |
| `docs/HORIZON.md`, findings/spec | Modify | Mark γ-3-ε shipped. |

---

## Task 0: Baseline

- [ ] **Step 1: Build fresh + boot + smoke fingerprint**

Run:
```bash
cd /home/lkz/sotOs
rm -f build/images/sotfs.img && just build 2>&1 | tail -2
just run-headless 160 /tmp/sotos-pp-baseline.log
grep -a "phantom-srv\|persona=\|POWEROFF · powering off" /tmp/sotos-pp-baseline.log | head
bash scripts/smoke-procd.sh > /tmp/smoke-pp-baseline.txt 2>&1; echo "exit=$?"
echo "PASS=$(grep -c PASS /tmp/smoke-pp-baseline.txt) FAIL=$(grep -c FAIL /tmp/smoke-pp-baseline.txt)"
grep FAIL /tmp/smoke-pp-baseline.txt | sort > /tmp/pp-baseline-fails.txt
```
Expected: clean poweroff; existing `[phantom-srv] persona=…` lines present; a stable PASS/FAIL count saved to `/tmp/pp-baseline-fails.txt`.

---

## Task 1: Shared persona id/name + new opcode

**Files:** `include/orch/proto.h`, `include/net-phantom/personae.h`, `src/net-phantom/personae.c`

- [ ] **Step 1: Add the opcode**

In `include/orch/proto.h`, after `#define ORCH_OP_POWEROFF 30` (~line 315), add:
```c
/* sotNet-γ-3-ε · operator plants a per-destination phantom persona at runtime.
 * sotShell `phantom-plant <a.b.c.d> <port> <persona>` → orch → phantom.
 * MR(0) = dst_ip_be   (destination IP, network byte order)
 * MR(1) = dst_port_be (destination port, network byte order)
 * MR(2) = persona_kind (persona_kind_t · see include/net-phantom/personae.h)
 */
#define ORCH_OP_PHANTOM_PLANT 31
```

- [ ] **Step 2: Move `persona_kind_t` to the shared header + add the name mapper**

In `include/net-phantom/personae.h`, replace the current contents body (keep the include guard) so it reads:
```c
#ifndef NET_PHANTOM_PERSONAE_H
#define NET_PHANTOM_PERSONAE_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Persona kinds · shared between the phantom (writer of responses) and
 * sotShell (which maps an operator name → a kind before planting). */
typedef enum {
    PERSONA_UNKNOWN = 0,
    PERSONA_FAKE_C2,
    PERSONA_FAKE_UPDATER,
    PERSONA_FAKE_DNS,
    PERSONA_FAKE_BANK_LOGIN,
    PERSONA_FAKE_SUPPLY_CHAIN,
} persona_kind_t;

/* Operator persona name → kind.  Inline so sotShell gets it via the header
 * without linking the phantom's personae.c.  Unknown name → PERSONA_UNKNOWN. */
static inline persona_kind_t persona_name_to_kind(const char *name) {
    if (!name) return PERSONA_UNKNOWN;
    if (strcmp(name, "c2-ack") == 0)  return PERSONA_FAKE_C2;
    if (strcmp(name, "updater") == 0) return PERSONA_FAKE_UPDATER;
    if (strcmp(name, "dns") == 0)     return PERSONA_FAKE_DNS;
    if (strcmp(name, "bank") == 0)    return PERSONA_FAKE_BANK_LOGIN;
    if (strcmp(name, "supply") == 0)  return PERSONA_FAKE_SUPPLY_CHAIN;
    return PERSONA_UNKNOWN;
}

void persona_dispatch(uint32_t pid, uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t len);

/* Phase 3-C: returns 0+fills buffers if persona found, -1 otherwise. */
int persona_get_payload(uint32_t dst_ip_be, uint16_t dst_port_be,
                        char *out_banner, size_t banner_max,
                        char *out_body,   size_t body_max);

/* γ-3-ε · plant/override the runtime persona for a destination.
 * Returns 0 on success, -1 if the runtime table is full or kind is unknown. */
int persona_plant(uint32_t dst_ip_be, uint16_t dst_port_be, persona_kind_t kind);

/* Canonical banner+body templates per kind (used by the runtime table). */
void persona_template(persona_kind_t kind,
                      const char **out_banner, const char **out_body);

#endif
```

- [ ] **Step 3: Remove the now-duplicated enum from personae.c + add the template helper**

In `src/net-phantom/personae.c`, DELETE the local `typedef enum { … } persona_kind_t;` block (lines ~12-19 — it now lives in the header, which is already `#include`d). Then add, right after the includes, the template helper:
```c
void persona_template(persona_kind_t kind,
                      const char **out_banner, const char **out_body) {
    const char *banner = "", *body = "";
    switch (kind) {
        case PERSONA_FAKE_C2:
            banner = "HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n";
            body   = "ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin";
            break;
        case PERSONA_FAKE_UPDATER:
            banner = "HTTP/1.1 200 OK\r\nServer: update-server/2.0\r\n\r\n";
            body   = "{\"version\":\"1.0\",\"url\":\"trap://update.example/v1\"}";
            break;
        case PERSONA_FAKE_DNS:
            banner = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n";
            body   = "fake-doh-answer";
            break;
        case PERSONA_FAKE_BANK_LOGIN:
            banner = "HTTP/1.1 200 OK\r\nServer: apache\r\n\r\n";
            body   = "<html><form>fake bank login</form></html>";
            break;
        case PERSONA_FAKE_SUPPLY_CHAIN:
            banner = "HTTP/1.1 200 OK\r\nServer: registry/1.0\r\n\r\n";
            body   = "{\"dist\":{\"tarball\":\"trap://registry.example/p.tgz\"}}";
            break;
        default: break;
    }
    if (out_banner) *out_banner = banner;
    if (out_body)   *out_body   = body;
}
```

- [ ] **Step 4: Build**

Run: `cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref|redefinition" | head`
Expected: no output (the enum move compiles in both phantom and — once sotShell includes the header in Task 4 — sotShell).

- [ ] **Step 5: Commit**
```bash
git add include/orch/proto.h include/net-phantom/personae.h src/net-phantom/personae.c
git commit -m "feat(sotnet): shared persona kind/name + ORCH_OP_PHANTOM_PLANT + template helper

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Runtime persona table + runtime-first lookup

**Files:** `src/net-phantom/personae.c`

- [ ] **Step 1: Add the runtime table + plant**

In `src/net-phantom/personae.c`, after the static `g_persona_table[]` + `PERSONA_TABLE_SIZE` define, add:
```c
/* γ-3-ε · operator-planted personae · consulted BEFORE the static table.
 * Long-lived (the phantom process never exits), so plants persist across
 * operator commands.  In-memory only · not durable across reboot. */
#define RUNTIME_PERSONA_MAX 16
static struct {
    uint32_t       dst_ip_be;
    uint16_t       dst_port_be;
    persona_kind_t kind;
    int            used;
} g_runtime_personae[RUNTIME_PERSONA_MAX];

int persona_plant(uint32_t dst_ip_be, uint16_t dst_port_be, persona_kind_t kind) {
    if (kind == PERSONA_UNKNOWN) return -1;
    /* Replace an existing entry for the same (ip,port). */
    for (int i = 0; i < RUNTIME_PERSONA_MAX; ++i) {
        if (g_runtime_personae[i].used &&
            g_runtime_personae[i].dst_ip_be == dst_ip_be &&
            g_runtime_personae[i].dst_port_be == dst_port_be) {
            g_runtime_personae[i].kind = kind;
            return 0;
        }
    }
    /* Else take the first free slot. */
    for (int i = 0; i < RUNTIME_PERSONA_MAX; ++i) {
        if (!g_runtime_personae[i].used) {
            g_runtime_personae[i].dst_ip_be  = dst_ip_be;
            g_runtime_personae[i].dst_port_be = dst_port_be;
            g_runtime_personae[i].kind       = kind;
            g_runtime_personae[i].used       = 1;
            return 0;
        }
    }
    return -1;   /* table full */
}

/* Runtime lookup · returns the planted kind for (ip,port), or PERSONA_UNKNOWN.
 * Port 0 in a plant entry is a catch-all for any port on that IP. */
static persona_kind_t runtime_persona_lookup(uint32_t dst_ip_be, uint16_t dst_port_be) {
    for (int i = 0; i < RUNTIME_PERSONA_MAX; ++i) {
        if (!g_runtime_personae[i].used) continue;
        if (g_runtime_personae[i].dst_ip_be != dst_ip_be) continue;
        if (g_runtime_personae[i].dst_port_be != 0 &&
            g_runtime_personae[i].dst_port_be != dst_port_be) continue;
        return g_runtime_personae[i].kind;
    }
    return PERSONA_UNKNOWN;
}
```

- [ ] **Step 2: Make `persona_get_payload` check the runtime table first**

In `src/net-phantom/personae.c::persona_get_payload`, add the runtime check at the very top of the function body (before the static `for` loop):
```c
    persona_kind_t rk = runtime_persona_lookup(dst_ip_be, dst_port_be);
    if (rk != PERSONA_UNKNOWN) {
        const char *banner = NULL, *body = NULL;
        persona_template(rk, &banner, &body);
        if (out_banner && banner_max > 0) {
            size_t blen = banner ? strlen(banner) : 0;
            if (blen >= banner_max) blen = banner_max - 1;
            if (banner) memcpy(out_banner, banner, blen);
            out_banner[blen] = '\0';
        }
        if (out_body && body_max > 0) {
            size_t blen = body ? strlen(body) : 0;
            if (blen >= body_max) blen = body_max - 1;
            if (body) memcpy(out_body, body, blen);
            out_body[blen] = '\0';
        }
        return 0;
    }
```

- [ ] **Step 3: Make `persona_dispatch` check the runtime table first**

In `src/net-phantom/personae.c::persona_dispatch`, replace the static-table lookup loop's result with a runtime-first version. Change the start of the function (after the `kind/banner/body` locals are declared) so the runtime table wins:
```c
    persona_kind_t kind = runtime_persona_lookup(dst_ip_be, dst_port_be);
    const char *banner = NULL;
    const char *body = NULL;
    if (kind != PERSONA_UNKNOWN) {
        persona_template(kind, &banner, &body);
    } else {
        for (size_t i = 0; i < PERSONA_TABLE_SIZE; ++i) {
            if (g_persona_table[i].dst_ip_be != dst_ip_be) continue;
            if (g_persona_table[i].dst_port_be != 0 &&
                g_persona_table[i].dst_port_be != dst_port_be) continue;
            kind   = g_persona_table[i].kind;
            banner = g_persona_table[i].banner;
            body   = g_persona_table[i].body_sample;
            break;
        }
    }
```
(Delete the original `persona_kind_t kind = PERSONA_UNKNOWN; … for(…) { … }` block this replaces. The `kind_str` switch + `printf`s below are unchanged.)

- [ ] **Step 4: Build + boot (no regression · feature latent until the IPC wires)**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref" | head
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-pp-t2.log
grep -a "persona=\|POWEROFF · powering off\|cap fault\|vm fault" /tmp/sotos-pp-t2.log | head
bash scripts/smoke-procd.sh > /tmp/smoke-pp-t2.txt 2>&1
comm -13 /tmp/pp-baseline-fails.txt <(grep FAIL /tmp/smoke-pp-t2.txt | sort)
```
Expected: existing `[phantom-srv] persona=…` still served (runtime table empty → static path unchanged); clean poweroff; no fault; empty regression diff.

- [ ] **Step 5: Commit**
```bash
git add src/net-phantom/personae.c
git commit -m "feat(sotnet): phantom runtime persona table + runtime-first lookup

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: phantom plant handler + orch relay

**Files:** `src/net-phantom/main.c`, `src/sotnet/phantom.c`, `src/orch/main.c`

- [ ] **Step 1: Handle the plant op in the phantom recv loop**

In `src/net-phantom/main.c`, in the `while (1)` recv loop, add an `else if` branch for the plant op — between the `ORCH_OP_PHANTOM_REDIRECT` `if` block and the final `else` (unknown op):
```c
        } else if (op == ORCH_OP_PHANTOM_PLANT) {
            uint32_t dst_ip_be   = (uint32_t)seL4_GetMR(0);
            uint16_t dst_port_be = (uint16_t)seL4_GetMR(1);
            persona_kind_t kind  = (persona_kind_t)seL4_GetMR(2);
            int rc = persona_plant(dst_ip_be, dst_port_be, kind);
            printf("[phantom-srv] plant · dst=%u.%u.%u.%u:%u kind=%d rc=%d\n",
                   dst_ip_be & 0xFF, (dst_ip_be >> 8) & 0xFF,
                   (dst_ip_be >> 16) & 0xFF, (dst_ip_be >> 24) & 0xFF,
                   ((dst_port_be & 0xFF) << 8) | ((dst_port_be >> 8) & 0xFF),
                   (int)kind, rc);
```
(The shared `seL4_Reply(...)` after the if/else chain covers this branch too. `persona_kind_t` is in scope via `#include <net-phantom/personae.h>`.)

- [ ] **Step 2: Add `phantom_plant_emit` (NBSend to the phantom EP)**

In `src/sotnet/phantom.c`, after `phantom_redirect_emit` (it ends ~line 84), add a public emitter mirroring it:
```c
/* γ-3-ε · NBSend an operator persona-plant to the phantom server.
 * Fire-and-forget (same pattern as phantom_redirect_emit) so the caller
 * (orch's shell-op handler) never blocks / clobbers its reply cap. */
void phantom_plant_emit(uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t persona_kind) {
    seL4_CPtr ep = orch_get_phantom_event_ep();
    if (ep == 0) return;
    seL4_SetMR(0, (seL4_Word)dst_ip_be);
    seL4_SetMR(1, (seL4_Word)dst_port_be);
    seL4_SetMR(2, (seL4_Word)persona_kind);
    seL4_NBSend(ep, seL4_MessageInfo_new(ORCH_OP_PHANTOM_PLANT, 0, 0, 3));
}
```
Then declare it for orch — add to the phantom header it shares (find the existing declaration of `phantom_record_redirect`, e.g. `src/sotnet/phantom.h` or `include/sotnet/phantom.h`; add `void phantom_plant_emit(uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t persona_kind);` next to it). If `phantom_record_redirect` is only declared via `extern` at its call site, add an `extern void phantom_plant_emit(...)` in `src/orch/main.c` instead (Step 3).

- [ ] **Step 3: orch shell-op relay handler**

In `src/orch/main.c`, in the shell-op dispatch chain, add a branch after the `ORCH_OP_PHANTOM_QUEUE_DUMP` block (~line 1396):
```c
                        } else if (shell_op == ORCH_OP_PHANTOM_PLANT) {
                            /* γ-3-ε · relay an operator persona-plant to the
                             * phantom server (NBSend · fire-and-forget · same
                             * non-blocking pattern as the redirect path · must
                             * NOT seL4_Call here, which would clobber the
                             * implicit reply cap to sotShell). */
                            extern void phantom_plant_emit(uint32_t, uint16_t, uint32_t);
                            uint32_t pl_ip_be   = (uint32_t)seL4_GetMR(0);
                            uint16_t pl_port_be = (uint16_t)seL4_GetMR(1);
                            uint32_t pl_kind    = (uint32_t)seL4_GetMR(2);
                            printf("[orch] sotShell PHANTOM_PLANT dst=%u.%u.%u.%u:%u kind=%u\n",
                                   pl_ip_be & 0xFF, (pl_ip_be >> 8) & 0xFF,
                                   (pl_ip_be >> 16) & 0xFF, (pl_ip_be >> 24) & 0xFF,
                                   ((pl_port_be & 0xFF) << 8) | ((pl_port_be >> 8) & 0xFF),
                                   pl_kind);
                            phantom_plant_emit(pl_ip_be, pl_port_be, pl_kind);
                            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
```

- [ ] **Step 4: Build + boot (no regression)**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref|implicit" | head
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-pp-t3.log
grep -a "persona=\|POWEROFF · powering off\|cap fault\|vm fault" /tmp/sotos-pp-t3.log | head
bash scripts/smoke-procd.sh > /tmp/smoke-pp-t3.txt 2>&1
comm -13 /tmp/pp-baseline-fails.txt <(grep FAIL /tmp/smoke-pp-t3.txt | sort)
```
Expected: clean poweroff; no fault; empty regression diff (no caller yet → behavior unchanged).

- [ ] **Step 5: Commit**
```bash
git add src/net-phantom/main.c src/sotnet/phantom.c src/orch/main.c
# include the phantom header if you declared phantom_plant_emit there
git commit -m "feat(sotnet): phantom plant handler + orch NBSend relay

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: sotShell `phantom-plant` command + boot-driven proof

**Files:** `src/sotshell/main.c`

- [ ] **Step 1: Include the shared persona header + forward-declare the command**

In `src/sotshell/main.c`, add near the other includes:
```c
#include <net-phantom/personae.h>   /* persona_name_to_kind, persona_kind_t */
```
And add the forward declaration next to `cmd_phantom_trigger` (~line 149):
```c
static int cmd_phantom_plant(seL4_CPtr orch_ep, const char *ip_str,
                             const char *port_str, const char *persona_str);
```

- [ ] **Step 2: Implement `cmd_phantom_plant` (mirror `cmd_phantom_trigger`)**

In `src/sotshell/main.c`, after `cmd_phantom_trigger` (~line 1453), add:
```c
/* cmd_phantom_plant · sotNet-γ-3-ε · operator plants a per-destination       */
/* persona.  Usage: phantom-plant <a.b.c.d> <port> <persona>                  */
/*   persona ∈ { c2-ack, updater, dns, bank, supply }                        */
static int cmd_phantom_plant(seL4_CPtr orch_ep, const char *ip_str,
                             const char *port_str, const char *persona_str)
{
    uint32_t a, b, c, d;
    if (!ip_str || sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        printf("[phantom-plant] usage: phantom-plant <a.b.c.d> <port> <persona>\n");
        return -1;
    }
    uint32_t port = port_str ? (uint32_t)atoi(port_str) : 0;
    if (port == 0 || port > 65535) {
        printf("[phantom-plant] bad port · expected 1-65535\n");
        return -1;
    }
    persona_kind_t kind = persona_name_to_kind(persona_str);
    if (kind == PERSONA_UNKNOWN) {
        printf("[phantom-plant] unknown persona '%s' · expected c2-ack|updater|dns|bank|supply\n",
               persona_str ? persona_str : "(null)");
        return -1;
    }
    uint32_t ip_be = a | (b << 8) | (c << 16) | (d << 24);
    uint16_t port_be = (uint16_t)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    seL4_SetMR(0, (seL4_Word)ip_be);
    seL4_SetMR(1, (seL4_Word)port_be);
    seL4_SetMR(2, (seL4_Word)kind);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_PHANTOM_PLANT, 0, 0, 3);
    info = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(info);
    if (rc == 0) {
        printf("[phantom-plant] planted · dst=%u.%u.%u.%u:%u persona=%s\n",
               a, b, c, d, port, persona_str);
    } else {
        printf("[phantom-plant] orch NAK rc=%lu\n", (unsigned long)rc);
    }
    return 0;
}
```

- [ ] **Step 3: Dispatch + help line**

In `src/sotshell/main.c::run_command`, add the dispatch right after the `phantom-trigger` block (~line 3027), mirroring its 3-arg parse:
```c
    if (strcmp(cmd, "phantom-plant") == 0) {
        /* phantom-plant <a.b.c.d> <port> <persona> */
        const char *rest = (line[i] == ' ') ? line + i + 1 : "";
        while (*rest == ' ') rest++;
        char ip_buf[32], port_buf[16];
        const char *sp1 = strchr(rest, ' ');
        if (!sp1) { printf("[phantom-plant] usage: phantom-plant <a.b.c.d> <port> <persona>\n"); return -1; }
        size_t iplen = (size_t)(sp1 - rest);
        if (iplen >= sizeof(ip_buf)) iplen = sizeof(ip_buf) - 1;
        memcpy(ip_buf, rest, iplen); ip_buf[iplen] = '\0';
        const char *p2 = sp1 + 1; while (*p2 == ' ') p2++;
        const char *sp2 = strchr(p2, ' ');
        if (!sp2) { printf("[phantom-plant] usage: phantom-plant <a.b.c.d> <port> <persona>\n"); return -1; }
        size_t plen = (size_t)(sp2 - p2);
        if (plen >= sizeof(port_buf)) plen = sizeof(port_buf) - 1;
        memcpy(port_buf, p2, plen); port_buf[plen] = '\0';
        const char *persona = sp2 + 1; while (*persona == ' ') persona++;
        return cmd_phantom_plant(orch_ep, ip_buf, port_buf, persona);
    }
```
And extend the `help` line (~line 2785): insert `phantom-plant <ip> <port> <persona>, ` right after `phantom-trigger <ip> <port>, `.

- [ ] **Step 4: Add a boot-driven plant → trigger to the auto-demo sequence**

In `src/sotshell/main.c`, find the auto-command array containing `"phantom-trigger 10.0.2.15 80"` (~line 3274). Add, IMMEDIATELY BEFORE that entry, a plant for a NEW destination + a trigger to it (so the boot proves the planted persona is served for a dst that has NO static entry):
```c
        "phantom-plant 203.0.113.7 8080 c2-ack",  /* γ-3-ε · plant a persona ... */
        "phantom-trigger 203.0.113.7 8080",       /* ... then beacon to it · proves the planted persona is served */
```

- [ ] **Step 5: Build + boot + eyeball the planted persona (binding proof)**

Run:
```bash
cd /home/lkz/sotOs && just build 2>&1 | grep -iE "error|undefined ref" | head
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/sotos-pp-t4.log
echo "--- plant + the persona served for the planted dst (203.0.113.7) ---"
grep -a "phantom-plant\|PHANTOM_PLANT\|plant ·\|persona=.*203.0.113.7\|persona=FAKE-C2 · pid=99 dst=203.0.113.7" /tmp/sotos-pp-t4.log | head
echo "--- fault + poweroff ---"
grep -a "cap fault\|vm fault\|POWEROFF · powering off" /tmp/sotos-pp-t4.log | head
```
Expected: `[phantom-srv] plant · dst=203.0.113.7:8080 kind=1 rc=0`, then on the trigger a `[phantom-srv] persona=FAKE-C2 · pid=99 dst=203.0.113.7:8080 …` line — proving the PLANTED persona (not a static entry · 203.0.113.7 has none) was served. Clean poweroff; no fault.

- [ ] **Step 6: No-regression**

Run:
```bash
bash scripts/smoke-procd.sh > /tmp/smoke-pp-t4.txt 2>&1
comm -13 /tmp/pp-baseline-fails.txt <(grep FAIL /tmp/smoke-pp-t4.txt | sort)
```
Expected: empty (no new failures).

- [ ] **Step 7: Commit**
```bash
git add src/sotshell/main.c
git commit -m "feat(sotnet): sotShell phantom-plant command + boot-driven proof

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Smoke gate + docs + release

**Files:** `scripts/smoke-procd.sh`, `docs/HORIZON.md`, the design spec / findings

- [ ] **Step 1: Smoke gate**

In `scripts/smoke-procd.sh`, add a CHECKS entry (near the other phantom/sotnet gates):
```bash
  "PHANTOM·plant:\\[phantom-srv\\] persona=FAKE-C2 · pid=99 dst=203.0.113.7"
```

- [ ] **Step 2: Run smoke + confirm the new gate**

Run:
```bash
cd /home/lkz/sotOs && bash scripts/smoke-procd.sh > /tmp/smoke-pp-t5.txt 2>&1
grep -a "PHANTOM·plant" /tmp/smoke-pp-t5.txt
comm -13 /tmp/pp-baseline-fails.txt <(grep FAIL /tmp/smoke-pp-t5.txt | grep -v "PHANTOM·plant" | sort)
```
Expected: `PHANTOM·plant … PASS` (the boot-driven plant+trigger reaches it); no other regression. (If the deep demo doesn't reach it in the 120s smoke, eyeball `/tmp/sotos-pp-t4.log` is the binding proof and the gate stays in the known operator-driven set — note this honestly.)

- [ ] **Step 3: Docs**

In `docs/HORIZON.md` (the sotNet-γ Phase 3 section, sub-milestone `γ-3-ε`) mark it DONE: operator plants per-destination personae live via `phantom-plant <ip> <port> <persona>`; runtime table consulted before the static defaults. In the spec `docs/superpowers/specs/2026-05-30-sotnet-phantom-plant-design.md`, add a `> SHIPPED` banner. Note the two remaining sotnet specs (γ-3-γ TLS, δ rollback).

- [ ] **Step 4: Commit**
```bash
git add scripts/smoke-procd.sh docs/HORIZON.md docs/superpowers/specs/2026-05-30-sotnet-phantom-plant-design.md
git commit -m "test+docs(sotnet): PHANTOM·plant gate + mark γ-3-ε shipped

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 5: Release (confirm with the user before tagging)**

Squash the branch to main as a super-PR, tag `v0.50.0-sotnet-phantom-plant`, push, prune. Confirm with the user first.

---

## Self-review notes (author check, completed)

- **Spec coverage:** runtime table + operator planting (spec §Components/§Architecture) → Tasks 1-4; named-preset persona (spec §Persona representation) → `persona_name_to_kind` + `persona_template` (Task 1); relay via orch (spec §Architecture) → Task 3 (refined to NBSend · spec said "relay" · the plan pins the non-MCS-safe mechanism + documents why); runtime-first precedence (spec §Risks) → Task 2 Steps 2-3 + the boot proof uses a dst with NO static entry; error handling (spec §Error handling) → cmd_phantom_plant validation + `persona_plant` full-table -1; testing (spec §Testing) → Task 4 eyeball + Task 5 gate. Non-goals (raw bodies, TLS, rollback, persistence) → untouched.
- **CLI deviation from spec** (`phantom-plant <ip> <port>` vs `phantom plant <ip:port>`) is documented at the top with the reason (name collision + sibling-command consistency). Same feature.
- **Type/name consistency:** `ORCH_OP_PHANTOM_PLANT` (31), `persona_kind_t`, `persona_name_to_kind`, `persona_template(kind, const char**, const char**)`, `persona_plant(uint32_t,uint16_t,persona_kind_t)`, `phantom_plant_emit(uint32_t,uint16_t,uint32_t)`, `cmd_phantom_plant(...)` — identical across header, impls, and call sites.
- **No placeholders:** every code step has complete code; every test step a runnable command + expected serial output.
- **Boot-safety:** Tasks 1-3 leave the feature latent (no caller) → behavior unchanged + no-regression each; Task 4 wires the command + a boot-driven plant→trigger for a deterministic proof; the relay is NBSend (no reply-cap clobber).
