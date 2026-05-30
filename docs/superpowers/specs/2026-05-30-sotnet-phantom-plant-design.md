# sotNet-γ-3-ε · operator persona planting · design

> **Status**: ✅ SHIPPED · v0.50.0-sotnet-phantom-plant. Concrete CLI is
> `phantom-plant <a.b.c.d> <port> <persona>` (hyphenated · `phantom` was taken
> by tier-promotion). Relay is NBSend (non-MCS reply-cap-safe). Boot proof is
> the deterministic plant line (the served-on-redirect path is the pre-existing
> fire-and-forget redirect · eyeballed). Siblings still open: γ-3-γ TLS, δ rollback.
> **Scope**: Spec 1 of 3 in the "finish sotNet" arc. The siblings are
> **γ-3-γ** (real TLS via BearSSL · separate spec, larger) and **δ Phase 2**
> (transactional rollback · separate spec). This spec is the small, clean
> operator-UX cap on the phantom (γ-3) deception, which already works
> end-to-end (Tier-2 redirect → persona response → malware `recv()`, zero wire
> egress).

## Goal

Let the operator plant a per-destination phantom persona **live** from sotShell:

```
sotos> phantom plant 1.2.3.4:443 c2-ack
```

After that, a Tier-2 sotbox beaconing to `1.2.3.4:443` receives that persona's
scripted response — instead of falling through to the hardcoded default. Today
the persona table is a static 3-entry array (`src/net-phantom/personae.c:27-39`,
FAKE_C2 on 10.0.2.15, FAKE_UPDATER catch-all); this makes it dynamic and
operator-driven, so the deception can be staged at demo time against any
attacker-chosen destination.

## Non-goals

- **Operator-supplied raw response bodies.** The operator plants a NAMED PRESET
  (`c2-ack`, `updater`, `dns`, …); the phantom owns the banner/body templates.
  Arbitrary bodies over IPC are a future extension (keeps the IPC tiny — no
  large payload marshalling over MRs).
- **TLS** (γ-3-γ · separate spec) and **rollback** (δ · separate spec).
- **Persistence** of planted personae across reboot. The runtime table is
  in-memory in the long-lived phantom process; planting is a live demo action,
  not durable config. (The static presets remain the boot-time defaults.)

## Background (current state · verified)

The phantom (`src/net-phantom/`) is a real Path-D process. A Tier-2 sotbox's
`sendto()` is intercepted in `src/lucas/handlers_net.c` (gated on
`st->functor->is_shadow`), which fires `phantom_record_redirect()` →
`phantom_redirect_emit()` (`src/sotnet/phantom.c:76-84`) → `seL4_NBSend` of
`ORCH_OP_PHANTOM_REDIRECT` (op carries `pid, dst_ip_be, dst_port_be, len`) to
the phantom's EP. The phantom (`src/net-phantom/main.c:59-101`) matches a
persona via `persona_dispatch()` / `persona_get_payload()`
(`src/net-phantom/personae.c`) and (Phase 3-D, wired live by root at
`src/root/main.c:660-686`) `seL4_Call`s `ORCH_OP_PHANTOM_RESPONSE` back to orch,
which queues the body for the sotbox's `recv()`. The persona table is the only
static piece; everything else (redirect, response loop, queue, smoke gates) is
already live.

## Architecture & data flow

sotShell relays the plant through orch (which already holds the phantom EP via
`orch_get_phantom_event_ep()`), mirroring the existing `sotShell → orch →
subsystem` command pattern (incident / bench / systemctl). No new capability is
forwarded to sotShell.

```
operator: phantom plant 1.2.3.4:443 c2-ack
  cmd_phantom_plant (sotshell)
    parse "1.2.3.4:443" + "c2-ack" → {dst_ip_be, dst_port_be, persona_id}
    seL4_Call(orch_ep, ORCH_OP_PHANTOM_PLANT)            # MRs carry the 3 fields
      orch shell-op handler
        seL4_Call(phantom_ep, ORCH_OP_PHANTOM_PLANT)     # relay (synchronous)
          phantom recv loop
            insert/update g_runtime_personae[]; reply rc
        reply rc to sotShell
  sotShell prints result
  ...
  later: redirect to 1.2.3.4:443
    persona_get_payload consults g_runtime_personae FIRST → planted persona →
    scripted banner+body served back to the sotbox's recv()
```

## Components

| Unit | File | Responsibility |
|------|------|----------------|
| `ORCH_OP_PHANTOM_PLANT` opcode + req layout | `include/orch/proto.h` | New op (next free) · MR layout `MR(0)=dst_ip_be, MR(1)=dst_port_be, MR(2)=persona_id`. |
| `cmd_phantom_plant` | `src/sotshell/main.c` | Parse `<ip:port> <persona-name>`; map name→`persona_id`; pack MRs; `seL4_Call(orch_ep, ORCH_OP_PHANTOM_PLANT)`; print rc. Forward-decl + `run_command` dispatch case `"phantom"` (subcommand `plant`). Mirrors `cmd_dns_plant` (`:1334-1362`). |
| orch relay handler | `src/orch/main.c` | In the shell-op dispatch (template: the `ORCH_OP_PHANTOM_TRIGGER` handler ~`:1374-1388`): on `ORCH_OP_PHANTOM_PLANT`, `seL4_Call(orch_get_phantom_event_ep(), …)` forwarding the 3 MRs; return the phantom's rc to sotShell. |
| runtime persona table + plant handler | `src/net-phantom/main.c`, `src/net-phantom/personae.c` | `g_runtime_personae[16]` (`{ip_be, port_be, persona_id}`). New `else-if (op == ORCH_OP_PHANTOM_PLANT)` in the recv loop: extract fields, insert/replace by (ip,port), reply rc. `persona_get_payload`/`persona_dispatch` consult the runtime table FIRST, then fall back to the static `g_persona_table`. |
| persona-name → id map + templates | `src/net-phantom/personae.c` | A small name↔id table (`c2-ack`→FAKE_C2, `updater`→FAKE_UPDATER, `dns`→FAKE_DNS, …) and `persona_template(persona_id) → {banner, body}` so both the static and runtime tables reference presets by id. |
| smoke gate | `scripts/smoke-procd.sh` (or smoke-l1-l8.sh) | `PHANTOM·plant` matching the phantom's "planted persona" serial line. |

## Persona representation

A persona is a **named preset** identified by a small `persona_id` enum
(reusing the existing FAKE_C2 / FAKE_UPDATER / FAKE_DNS kinds). The operator
types the NAME; `cmd_phantom_plant` maps it to the id before sending (so the
IPC carries one `uint32_t` id, not a string). The phantom's
`persona_template(id)` returns the preset's banner + body. A runtime-table
entry is `{ip_be, port_be, persona_id}`; lookup precedence is **runtime → static
default**.

## Error handling

- sotShell: malformed `<ip:port>` (bad octets / port range) or unknown
  persona-name → print a usage/error line; do NOT call orch.
- orch: if `orch_get_phantom_event_ep() == 0` (phantom not configured) → reply
  an error rc; sotShell prints "phantom not available".
- phantom: `g_runtime_personae` full → reply `-ENOSPC`-style rc (operator sees
  the error); unknown `persona_id` → reply error, table unchanged.
- All failures are non-fatal: the static defaults keep working.

## Testing

- **Boot + operator flow (binding eyeball):** boot, `phantom plant 1.2.3.4:443
  c2-ack`, then drive a redirect to `1.2.3.4:443` (operator inject-script or the
  synthetic trigger pointed at a planted dst) → serial shows the phantom served
  the PLANTED persona for that dst (`[phantom-srv] persona=c2-ack dst=1.2.3.4:443
  … (planted)`), distinct from the static default.
- **Smoke gate** `PHANTOM·plant` for the planted-persona line (operator-driven ·
  like the other phantom gates; verify by eyeball / operator run where the
  unattended smoke doesn't reach it — a known property of the deep phantom
  gates).
- **No regression:** the existing static personae + the live response loop
  (`γ-Phase-3-D·loop`) still work; FAIL set ⊆ baseline.

## Risks

- **Lookup precedence bug:** if `persona_get_payload` checks the static table
  before the runtime table, a planted persona for a dst that ALSO has a static
  entry (e.g. 10.0.2.15) would be ignored. Mitigation: runtime-first ordering,
  explicitly tested with a plant that overrides a static dst.
- **orch→phantom synchronous Call:** the relay `seL4_Call` runs inside orch's
  shell-op handler; the phantom must `seL4_Reply` (it already replies to every
  message) and must not call back into orch during a plant (it doesn't — plant
  only mutates its local table). No deadlock.
- **Operator-driven verification:** the unattended smoke may not exercise the
  plant; the binding proof is the eyeballed operator flow + the gate where
  reachable (consistent with the existing phantom gates).
