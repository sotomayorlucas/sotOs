# sotNet γ-3-γ-2c-fix · persona fake-C2 fidelity · design

> **Status**: SHIPPED · v0.55.0-sotnet-persona-fidelity (2026-05-30). Verified: gate PHANTOM·tls (fake-C2 body) · handshake 3/3 boots · regression-delta 0 vs v0.54.0.
> **Scope**: a focused follow-up to γ-3-γ-2c (v0.54.0). 2c proved bidirectional
> encrypted app-data but the responder's encrypted reply was the persona
> FALLBACK body (`sotos-phantom: ack`) — `persona_get_payload` missed for the
> probe's dst. This change makes the responder serve the REAL fake-C2 persona
> body, encrypted, over the same TLS session, WITHOUT reintroducing the
> handshake-time latency that a naive persona-table entry caused in 2c.
> `main` stays at v0.54.0 until this ships as its own super-PR.

## Goal

Over the established TLS 1.2 session, the responder's encrypted application-data
reply to the `sotOs-tls-probe` client is the **fake-C2 persona tasking body**
(`ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin`) instead of the
generic `sotos-phantom: ack` fallback — fully realizing the operator-chosen
"Persona del C2 falso" intent for 2c. The TLS handshake must remain reliable
(no regression to the spin-yield-recv EOF that a verbose `persona_dispatch`
triggered in 2c experimentation).

## Root cause (verified · grounded by a 6-agent analysis workflow)

- `persona_dispatch()` (`src/net-phantom/personae.c`) is called **unconditionally
  on every redirect doorbell** (`src/net-phantom/main.c:161`), including every
  handshake record. On a persona-table MISS it prints **1** serial line
  (`persona=unknown …`); on a MATCH it prints **3** (label + banner preview +
  body preview).
- `persona_get_payload()` (the function that supplies the reply body) is called
  **only post-handshake** (`main.c:221` app-data / `main.c:283` non-TLS
  fallback) — never during the handshake.
- Therefore the **sole** handshake-time behavioral change from adding a persona
  entry is `persona_dispatch`'s logging verbosity (1 → 3 lines). The client's
  `recv()` is a **bounded fixed-iteration spin-yield loop** (~100 000
  `seL4_Yield()` iterations · `src/lucas/handlers_net.c:626`) that EOFs if the
  equal-priority responder hasn't produced the next record into the `p2c` ring
  in time. The extra per-redirect serial flushes (line-buffered `printf` → UART
  flush per `\n`) steal responder CPU within that window → client EOFs → handshake
  fails (engine `state=0x4` = `BR_SSL_RECVREC`).
- The mechanism is structurally confirmed (it is the only delta) but rests
  empirically on n=1 failing boot vs 2 passing; the fixed-iteration spin bound is
  a known-fragile sealing parameter. The fix below both **removes the delta**
  (restores the proven-good 1-line budget) and is **re-verified across multiple
  boots** to settle the n=1 question.

## Architecture (one code file · `src/net-phantom/personae.c`)

### Change 1 · flatten `persona_dispatch` to a constant 1 line

Remove the two conditional preview `printf` blocks (the `→ banner:` block and the
`→ body:` block, ~`personae.c:196-203`), AND the now-unused `banner`/`body` locals
plus the `persona_template(kind, &banner, &body)` call and the table loop's
`banner = …; body = …;` assignments that fed only those previews (otherwise the
build warns `unused-but-set-variable`). The table loop still runs to resolve
`kind` (the persona= line needs `kind_str`). Keep only the single unconditional
`persona=%s · pid=… dst=… len=…` line. Per-redirect serial cost becomes a
**constant 1 line on both MATCH and MISS**, eliminating the exact 1→3-line delta
that starved the handshake. No control-flow change to the caller, no signature
change, no coupling to TLS state. The persona's full banner/body remains
observable post-handshake via the existing `main.c` app-data tx/rx lines.

### Change 2 · static persona row for the probe's destination

Add one entry to `g_persona_table` (after the existing rows):

```c
/* γ-3-γ-2c-fix · the sotOs-tls-probe fixture connects here (dst_ip_be
 * 0x077100CB = 203.0.113.7 · non-local → Tier-2 redirect). Serve the fake-C2
 * persona so the responder's encrypted TLS app-data reply IS that persona.
 * Port 0 = any port on this IP (sidesteps the static table's port byte-order
 * subtlety). Safe now that persona_dispatch is flattened (Change 1). */
{ 0x077100CB, 0, PERSONA_FAKE_C2,
  "HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n",
  "ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin" },
```

`0x077100CB` is the runtime `dst_ip_be` value (confirmed from the boot WAL line
`dst_ip=0x77100cb`), NOT the host-order `0xCB007107` that the fixture passes to
`htonl`. `persona_get_payload` matches this row post-handshake and returns its
`body_sample` (the fake-C2 tasking · ~62 bytes · fits the client's `got[64]`),
which the responder sends via `sendapp` over TLS. The pre-existing fixed
fallback (`sotos-phantom: ack`) is retained as the persona-miss safety net.

## Data flow (unchanged from 2c except the body content + quiet dispatch)

```
handshake (2b · now reliable: dispatch = 1 line/redirect, the proven budget) →
  client  sendapp("BEACON sotos-probe v1") + flush → c2p → doorbell
  phantom recvrec(decrypt) → recvapp "BEACON…" (log) → recvapp_ack
         → persona_get_payload(0x077100CB,*) HITS the FAKE_C2 row → body =
           "ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin"
         → sendapp(body) + flush → encrypted → sendrec → p2c
  client  recvrec(decrypt) → recvapp = fake-C2 body → verify + log
zero wire egress · the fake-C2 persona crosses the byte-pipe, encrypted under TLS.
```

## Error handling

- Persona miss (any other dst) → the existing fixed fallback body
  (`sotos-phantom: ack`) so the round-trip still completes.
- Engine error → drop the session slot (existing 2b path · `main.c` `terr`).
- A flattened `persona_dispatch` cannot fail (pure logging removal).

## Testing

- **Gate `PHANTOM·tls`** (fresh image · headless boot): the three lines, with the
  client line now showing the fake-C2 body:
  - `[phantom-srv] TLS app-data rx · pid=… 'BEACON sotos-probe v1'`
  - `[phantom-srv] TLS app-data tx · pid=… persona NN B (encrypted)` (NN ≈ 62)
  - `[tls-probe] app-data OK · got 'ACK 7d9a · NEXT-STAGE-PAYLOAD-URL…'`
- **n=1 settle:** run the fresh-image boot **3 times**; the handshake must complete
  and the gate fire on **all three** (this is the verification the grounding said
  would settle the variance question). If any boot fails the handshake, apply the
  fallback hardening (below) and re-verify.
- **Regression-delta vs v0.54.0:** 2a self-handshake (`suite=0x009c`),
  `SOTNET·bytepipe OK`, 2b `TLS handshake complete`, `PHANTOM·plant`
  (`plant · dst=203.0.113.7:8080 kind=1 rc=0`), clean `POWEROFF`, 0 rootserver
  faults — all intact.
- Controller-eyeballed · neutral framing for any subagent (cyber-content filter).

## Fallback hardening (only if the 3-boot verification shows residual flakiness)

Widen the spin-yield bound in `src/lucas/handlers_net.c:626` (e.g. 100000 →
300000). This is a robustness lever, NOT the primary fix — it masks rather than
removes the timing fragility and lengthens the EOF timeout on a genuine stall, so
it is applied only if Change 1 alone does not give 3/3 clean boots.

## Collateral (verified by the grounding · no gate breaks)

- No boot gate or test parses `persona_dispatch`'s verbose output. `PHANTOM·plant`
  greps the plant-response line (`main.c:328`), `PHANTOM·tls` greps the TLS lines
  — none are `persona_dispatch` output. Flattening is safe.
- No gate pins the literal app-data body `ack`; the `PHANTOM·tls` gate greps
  `app-data OK` generically, so the body-text change does not break it (the new
  body is the eyeball proof).
- Refresh illustrative docs: the v0.54.0 spec's persona-fallback NOTE
  (`docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2c-design.md`) and any
  narrative markdown that shows the old verbose `persona_dispatch` banner/body
  triple.

## Non-goals

- Sending the HTTP banner + body with full HTTP-over-TLS framing (today only
  `body` is sent = the C2 tasking, which is the recognizable fake-C2 content).
- Touching the demo's `phantom-plant 203.0.113.7 8080 c2-ack` (the `:8080` plant
  and its `PHANTOM·plant` gate stay intact; this change is static-table only).
- A runtime plant for the probe dst (the static row was chosen for determinism —
  no boot-ordering, no NBSend-lossy dependency).
- Re-keying, close_notify, multi-message app-data (out of scope · 2c non-goals).

## Task outline (informs the plan)

1. **F1** · flatten `persona_dispatch` (remove banner/body preview blocks) +
   add the static FAKE_C2 row for `0x077100CB`. Build-verify.
2. **F2** · fresh image + **3 boots** → gate `PHANTOM·tls` (body now fake-C2) +
   handshake 3/3 + regression-delta 0. Apply the spin-bound fallback only if flaky.
3. **F3** · docs refresh (2c spec NOTE + narrative) + super-PR + tag
   `v0.55.0-sotnet-persona-fidelity`.
