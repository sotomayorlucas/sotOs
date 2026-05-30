# sotNet γ-3-γ-2c · bidirectional encrypted app-data over the TLS session · design

> **Status**: SHIPPED · v0.54.0-sotnet-tls-appdata (2026-05-30). γ-3-γ-2 arc complete.
> Verified: gate `PHANTOM·tls` (3 lines · boot1+boot3) · regression-delta 0 vs v0.53.0.
> NOTE: the encrypted reply uses the persona FALLBACK body (`sotos-phantom: ack`) —
> no fake-C2 persona is planted for the probe's dst (203.0.113.7:443), so
> `persona_get_payload` misses. The bidirectional-encrypted-exchange bar is met;
> delivering the actual fake-C2 persona is a follow-up (a static-table entry
> destabilized the handshake via `persona_dispatch`'s per-redirect serial verbosity —
> needs a quieter dispatch path before re-attempting).
> FOLLOW-UP SHIPPED (v0.55.0-sotnet-persona-fidelity): the reply now serves the
> real fake-C2 persona body (static g_persona_table row for the probe dst +
> flattened persona_dispatch to keep the handshake within its serial-latency
> budget). The fallback body remains only as the persona-miss safety net.
> **Scope**: sub-arc 2c of 3 in γ-3-γ-2 — the FINAL piece + the operator-chosen
> bar. Builds on 2b (the real handshake · v0.53.0). After the handshake, the
> client sends an encrypted request the responder decrypts + logs, and the
> responder replies with an encrypted fake-C2 persona the client decrypts +
> verifies. Reuses everything from 2b (byte-pipe, session table, spin-yield
> recv, the engine pump, `persona_get_payload`). No new files.
> `main` stays at v0.53.0 until 2c ships as its own super-PR.

## Goal

Over the established TLS 1.2 session, a sandboxed sample (the `sotOs-tls-probe`
client) and the internal responder exchange **encrypted application data** both
ways: the client sends an encrypted beacon, the responder decrypts it (deception
evidence) and replies with an encrypted persona "tasking" response, which the
client decrypts and verifies. The contained sample believes it has a live,
encrypted C2 session. Gate `PHANTOM·tls` — the three lines:
`[phantom-srv] TLS app-data rx · pid=… '<beacon>'`,
`[phantom-srv] TLS app-data tx · pid=… persona … B`,
`[tls-probe] app-data OK · got '<decrypted persona prefix>'`.

## Where 2c fits

- **2a (v0.52.0)** · BearSSL engine proven on-target.
- **2b (v0.53.0)** · the real client↔responder handshake over the byte-pipe.
- **2c (this)** · encrypted app-data exchange over that session → gate `PHANTOM·tls`.
  This completes the γ-3-γ-2 arc (real TLS deception at the phantom).

## Architecture (extends 2b · no new files)

The 2b engine pump moves TLS **records** (recvrec/sendrec ↔ c2p/p2c). 2c adds the
**application-data** layer (recvapp/sendapp) on top of the same pump.

### C1 · Responder app-data handling (`src/net-phantom/main.c`)

In the TLS pump (the `else if (g_bytepipe_ready && got > 0)` branch), after
feeding c2p into the engine and BEFORE/AFTER draining sendrec, also service the
decrypted application stream:
- If `br_ssl_engine_recvapp_buf(eng, &alen)` returns `alen > 0`, the client sent
  encrypted app-data: log `[phantom-srv] TLS app-data rx · pid=%u '%.40s'`
  (the decrypted beacon · deception evidence), then `br_ssl_engine_recvapp_ack`.
- Once per session (`s->app_replied` guard), reply: fetch the persona for the
  dst (`persona_get_payload(dst_ip_be, dst_port_be, banner, body)`), write the
  body via `br_ssl_engine_sendapp_buf`/`_ack` (chunked to the engine's app
  buffer), `br_ssl_engine_flush(eng, 0)`, then drain the resulting encrypted
  records (sendrec) into p2c + NBSend wake (the existing pump tail). Log
  `[phantom-srv] TLS app-data tx · pid=%u persona %u B (encrypted)`.

A new `int app_replied` field in `tls_sess_t` guards the one-shot reply (avoids
re-sending the persona on every subsequent record).

### C2 · Client app-data exchange (`src/test/sotOs-tls-probe/tls_probe.c`)

After the handshake pump loop exits with `BR_SSL_SENDAPP` (handshake complete):
1. `br_ssl_engine_sendapp_buf`/`_ack` the beacon `"BEACON sotos-probe v1"`,
   `br_ssl_engine_flush(&cc.eng, 0)`.
2. Drive the engine pump (the same send/recv-record loop as the handshake) until
   the client has decrypted app-data: `br_ssl_engine_recvapp_buf(&cc.eng, &len)`
   returns `len > 0` → that is the responder's persona reply (decrypted).
3. Log `[tls-probe] app-data OK · got '%.40s'` and verify `len > 0`; else
   `[tls-probe] app-data FAILED`. `recvapp_ack` and exit.

The same blocking send()/recv() (→ byte-pipe · spin-yield recv) carry the
encrypted records; no new transport.

## Data flow

```
handshake complete (2b) →
  client  br_ssl_engine_sendapp("BEACON…") + flush → encrypted record → c2p → doorbell
  phantom pump: recvrec(decrypt) → recvapp_buf "BEACON…" (log) → recvapp_ack
               → (once) persona_get_payload → sendapp(body) + flush → encrypted → sendrec → p2c
  client  recvrec(decrypt) → recvapp_buf = persona body (decrypted) → verify + log
zero wire egress · all app-data via the byte-pipe, encrypted under the TLS session.
```

## Error handling

- Responder `recvapp`/`sendapp`/engine error → log `[phantom-srv] TLS error` +
  drop the session slot (existing 2b path).
- Client: if no decrypted app-data after the bounded pump (spin-yield recv times
  out to EOF · 2b) → `[tls-probe] app-data FAILED` + exit non-zero (graceful · no
  boot hang).
- Persona lookup miss for the dst → reply a short fixed body (so the round-trip
  still completes) + log.

## Testing

- **Gate `PHANTOM·tls`**: fresh image + headless boot → the three lines (rx
  beacon decrypted at the responder · tx persona encrypted · client decrypts the
  persona). Controller-eyeballed · neutral framing for subagents.
- **Regression-delta vs v0.53.0**: the 2b handshake (`PHANTOM·tls-handshake`),
  `BEARSSL·self-handshake`, `SOTNET·bytepipe`, and the demo self-tests still
  fire · no rootserver fault · clean poweroff. (2c only adds app-data on top of
  the proven handshake.)

## Risks

- **LOW overall** — 2c reuses the entire 2b machinery; it adds the app-data
  recvapp/sendapp calls on the already-proven record pump + transport.
- **App-buffer chunking:** `sendapp_buf` exposes the engine's app-write buffer in
  chunks; a >buffer persona body needs a loop (write-chunk → flush → drain). The
  persona body is <256 B (small · one chunk), so a single write+flush suffices;
  the code loops defensively anyway.
- **One-shot reply:** the `app_replied` guard prevents a reply storm; verify it
  resets correctly if a session slot is reused (it is reset in `tls_sess_get` on
  (re)init alongside `announced`).

## Non-goals (2c)

TLS close_notify / clean shutdown (the fixture exits after the app-data round
trip); re-keying; multiple app-data messages (one bidirectional round-trip
proves the encrypted exchange); upgrading the Python demo with `_ssl` (the C
fixture is the TLS client).

## Task outline (informs the plan)

1. **C1** · responder app-data: `tls_sess_t.app_replied` + recvapp(log)/sendapp
   (persona)/flush in the TLS pump.
2. **C2** · client app-data: post-handshake sendapp(beacon)+flush, pump,
   recvapp(verify) in `tls_probe.c` (rebuild `tls_probe.bin`).
3. **C3** · boot → gate `PHANTOM·tls` + regression-delta; docs + super-PR + tag
   `v0.54.0-sotnet-tls-appdata`.
