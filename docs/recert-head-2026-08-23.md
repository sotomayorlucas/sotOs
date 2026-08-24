# sotOs — re-certification against HEAD

**Date:** 2026-08-23 · **HEAD:** `3164cad` (verdict re-run after the two gate fixes) · **Runner:** `scripts/v1.0-rc1-validate.sh` (`just v1-rc1`)

**Verdict: PASS** — after closing both failures, neither of which was in the
deception host. Read *What failed, and what it turned out to be*: the value of
this re-certification was almost entirely in what the gates had wrong.

---

## Why this document exists

`docs/v1.0-release-cert.md` says **PASS** and is dated **2026-06-05**. HEAD is
**59 commits** and roughly 1,900 changed files later. That certificate was
honest about what it measured then; it says nothing about what the tree does
now, and a PASS that old sitting next to a moving tree is close to a false one.

This is what the same runner reports against HEAD.

## Results

| gate | result | note |
|---|---|---|
| `abi` | **PASS** | 10/10 · was FAIL on a stale assertion, see below |
| `f12` | **PASS** | operator ⇄ attacker view toggle |
| `bbsh` | **PASS** | busybox canary shell over serial |
| `python` | **PASS** | attacker CPython runs contained |
| `ja3s_unit` | **PASS** | deterministic JA3S fingerprint unit |
| `tls13` | **PASS** | was FAIL on a stale cipher pin, see below |
| `test-tls13-unit` | **PASS** | 23 checks · was failing to compile at all |
| `doom` | WARN | soft · environment |
| `ssh-busybox` | WARN | soft · environment (operator-KVM) |

Composite invariant across all five gate serial logs: **clean, and proven** —
every log now reads `[absence proven]` rather than an unexamined zero from
`grep -c`. See the `[^serial]` footnote in the v1.0 certificate for why that
distinction is load-bearing, and `tools/serial-absent.py` for the mechanism.

## What failed, and what it turned out to be

Both failures were in the tests. Neither was in the product, and one of them was
hiding a component that had never run.

**`tls13` · "TLS 1.2 fallback broken".** TLS 1.2 was never broken. The gate
required exactly `ECDHE-RSA-AES128-GCM-SHA256`; the server negotiates
`ECDHE-RSA-AES256-GCM-SHA384` and serves the nginx body over it —
`HTTP/1.1 200 OK`, `Server: nginx/1.26.3`, and `inbound TLS handshake complete`
in the serial log. Which of the two suites is chosen depends on the **client's**
preference order, so the pin was really asserting the host's OpenSSL version,
and it broke on 3.5.7. The assertion now pins the shape — TLSv1.2, an ECDHE-RSA
AEAD suite a real nginx would offer, and the response_profile body. Exact
JA3S/JA4S byte-pinning stays exact, in the ε4 leg, where it belongs.

That failure was itself only visible because the gate stopped being flaky
first — see below.

**`test-tls13-unit` · did not compile.** The driver under test takes randomness
through `tls_rng_fill`, so the host tests linked `net-synth/tls_rng.c`, which
reaches orch's entropy service over IPC and includes `<sel4/sel4.h>`. On the
host those headers do not exist. Both the v1.0 certification and the first pass
of this one simply recorded it as a FAIL, which meant **eleven TLS 1.3 unit
tests had not run at all** — including the eight ServerHello and HRR byte-layout
pins. `src/test/tls13_host/tls_rng_hoststub.c` gives the tests a deterministic
counter instead; 23 checks now pass.

## Two gates were wrong, not the product

Worth recording separately, because in both cases a green-seeking reader would
have "fixed" the product in the wrong direction.

**`abi` asserted the wrong kernel name.** It required
`BOOT_IMAGE=/boot/vmlinuz` in the synthesised `/proc/cmdline`. The product emits
`BOOT_IMAGE=vmlinuz-lts` — what Alpine actually writes, with no `/boot` prefix —
and has done since v1.5.0, consistently in `backends_proc.c` and
`backends_static.c`. `/boot/vmlinuz` is the Debian shape; asserting it on an
Alpine persona would have introduced a tell. The assertion had lagged the
product by a release.

**`tls13` waited on a line that tears.** It grepped the serial log for
`orch] inbound bytepipe ready`. That line gets split mid-write by another
writer — `tools/serial-absent.py` locates it exactly: *line 288 holds
`orch] inbound bytepipe `, line 291 starts `ready`* — so the grep found nothing,
the wait timed out, and the gate reported a bridge failure about a bridge that
had come up. The wait is now tear-tolerant.

That is the **third** instance of the same root cause found today, after a
missing `[anomaly-ext]` event and the composite invariant itself. All three were
checks reading a channel that splits lines, and all three reported something
about the product that had nothing to do with the product.

## What this certificate does not claim

- **Not a release certificate.** It is a snapshot of one runner against one
  commit, on one host, on one day.
- **Seven gates, not the whole suite.** The tree carries 64 `tools/*-gate.sh`;
  `v1.0-rc1-validate.sh` runs seven of them plus four unit recipes.
- **Sustained exposure: re-run, and it holds.** Four hours on `d516edb`,
  2026-08-24: **906 sessions, 906 ok, 0 failures** — against 15 failures in 900
  on the pre-fix build. All ten fault literals ABSENT-proven over 396,134 lines.
  `root_pages` bimodal (14/32, no slope), `free_arenas` returns to 8 each reap.
  Session latency flat and slightly faster than the baseline: medians by eighth
  843/817/816/814/837/814/814/817 ms, a 4% range with the last equal to the
  first. Zero sessions carried a `Permission denied` in the client's stderr,
  which is the credential fix visible across the whole run.
- **The TCP retransmit repair is still unobserved executing**, and now for a
  known reason: `tcp_timer_tick()` runs from orch's loop, which is parked
  exactly while a session is idle — one millisecond of timer clock elapsed
  across a guest sleep of ten seconds. The path is unreachable in the case a
  lost ACK produces. Correct by inspection; not the thing standing between a
  lost ACK and a stalled connection.

## Reproducing

```
just build && just v1-rc1          # the seven gates + units, ~30 min
just deception-probe               # the adversarial layer (separate, PASS)
just determinism                   # needs just build-deterministic <seed> first
```
