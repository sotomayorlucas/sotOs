# sotOs — re-certification against HEAD

**Date:** 2026-08-23 · **HEAD:** `7d5cbe0` · **Runner:** `scripts/v1.0-rc1-validate.sh` (`just v1-rc1`)

**Verdict: FAIL** — one gate fails for a reason not yet attributed, and one host
unit test does not build. Nothing here indicates a fault in the deception host
itself; read *What failed* before treating that as reassurance.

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
| `tls13` | **FAIL** | TLS 1.2 fallback · **not attributed** |
| `test-tls13-unit` | **FAIL** | pre-existing host build issue, not a product claim |
| `doom` | WARN | soft · environment |
| `ssh-busybox` | WARN | soft · environment (operator-KVM) |

Composite invariant across all five gate serial logs: **clean, and proven** —
every log now reads `[absence proven]` rather than an unexamined zero from
`grep -c`. See the `[^serial]` footnote in the v1.0 certificate for why that
distinction is load-bearing, and `tools/serial-absent.py` for the mechanism.

## What failed

**`tls13` · TLS 1.2 fallback.** Consistent across two runs. The client log is
empty and the host runs OpenSSL 3.5.7. Whether the host client refuses the
negotiation or the server's `mine2g` path is broken is **open**: the gate's own
stderr capture was not present to read, and this certificate will not guess.
Everything else in that gate passes, including the ε4 fingerprint leg —
captured JA3S and JA4S for 0x1301/0x1302/0x1303 are byte-identical to the
pinned nginx values.

This failure was invisible until today. The gate had been failing earlier, at
`inbound bridge never came up`, in 2 of 3 runs — flakiness that masked it.

**`test-tls13-unit`.** Compiles `src/net-synth/tls_rng.c` on the host, which
includes `<sel4/sel4.h>`. It cannot build outside the seL4 toolchain and this is
not new. It is a build-environment defect in the test, not a statement about the
product, and it should either be split the way `pledge_classify.c` was or
dropped from the certification set.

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
- **Nothing about sustained exposure.** The 4-hour endurance evidence in this
  tree was collected on `70d3254`, before today's fixes; see the endurance
  section of the v1.0 certificate and re-run before citing it for HEAD.
- **Nothing about the fixes made today.** The fd-allocation headroom, the TCP
  retransmit repair and the demo-box pooling were verified individually and are
  described in their own commits. The TCP repair in particular is **correct by
  inspection and still unobserved executing**.

## Reproducing

```
just build && just v1-rc1          # the seven gates + units, ~30 min
just deception-probe               # the adversarial layer (separate, PASS)
just determinism                   # needs just build-deterministic <seed> first
```
