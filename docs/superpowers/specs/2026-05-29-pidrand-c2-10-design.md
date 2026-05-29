# Fix C2 #10 · reproducible display_pid without weakening ASLR

> **Status**: Approved design (autonomous · decisions documented). The C2 deferred item #10.
> **Tag candidate**: `v0.42.0-pidrand`.
> **Goal**: Make the per-sotbox `display_pid` (the random pid a sotbox sees via `getpid()`) reproducible across boots, WITHOUT touching the entropy-seeded ASLR stream.

## 1 · Why · the coupling
`display_pid` is drawn from `sotos_arc4random()` — the **single global ChaCha20 CSPRNG** that also feeds ASLR (mmap jitter, stack AT_RANDOM, heap-base jitter), DHCP xid, TCP ISN, etc., seeded once at orch bootstrap from real entropy. So display_pid is non-reproducible, and (worse) the coupling is **positional**: in `spawn.c` the display_pid draw (L472) precedes the heap-jitter draw (L495) on the same stream, so changing the display_pid draw shifts every later ASLR value. A separate *seed value* is insufficient — display_pid needs a separate *stream*.

## 2 · Design — stateless, counter-keyed PRNG
Add a tiny **independent, stateless** generator used only for display_pid:

`include/sotos/pidrand.h` + `src/sotos/pidrand.c`:
```c
/* Deterministic, reproducible-by-design display pid for a sotbox.
 * Keyed on fake_pid (= slot+1, deterministic) → stable across boots AND
 * independent of call order, so the lazy re-draws return the same value as
 * the spawn-time draw. Never returns 0. Does NOT touch the arc4random/ASLR
 * stream. */
uint32_t sotos_pid_display(uint32_t fake_pid);
```
Implementation: SplitMix64-style mix of a **fixed compile-time seed constant** XOR `fake_pid`, folded to a non-zero `uint32_t` (e.g. masked into a plausible pid range like `[1000, 60000)` to look realistic, never 0). Stateless → no bootstrap init, zero interaction with the entropy stream.

**Wire all 8 assignment sites** to `st->display_pid = sotos_pid_display(st->fake_pid);`:
- `src/orch/spawn.c:472` (fresh spawn), `src/orch/fork.c:308` (forked child),
- `src/lucas/handlers_proc.c:{235,246,736,778,803,824}` (the six `if (display_pid==0)` lazy re-draws — now they deterministically reproduce the spawn-time value, a latent consistency win).

**Do NOT touch:** `handlers_mem.c` (mmap jitter), `execve.c` / `spawn.c:495` (heap jitter), `stack_setup.c` (AT_RANDOM), or the bootstrap entropy seed — ASLR keeps full entropy.

## 3 · Scope · Non-goals
### Scope
- New `src/sotos/pidrand.{c,h}` + register in `src/sotos/CMakeLists.txt`.
- Rewire the 8 sites; fold the `==0 → 1` non-zero guard into the function.
- A bootstrap self-test line `[pidrand] selftest · display(1)=N display(2)=M (stable)` so determinism is gate-assertable in a single boot (the values are compile-time deterministic → gate on the exact N, M).
- Update the OBSD-ζ comments at the draw sites: "reproducible-by-design for demos" (was: anti-fingerprinting random).
### Non-goals
- display_pid uniqueness over a boot — fake_pid (= slot+1) is reused after a sotbox reaps, so display_pid repeats for reused slots. This is fine: proto translation keys on `fake_pid`, never `display_pid` (verified). Document it.

## 4 · Testing
- `PIDRAND·deterministic` gate: the bootstrap self-test prints fixed values `display(1)=N display(2)=M`; gate on the exact (deterministic) N and M — proves reproducibility in one boot.
- `PIDRAND·nonzero`: assert the self-test reports neither value is 0.
- Regression-delta: ASLR-dependent behavior unchanged (mmap jitter / heap jitter lines still vary boot-to-boot — they draw from the untouched entropy stream); all prior gates green.

## 5 · Phasing
~2 PRs: (1) `pidrand.{c,h}` + 8-site rewire + bootstrap self-test + gates; (2) closure + tag `v0.42.0-pidrand`.

## 6 · Risks
1. **Lazy-redraw semantics change** — re-draws now reproduce the spawn-time value (was a fresh random). Desirable (consistency) but flag it.
2. **Slot reuse repeats display_pid** — acceptable + documented (§3 non-goals).
3. **Non-zero guarantee** — fold `==0 → 1` into the function so no caller forgets.
4. **Comment drift** — update OBSD-ζ comments to "reproducible-by-design".
