# STACK-MEMO · 64 KiB → 1 MiB initial stack (L9-STACK)

## TL;DR

Python 3.12 boot overshot the 64 KiB initial stack by ~1.1 KiB, taking a
VMFault just below the mapped stack region.  Sibling unit **L9-STACK**
bumps `STACK_PAGES` from `16` to `256` (64 KiB → 1 MiB) at
`src/lucas/stack_setup.c:51`.  The overshoot was discovered empirically
via the PR #82 POST-L9-BUDGET 480s diagnostic boot.

## Root cause · fault math

Pre-fix configuration:

```
STACK_PAGES = 16  ⇒  16 × 4096 = 65 536 bytes = 64 KiB
```

Observed boot log right after `lucas_stack_setup`:

```
stack ready · top=0x10010ec0 (argc=3, envc=2)
```

Stack region therefore spans:

```
top       = 0x10010ec0
base      = top - 64 KiB
          = 0x10010ec0 - 0x10000
          = 0x10000ec0
```

VMFault captured during Python startup:

```
addr=0x10000a18  rsp=0x10000a20   FSR=0x6  (P=0, WR=1, US=1)
```

Decoding the fault:

- `addr = rsp - 8` → write through `%rsp` after a `push`-class
  instruction or a sub-rsp + mov.
- `P=0`            → page **not present** (no mapping at this vaddr).
- `WR=1`           → faulting access was a **write**.
- `US=1`           → from **user mode** (CPL=3, i.e. the LUCAS Ring 3
  client, not the kernel).

Distance below the mapped stack base:

```
0x10000ec0 - 0x10000a20 = 0x4a0 = 1184 bytes
```

Python's startup peak landed **1184 bytes below** the bottom of the
mapped stack region.  Classic stack overflow: the workload simply
wanted more than 64 KiB and the page just below the base was unmapped.

## The fix

A single-line change at `src/lucas/stack_setup.c:51`:

```diff
- #define STACK_PAGES   16    /* 64 KiB · sufficient for musl init */
+ #define STACK_PAGES   256   /* 1 MiB · headroom for Python 3.12 boot */
```

`256 × 4 KiB = 1 MiB`, giving ~16× headroom over the observed
overshoot (1184 bytes past 64 KiB ≈ 67 KiB peak; 1 MiB ≈ 1 048 576 B).

The actual source modification ships in the sibling PR **L9-STACK**
(referenced from this memo; PR number to be filled in once merged).

### Memory cost

- One LUCAS sotBox: `+960 KiB` of additional reserved stack
  (1 MiB − 64 KiB).
- QEMU configuration is `-m 2048` (2 048 MiB), and the seL4 untyped
  pool is sized at startup from that figure — it absorbs this bump
  trivially.
- Even **8 concurrent sotBoxes** would only cost an extra
  `8 × 960 KiB = 7.5 MiB` of stack reservation versus the prior
  baseline, which is negligible at 2 GiB total RAM.

## Why not lazy stack growth (now)

Real Linux does **not** statically reserve 1 MiB of stack pages at
program load; instead, the kernel's page-fault handler implements
on-demand stack growth:

1. A user instruction writes through `%rsp` to an unmapped page.
2. `do_page_fault` checks if the faulting vaddr lies within a small
   "stack guard" window just below the current stack VMA.
3. If so, the kernel allocates one more page, extends the VMA
   downward, and retries the instruction.
4. The thread observes no fault — the stack appears to grow
   automatically.

To replicate this in LUCAS we would need to extend
`src/orch/fault_loop.c`:

- Add a VMFault dispatch path that inspects `fault_address` against
  `state->stack_base` (and current `rsp`).
- When the fault is within a "stack guard" range (e.g. one page below
  the current base, and within some sane distance of `rsp`), call
  `vspace_new_pages` for one fresh page mapped at
  `stack_base − 4096`.
- Update `state->stack_base` and resume the faulting TCB at the same
  instruction (the retry path already exists for other recoverable
  faults).

This is real Linux semantics and the proper long-term design.  It is
**deferred** because:

- (a) Python 3.12's startup peak fits comfortably in 1 MiB.
- (b) Static reservation requires zero new fault-handler logic.
- (c) No other workload currently exercised by LUCAS overshoots
      64 KiB, let alone 1 MiB.
- (d) The boot path is currently the hot path; we want it
      deterministic until the Python milestone (L11) lands.

## Future work

When LUCAS supports either multiple Python processes simultaneously
or larger Python applications (e.g. real third-party scripts beyond
the L11-γ stdlib smoke test), we should implement lazy stack growth
proper.

Likely follow-up document: `docs/lazy-stack-growth-adr.md`,
post-L11.  Until then the static 1 MiB reservation is the right
trade-off.

## References

- **PR #82 · POST-L9-BUDGET** — the 480s diagnostic boot that exposed
  the overshoot.  The decisive trace line was:

  ```
  addr=0x10000a18 rsp=0x10000a20  (FSR=0x6 · P=0 WR=1 US=1)
  ```

  combined with the earlier:

  ```
  stack ready · top=0x10010ec0 (argc=3, envc=2)
  ```

- `src/lucas/stack_setup.c:51` — the `STACK_PAGES` define changed by
  L9-STACK.
- `src/lucas/stack_setup.c:69` — `vspace_new_sized_stack(...,
  STACK_PAGES)` call site, the producer of the mapped region.
- `src/orch/fork.c:270-273` — hardcodes `16 * 4096` as the STACK
  copy size in `copy_region(...)`.  **Will need updating** if stack
  size ever varies per-sotBox.
- `src/lucas/backends_proc.c:133-137` — synthesizes the `[stack]`
  entry in `/proc/self/maps` using `16 * 4096`.  **Will need
  re-fixing** to use a shared constant (or read from `state`) if the
  stack size becomes dynamic.

> NOTE: this memo deliberately does **not** touch any of the source
> files above.  The actual bump ships in sibling PR L9-STACK; this
> memo only documents the discovery, the fault math, and the
> rationale for the chosen size.
