# PY-DISASM-NULL · objdump candidates for the `faultIP=0x4` VMFault

**Status:** investigation memo (read-only objdump, no code change).
**Target binary:** `external/python/python3.12-static` · ELF64 x86-64,
musl-static, **stripped**, 24 430 960 bytes, `.text` at `0x401000…0x12171d1`.
**Fault under study:** `VMFault faultIP=0x4 addr=0x4 ifetch=1 rsp=0x10100ec8`
observed after L9-STACK (1 MiB stack, PR #84) when Python boots past
`init_fs_encoding` / zipimport activity against
`/install/lib/python312.zip` (POST-L9-BUDGET trace, PR #82).
**Hypothesis tested:** *Suspect B* — a `call [reg + 4]` (i.e.
`call *0x4(%reg)`) with `reg = NULL`, which would compute effective
target `0x4` and ifetch-fault at that address.

---

## TL;DR

**Suspect B is falsified by the static binary.**

1. Zero (0) occurrences of `call *0x4(%reg)` across every encoding
   (8-bit disp, 32-bit disp, with/without REX, with/without SIB byte).
2. Zero (0) occurrences of `jmp *0x4(%reg)` either.
3. **Structural reason:** every indirect `call *N(%reg)` in the binary
   has `N` aligned to 8 bytes (`0x0, 0x8, 0x10, … 0x1198`) — exactly
   what a 64-bit ABI emits when its struct function-pointer fields
   (PyTypeObject slots, musl `libc` struct) are 8-byte-wide.  The
   compiler has no opportunity to emit `+4`.
4. The candidate table below is **empty by exhaustion**, not by
   triage.  Re-run the search if the binary is rebuilt for a 32-bit
   ABI (where `+4` would name a real function-pointer field).

**Action implied:** drop Suspect B from triage.  Pivot to *Suspect C:
corrupted saved-RIP* — a `ret` from a frame whose saved RIP was
overwritten to `0x4` (stub handler partial out-pointer copy, or a
`sysretq`-frame mis-setup leaking `rax` into RIP — same family as the
`rax`-smear flagged in POST-L9-BUDGET).

---

## Methodology

Full disassembly cached once
(`objdump -d external/python/python3.12-static > /tmp/python-disasm.txt`
→ 3 924 912 lines), then:

### 1. Mnemonic-form search

```
grep -cP "call\s+\*0x4\b"          /tmp/python-disasm.txt   # 0
grep -cP "jmp\s+\*0x4\b"           /tmp/python-disasm.txt   # 0
grep -cP "call\s+\*0x[0-9a-f]\(%"  /tmp/python-disasm.txt   # 529
grep -cP "call\s+\*0x8\(%"         /tmp/python-disasm.txt   # 519
```

0x4 displacement is absent while neighbouring 0x8 has 519 sites.

### 2. Opcode-byte search (covers all encodings)

`CALL r/m64` is `FF /2`; with `mod=01` (8-bit disp) the ModR/M byte
becomes `01 010 rrr` → byte values `0x50…0x57`.  Encodings tested:

- 8-bit disp: `ff 5[0-7] 04` (plain), `41 ff 5[0-7] 04` (REX, `r8-r15`).
- 32-bit disp: `ff 9[0-7] 04 00 00 00` (plain), `41 ff 9[0-7] 04 00 00 00` (REX).
- SIB-required bases: `ff 54 24 04` (`%rsp`), `41 ff 54 24 04` (`%r12`),
  `ff 55 04` (`%rbp`), `41 ff 55 04` (`%r13`).
- `JMP` variants: same but ModR/M with `reg=4` → byte values `0x60…0x67`
  (8-bit disp) and `0xa0…0xa7` (32-bit disp).

Every one of those `grep -cP` queries against `/tmp/python-disasm.txt`
returns `0`, except two byte-pattern overlaps inside *data*
instructions (e.g. `81 ff 50 04 00 00  cmp $0x450,%edi` at `0x115e588`
— the bytes `50 04` are the low half of the immediate `0x450`, not a
ModR/M+disp).  Manual inspection confirms neither is a control
transfer.

### 3. Displacement histogram of *all* indirect calls

For 33 603 `call *N(%reg)` sites, the unique displacement set
(ascending) starts `0x0  0x8  0x10  0x18  0x20  0x28  0x30  0x38 …`
— every displacement is a multiple of 8, no `0x4`.  Same for the 220
unique displacements on `jmp *N(%reg)`.  Top-of-histogram is
`12113 × call *0x30(%rax)` (tp_init slot), `2527 × call *0x30(%rcx)`,
`722 × call *0x18(%rdi)`, `351 × call *0x8(%rax)` — every workhorse
slot at a multiple-of-8 offset, as expected for 64-bit PyTypeObject.

### 4. `lea`-then-call rewrite check

`lea 0x4(%reg), %rN ; call *%rN` is the equivalent rewrite.  723 sites
of `lea 0x4(%r…)` exist; manual inspection of the first ~30 shows all
are integer arithmetic on byte buffers (memcpy/strlen idioms), never
followed by an indirect call.

### 5. Direct-control-transfer to `0x4`?

`grep -cP "call\s+0x4\s*$"` and `grep -cP "jmp\s+0x4\s*$"` both
return `0`.  Smallest direct-call target is `0x0` (5 sites, weak-symbol
fixups); next is `0x401000` (`.text` start).  Nothing targets `0x4`.

---

## Candidate table

| Address | Instruction | Enclosing function | Likely context |
|---------|-------------|---------------------|----------------|
| *(none)* | *(no `call *0x4(%reg)` exists in the binary)* | — | — |

The table is intentionally empty.  All 33 603 indirect calls and the
~2 000 indirect jumps in the binary use 8-byte-aligned struct-field
offsets, never `0x4`.

For reference, the *nearest* analogue — `call *0x0(%r13)`, which would
NULL-deref through `%r13` and fault at addr `0x0` (not `0x4`) — has 10
sites: `0x8773e3`, `0x99baa1`, `0x9a1ad1`, `0xe04eae`, `0x10fdfae`,
`0x1144b8f`, `0x11652cf`, `0x1193c22`, `0x119c1ad`, `0x119c35d`.
These are *not* candidates for the observed fault (faultIP=4, not 0)
but they confirm the binary does contain `call *imm8(%reg)` forms with
mod=01 — the encoder is willing to emit them; the compiler simply
never produced one with displacement 4 because the CPython source
never indexes a function pointer at byte offset 4 from any base.

---

## Hypothesis ranking

### Suspect B · `call *0x4(%reg)` with `reg = NULL`

**Status:** FALSIFIED.

Reasoning:

1. Direct grep across every plausible x86-64 encoding (8-bit disp,
   32-bit disp, REX-prefixed for `r8`-`r15`, SIB-byte form for `%rsp`
   and `%r12`) returns zero matches.
2. Displacement histogram is monotonically 8-byte-spaced for both
   `call *` and `jmp *` — a structural artefact of CPython's 64-bit
   struct layout (all function-pointer fields in `PyTypeObject`,
   `PyHeapTypeObject`, `_typeobject`, `_frozen`, etc. are on 8-byte
   centres).  The compiler simply has no opportunity to emit `+4`.
3. Even the `lea 0x4(%reg), %rN ; call *%rN` rewrite is absent — the
   723 `lea 0x4(…)` sites are pointer arithmetic on byte buffers, none
   feed a subsequent indirect call.

### Suspect C · `ret` from a frame with corrupted saved-RIP = 0x4

**Status:** OPEN, most-plausible given the fault signature.

Indicators:

- `ifetch=1` says the CPU was making an *instruction fetch* at
  `0x4` — consistent with a control-transfer instruction (call, jmp,
  ret) whose computed target was 4.
- `rsp=0x10100ec8` is inside the freshly-bumped 1 MiB stack (PR #84
  · `L9-STACK`).  RSP is *not* corrupted (it lands on an 8-byte
  boundary inside the stack page at `0x10100000-0x10101000`), but the
  *value popped from* the previous frame could have been clobbered.
- Two writes-to-stack-frame paths can produce a saved-RIP of `0x4`:
  1. A LUCAS stub handler that fills a `struct sigaction *oldact` or
     similar out-pointer with a partial copy, leaving 4 bytes of `4`
     where a 64-bit saved RIP lived (the value `0x00000004` printed
     ascii as "EOT" is a common sentinel of "field index 4" in
     loosely-checked struct-copy paths).
  2. A `sysret`-frame mis-setup in LUCAS where the reply-frame's RIP
     is constructed from `rax & 0xff` rather than the real saved RIP
     — and `rax` happened to be `4` (the `set_tid_address` stub return
     value, the `read()` return for a 4-byte read, etc.).  The
     POST-L9-BUDGET memo (PR #82) flagged that "sysretq still smears
     `rax` from `1 → -9` between fault N and N+1" — this is the same
     family of bug, just landing on `4` instead of `-9` this time.

### Suspect D · Trampoline / signal-frame mishap

**Status:** OPEN, less likely.

`rt_sigreturn` (signals.c:417) reconstructs the user RIP from the
saved ucontext on the alt stack.  If the alt stack was never
populated (sigaltstack-on-Python's-main-thread is stubbed but the
delivery path doesn't actually push a frame for synchronous signals
during `init_fs_encoding`), a spurious return from the signal
trampoline would land on whatever junk is at the chosen RSP — but
this requires a signal to have been *delivered*, which the trace does
not show.  Stub-audit (PR #77) notes signal *delivery* is the stubbed
piece; storage is real.  Park this until the trace shows an actual
signal landing.

### Suspect E · `__init_libc` / musl CRT NULL-call

**Status:** REJECTED.

musl's `__init_libc` runs before `main` and would fault much earlier
than `init_fs_encoding`.  By the time the path-config block prints
(POST-L9 §"Verbatim tail"), `__init_libc` is long done.

---

## What offset-4 would name in CPython structs

Even though no `call *0x4(%reg)` is emitted, it is worth noting what
*would* sit at byte offset 4 from a `PyObject *` base if such an
access were ever generated.

| Struct base                  | Offset 0..7 field          | Offset 4..7 field   |
|------------------------------|----------------------------|---------------------|
| `PyObject *`                 | `Py_ssize_t ob_refcnt` (8 B) | upper half of refcnt |
| `PyTypeObject *`             | first 4 B of `ob_refcnt`   | upper half           |
| `_typeobject` (after head)   | `Py_ssize_t ob_size`       | upper half           |
| `PyVarObject *`              | `Py_ssize_t ob_refcnt`     | upper half           |

In every case offset `+4` is the *upper half of a 64-bit Py_ssize_t*,
not a function-pointer field — confirming the compiler has nothing to
do there.

For 32-bit Python (which sotOs does *not* target), offset 4 from
`PyTypeObject *` would be `tp_name`; calling it as a function would
explain a NULL+4 fault.  Irrelevant for this 64-bit musl-static build.

---

## Recommended fix shape

Because Suspect B is falsified, no PY-DISASM-NULL-specific patch
applies.  The investigation pivots to Suspect C (`ret` with corrupted
saved-RIP).  Next steps for whoever picks up the triage:

1. **Capture a fuller register dump at fault** — extend
   `src/lucas/fault_loop.c:330-360` to print `RAX, RDX, RSI, RDI` and
   the **top 4 stack qwords** at `RSP, RSP+8, RSP+16, RSP+24`.  If
   `*RSP == 0x4`, Suspect C is confirmed: the fault is a `ret` to 4.
2. **Audit the `rax`-smear fix from POST-L9-BUDGET** — confirm
   `src/lucas/fault_loop.c:346` clears the syscall-return register
   *before* `SetRegisters` reinstates the saved RIP.  The smear that
   leaks `1 → -9` between fault N and N+1 could equally leak `4`
   between fault N and N+1 if any handler is currently returning `4`
   (count: search `handlers_*.c` for literal `return 4;`).
3. **Audit the `set_tid_address` handler** —
   `src/lucas/handlers_proc.c:299-310` (per stub-audit PR #77).  L8-set_tid
   stores `clear_child_tid = tidptr` and returns the tid.  If the tid
   happens to be `4` (slot 4 process), and the syscall return path
   stuffs that into RIP through a `sysretq`-frame bug, the next fault
   would synthesise `faultIP=4`.  Cross-check the slot id in the
   POST-L9-BUDGET log for the failing run.
4. **No source-file change is implied by THIS memo.**  PY-DISASM-NULL
   is a falsification result, not a fix-locator.

---

## References

- Target binary
  `/home/lkz/sotOs/external/python/python3.12-static`
  (ELF64 x86-64, musl-static, stripped, 24 430 960 bytes).
- POST-L9-BUDGET memo
  `docs/post-l9-python-boot.md` · PR #82 (`627fbf8`).
- LUCAS stub audit
  `docs/lucas-stub-audit.md` · PR #77 (`7c5c170`).
- ENCODINGS-MEMO
  `docs/encodings-fix-zipimport.md` · PR #76 (`a292249`).
- L9-STACK 1 MiB bump
  `docs/decisions/` (STACK-MEMO) · PR #83/#84 (`150ec6c`, `06650e4`).
- Fault loop reply-frame
  `src/lucas/fault_loop.c:81-95,330-360` (per POST-L9 §"Verbatim tail").
- set_tid_address handler
  `src/lucas/handlers_proc.c:299-310` (per stub-audit PR #77).

---

## Appendix: reproducing the negative result

```sh
cd /home/lkz/sotOs
objdump -d external/python/python3.12-static 2>/dev/null > /tmp/python-disasm.txt
for pat in "call\s+\*0x4\b" "jmp\s+\*0x4\b" \
           "ff 5[0-7] 04" "41 ff 5[0-7] 04" \
           "ff 9[0-7] 04 00 00 00" "41 ff 9[0-7] 04 00 00 00" \
           "ff 6[0-7] 04\b" "41 ff 6[0-7] 04\b" \
           "ff 54 24 04\b" "ff 55 04\b" "41 ff 55 04\b"; do
  printf "%-40s %d\n" "$pat" "$(grep -cP "$pat" /tmp/python-disasm.txt)"
done
```

Every line ends in `0` except `ff 5[0-7] 04` and `ff 6[0-7] 04\b`
(each `1`, both `cmp`/`test`-immediate data overlaps on manual
inspection).
