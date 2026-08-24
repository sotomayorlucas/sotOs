# sotOs — known gaps

An inventory of things the tree admits are missing, kept honest by
`tools/tidy-gate.sh` (`just tidy`). It exists because the alternative was worse
in both directions: the counts I was working from were wrong (a note said "164
TODO/FIXME, 6 missing docs"; the tree has **23** markers of our own and **14**
dangling document references), and nothing would have told me they had drifted.

The gate fails in **both** directions. A new dangling reference fails it, and so
does an entry here for a document that now exists — a stale gap list is a lie
that reads like diligence.

---

## 1 · Documents cited by the code that are not in the tree

Fourteen files are referenced from comments, scripts and other docs and do not
exist. They are listed rather than deleted because the citation is itself
evidence: it records that a decision had a written rationale, and losing that is
worse than knowing the rationale is unavailable.

They are **not** being reconstructed. Writing a plausible
`docs/l2-spurious-rax-source.md` today would produce a document that reads like
an investigation and is not one — a fabricated record is the one outcome worse
than a missing one.

| document | cited from | what the citation says it held |
|---|---|---|
| `docs/l1-rax-readback.md` | `src/lucas/fault_loop.c:23` | why `rax` is read back after a fault |
| `docs/l2-spurious-rax-source.md` | `src/lucas/fault_loop.c:207,715` | the source of a spurious `rax` value |
| `docs/M2-bug-3-parent-rax-investigation.md` | `src/lucas/fault_loop.c:667` | the PY8 parent-`rax` finding |
| `docs/python-entry2-mystery.md` | `src/lucas/fault_loop.c:584` | the `+2` entry-point pattern |
| `docs/sysret-align-audit.md` | `src/lucas/fault_loop.c:629` | a `sysret` alignment diagnosis |
| `docs/M2-pthread-verification.md` | `src/lucas/threading.c:583` | §4·A, a named prime suspect |
| `docs/star-tier2-hardening.md` | `src/lucas/handlers_mem.c:479,897` | the cap-revoke audit |
| `docs/lucas-stub-audit.md` | `src/lucas/handlers_python.c:635,654`, `include/lucas/syscalls.h:237` | the post-L9 stub audit + its top-5 |
| `docs/obsd-delta-pledge-templates.md` | `include/lucas/pledge.h:37` | §3, pledge bits 9..11 |
| `docs/obsd-zeta-mpk-design.md` | `tools/apply-mpk-patch.sh:29,98` | the MPK design memo |
| `docs/L11-prep.md` | `scripts/build-python.sh:47,48` | §3 build options, §7 the script, §8 syscall gaps |
| `docs/demo-agent-deception-runbook.md` | `tools/captures/capture.sh:17`, `docs/captures/README.md:58` | §3 layout, §4 verbatim session, §10 quick-ref |
| `docs/star-net-deception-complete.md` | `docs/captures/README.md:59` | scenario B evidence |
| `docs/eval/results-template.md` | `scripts/bench.sh:60` | **CLOSED 2026-08-24** — written |

`docs/eval/results-template.md` was the one entry worth closing rather than
recording: `bench.sh` instructs an operator to fill in a copy of it, so its
absence broke a live instruction rather than a backward reference, and a results
template can be written truthfully from what the harness actually emits. The
other thirteen are records of past work; only the person who did it can restore
them.

## 2 · TODO markers

**23** in our own sources, plus one in vendored musl (`src/test/musl-x86_64/`)
that is upstream's and is excluded from the count.

Several are the same item written down more than once, which is why a raw grep
overstates the backlog:

- **I/O port capability is granted over the whole 0x0000–0xFFFF range**, with
  "tighten to 0xCF8–0xCFF + the virtio device's own ports once BAR0 is known"
  recorded three times (`src/root/main.c:640`, `include/orch/proto.h:197`,
  `src/sotfs/storage_virtio_blk.c:17`). This is the one with security weight: a
  capability system whose whole claim is confinement hands out every port on the
  machine. It is not a tidy-up — virtio BARs are assigned during PCI
  enumeration, so narrowing it means minting the port cap *after* enumeration
  rather than picking a smaller constant. Sized as design work, not cleanup.
- **procd caller-slot plumbing ("PR 8")** — three sites
  (`src/orch/main.c:5341,5350`, `src/orch/procd_client.c:117`).
- **STO capability operations are placeholders** — `src/sto/registry.c:241`
  (no `seL4_CNode_Revoke`), `src/sto/ipc.c:51,113,137` (no cap mapping, no
  minting from the parent object, no forwarding). Four sites, one unbuilt
  subsystem.
- **arc4random has no rekey after 1.6 MB of output** —
  `src/sotos/arc4random.c:28,91`. Bounded and specified; the closest thing here
  to a discrete task.
- Three of the twenty-three are not TODOs at all but *references* to a TODO
  elsewhere (`src/lucas/backends_shm.c:24`, `src/sto/registry.c:138`,
  `src/lucas/handlers_mem.c:1165`).

Remaining singletons: virtio-net RX queue page contiguity
(`storage_virtio_net.c:503`), wine cross-process shared-memory mapping
(`handlers_mem.c:380,391`), sotFS reap WAL logging (`backends_sotfs.c:165`),
apk-fs trace rendering (`backends_sotfs.c:837`), sotguard pump cursoring
(`sotguard_pump.c:34`), bare-metal timing for the paper
(`src/bench/bench_common.h:10`).

## 3 · orch `.bss` — 48 MB

Recorded because a note listed "remaining `.bss` targets" without numbers, and
two of the symbols it named had already moved. Measured at `122cb83`:

| MB | symbol | what it is |
|---|---|---|
| 16.00 | `allocman_pool` | the seL4 allocator's static pool |
| 4.10 | `child_storage` | fork child state |
| 3.09 | `g_uhandles` | union-fs handle pool |
| 2.34 | `g_validate_st` | `lucas_state_t[P4_VALIDATE_MAX]` |
| 2.34 | `g_ssh_shell_st` | `lucas_state_t[BYTEPIPE_SHELL_SLOTS]` |
| 2.15 | `g_unix_channels` | AF_UNIX channel pool |
| 2.00 | `g_spawn_elf_buf` | ELF staging scratch |
| 2.00 | `g_heavy_alloc` | borrowed allocman cslots |
| 1.76 | `g_demo_box` | `lucas_state_t[ORCH_DEMO_BOXES]` |
| 1.29 | `g_sotfs` | filesystem state |
| 1.00 | `g_cache`, `g_cow`, `g_trace_capture`, `morecore_area`, `dump_buf.4` | each |
| 0.98 | `frame.1` | Doom framebuffer |

About 7 MB of that is `lucas_state_t` instances — twelve of them at ~585 KB
each, and the size is dominated by `fds[LUCAS_MAX_FDS]` now that
`LUCAS_MAX_FDS` is 1024. The header already says as much: *"`lucas_fd_t[]` is
the bulk of `lucas_state_t`"*. Moving `fd_path[256]` out of `lucas_fd_t` into a
side pool — the pattern already used for `lucas_wl_scratch_t` — would recover
roughly 4 MB, but it touches every `open()`, so it is a change with real
regression surface and is not filed as cleanup.

**None of it is worth doing for memory pressure.** See §4: the boot floor is
~3 GB and 48 MB of `.bss` is 1.6% of it. Shave the whole thing away and the
floor does not move. If a `lucas_state_t` is ever made smaller it should be for
a reason that is not "the .bss list looked large".

## 4 · What actually sets the memory floor

`src/root/bootstrap.c` blames the 4 MiB CNode for needing `-m 4096`; the `.bss`
list above suggested the pressure was in statics. Both cannot be the binding
constraint. Measured with `tools/memfloor-probe.sh` at `122cb83`:

| guest memory | result |
|---|---|
| 1024 MB | no LISTEN |
| 1536 MB | no LISTEN |
| 2048 MB | no LISTEN |
| 2176 MB | no LISTEN |
| 2304 MB | no LISTEN |
| 2560 MB | no LISTEN |
| 2816 MB | no LISTEN |
| **3072 MB** | **booted** |
| 4096 MB | booted |

**The floor is above 2816 MB and at or below 3072 MB.** Every failing run stops
at the same line — `[sotcron] polling loop entering`, with orch reported as
"shell-loop captive" — which is exactly the wedge `src/root/bootstrap.c`
describes. That comment is confirmed; the `.bss` theory is refuted. 48 MB is
1.6% of a 3 GB floor and cannot account for it.

Note for anyone reading `scripts/bench.sh`: it boots at `-m 2048`, which by this
measurement never reaches network LISTEN. That is fine for the benchmark, which
does not use the network, but it is not a general-purpose boot.

The probe reports three outcomes, not two — BOOTED, NO LISTEN, and NOT RUN —
because its first version reported four boot failures that were one leftover
QEMU holding the disk-image lock. An infrastructure failure wearing a product
failure's clothes is the recurring theme of this whole document.

## Reproducing

```
just tidy          # this document vs the tree · fails on new gaps AND stale entries
```
